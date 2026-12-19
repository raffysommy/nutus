// SPDX-License-Identifier: GPL-3.0-or-later
//! Laptop pairing, sessions, rekeying and reconnection against the fake
//! phone over loopback, on tokio's paused clock.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::{FakePhone, Served};
use nutus::daemon::{self, Backoff, Connector, Target};
use nutus::link::{self, Command, LinkError, LinkStatus, Timing};
use nutus::pairing::{self, Offer, PairError};
use nutus::store::Pairing;
use nutus::transport::{Transport, TransportError, loopback};
use nutus_core::hybrid::StaticIdentity;
use nutus_core::msg::Message;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

async fn pair(
    laptop_accepts: bool,
    phone_accepts: bool,
) -> (
    StaticIdentity,
    FakePhone,
    Result<pairing::Paired, PairError>,
) {
    let laptop = StaticIdentity::generate().unwrap();
    let offer = Offer::new(&laptop, "laptop", "https://ntfy.sh").unwrap();
    let (l, p) = loopback::pair();
    let mut phone = FakePhone::new("Pixel 9");
    let qr = offer.qr.clone();
    let phone_task = async {
        phone.pair(&qr, &p, phone_accepts).await;
    };
    let laptop_code = Arc::new(Mutex::new(None));
    let seen = laptop_code.clone();
    let laptop_task = pairing::respond(&laptop, &offer, &l, |info| async move {
        assert_eq!(info.name, "Pixel 9");
        *seen.lock().unwrap() = Some(info.code);
        laptop_accepts
    });
    let ((), r) = tokio::join!(phone_task, laptop_task);
    // The code the laptop asks for is the one the phone shows.
    let code = laptop_code.lock().unwrap().clone().unwrap();
    assert_eq!(code.len(), 6);
    assert_eq!(phone.pairing_code.as_deref(), Some(code.as_str()));
    (laptop, phone, r)
}

#[tokio::test]
async fn pairing_both_accept() {
    let (laptop, phone, r) = pair(true, true).await;
    let paired = r.unwrap();
    assert_eq!(paired.pairing.phone_name, "Pixel 9");
    assert_eq!(paired.pairing.peer().unwrap(), phone.identity.peer_keys());
    assert_eq!(*paired.secrets.adv_key, phone.adv_key);
    assert_eq!(phone.laptops, vec![laptop.peer_keys()]);
}

#[tokio::test]
async fn pairing_rejected_on_either_side() {
    let (_, phone, r) = pair(false, true).await;
    assert!(matches!(r, Err(PairError::Rejected)));
    assert!(phone.laptops.is_empty());
    let (_, phone, r) = pair(true, false).await;
    assert!(matches!(r, Err(PairError::PhoneRejected)));
    assert!(phone.laptops.is_empty());
}

#[tokio::test]
async fn pairing_with_a_different_qr_fails() {
    let laptop = StaticIdentity::generate().unwrap();
    let shown = Offer::new(&laptop, "laptop", "https://ntfy.sh").unwrap();
    let other = Offer::new(&laptop, "laptop", "https://ntfy.sh").unwrap();
    let (l, p) = loopback::pair();
    let mut phone = FakePhone::new("Pixel 9");
    let qr = other.qr.clone();
    tokio::spawn(async move {
        phone.pair(&qr, &p, true).await;
    });
    let r = pairing::respond(&laptop, &shown, &l, |_| async { true }).await;
    assert!(r.is_err());
}

struct Rig {
    laptop: StaticIdentity,
    phone: Arc<FakePhone>,
    pairing: Pairing,
}

async fn rig() -> Rig {
    let (laptop, phone, r) = pair(true, true).await;
    Rig {
        laptop,
        phone: Arc::new(phone),
        pairing: r.unwrap().pairing,
    }
}

async fn ping(cmd: &mpsc::Sender<Command>) -> Result<Duration, String> {
    let (tx, rx) = oneshot::channel();
    cmd.send(Command::Ping { reply: tx }).await.unwrap();
    rx.await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn ping_and_hourly_rekey() {
    let r = rig().await;
    let (l, p) = loopback::pair();
    let phone = r.phone.clone();
    let served = tokio::spawn(async move {
        let mut s = Served::default();
        phone.serve(&p, &mut s).await;
        s
    });
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (st_tx, st_rx) = watch::channel(LinkStatus::default());
    let peer = r.pairing.peer().unwrap();
    let run = tokio::spawn(async move {
        link::run(
            &r.laptop,
            &peer,
            "Pixel 9",
            "laptop",
            &l,
            &mut cmd_rx,
            &st_tx,
            &Timing::default(),
        )
        .await
    });

    ping(&cmd_tx).await.unwrap();
    let s = st_rx.borrow().clone();
    assert!(s.connected);
    assert_eq!(s.phone_reported_name.as_deref(), Some("Pixel 9"));
    assert_eq!(s.rekeys, 0);

    // 2.5 hours with keepalives: two rekeys, and the session still works.
    tokio::time::sleep(Duration::from_secs(9000)).await;
    ping(&cmd_tx).await.unwrap();
    assert_eq!(st_rx.borrow().rekeys, 2);

    drop(cmd_tx);
    run.await.unwrap().unwrap();
    let s = served.await.unwrap();
    assert_eq!(s.sessions, 3);
    // 9000 s of idle link at one keepalive per 30 s, plus two pings.
    assert!(s.pings >= 290, "{} pings", s.pings);
}

/// A link to a phone that answers the handshake and Hello, then stops
/// answering but keeps the link open (a phone whose app stopped while its
/// Bluetooth stack kept the connection).
fn silent_phone(r: &Rig) -> loopback::Loopback {
    let (l, p) = loopback::pair();
    let phone = r.phone.clone();
    tokio::spawn(async move {
        let mut s = Served::default();
        let (inner, outer) = loopback::pair();
        let relay = async {
            for _ in 0..2 {
                let f = p.recv().await.unwrap();
                inner.send(f.frame).await.unwrap();
                let f = inner.recv().await.unwrap();
                p.send(f.frame).await.unwrap();
            }
            while p.recv().await.is_ok() {}
        };
        tokio::join!(phone.serve(&outer, &mut s), relay);
    });
    l
}

#[tokio::test(start_paused = true)]
async fn silent_phone_ends_the_session() {
    let r = rig().await;
    let l = silent_phone(&r);
    let (_cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (st_tx, _) = watch::channel(LinkStatus::default());
    let started = Instant::now();
    let e = link::run(
        &r.laptop,
        &r.pairing.peer().unwrap(),
        "Pixel 9",
        "laptop",
        &l,
        &mut cmd_rx,
        &st_tx,
        &Timing::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, LinkError::PhoneSilent(3)), "{e}");
    // A keepalive after 30 s idle, two more 10 s apart once it is
    // unanswered, detected when the fourth is due.
    assert_eq!(started.elapsed().as_secs(), 60);
}

#[tokio::test(start_paused = true)]
async fn unanswered_request_probes_at_once() {
    let r = rig().await;
    let l = silent_phone(&r);
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (st_tx, _) = watch::channel(LinkStatus::default());
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(Command::Request {
            msg: Message::Ping,
            limit: Duration::from_secs(5),
            reply: tx,
        })
        .await
        .unwrap();
    let started = Instant::now();
    let e = link::run(
        &r.laptop,
        &r.pairing.peer().unwrap(),
        "Pixel 9",
        "laptop",
        &l,
        &mut cmd_rx,
        &st_tx,
        &Timing::default(),
    )
    .await
    .unwrap_err();
    assert!(rx.await.unwrap().is_err());
    assert!(matches!(e, LinkError::PhoneSilent(3)), "{e}");
    // The request expires at 5 s and a ping goes out at once; two more
    // follow 10 s apart, detected when the fourth is due.
    assert_eq!(started.elapsed().as_secs(), 35);
}

/// A phone that drops its link at `off_at` and is unreachable until
/// `on_at` (the screen-off case).
struct FlakyPhone {
    phone: Arc<FakePhone>,
    off_at: Instant,
    on_at: Instant,
    connects: Mutex<Vec<Instant>>,
}

#[async_trait]
impl Connector for FlakyPhone {
    async fn connect(
        &self,
        targets: &[Target],
    ) -> Result<(usize, Box<dyn Transport>), TransportError> {
        assert_eq!(targets.len(), 1);
        let now = Instant::now();
        if now >= self.off_at && now < self.on_at {
            // Scanning finds nothing for a while.
            tokio::time::sleep(Duration::from_secs(10)).await;
            return Err(TransportError::Unavailable);
        }
        self.connects.lock().unwrap().push(now);
        let (l, p) = loopback::pair();
        let phone = self.phone.clone();
        let off_at = self.off_at;
        tokio::spawn(async move {
            let mut s = Served::default();
            if Instant::now() < off_at {
                // Serve until the screen goes off, then drop the link.
                let _ = tokio::time::timeout_at(off_at, phone.serve(&p, &mut s)).await;
            } else {
                phone.serve(&p, &mut s).await;
            }
        });
        Ok((0, Box::new(l)))
    }
}

#[tokio::test(start_paused = true)]
async fn daemon_reconnects_after_30_minutes_off() {
    let r = rig().await;
    let start = Instant::now();
    let connector = Arc::new(FlakyPhone {
        phone: r.phone.clone(),
        off_at: start + Duration::from_secs(60),
        on_at: start + Duration::from_secs(60 + 30 * 60),
        connects: Mutex::new(Vec::new()),
    });
    let target = Target {
        pairing: r.pairing.clone(),
        adv_key: zeroize::Zeroizing::new(r.phone.adv_key.clone()),
        pairing_key: zeroize::Zeroizing::new(vec![0; 32]),
    };
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (st_tx, st_rx) = watch::channel(LinkStatus::default());
    let c = connector.clone();
    let laptop = r.laptop;
    let d = tokio::spawn(async move {
        daemon::run(
            &laptop,
            "laptop",
            || vec![target.clone()],
            c.as_ref(),
            &mut cmd_rx,
            &st_tx,
            &Timing::default(),
            &Backoff::default(),
            None,
        )
        .await;
    });

    tokio::time::sleep(Duration::from_secs(5)).await;
    ping(&cmd_tx).await.unwrap();

    // Screen off: the link drops and pings fail fast.
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(!st_rx.borrow().connected);
    assert_eq!(ping(&cmd_tx).await.unwrap_err(), "no phone connected");

    // 30 minutes later the phone is back; the daemon finds it within the
    // backoff limit plus one scan.
    tokio::time::sleep_until(connector.on_at + Duration::from_secs(45)).await;
    assert!(st_rx.borrow().connected);
    ping(&cmd_tx).await.unwrap();
    let connects = connector.connects.lock().unwrap().clone();
    assert_eq!(connects.len(), 2);
    assert!(connects[1] - connector.on_at <= Duration::from_secs(40));

    drop(cmd_tx);
    d.await.unwrap();
}

/// Finds only the phone paired as `present`; any other is never in range.
struct OnlyPresent {
    phone: Arc<FakePhone>,
    present: Vec<u8>,
    lists: Mutex<Vec<usize>>,
}

#[async_trait]
impl Connector for OnlyPresent {
    async fn connect(
        &self,
        targets: &[Target],
    ) -> Result<(usize, Box<dyn Transport>), TransportError> {
        self.lists.lock().unwrap().push(targets.len());
        let Some(i) = targets.iter().position(|t| t.pairing.id == self.present) else {
            std::future::pending::<()>().await;
            unreachable!();
        };
        let (l, p) = loopback::pair();
        let phone = self.phone.clone();
        tokio::spawn(async move { phone.serve(&p, &mut Served::default()).await });
        Ok((i, Box::new(l)))
    }
}

#[tokio::test(start_paused = true)]
async fn daemon_picks_up_a_pairing_made_while_it_scans() {
    let r = rig().await;
    let target = |pairing: Pairing| Target {
        pairing,
        adv_key: zeroize::Zeroizing::new(r.phone.adv_key.clone()),
        pairing_key: zeroize::Zeroizing::new(vec![0; 32]),
    };
    // An old pairing whose phone is gone; the daemon scans for it.
    let mut gone = r.pairing.clone();
    gone.id = vec![0xee; gone.id.len()];
    let pairings = Arc::new(Mutex::new(vec![target(gone)]));
    let connector = Arc::new(OnlyPresent {
        phone: r.phone.clone(),
        present: r.pairing.id.clone(),
        lists: Mutex::new(Vec::new()),
    });
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (st_tx, st_rx) = watch::channel(LinkStatus::default());
    let (c, p, laptop) = (connector.clone(), pairings.clone(), r.laptop);
    let d = tokio::spawn(async move {
        daemon::run(
            &laptop,
            "laptop",
            || p.lock().unwrap().clone(),
            c.as_ref(),
            &mut cmd_rx,
            &st_tx,
            &Timing::default(),
            &Backoff::default(),
            None,
        )
        .await;
    });

    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(!st_rx.borrow().connected);
    assert_eq!(*connector.lists.lock().unwrap(), [1]);

    // `nutus pair` adds the phone that is here, without a restart.
    pairings.lock().unwrap().push(target(r.pairing.clone()));
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(st_rx.borrow().connected);
    assert_eq!(*connector.lists.lock().unwrap(), [1, 2]);
    ping(&cmd_tx).await.unwrap();

    drop(cmd_tx);
    d.await.unwrap();
}
