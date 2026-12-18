// SPDX-License-Identifier: GPL-3.0-or-later
//! The ntfy fallback against a fake ntfy server on 127.0.0.1 and the fake
//! phone: endpoint from HelloAck, requests to the endpoint, responses on the
//! `resp` topic, junk on the topic ignored, TOTP refused, the 2 s BLE grace.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64ct::{Base64, Encoding};
use common::{FakePhone, Served};
use nutus::daemon::{self, Backoff, Connector, Fallback, Target};
use nutus::link::{Command, LinkStatus, Timing};
use nutus::ntfy::{self, NtfyFallback};
use nutus::pairing::{self, Offer};
use nutus::store::Pairing;
use nutus::transport::{Transport, TransportError, loopback};
use nutus_core::hybrid::{PeerKeys, StaticIdentity};
use nutus_core::msg::{CtapRequest, Message, TotpRequest, TotpResponse};
use nutus_core::ntfy::NtfyItem;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

/// A message on a topic: (unix time, body text).
type Topic = Vec<(u64, String)>;

/// Just enough of ntfy: `POST /<topic>` stores a message (bodies over 4096
/// bytes become attachments, as on ntfy.sh), `GET /<topic>/json?since=`
/// streams messages as JSON lines, `GET /file/<n>` serves an attachment,
/// and `POST /up/<name>` is a wake: the phone reads the `req` topic and
/// answers each request on `resp`.
struct FakeNtfy {
    url: String,
    topics: Arc<Mutex<std::collections::HashMap<String, Topic>>>,
    published: broadcast::Sender<(String, u64, String)>,
    /// Wake bodies the phone received, in order.
    pushed: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Request frames the phone read from `req`, in order.
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Tokens woken through the fake relay.
    fcm_wakes: Arc<Mutex<Vec<String>>>,
    /// Attachment bodies, by number.
    files: Arc<Mutex<Vec<String>>>,
    /// The pairing's `req` topic, where the laptop publishes requests.
    req_topic: Mutex<Option<String>>,
    /// The pairing's `resp` topic, where the phone answers.
    resp_topic: Mutex<Option<String>>,
}

impl FakeNtfy {
    async fn start(phone: Arc<FakePhone>, laptop: PeerKeys) -> Arc<Self> {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (published, _) = broadcast::channel(64);
        let me = Arc::new(Self {
            url,
            topics: Arc::default(),
            published,
            pushed: Arc::default(),
            requests: Arc::default(),
            fcm_wakes: Arc::default(),
            files: Arc::default(),
            req_topic: Mutex::new(None),
            resp_topic: Mutex::new(None),
        });
        let cache = Arc::new(Mutex::new(nutus_core::ntfy::ReplayCache::new()));
        let server = me.clone();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let (server, phone, laptop, cache) =
                    (server.clone(), phone.clone(), laptop.clone(), cache.clone());
                tokio::spawn(async move { server.handle(s, &phone, &laptop, &cache).await });
            }
        });
        me
    }

    fn publish(&self, topic: &str, text: String) {
        let t = nutus::channel::now();
        self.topics
            .lock()
            .unwrap()
            .entry(topic.to_owned())
            .or_default()
            .push((t, text.clone()));
        let _ = self.published.send((topic.to_owned(), t, text));
    }

    /// One line of the JSON stream, as ntfy.sh writes it: bodies over 4096
    /// bytes become attachments.
    fn json_line(&self, t: u64, m: &str) -> String {
        let v = if m.len() > 4096 {
            let mut f = self.files.lock().unwrap();
            f.push(m.to_owned());
            serde_json::json!({
                "event": "message", "time": t,
                "message": "You received a file: attachment.txt",
                "attachment": {"name": "attachment.txt", "url": format!("{}/file/{}", self.url, f.len() - 1)},
            })
        } else {
            serde_json::json!({"event": "message", "time": t, "message": m})
        };
        format!("{v}\n")
    }

    /// The phone, woken: polls `req` over the freshness window and answers
    /// each request it has not answered yet (the replay cache drops repeats).
    fn answer_req(
        &self,
        phone: &FakePhone,
        laptop: &PeerKeys,
        cache: &Mutex<nutus_core::ntfy::ReplayCache>,
    ) {
        // The phone polls `req` for the freshness window and answers
        // what it has not answered yet (the replay cache drops repeats).
        let req = self.req_topic.lock().unwrap().clone().unwrap();
        let since = nutus::channel::now().saturating_sub(nutus_core::ntfy::FRESH_SECS);
        let pending: Vec<(u64, String)> = self
            .topics
            .lock()
            .unwrap()
            .get(&req)
            .map(|t| t.iter().filter(|(t, _)| *t >= since).cloned().collect())
            .unwrap_or_default();
        for (t, text) in pending {
            // What the phone does with each line of `GET /<req>/json?poll=1`.
            let frame = match nutus_core::ntfy::parse_line(&self.json_line(t, &text), &self.url) {
                Some(NtfyItem::Frame { frame }) => frame,
                Some(NtfyItem::Attachment { url }) => {
                    let n: usize = url.rsplit('/').next().unwrap().parse().unwrap();
                    let body = self.files.lock().unwrap()[n].clone();
                    let Some(f) = nutus_core::ntfy::decode_body(body.as_bytes()) else {
                        continue;
                    };
                    f
                }
                None => continue,
            };
            {
                let mut seen = self.requests.lock().unwrap();
                if !seen.contains(&frame) {
                    seen.push(frame.clone());
                }
            }
            let resp = {
                let mut c = cache.lock().unwrap();
                phone.ntfy_answer(laptop, &frame, &mut c, &mut Served::default())
            };
            if let Some(frame) = resp {
                let topic = self.resp_topic.lock().unwrap().clone().unwrap();
                self.publish(&topic, Base64::encode_string(&frame));
            }
        }
    }

    async fn handle(
        &self,
        s: TcpStream,
        phone: &FakePhone,
        laptop: &PeerKeys,
        cache: &Mutex<nutus_core::ntfy::ReplayCache>,
    ) {
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        let mut parts = line.split_whitespace();
        let (method, target) = (
            parts.next().unwrap().to_owned(),
            parts.next().unwrap().to_owned(),
        );
        let mut len = 0usize;
        loop {
            let mut h = String::new();
            r.read_line(&mut h).await.unwrap();
            if h.trim().is_empty() {
                break;
            }
            if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap();
            }
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.unwrap();
        let mut s = r.into_inner();
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        if method == "POST" && target.starts_with("/up/") {
            self.pushed.lock().unwrap().push(body.clone());
            self.answer_req(phone, laptop, cache);
            s.write_all(ok).await.unwrap();
        } else if method == "POST" && target == "/wake" {
            // The wake relay: a known token is woken like a UnifiedPush push.
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if v["token"] != "fcm-token-1" {
                s.write_all(b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                return;
            }
            self.fcm_wakes
                .lock()
                .unwrap()
                .push(v["token"].as_str().unwrap().to_owned());
            self.answer_req(phone, laptop, cache);
            s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        } else if method == "GET" && target.starts_with("/file/") {
            let n: usize = target.trim_start_matches("/file/").parse().unwrap();
            let file = self.files.lock().unwrap()[n].clone();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                file.len()
            );
            s.write_all(head.as_bytes()).await.unwrap();
            s.write_all(file.as_bytes()).await.unwrap();
        } else if method == "POST" {
            self.publish(
                target.trim_start_matches('/'),
                String::from_utf8(body).unwrap(),
            );
            s.write_all(ok).await.unwrap();
        } else {
            let (path, query) = target.split_once('?').unwrap_or((&target, ""));
            let topic = path
                .trim_start_matches('/')
                .trim_end_matches("/json")
                .to_owned();
            let since: u64 = query.trim_start_matches("since=").parse().unwrap_or(0);
            let mut live = self.published.subscribe();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let line = |t: u64, m: &str| self.json_line(t, m);
            let old: Topic = self
                .topics
                .lock()
                .unwrap()
                .get(&topic)
                .cloned()
                .unwrap_or_default();
            for (t, m) in old.iter().filter(|(t, _)| *t >= since) {
                if s.write_all(line(*t, m).as_bytes()).await.is_err() {
                    return;
                }
            }
            s.write_all(b"{\"event\":\"open\"}\n").await.unwrap();
            while let Ok((tp, t, m)) = live.recv().await {
                if tp == topic && s.write_all(line(t, &m).as_bytes()).await.is_err() {
                    return;
                }
            }
        }
    }
}

struct Rig {
    laptop: StaticIdentity,
    phone: Arc<FakePhone>,
    target: Target,
    ntfy: Arc<FakeNtfy>,
}

async fn rig() -> Rig {
    let laptop = StaticIdentity::generate().unwrap();
    let offer = Offer::new(&laptop, "laptop", "https://unused.example").unwrap();
    let (l, p) = loopback::pair();
    let mut phone = FakePhone::new("Pixel 9");
    let qr = offer.qr.clone();
    let ((), paired) = tokio::join!(
        async { assert!(phone.pair(&qr, &p, true).await) },
        pairing::respond(&laptop, &offer, &l, |_| async { true })
    );
    let paired = paired.unwrap();
    let phone = Arc::new(phone);
    let ntfy = FakeNtfy::start(phone.clone(), laptop.peer_keys()).await;
    let topic = nutus_core::ntfy::resp_topic(&paired.secrets.pairing_key).unwrap();
    *ntfy.resp_topic.lock().unwrap() = Some(topic);
    let topic = nutus_core::ntfy::req_topic(&paired.secrets.pairing_key).unwrap();
    *ntfy.req_topic.lock().unwrap() = Some(topic);
    let pairing = Pairing {
        ntfy: ntfy.url.clone(),
        push_endpoint: Some(format!("{}/up/phone1", ntfy.url)),
        ..paired.pairing
    };
    Rig {
        laptop,
        phone,
        target: Target {
            pairing,
            adv_key: paired.secrets.adv_key,
            pairing_key: paired.secrets.pairing_key,
        },
        ntfy,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn request_and_response_over_ntfy() {
    let r = rig().await;
    let client = ntfy::Client::new().unwrap();
    let limit = Duration::from_secs(10);
    let pong = ntfy::request(&client, &r.laptop, &r.target, Message::Ping, limit).await;
    assert_eq!(pong, Ok(Message::Pong));
    let keys = ntfy::request(
        &client,
        &r.laptop,
        &r.target,
        Message::ListKeys(nutus_core::msg::ListKeys { purpose: None }),
        limit,
    )
    .await;
    assert!(matches!(keys, Ok(Message::Keys(_))), "{keys:?}");
    // TOTP relies on proximity: refused over ntfy.
    let totp = ntfy::request(
        &client,
        &r.laptop,
        &r.target,
        Message::TotpRequest(TotpRequest {
            account_id: vec![1; 16],
            origin: "https://example.org".into(),
        }),
        limit,
    )
    .await;
    match totp {
        Ok(Message::TotpResponse(TotpResponse::Failure(f))) => {
            assert_eq!(f.reason.as_deref(), Some("not over ntfy"));
        }
        other => panic!("{other:?}"),
    }
    // Pushes are content-free wakes; the requests went through `req`.
    assert!(
        r.ntfy
            .pushed
            .lock()
            .unwrap()
            .iter()
            .all(|w| w == nutus_core::ntfy::WAKE)
    );
    assert_eq!(r.ntfy.requests.lock().unwrap().len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn junk_and_replays_are_ignored() {
    let r = rig().await;
    let topic = r.ntfy.resp_topic.lock().unwrap().clone().unwrap();
    // Junk on the public topic, and a frame from another sender.
    r.ntfy.publish(&topic, "not base64!".into());
    let stranger = StaticIdentity::generate().unwrap();
    let forged = nutus_core::hybrid::oneway::seal(&stranger, &r.laptop.peer_keys(), b"x").unwrap();
    r.ntfy.publish(&topic, Base64::encode_string(&forged));
    let client = ntfy::Client::new().unwrap();
    let pong = ntfy::request(
        &client,
        &r.laptop,
        &r.target,
        Message::Ping,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(pong, Ok(Message::Pong));

    // The relay replays the request: the phone answers it once only.
    let frame = r.ntfy.requests.lock().unwrap()[0].clone();
    let mut cache = nutus_core::ntfy::ReplayCache::new();
    let laptop = r.laptop.peer_keys();
    let mut s = Served::default();
    assert!(
        r.phone
            .ntfy_answer(&laptop, &frame, &mut cache, &mut s)
            .is_some()
    );
    assert!(
        r.phone
            .ntfy_answer(&laptop, &frame, &mut cache, &mut s)
            .is_none()
    );
}

/// A phone that never shows up over BLE.
struct NoBle;

#[async_trait]
impl Connector for NoBle {
    async fn connect(&self, _: &[Target]) -> Result<(usize, Box<dyn Transport>), TransportError> {
        std::future::pending().await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn daemon_falls_back_to_ntfy_after_two_seconds() {
    let r = rig().await;
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (st_tx, _st_rx) = watch::channel(LinkStatus::default());
    let fallback =
        NtfyFallback::new(r.laptop.clone(), cmd_tx.clone(), Arc::new(|_, _, _| {})).unwrap();
    let (laptop, target) = (r.laptop.clone(), r.target.clone());
    let d = tokio::spawn(async move {
        daemon::run(
            &laptop,
            "laptop",
            || vec![target.clone()],
            &NoBle,
            &mut cmd_rx,
            &st_tx,
            &Timing::default(),
            &Backoff::default(),
            Some(&fallback as &dyn Fallback),
        )
        .await;
    });
    let start = Instant::now();
    let (tx, rx) = oneshot::channel();
    cmd_tx.send(Command::Ping { reply: tx }).await.unwrap();
    let rtt = rx.await.unwrap().unwrap();
    let took = start.elapsed();
    assert!(took >= ntfy::BLE_GRACE, "{took:?}");
    assert!(took < ntfy::BLE_GRACE + Duration::from_secs(3), "{took:?}");
    assert!(rtt < Duration::from_secs(3));
    d.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn import_rotate_and_totp_are_never_sent_over_ntfy() {
    use nutus::daemon::Fallback;
    use nutus_core::msg::{ImportKey, Protection, Purpose, RotateKey};
    let r = rig().await;
    let (cmd_tx, _cmd_rx) = mpsc::channel(4);
    let (_st_tx, st_rx) = watch::channel(LinkStatus::default());
    let fallback =
        NtfyFallback::new(r.laptop.clone(), cmd_tx.clone(), Arc::new(|_, _, _| {})).unwrap();
    let msgs = [
        Message::ImportKey(ImportKey {
            purpose: Purpose::SshAuth,
            protection: Protection::Window,
            label: "k".into(),
            pkcs8: vec![0x30; 48].into(),
            created: None,
        }),
        Message::RotateKey(RotateKey {
            key_id: vec![1; 16],
            alg: None,
            label: None,
        }),
        Message::TotpRequest(TotpRequest {
            account_id: vec![1; 16],
            origin: "https://example.com".into(),
        }),
        Message::CtapRequest(CtapRequest { ctap: vec![0x04] }),
    ];
    for msg in msgs {
        let (tx, rx) = oneshot::channel();
        fallback.serve(
            std::slice::from_ref(&r.target),
            Command::Request {
                msg,
                limit: Duration::from_secs(5),
                reply: tx,
            },
            st_rx.clone(),
        );
        let e = rx.await.unwrap().unwrap_err();
        assert!(e.contains("never sent over ntfy"), "{e}");
    }
    assert!(r.ntfy.pushed.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn no_endpoint_is_a_clear_error() {
    let r = rig().await;
    let target = Target {
        pairing: Pairing {
            push_endpoint: None,
            ..r.target.pairing.clone()
        },
        ..r.target.clone()
    };
    let client = ntfy::Client::new().unwrap();
    let e = ntfy::request(
        &client,
        &r.laptop,
        &target,
        Message::Ping,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert!(e.contains("how to wake it"), "{e}");
}

/// A phone reachable over (loopback) BLE.
struct Ble(Arc<FakePhone>);

#[async_trait]
impl Connector for Ble {
    async fn connect(&self, _: &[Target]) -> Result<(usize, Box<dyn Transport>), TransportError> {
        let (l, p) = loopback::pair();
        let phone = self.0.clone();
        tokio::spawn(async move { phone.serve(&p, &mut Served::default()).await });
        Ok((0, Box::new(l)))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn endpoint_from_hello_ack_is_recorded() {
    let r = rig().await;
    *r.phone.push_endpoint.lock().unwrap() = Some("https://ntfy.example/upXyZ?up=1".into());
    let addr = nutus_core::msg::PushAddress {
        kind: "fcm".into(),
        address: "token-1".into(),
        relay: Some("https://relay.example".into()),
    };
    *r.phone.push_address.lock().unwrap() = Some(addr.clone());
    type Seen = (Option<String>, Option<nutus_core::msg::PushAddress>);
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let s2 = seen.clone();
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (st_tx, mut st_rx) = watch::channel(LinkStatus::default());
    let fallback = NtfyFallback::new(
        r.laptop.clone(),
        cmd_tx.clone(),
        Arc::new(
            move |_: &Pairing, url: Option<&str>, a: Option<&nutus_core::msg::PushAddress>| {
                s2.lock()
                    .unwrap()
                    .push((url.map(str::to_owned), a.cloned()));
            },
        ),
    )
    .unwrap();
    let (laptop, target, phone) = (r.laptop.clone(), r.target.clone(), r.phone.clone());
    let d = tokio::spawn(async move {
        daemon::run(
            &laptop,
            "laptop",
            || vec![target.clone()],
            &Ble(phone),
            &mut cmd_rx,
            &st_tx,
            &Timing::default(),
            &Backoff::default(),
            Some(&fallback as &dyn Fallback),
        )
        .await;
    });
    tokio::time::timeout(Duration::from_secs(10), st_rx.wait_for(|s| s.connected))
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        seen.lock().unwrap()[0],
        (
            Some("https://ntfy.example/upXyZ?up=1".to_owned()),
            Some(addr)
        )
    );
    d.abort();
}

/// An SSH login with RSA-4096 keys through four forwarded hops is about
/// 6 KB: over the old 4096-byte push limit. It travels through `req` as an
/// attachment and is answered.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_forwarded_rsa_login_goes_through() {
    use nutus_core::msg::{
        ContextField, PayloadKind, Purpose, SessionBind, SignPayload, SignRequest,
    };
    let r = rig().await;
    // RSA-4096 host keys (535-byte blobs) and signatures (532 bytes).
    let bind = |b: u8| SessionBind {
        host_key: vec![b; 535],
        session_id: vec![b; 64],
        signature: vec![b; 532],
        forwarded: b > 1,
    };
    let msg = Message::SignRequest(SignRequest {
        key_id: vec![2; 16],
        purpose: Purpose::SshAuth,
        payload: SignPayload {
            kind: PayloadKind::Ssh,
            data: vec![3; 64 + 1 + 4 + 32 + 4 + 14 + 4 + 50 + 1 + 4 + 12 + 4 + 535 + 4 + 51],
            hash_alg: None,
            hash_state: None,
        },
        flags: 4,
        session_binds: (1..=4).map(bind).collect(),
        reported: vec![ContextField {
            name: "client".into(),
            value: "ssh -A user@build-host.example.org (pid 123456)".into(),
        }],
    });
    let client = ntfy::Client::new().unwrap();
    let resp = ntfy::request(&client, &r.laptop, &r.target, msg, Duration::from_secs(10)).await;
    assert!(matches!(resp, Ok(Message::SignResponse(_))), "{resp:?}");
    let requests = r.ntfy.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].len() > 4096, "{}", requests[0].len());
    // It went as an attachment, and the push was only a wake.
    assert_eq!(r.ntfy.files.lock().unwrap().len(), 1);
    assert_eq!(
        r.ntfy.pushed.lock().unwrap().as_slice(),
        [nutus_core::ntfy::WAKE.to_vec()]
    );
}

/// A phone that reported a Firebase address is woken through its relay,
/// not its UnifiedPush endpoint; a token Firebase forgot is a clear error.
#[tokio::test(flavor = "multi_thread")]
async fn firebase_wake_goes_through_the_relay() {
    let mut r = rig().await;
    r.target.pairing.push_address = Some(nutus_core::msg::PushAddress {
        kind: "fcm".into(),
        address: "fcm-token-1".into(),
        relay: Some(r.ntfy.url.clone()),
    });
    let client = ntfy::Client::new().unwrap();
    let limit = Duration::from_secs(10);
    let pong = ntfy::request(&client, &r.laptop, &r.target, Message::Ping, limit).await;
    assert_eq!(pong, Ok(Message::Pong));
    assert_eq!(r.ntfy.fcm_wakes.lock().unwrap().as_slice(), ["fcm-token-1"]);
    assert!(r.ntfy.pushed.lock().unwrap().is_empty());

    r.target.pairing.push_address.as_mut().unwrap().address = "forgotten".into();
    let gone = ntfy::request(&client, &r.laptop, &r.target, Message::Ping, limit).await;
    assert!(gone.unwrap_err().contains("Firebase no longer knows"));

    // An unknown kind is ignored: UnifiedPush again.
    r.target.pairing.push_address.as_mut().unwrap().kind = "apns".into();
    let pong = ntfy::request(&client, &r.laptop, &r.target, Message::Ping, limit).await;
    assert_eq!(pong, Ok(Message::Pong));
    assert_eq!(r.ntfy.pushed.lock().unwrap().len(), 1);
}
