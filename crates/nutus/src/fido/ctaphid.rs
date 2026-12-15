// SPDX-License-Identifier: GPL-3.0-or-later
//! CTAPHID: the USB HID framing of CTAP (FIDO CTAP 2.0 §8.1).
//!
//! 64-byte reports carry messages split into an initialisation packet
//! (channel id, command, length, data) and continuation packets (channel
//! id, sequence number, data). The server below allocates channels, answers
//! INIT, PING and WINK itself, and hands each CBOR message to `relay`
//! (the phone), sending keepalives while it waits and honouring CANCEL.
//! One transaction at a time, as the specification asks.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

/// Size of a HID report.
pub const REPORT: usize = 64;
/// A HID report.
pub type Packet = [u8; REPORT];

const INIT_DATA: usize = REPORT - 7;
const CONT_DATA: usize = REPORT - 5;
/// Largest message: one initialisation and 128 continuation packets.
pub const MAX_MESSAGE: usize = INIT_DATA + 128 * CONT_DATA;
const BROADCAST: u32 = 0xffff_ffff;
const KEEPALIVE_EVERY: Duration = Duration::from_millis(100);
/// A message whose continuation packets stop arriving is dropped after this.
const REASSEMBLY_TIMEOUT: Duration = Duration::from_millis(500);

/// CTAPHID commands (with the initialisation bit).
pub mod cmd {
    pub const PING: u8 = 0x81;
    pub const MSG: u8 = 0x83;
    pub const LOCK: u8 = 0x84;
    pub const INIT: u8 = 0x86;
    pub const WINK: u8 = 0x88;
    pub const CBOR: u8 = 0x90;
    pub const CANCEL: u8 = 0x91;
    pub const KEEPALIVE: u8 = 0xbb;
    pub const ERROR: u8 = 0xbf;
}

/// CTAPHID error codes.
pub mod error {
    pub const INVALID_CMD: u8 = 0x01;
    pub const INVALID_LEN: u8 = 0x03;
    pub const INVALID_SEQ: u8 = 0x04;
    pub const CHANNEL_BUSY: u8 = 0x06;
    pub const INVALID_CHANNEL: u8 = 0x0b;
}

const KEEPALIVE_PROCESSING: u8 = 1;
const KEEPALIVE_UPNEEDED: u8 = 2;
/// Capabilities in the INIT response: WINK, CBOR, no CTAP1/U2F (NMSG).
const CAPABILITIES: u8 = 0x01 | 0x04 | 0x08;

/// Splits a message into packets.
#[must_use]
pub fn packets(cid: u32, command: u8, payload: &[u8]) -> Vec<Packet> {
    let mut out = Vec::new();
    let mut p = [0u8; REPORT];
    p[..4].copy_from_slice(&cid.to_be_bytes());
    p[4] = command;
    let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    p[5..7].copy_from_slice(&len.to_be_bytes());
    let first = payload.len().min(INIT_DATA);
    p[7..7 + first].copy_from_slice(&payload[..first]);
    out.push(p);
    for (seq, chunk) in payload[first..].chunks(CONT_DATA).enumerate() {
        let mut p = [0u8; REPORT];
        p[..4].copy_from_slice(&cid.to_be_bytes());
        p[4] = u8::try_from(seq).unwrap_or(0x7f);
        p[5..5 + chunk.len()].copy_from_slice(chunk);
        out.push(p);
    }
    out
}

/// What the relay is asked to do: one CTAP2 request (command byte and CBOR).
pub type RelayFuture = Pin<Box<dyn Future<Output = Vec<u8>> + Send>>;

struct Partial {
    cid: u32,
    command: u8,
    len: usize,
    data: Vec<u8>,
    seq: u8,
    started: Instant,
}

struct Busy {
    cid: u32,
    keepalive: u8,
    work: RelayFuture,
}

/// Serves CTAPHID over a pair of packet channels until `input` closes.
pub async fn serve<R>(mut input: mpsc::Receiver<Packet>, output: mpsc::Sender<Packet>, relay: R)
where
    R: Fn(Vec<u8>) -> RelayFuture,
{
    let mut s = State {
        next_cid: first_cid(),
        partial: None,
        output,
    };
    let mut busy: Option<Busy> = None;
    let mut tick = tokio::time::interval(KEEPALIVE_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            p = input.recv() => {
                let Some(p) = p else { return };
                if let Some((cid, request)) = s.packet(&p, busy.as_ref().map(|b| b.cid)).await {
                    match request {
                        Request::Cancel => {
                            if busy.as_ref().is_some_and(|b| b.cid == cid) {
                                busy = None;
                                tracing::debug!("CTAPHID: cancelled");
                                s.send(cid, cmd::CBOR, &[nutus_core::fido::status::KEEPALIVE_CANCEL]).await;
                            }
                        }
                        Request::Abort => {
                            if busy.as_ref().is_some_and(|b| b.cid == cid) {
                                busy = None;
                            }
                        }
                        Request::Cbor(ctap) => {
                            let keepalive = match ctap.first() {
                                Some(&nutus_core::fido::cmd::MAKE_CREDENTIAL | &nutus_core::fido::cmd::GET_ASSERTION) => KEEPALIVE_UPNEEDED,
                                _ => KEEPALIVE_PROCESSING,
                            };
                            busy = Some(Busy { cid, keepalive, work: relay(ctap) });
                            tick.reset();
                        }
                    }
                }
            }
            response = async { match busy.as_mut() { Some(b) => (&mut b.work).await, None => std::future::pending().await } } => {
                if let Some(b) = busy.take() {
                    s.send(b.cid, cmd::CBOR, &response).await;
                }
            }
            _ = tick.tick(), if busy.is_some() => {
                if let Some(b) = &busy {
                    s.send(b.cid, cmd::KEEPALIVE, &[b.keepalive]).await;
                }
            }
        }
    }
}

/// What a complete message asks of the server loop.
enum Request {
    Cbor(Vec<u8>),
    Cancel,
    /// The channel was resynchronised: drop its transaction silently.
    Abort,
}

struct State {
    next_cid: u32,
    partial: Option<Partial>,
    output: mpsc::Sender<Packet>,
}

fn first_cid() -> u32 {
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    u32::from_be_bytes(b).clamp(1, BROADCAST - 0x1_0000)
}

impl State {
    async fn send(&self, cid: u32, command: u8, payload: &[u8]) {
        for p in packets(cid, command, payload) {
            if self.output.send(p).await.is_err() {
                return;
            }
        }
    }

    async fn error(&self, cid: u32, code: u8) {
        self.send(cid, cmd::ERROR, &[code]).await;
    }

    /// Handles one packet; returns a request for the loop when a message
    /// needs it. `busy` is the channel of the transaction in progress.
    async fn packet(&mut self, p: &Packet, busy: Option<u32>) -> Option<(u32, Request)> {
        let cid = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
        if p[4] & 0x80 == 0 {
            // Continuation packet.
            let seq = p[4];
            let Some(part) = self.partial.as_mut().filter(|q| q.cid == cid) else {
                return None; // stray continuation: ignored
            };
            if seq != part.seq {
                self.partial = None;
                self.error(cid, error::INVALID_SEQ).await;
                return None;
            }
            let take = (part.len - part.data.len()).min(CONT_DATA);
            part.data.extend_from_slice(&p[5..5 + take]);
            part.seq = part.seq.wrapping_add(1);
            if part.data.len() < part.len {
                return None;
            }
            let part = self.partial.take()?;
            return self.message(part.cid, part.command, part.data, busy).await;
        }
        let command = p[4];
        let len = usize::from(u16::from_be_bytes([p[5], p[6]]));
        if cid == 0 || (cid == BROADCAST && command != cmd::INIT) {
            self.error(cid, error::INVALID_CHANNEL).await;
            return None;
        }
        if let Some(part) = &self.partial
            && part.cid != cid
            && part.started.elapsed() < REASSEMBLY_TIMEOUT
            && command != cmd::INIT
        {
            self.error(cid, error::CHANNEL_BUSY).await;
            return None;
        }
        if len > MAX_MESSAGE {
            self.error(cid, error::INVALID_LEN).await;
            return None;
        }
        let first = len.min(INIT_DATA);
        let data = p[7..7 + first].to_vec();
        if first == len {
            if self.partial.as_ref().is_some_and(|q| q.cid == cid) {
                self.partial = None;
            }
            return self.message(cid, command, data, busy).await;
        }
        self.partial = Some(Partial {
            cid,
            command,
            len,
            data,
            seq: 0,
            started: Instant::now(),
        });
        None
    }

    async fn message(
        &mut self,
        cid: u32,
        command: u8,
        data: Vec<u8>,
        busy: Option<u32>,
    ) -> Option<(u32, Request)> {
        match command {
            cmd::INIT => {
                if data.len() != 8 {
                    self.error(cid, error::INVALID_LEN).await;
                    return None;
                }
                let new = if cid == BROADCAST {
                    let c = self.next_cid;
                    self.next_cid = if c >= BROADCAST - 1 { 1 } else { c + 1 };
                    c
                } else {
                    cid
                };
                let mut r = data;
                r.extend(new.to_be_bytes());
                r.extend([2, 0, 1, 0, CAPABILITIES]);
                self.send(cid, cmd::INIT, &r).await;
                // INIT on a channel aborts its transaction.
                (busy == Some(cid)).then_some((cid, Request::Abort))
            }
            cmd::CANCEL => Some((cid, Request::Cancel)),
            _ if busy.is_some() => {
                self.error(cid, error::CHANNEL_BUSY).await;
                None
            }
            cmd::PING => {
                self.send(cid, cmd::PING, &data).await;
                None
            }
            cmd::WINK | cmd::LOCK => {
                self.send(cid, command, &[]).await;
                None
            }
            cmd::CBOR if data.is_empty() => {
                self.error(cid, error::INVALID_LEN).await;
                None
            }
            cmd::CBOR => Some((cid, Request::Cbor(data))),
            // MSG (CTAP1/U2F) and anything else.
            _ => {
                let _ = cmd::MSG;
                self.error(cid, error::INVALID_CMD).await;
                None
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    struct Rig {
        to: mpsc::Sender<Packet>,
        from: mpsc::Receiver<Packet>,
    }

    impl Rig {
        fn new(delay: Duration) -> Self {
            let (to, input) = mpsc::channel(256);
            let (output, from) = mpsc::channel(256);
            tokio::spawn(serve(input, output, move |ctap: Vec<u8>| -> RelayFuture {
                Box::pin(async move {
                    tokio::time::sleep(delay).await;
                    // Echo with an OK status, so the test can check reassembly.
                    let mut r = vec![0];
                    r.extend(ctap);
                    r
                })
            }));
            Self { to, from }
        }

        async fn send(&self, cid: u32, command: u8, payload: &[u8]) {
            for p in packets(cid, command, payload) {
                self.to.send(p).await.unwrap();
            }
        }

        /// Reads one message, skipping keepalives; returns (cid, cmd, data).
        async fn recv(&mut self) -> (u32, u8, Vec<u8>, usize) {
            let mut keepalives = 0;
            loop {
                let p = self.from.recv().await.unwrap();
                let cid = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
                if p[4] == cmd::KEEPALIVE {
                    keepalives += 1;
                    continue;
                }
                let len = usize::from(u16::from_be_bytes([p[5], p[6]]));
                let mut data = p[7..7 + len.min(INIT_DATA)].to_vec();
                while data.len() < len {
                    let c = self.from.recv().await.unwrap();
                    let take = (len - data.len()).min(CONT_DATA);
                    data.extend_from_slice(&c[5..5 + take]);
                }
                return (cid, p[4], data, keepalives);
            }
        }

        async fn init(&mut self) -> u32 {
            self.send(BROADCAST, cmd::INIT, &[1, 2, 3, 4, 5, 6, 7, 8])
                .await;
            let (cid, c, d, _) = self.recv().await;
            assert_eq!((cid, c), (BROADCAST, cmd::INIT));
            assert_eq!(&d[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
            assert_eq!(d.len(), 17);
            assert_eq!(d[12], 2);
            assert_eq!(d[16], CAPABILITIES);
            u32::from_be_bytes([d[8], d[9], d[10], d[11]])
        }
    }

    #[tokio::test(start_paused = true)]
    async fn init_ping_and_long_cbor() {
        let mut r = Rig::new(Duration::from_millis(350));
        let cid = r.init().await;
        assert_ne!(cid, BROADCAST);
        assert_ne!(r.init().await, cid, "each INIT gets a new channel");

        let long: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        r.send(cid, cmd::PING, &long).await;
        assert_eq!(r.recv().await, (cid, cmd::PING, long.clone(), 0));

        let mut ctap = vec![nutus_core::fido::cmd::GET_ASSERTION];
        ctap.extend(&long);
        r.send(cid, cmd::CBOR, &ctap).await;
        let (c, command, data, keepalives) = r.recv().await;
        assert_eq!((c, command), (cid, cmd::CBOR));
        assert_eq!(data[0], 0);
        assert_eq!(&data[1..], &ctap[..]);
        assert!(
            keepalives >= 3,
            "keepalives while the phone answers: {keepalives}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn busy_cancel_and_errors() {
        let mut r = Rig::new(Duration::from_secs(30));
        let a = r.init().await;
        let b = r.init().await;
        r.send(a, cmd::CBOR, &[nutus_core::fido::cmd::MAKE_CREDENTIAL])
            .await;
        // Another channel is told the device is busy.
        r.send(b, cmd::PING, b"hi").await;
        assert_eq!(
            r.recv().await,
            (b, cmd::ERROR, vec![error::CHANNEL_BUSY], 0)
        );
        // CANCEL ends the transaction with KEEPALIVE_CANCEL.
        r.send(a, cmd::CANCEL, &[]).await;
        let (c, command, data, _) = r.recv().await;
        assert_eq!((c, command, data), (a, cmd::CBOR, vec![0x2d]));
        // Free again.
        r.send(b, cmd::PING, b"hi").await;
        assert_eq!(r.recv().await, (b, cmd::PING, b"hi".to_vec(), 0));
        // U2F, the broadcast channel and channel 0 are refused.
        r.send(b, cmd::MSG, &[0]).await;
        assert_eq!(r.recv().await.2, vec![error::INVALID_CMD]);
        r.send(BROADCAST, cmd::PING, &[0]).await;
        assert_eq!(r.recv().await.2, vec![error::INVALID_CHANNEL]);
        r.send(0, cmd::PING, &[0]).await;
        assert_eq!(r.recv().await.2, vec![error::INVALID_CHANNEL]);
        r.send(b, cmd::CBOR, &[]).await;
        assert_eq!(r.recv().await.2, vec![error::INVALID_LEN]);
    }

    #[tokio::test(start_paused = true)]
    async fn bad_sequence_is_reported() {
        let mut r = Rig::new(Duration::ZERO);
        let cid = r.init().await;
        let mut ps = packets(cid, cmd::PING, &[7; 200]);
        ps[2][4] = 5; // second continuation claims sequence 5
        for p in ps {
            r.to.send(p).await.unwrap();
        }
        assert_eq!(
            r.recv().await,
            (cid, cmd::ERROR, vec![error::INVALID_SEQ], 0)
        );
    }
}
