// SPDX-License-Identifier: GPL-3.0-or-later
//! A phone written against the protocol documents, for laptop tests: the
//! same roles the Android app plays.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bytes::Bytes;
use nutus::channel;
use nutus::transport::Transport;
use nutus_core::hybrid::frame::{FrameType, frame_type};
use nutus_core::hybrid::pair::PairInitiator;
use nutus_core::hybrid::payload::PairingQr;
use nutus_core::hybrid::session::SessionResponder;
use nutus_core::hybrid::{PeerKeys, StaticIdentity, TransportSession};
use nutus_core::msg::{HelloAck, Message, PROTOCOL_VERSION, PairConfirm};

pub struct FakePhone {
    pub identity: StaticIdentity,
    pub name: String,
    pub adv_key: Vec<u8>,
    pub laptops: Vec<PeerKeys>,
}

/// What a phone-side run saw.
#[derive(Debug, Default)]
pub struct Served {
    pub sessions: u32,
    pub pings: u32,
}

impl FakePhone {
    pub fn new(name: &str) -> Self {
        Self {
            identity: StaticIdentity::generate().unwrap(),
            name: name.into(),
            adv_key: vec![0xad; 32],
            laptops: Vec::new(),
        }
    }

    /// Phone side of pairing. Returns the laptop's decision.
    pub async fn pair(&mut self, qr: &PairingQr, link: &dyn Transport, accept: bool) -> bool {
        let (init, f1) = PairInitiator::start(&self.identity, qr, &self.name).unwrap();
        link.send(Bytes::from(f1)).await.unwrap();
        let f2 = link.recv().await.unwrap();
        let done = init.finish(&f2.frame).unwrap();
        let mut s = done.session;
        assert_eq!(done.payload.pairing_key.len(), 32);
        let mine = channel::request(Message::PairConfirm(PairConfirm {
            accepted: accept,
            adv_key: accept.then(|| self.adv_key.clone()),
        }))
        .unwrap();
        channel::send(link, &mut s, &mine).await.unwrap();
        let theirs = match channel::recv(link, &mut s).await {
            Ok(env) => env,
            // The laptop may end the link at once after our rejection.
            Err(_) if !accept => return false,
            Err(e) => panic!("{e}"),
        };
        let Message::PairConfirm(c) = theirs.msg else {
            panic!("expected PairConfirm")
        };
        if accept && c.accepted {
            self.laptops.push(done.peer);
        }
        c.accepted
    }

    /// Serves a link until it fails: sessions (tries every paired laptop),
    /// rekeys, Hello and Ping.
    pub async fn serve(&self, link: &dyn Transport, served: &mut Served) {
        let mut session: Option<TransportSession> = None;
        while let Ok(r) = link.recv().await {
            match frame_type(&r.frame).unwrap() {
                FrameType::Session1 => {
                    let accepted = self
                        .laptops
                        .iter()
                        .find_map(|l| SessionResponder::accept(&self.identity, l, &r.frame).ok());
                    let Some((s2, s)) = accepted else {
                        return;
                    };
                    if link.send(Bytes::from(s2)).await.is_err() {
                        return;
                    }
                    session = Some(s);
                    served.sessions += 1;
                }
                FrameType::Transport => {
                    let Some(s) = session.as_mut() else { return };
                    let Ok(env) = channel::open(s, &r.frame) else {
                        return;
                    };
                    let reply = match env.msg {
                        Message::Hello(_) => Message::HelloAck(HelloAck {
                            version: PROTOCOL_VERSION,
                            name: self.name.clone(),
                            capabilities: Vec::new(),
                        }),
                        Message::Ping => {
                            served.pings += 1;
                            Message::Pong
                        }
                        _ => continue,
                    };
                    if channel::send(link, s, &channel::response(&env, reply))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                _ => return,
            }
        }
    }
}
