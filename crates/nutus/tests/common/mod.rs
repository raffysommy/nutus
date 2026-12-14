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
use nutus_core::msg::{
    Failure, FailureStatus, HelloAck, KeyInfo, Keys, Message, PROTOCOL_VERSION, PairConfirm,
    SignResponse, TotpResponse,
};

pub struct FakePhone {
    pub identity: StaticIdentity,
    pub name: String,
    pub adv_key: Vec<u8>,
    pub laptops: Vec<PeerKeys>,
    /// TOTP accounts and their secrets (the real phone keeps these in its
    /// Keystore).
    pub totp: Vec<(KeyInfo, Vec<u8>)>,
    /// SSH keys and their signers (Keystore keys on the real phone).
    pub ssh: Vec<(KeyInfo, p256::ecdsa::SigningKey)>,
    /// What each SSH sign request was verified to be.
    pub ssh_seen: std::sync::Mutex<Vec<nutus_core::ssh::AuthCheck>>,
    /// What each SSHSIG sign request was verified to be.
    pub sshsig_seen: std::sync::Mutex<Vec<nutus_core::ssh::SshsigCheck>>,
    /// The UnifiedPush endpoint reported in HelloAck.
    pub push_endpoint: std::sync::Mutex<Option<String>>,
}

/// What a phone-side run saw.
#[derive(Debug, Default)]
pub struct Served {
    pub sessions: u32,
    pub pings: u32,
    pub totp_codes: u32,
}

impl FakePhone {
    /// The phone's TOTP rule in short: known account, allow-listed origin.
    fn totp_code(&self, t: &nutus_core::msg::TotpRequest, served: &mut Served) -> TotpResponse {
        let denied = |why: &str| {
            TotpResponse::Failure(Failure {
                status: FailureStatus::Denied,
                reason: Some(why.into()),
            })
        };
        let Some((k, secret)) = self.totp.iter().find(|(k, _)| k.key_id == t.account_id) else {
            return denied("unknown account");
        };
        if !k.totp_origins.contains(&t.origin) {
            return denied("site not on this account's allow-list");
        }
        let now = channel::now();
        let (counter, valid_for) = nutus_core::totp::code_time(now, 30);
        served.totp_codes += 1;
        TotpResponse::Code {
            code: nutus_core::totp::hotp_for_test(secret, &k.alg, counter, 6).unwrap(),
            valid_for,
        }
    }

    /// The phone's SSH checks (`protocol/ssh.md`), then a P-256 signature.
    fn ssh_sign(&self, r: &nutus_core::msg::SignRequest) -> SignResponse {
        let denied = |why: String| {
            SignResponse::Failure(Failure {
                status: FailureStatus::Denied,
                reason: Some(why),
            })
        };
        let Some((k, signer)) = self.ssh.iter().find(|(k, _)| k.key_id == r.key_id) else {
            return denied("unknown key".into());
        };
        use nutus_core::msg::{PayloadKind, Purpose};
        let blob = nutus_core::ssh::key_blob(
            &nutus_core::ssh::key_from_spki(k.public_key.as_deref().unwrap()).unwrap(),
        );
        match (&k.purpose, &r.payload.kind) {
            _ if r.purpose != k.purpose => return denied("wrong purpose".into()),
            (Purpose::SshAuth, PayloadKind::Ssh) => {
                match nutus_core::ssh::check_auth(&r.payload.data, &blob, r.flags, &r.session_binds)
                {
                    Ok(c) => self.ssh_seen.lock().unwrap().push(c),
                    Err(e) => return denied(e.code().into()),
                }
            }
            (Purpose::GitSsh, PayloadKind::Sshsig) => {
                let git = [nutus_core::ssh::NAMESPACE_GIT.to_owned()];
                match nutus_core::ssh::check_sshsig(&r.payload.data, &blob, r.flags, &git) {
                    Ok(c) => self.sshsig_seen.lock().unwrap().push(c),
                    Err(e) => return denied(e.code().into()),
                }
            }
            _ => return denied("wrong purpose".into()),
        }
        let sig: p256::ecdsa::Signature = signature::Signer::sign(signer, &r.payload.data);
        let ssh = nutus_core::ssh::ssh_signature(&k.alg, sig.to_der().as_bytes(), r.flags).unwrap();
        SignResponse::Signature { signature: ssh }
    }

    /// The answer to a request, as the phone gives it over BLE or (`ntfy`)
    /// over ntfy, where TOTP and key import are refused.
    pub fn answer(&self, m: &Message, served: &mut Served, ntfy: bool) -> Option<Message> {
        let not_over_ntfy = || {
            Some(Failure {
                status: FailureStatus::Denied,
                reason: Some("not over ntfy".into()),
            })
        };
        Some(match m {
            Message::Ping => {
                served.pings += 1;
                Message::Pong
            }
            Message::ListKeys(l) => Message::Keys(Keys {
                keys: self
                    .totp
                    .iter()
                    .map(|(k, _)| k.clone())
                    .chain(self.ssh.iter().map(|(k, _)| k.clone()))
                    .filter(|k| l.purpose.as_ref().is_none_or(|p| *p == k.purpose))
                    .collect(),
            }),
            Message::TotpRequest(_) if ntfy => {
                Message::TotpResponse(TotpResponse::Failure(not_over_ntfy()?))
            }
            Message::TotpRequest(t) => Message::TotpResponse(self.totp_code(t, served)),
            Message::SignRequest(r) => Message::SignResponse(self.ssh_sign(r)),
            _ => return None,
        })
    }

    /// The phone's handling of one ntfy request frame from `laptop`: the
    /// response frame, or `None` if it is refused (does not open, stale,
    /// replayed).
    pub fn ntfy_answer(
        &self,
        laptop: &PeerKeys,
        frame: &[u8],
        cache: &mut nutus_core::ntfy::ReplayCache,
        served: &mut Served,
    ) -> Option<Vec<u8>> {
        use nutus_core::hybrid::oneway;
        let plain = oneway::open(&self.identity, &laptop.x25519, frame).ok()?;
        let env = nutus_core::msg::decode_envelope(&plain).ok()?;
        cache.check(&env.id, env.ts, channel::now()).ok()?;
        let reply = self.answer(&env.msg, served, true)?;
        let out = nutus_core::msg::encode_envelope(&channel::response(&env, reply)).ok()?;
        oneway::seal(&self.identity, laptop, &out).ok()
    }

    pub fn new(name: &str) -> Self {
        Self {
            identity: StaticIdentity::generate().unwrap(),
            name: name.into(),
            adv_key: vec![0xad; 32],
            laptops: Vec::new(),
            totp: Vec::new(),
            ssh: Vec::new(),
            ssh_seen: std::sync::Mutex::new(Vec::new()),
            sshsig_seen: std::sync::Mutex::new(Vec::new()),
            push_endpoint: std::sync::Mutex::new(None),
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
                    let reply = match &env.msg {
                        Message::Hello(_) => Message::HelloAck(HelloAck {
                            push_endpoint: self.push_endpoint.lock().unwrap().clone(),
                            version: PROTOCOL_VERSION,
                            name: self.name.clone(),
                            capabilities: Vec::new(),
                        }),
                        m => match self.answer(m, served, false) {
                            Some(r) => r,
                            None => continue,
                        },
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
