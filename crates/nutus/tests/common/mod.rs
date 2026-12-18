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
    Alg, Failure, FailureStatus, HelloAck, ImportResult, KeyInfo, KeyOrigin, Keys, Message,
    PROTOCOL_VERSION, PairConfirm, RotateResult, SignResponse, Storage, TotpResponse,
};

pub struct FakePhone {
    pub identity: StaticIdentity,
    pub name: String,
    /// The comparison code the phone would show for its last pairing.
    pub pairing_code: Option<String>,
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
    /// OpenPGP signature types the phone read, in order.
    pub pgp_types: std::sync::Mutex<Vec<u8>>,
    /// The UnifiedPush endpoint reported in HelloAck.
    pub push_endpoint: std::sync::Mutex<Option<String>>,
    /// The other push address reported in HelloAck (Firebase).
    pub push_address: std::sync::Mutex<Option<nutus_core::msg::PushAddress>>,
    /// Keys imported so far: label and what the PKCS#8 turned out to be.
    pub imported: std::sync::Mutex<Vec<(String, nutus_core::keyimport::ImportedKey)>>,
    /// Keys rotated so far (old key ids).
    pub rotated: std::sync::Mutex<Vec<Vec<u8>>>,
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
            (Purpose::OpenPgp, PayloadKind::OpenPgpV4) => {
                // The phone finishes the hash; the raw signature, as the
                // Keystore makes it.
                let Some(state) = &r.payload.hash_state else {
                    return denied("no hash state".into());
                };
                let input = match nutus_core::openpgp::v4_sign_input(
                    k.alg.clone(),
                    r.payload.hash_alg.as_deref().unwrap_or_default(),
                    &r.payload.data,
                    state,
                ) {
                    Ok(i) => {
                        self.pgp_types.lock().unwrap().push(i.sig_type);
                        i.input
                    }
                    Err(e) => return denied(e.code().into()),
                };
                let sig: p256::ecdsa::Signature =
                    signature::hazmat::PrehashSigner::sign_prehash(signer, &input).unwrap();
                return SignResponse::Signature {
                    signature: sig.to_der().as_bytes().to_vec(),
                };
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
            Message::ImportKey(_) if ntfy => {
                Message::ImportResult(ImportResult::Failure(not_over_ntfy()?))
            }
            Message::ImportKey(i) => {
                Message::ImportResult(match nutus_core::keyimport::inspect_pkcs8(&i.pkcs8) {
                    Ok(k) => {
                        self.imported.lock().unwrap().push((i.label.clone(), k));
                        ImportResult::Imported {
                            key_id: vec![0x1f; 16],
                            storage: Storage::Tee,
                            protection: i.protection.clone(),
                        }
                    }
                    Err(e) => ImportResult::Failure(Failure {
                        status: FailureStatus::Error,
                        reason: Some(e.to_string()),
                    }),
                })
            }
            Message::RotateKey(_) if ntfy => {
                Message::RotateResult(RotateResult::Failure(not_over_ntfy()?))
            }
            Message::RotateKey(r) => {
                Message::RotateResult(match self.ssh.iter().find(|(k, _)| k.key_id == r.key_id) {
                    Some((old, _)) => {
                        self.rotated.lock().unwrap().push(r.key_id.clone());
                        let new = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
                        let spki = p256::pkcs8::EncodePublicKey::to_public_key_der(
                            &p256::PublicKey::from(new.verifying_key()),
                        )
                        .unwrap();
                        RotateResult::Rotated {
                            key: KeyInfo {
                                key_id: vec![0x2e; 16],
                                alg: r.alg.clone().unwrap_or(Alg::EcdsaP256),
                                purpose: old.purpose.clone(),
                                protection: old.protection.clone(),
                                storage: Storage::StrongBox,
                                origin: KeyOrigin::Generated,
                                label: r
                                    .label
                                    .clone()
                                    .unwrap_or_else(|| format!("{} (new)", old.label)),
                                created: channel::now(),
                                public_key: Some(spki.as_bytes().to_vec()),
                                totp_origins: vec![],
                                retiring: false,
                            },
                            hosts: vec![
                                "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into(),
                            ],
                        }
                    }
                    None => RotateResult::Failure(Failure {
                        status: FailureStatus::Error,
                        reason: Some("no such key".into()),
                    }),
                })
            }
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
            pairing_code: None,
            adv_key: vec![0xad; 32],
            laptops: Vec::new(),
            totp: Vec::new(),
            ssh: Vec::new(),
            ssh_seen: std::sync::Mutex::new(Vec::new()),
            sshsig_seen: std::sync::Mutex::new(Vec::new()),
            pgp_types: std::sync::Mutex::new(Vec::new()),
            push_endpoint: std::sync::Mutex::new(None),
            push_address: std::sync::Mutex::new(None),
            imported: std::sync::Mutex::new(Vec::new()),
            rotated: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Phone side of pairing. Returns the laptop's decision.
    pub async fn pair(&mut self, qr: &PairingQr, link: &dyn Transport, accept: bool) -> bool {
        let (init, f1) = PairInitiator::start(&self.identity, qr, &self.name).unwrap();
        link.send(Bytes::from(f1)).await.unwrap();
        let f2 = link.recv().await.unwrap();
        let done = init.finish(&f2.frame).unwrap();
        let mut s = done.session;
        self.pairing_code = Some(nutus_core::hybrid::pair::pairing_code(s.handshake_hash()));
        assert_eq!(done.payload.pairing_key.len(), 32);
        let mine = channel::request(Message::PairConfirm(PairConfirm {
            accepted: accept,
            adv_key: accept.then(|| self.adv_key.clone().into()),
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
                            push_address: self.push_address.lock().unwrap().clone(),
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
