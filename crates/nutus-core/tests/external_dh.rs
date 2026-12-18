// SPDX-License-Identifier: GPL-3.0-or-later
//! An identity whose X25519 key is reached only through `StaticDh` (as the
//! phone's Keystore key is) interoperates with software identities in every
//! handshake, and its DH failures abort the handshake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use nutus_core::hybrid::payload::PairRespPayload;
use nutus_core::hybrid::session::{SessionInitiator, SessionResponder};
use nutus_core::hybrid::{StaticDh, StaticIdentity, X25519_LEN, oneway, pair, x25519_public_key};

/// Stands in for the Keystore: holds the key and counts DH calls.
struct FakeKeystore {
    private: [u8; X25519_LEN],
    calls: AtomicUsize,
    broken: AtomicBool,
}

impl StaticDh for FakeKeystore {
    fn public_key(&self) -> [u8; X25519_LEN] {
        x25519_public_key(&self.private).unwrap()
    }
    fn dh(&self, peer: &[u8; X25519_LEN]) -> Result<[u8; X25519_LEN], String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.broken.load(Ordering::SeqCst) {
            return Err("keystore unavailable".into());
        }
        Ok(*nutus_core::hybrid::x25519_dh(&self.private, peer).unwrap())
    }
}

fn phone() -> (StaticIdentity, Arc<FakeKeystore>) {
    let ks = Arc::new(FakeKeystore {
        private: [0x42; X25519_LEN],
        calls: AtomicUsize::new(0),
        broken: AtomicBool::new(false),
    });
    let id = StaticIdentity::with_external_dh(ks.clone(), &[7u8; 64]).unwrap();
    (id, ks)
}

#[test]
fn identity_keeps_no_private_key() {
    let (id, ks) = phone();
    assert!(id.x25519_private().is_none());
    assert_eq!(id.x25519_public(), &ks.public_key());
    assert!(!format!("{id:?}").contains(&hex::encode([0x42; X25519_LEN])));
}

#[test]
fn session_both_roles() {
    let (phone, ks) = phone();
    let laptop = StaticIdentity::generate().unwrap();

    // Laptop initiates, phone responds (the BLE session).
    let (init, s1) = SessionInitiator::start(&laptop, &phone.peer_keys()).unwrap();
    let (s2, mut p) = SessionResponder::accept(&phone, &laptop.peer_keys(), &s1).unwrap();
    let mut l = init.finish(&s2).unwrap();
    assert_eq!(p.handshake_hash(), l.handshake_hash());
    let f = l.encrypt(b"ping").unwrap();
    assert_eq!(&*p.decrypt(&f).unwrap(), b"ping");
    // KK: es and ss on the phone's side use its static key.
    assert_eq!(ks.calls.load(Ordering::SeqCst), 2);

    // And the other way round.
    let (init, s1) = SessionInitiator::start(&phone, &laptop.peer_keys()).unwrap();
    let (s2, _) = SessionResponder::accept(&laptop, &phone.peer_keys(), &s1).unwrap();
    init.finish(&s2).unwrap();
}

#[test]
fn pairing() {
    let (phone, ks) = phone();
    let laptop = StaticIdentity::generate().unwrap();
    let secret = [3u8; 32];
    let qr = pair::make_qr(&laptop, &secret, "laptop", "https://ntfy.sh");
    let (pi, f1) = pair::PairInitiator::start(&phone, &qr, "phone").unwrap();
    let mut pr = pair::PairResponder::new(&laptop, &secret).unwrap();
    let seen = pr.read_init(&f1).unwrap();
    assert_eq!(seen.peer, phone.peer_keys());
    let payload = PairRespPayload {
        laptop_kem_public: laptop.kem().public_key().to_vec(),
        laptop_name: "laptop".into(),
        pairing_id: vec![1; 16],
        pairing_key: vec![2; 32].into(),
    };
    let (f2, l) = pr.finish(&seen, &payload).unwrap();
    let done = pi.finish(&f2).unwrap();
    assert_eq!(done.session.handshake_hash(), l.handshake_hash());
    assert_eq!(ks.calls.load(Ordering::SeqCst), 2); // ss, se
}

#[test]
fn oneway_both_directions() {
    let (phone, _) = phone();
    let laptop = StaticIdentity::generate().unwrap();
    let f = oneway::seal(&laptop, &phone.peer_keys(), b"request").unwrap();
    assert_eq!(
        &*oneway::open(&phone, laptop.x25519_public(), &f).unwrap(),
        b"request"
    );
    let f = oneway::seal(&phone, &laptop.peer_keys(), b"response").unwrap();
    assert_eq!(
        &*oneway::open(&laptop, phone.x25519_public(), &f).unwrap(),
        b"response"
    );
}

#[test]
fn keystore_failure_aborts() {
    let (phone, ks) = phone();
    let laptop = StaticIdentity::generate().unwrap();
    ks.broken.store(true, Ordering::SeqCst);
    let (_, s1) = SessionInitiator::start(&laptop, &phone.peer_keys()).unwrap();
    assert!(SessionResponder::accept(&phone, &laptop.peer_keys(), &s1).is_err());
}

#[test]
fn wrong_keystore_key_fails() {
    // A Keystore answering with a different key than the identity claims
    // (e.g. a replaced key) must not complete a handshake.
    let (phone, ks) = phone();
    let laptop = StaticIdentity::generate().unwrap();
    let mut other = phone.peer_keys();
    other.x25519 = x25519_public_key(&[0x43; X25519_LEN]).unwrap();
    let _ = ks;
    let (_, s1) = SessionInitiator::start(&laptop, &other).unwrap();
    assert!(SessionResponder::accept(&phone, &laptop.peer_keys(), &s1).is_err());
}
