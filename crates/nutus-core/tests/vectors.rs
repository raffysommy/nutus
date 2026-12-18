// SPDX-License-Identifier: GPL-3.0-or-later
//! Runs the frozen vectors in `protocol/vectors/`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

fn run(name: &str) -> usize {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../protocol/vectors")
        .join(name);
    let json = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    nutus_core::vectors::check_file(name, &json).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn cbor() {
    assert!(run("cbor.json") >= 30);
}

#[test]
fn handshake_pair() {
    assert_eq!(run("handshake-pair.json"), 1);
}

#[test]
fn handshake_session() {
    assert_eq!(run("handshake-session.json"), 1);
}

#[test]
fn ntfy() {
    assert_eq!(run("ntfy.json"), 2 * 2 + 11 + 12 + 9);
}

#[test]
fn import() {
    assert_eq!(run("import.json"), 5 + 4 + 1);
}

#[test]
fn ble() {
    assert!(run("ble.json") >= 15);
}

#[test]
fn handshake_oneway() {
    assert_eq!(run("handshake-oneway.json"), 2);
}

/// Tampering with any frame must be detected.
#[test]
fn tampered_frames_fail() {
    use nutus_core::hybrid::{StaticIdentity, oneway, session};
    let a = StaticIdentity::generate().unwrap();
    let b = StaticIdentity::generate().unwrap();
    let mut f = oneway::seal(&a, &b.peer_keys(), b"hello").unwrap();
    // flip a bit in the ML-KEM ciphertext, then in the Noise part
    for i in [10, f.len() - 1] {
        f[i] ^= 1;
        assert!(oneway::open(&b, a.x25519_public(), &f).is_err());
        f[i] ^= 1;
    }
    assert_eq!(&*oneway::open(&b, a.x25519_public(), &f).unwrap(), b"hello");
    // a third party's static key is rejected
    let c = StaticIdentity::generate().unwrap();
    assert!(oneway::open(&b, c.x25519_public(), &f).is_err());
    // KK with the wrong pinned peer fails
    let (_, s1) = session::SessionInitiator::start(&a, &b.peer_keys()).unwrap();
    assert!(session::SessionResponder::accept(&b, &c.peer_keys(), &s1).is_err());
}

#[test]
fn totp() {
    assert!(run("totp.json") >= 40);
}

#[test]
fn ssh() {
    assert!(run("ssh.json") >= 40);
}

#[test]
fn openpgp() {
    // keys, signatures, certificates, secret keys, secret key errors,
    // refused sign inputs, sign inputs of the signatures.
    assert_eq!(run("openpgp.json"), 5 + 5 + 5 + 5 + 3 + 4 + 5);
}
