// SPDX-License-Identifier: GPL-3.0-or-later
//! Key import, listing and rotation through the daemon's local API, against
//! the fake phone over loopback (Phase 6).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::{FakePhone, Served};
use nutus::api::{self, Request, SecretHex};
use nutus::keyfile;
use nutus::link::{self, LinkStatus, Timing};
use nutus::pairing::{self, Offer};
use nutus::transport::loopback;
use nutus_core::hybrid::StaticIdentity;
use nutus_core::msg::{Alg, KeyInfo, KeyOrigin, Protection, Purpose, Storage};
use p256::pkcs8::EncodePublicKey;
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

fn ssh_key(id: u8, label: &str) -> (KeyInfo, p256::ecdsa::SigningKey) {
    let signer = p256::ecdsa::SigningKey::from_slice(&[id; 32]).unwrap();
    let spki = p256::PublicKey::from(signer.verifying_key())
        .to_public_key_der()
        .unwrap();
    (
        KeyInfo {
            key_id: vec![id; 16],
            alg: Alg::EcdsaP256,
            purpose: Purpose::SshAuth,
            protection: Protection::Window,
            storage: Storage::Tee,
            origin: KeyOrigin::Imported,
            label: label.into(),
            created: 1_700_000_000,
            public_key: Some(spki.as_bytes().to_vec()),
            totp_origins: Vec::new(),
            retiring: false,
        },
        signer,
    )
}

/// A paired fake phone, a running link (if `connected`) and the API socket.
async fn daemon(connected: bool) -> (tempfile::TempDir, std::path::PathBuf, Arc<FakePhone>) {
    let laptop = StaticIdentity::generate().unwrap();
    let offer = Offer::new(&laptop, "laptop", "https://ntfy.sh").unwrap();
    let qr = offer.qr.clone();
    let (l, p) = loopback::pair();
    let mut phone = FakePhone::new("Pixel 9");
    phone.ssh = vec![ssh_key(1, "work"), ssh_key(2, "old laptop")];
    let (_, paired) = tokio::join!(
        phone.pair(&qr, &p, true),
        pairing::respond(&laptop, &offer, &l, |_| async { true })
    );
    let paired = paired.unwrap();
    drop((l, p));

    let phone = Arc::new(phone);
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (st_tx, st_rx) = watch::channel(LinkStatus::default());
    if connected {
        let (l, p) = loopback::pair();
        let ph = phone.clone();
        tokio::spawn(async move {
            let mut s = Served::default();
            ph.serve(&p, &mut s).await;
        });
        let peer = paired.pairing.peer().unwrap();
        tokio::spawn(async move {
            let _ = link::run(
                &laptop,
                &peer,
                "Pixel 9",
                "laptop",
                &l,
                &mut cmd_rx,
                &st_tx,
                &Timing::default(),
            )
            .await;
        });
    } else {
        // Nothing serves the command channel: requests would hang.
        std::mem::forget((cmd_rx, st_tx));
    }
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("api.sock");
    tokio::spawn(api::serve(api::bind(&sock).unwrap(), cmd_tx, st_rx.clone()));
    if connected {
        let mut st = st_rx;
        st.wait_for(|s| s.connected).await.unwrap();
    }
    (dir, sock, phone)
}

fn ed25519_file(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let path = dir.join("id_ed25519");
    let ok = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "me@laptop", "-f"])
        .arg(&path)
        .status()
        .ok()?
        .success();
    ok.then_some(path)
}

#[tokio::test]
async fn import_goes_to_the_phone_over_ble() {
    let (dir, sock, phone) = daemon(true).await;
    let Some(path) = ed25519_file(dir.path()) else {
        eprintln!("no ssh-keygen: skipping");
        return;
    };
    let parsed = keyfile::parse(&std::fs::read(&path).unwrap(), || {
        Ok(Zeroizing::new(String::new()))
    })
    .unwrap();
    let r = api::call(
        &sock,
        &Request::Import {
            pkcs8: SecretHex(hex::encode(&*parsed.pkcs8)),
            purpose: "ssh-auth".into(),
            protection: "per-use".into(),
            label: "me@laptop".into(),
            created: None,
        },
    )
    .await
    .unwrap();
    assert!(r.ok, "{:?}", r.error);
    let k = r.key.unwrap();
    assert_eq!(
        (k.storage.as_str(), k.protection.as_str()),
        ("tee", "per-use")
    );
    let imported = phone.imported.lock().unwrap();
    let (label, key) = imported.first().unwrap();
    assert_eq!(label, "me@laptop");
    assert_eq!(key.alg, Alg::Ed25519);
    assert_eq!(key.public_key, parsed.key.public_key);
}

#[tokio::test]
async fn keys_lists_metadata_and_authorized_keys_lines() {
    let (_dir, sock, _phone) = daemon(true).await;
    let r = api::call(&sock, &Request::Keys).await.unwrap();
    assert!(r.ok, "{:?}", r.error);
    let keys = r.keys.unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].origin, "imported");
    assert_eq!(keys[0].storage, "tee");
    assert!(
        keys[0]
            .authorized_key
            .as_deref()
            .unwrap()
            .starts_with("ecdsa-sha2-nistp256 ")
    );
}

#[tokio::test]
async fn rotate_by_label_returns_the_new_key_and_hosts() {
    let (_dir, sock, phone) = daemon(true).await;
    let r = api::call(
        &sock,
        &Request::Rotate {
            key: "old laptop".into(),
            alg: None,
            label: None,
        },
    )
    .await
    .unwrap();
    assert!(r.ok, "{:?}", r.error);
    assert_eq!(phone.rotated.lock().unwrap().as_slice(), &[vec![2u8; 16]]);
    let k = r.key.unwrap();
    assert_eq!(k.label, "old laptop (new)");
    assert!(
        k.authorized_key
            .unwrap()
            .starts_with("ecdsa-sha2-nistp256 ")
    );
    assert_eq!(r.hosts.unwrap().len(), 1);

    // An unknown label is a clear error, not a request to the phone.
    let r = api::call(
        &sock,
        &Request::Rotate {
            key: "nope".into(),
            alg: None,
            label: None,
        },
    )
    .await
    .unwrap();
    assert!(r.error.unwrap().contains("no key on the phone matches"));
}

#[tokio::test]
async fn import_and_rotate_need_bluetooth() {
    let (_dir, sock, phone) = daemon(false).await;
    let r = api::call(
        &sock,
        &Request::Import {
            pkcs8: SecretHex("00".into()),
            purpose: "ssh-auth".into(),
            protection: "window".into(),
            label: "k".into(),
            created: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(r.error.as_deref(), Some(api::KEYS_NEED_BLE));
    let r = api::call(
        &sock,
        &Request::Rotate {
            key: "work".into(),
            alg: None,
            label: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(r.error.as_deref(), Some(api::KEYS_NEED_BLE));
    assert!(phone.imported.lock().unwrap().is_empty());
}

#[test]
fn secrets_are_redacted() {
    let req = Request::Import {
        pkcs8: SecretHex("deadbeef".into()),
        purpose: "ssh-auth".into(),
        protection: "window".into(),
        label: "k".into(),
        created: None,
    };
    assert!(!format!("{req:?}").contains("deadbeef"));
}
