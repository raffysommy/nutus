// SPDX-License-Identifier: GPL-3.0-or-later
//! OpenPGP signing through the daemon (Phase 7): the `pgp-sign` API against
//! the fake phone, and the `nutus-gpg` shim run as Git runs it, checked
//! with GnuPG when it is installed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;

use common::{FakePhone, Served};
use nutus::api::{self, KeyView, Request};
use nutus::gpg::{Entry, Store};
use nutus::link::{self, LinkStatus, Timing};
use nutus::pairing::{self, Offer};
use nutus::transport::loopback;
use nutus_core::hybrid::StaticIdentity;
use nutus_core::msg::{Alg, KeyInfo, KeyOrigin, Protection, Purpose, Storage};
use nutus_core::openpgp::{self, PgpRequest, PublicKey, SigBuilder};
use p256::pkcs8::EncodePublicKey;
use tokio::sync::{mpsc, watch};

fn key(id: u8, label: &str, purpose: Purpose) -> (KeyInfo, p256::ecdsa::SigningKey) {
    let signer = p256::ecdsa::SigningKey::from_slice(&[id; 32]).unwrap();
    let spki = p256::PublicKey::from(signer.verifying_key())
        .to_public_key_der()
        .unwrap();
    (
        KeyInfo {
            key_id: vec![id; 16],
            alg: Alg::EcdsaP256,
            purpose,
            protection: Protection::AppPolicy,
            storage: Storage::StrongBox,
            origin: KeyOrigin::Generated,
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
    phone.ssh = vec![
        key(1, "work", Purpose::SshAuth),
        key(3, "signing", Purpose::OpenPgp),
    ];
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

async fn openpgp_key(sock: &std::path::Path) -> KeyView {
    let r = api::call(sock, &Request::Keys).await.unwrap();
    r.keys
        .unwrap()
        .into_iter()
        .find(|k| k.purpose == "openpgp")
        .unwrap()
}

async fn sign(sock: &std::path::Path, key: &str, req: &PgpRequest, hash: &str) -> api::Response {
    api::call(
        sock,
        &Request::PgpSign {
            key: key.into(),
            hashed_part: hex::encode(&req.hashed_part),
            hash: hash.into(),
            state: req.state.clone(),
            context: vec![("client".into(), "test".into())],
        },
    )
    .await
    .unwrap()
}

/// What `nutus gpg init` does: a certificate certified on the phone, stored.
async fn init(sock: &std::path::Path, config: &std::path::Path) -> (Entry, String) {
    let k = openpgp_key(sock).await;
    let spki = k.spki.clone().unwrap();
    let key = PublicKey::from_spki(
        Alg::from_text(&k.alg),
        &hex::decode(&spki).unwrap(),
        1_700_000_000,
    )
    .unwrap();
    let uid = "Test User <test@nutus.invalid>";
    let b = SigBuilder::certification(&key, 1_700_000_500);
    let req = b.request_user_id(&key, uid).unwrap();
    let r = sign(sock, &k.id, &req, b.hash().name()).await;
    assert!(r.ok, "{:?}", r.error);
    let raw = hex::decode(r.signature.unwrap()).unwrap();
    let cert = openpgp::armor(
        openpgp::ARMOR_PUBLIC_KEY,
        &openpgp::certificate(&key, uid, &b.packet(&req.digest, &raw).unwrap()),
    );
    let entry = Entry {
        fingerprint: key.fingerprint_hex(),
        key_id: k.id,
        label: k.label,
        alg: k.alg,
        spki,
        created: 1_700_000_000,
        user_ids: vec![uid.into()],
    };
    Store::new(config).save(&entry, &cert).unwrap();
    (entry, cert)
}

fn has_gpg() -> bool {
    Command::new("gpg")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn gpg(home: &std::path::Path, args: &[&str], input: Option<&[u8]>) -> std::process::Output {
    let mut c = Command::new("gpg")
        .arg("--batch")
        .arg("--homedir")
        .arg(home)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(i) = input {
        c.stdin.take().unwrap().write_all(i).unwrap();
    }
    c.wait_with_output().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn nutus_gpg_signs_as_git_asks_and_gpg_verifies() {
    let (dir, sock, _phone) = daemon(true).await;
    let config = dir.path().join("config");
    let (entry, cert) = init(&sock, &config).await;
    let commit = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor T <test@nutus.invalid> 1700000600 +0000\ncommitter T <test@nutus.invalid> 1700000600 +0000\n\nsigned by nutus-gpg\n";
    let runtime = dir.path().to_owned();
    let key_id = entry.fingerprint[24..].to_owned();
    let out = tokio::task::spawn_blocking(move || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_nutus"))
            .arg0("nutus-gpg")
            .args(["--status-fd=2", "-bsau", &key_id])
            .env("NUTUS_CONFIG_DIR", &config)
            .env("NUTUS_RUNTIME_DIR", &runtime)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(commit).unwrap();
        c.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("[GNUPG:] SIG_CREATED D 19 8 00 "),
        "{stderr}"
    );
    assert!(stderr.trim_end().ends_with(&entry.fingerprint), "{stderr}");
    let sig = String::from_utf8(out.stdout).unwrap();
    assert!(sig.starts_with("-----BEGIN PGP SIGNATURE-----\n"), "{sig}");

    if !has_gpg() {
        eprintln!("no gpg: not verifying with GnuPG");
        return;
    }
    let home = tempfile::tempdir().unwrap();
    assert!(
        gpg(home.path(), &["--import"], Some(cert.as_bytes()))
            .status
            .success()
    );
    let sig_file = home.path().join("sig.asc");
    let data_file = home.path().join("commit");
    std::fs::write(&sig_file, &sig).unwrap();
    std::fs::write(&data_file, commit).unwrap();
    let v = gpg(
        home.path(),
        &[
            "--status-fd=1",
            "--verify",
            sig_file.to_str().unwrap(),
            data_file.to_str().unwrap(),
        ],
        None,
    );
    let status = String::from_utf8_lossy(&v.stdout);
    assert!(
        status.contains(&format!("VALIDSIG {}", entry.fingerprint)),
        "{status}"
    );
    // The certification checks too.
    let l = gpg(home.path(), &["--with-colons", "--check-sigs"], None);
    let listing = String::from_utf8_lossy(&l.stdout);
    assert!(
        listing.lines().any(|l| l.starts_with("sig:!:")),
        "{listing}"
    );
}

#[tokio::test]
async fn pgp_sign_only_with_openpgp_keys_and_the_right_hash() {
    let (_dir, sock, phone) = daemon(true).await;
    let k = openpgp_key(&sock).await;
    let key = PublicKey::from_spki(
        Alg::from_text(&k.alg),
        &hex::decode(k.spki.as_ref().unwrap()).unwrap(),
        1_700_000_000,
    )
    .unwrap();
    let doc = SigBuilder::binary(&key, 1_700_000_600)
        .request_document(b"a commit")
        .unwrap();
    assert!(sign(&sock, &k.id, &doc, "sha256").await.ok);
    // The phone reads the type from the hashed part, not from the laptop.
    let cert = SigBuilder::certification(&key, 1_700_000_600)
        .request_user_id(&key, "x <x@nutus.invalid>")
        .unwrap();
    assert!(sign(&sock, &k.id, &cert, "sha256").await.ok);
    assert_eq!(*phone.pgp_types.lock().unwrap(), vec![0x00, 0x13]);
    let wrong_hash = sign(&sock, &k.id, &doc, "sha512").await;
    assert!(!wrong_hash.ok);
    let ssh_key = hex::encode([1u8; 16]);
    let r = sign(&sock, &ssh_key, &doc, "sha256").await;
    assert!(!r.ok);
    assert!(r.error.unwrap().contains("refused by the phone"));
}

#[test]
fn everything_else_goes_to_the_real_gpg() {
    let out = Command::new(env!("CARGO_BIN_EXE_nutus"))
        .arg0("nutus-gpg")
        .args(["--verify", "sig.asc", "-"])
        .env("NUTUS_GPG_PROGRAM", "/bin/echo")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "--verify sig.asc -\n");
}
