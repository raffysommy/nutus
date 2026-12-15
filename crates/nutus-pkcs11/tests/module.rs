// SPDX-License-Identifier: GPL-3.0-or-later
//! The built module through its C interface (the `cryptoki` crate, as any
//! application would load it), with a fake daemon that signs with known keys.
//! Needs the `openssl` command for the test certificate.
// set_var: the module reads its directories from the environment.
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use nutus_pkcs11::token::{self, TokenKey};
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::pkcs8::EncodePrivateKey;
use sha2::Digest;

/// The module built from the current source: `cargo test` builds only the
/// rlib, so build the cdylib here, in its own target directory (no wait on
/// the outer build's lock, and never a stale copy).
fn module_path() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    // target/<profile>/deps/module-… → target/pkcs11-module
    let target = exe.ancestors().nth(3).unwrap().join("pkcs11-module");
    let ok = std::process::Command::new(env!("CARGO"))
        .args([
            "build",
            "--quiet",
            "--locked",
            "-p",
            "nutus-pkcs11",
            "--lib",
            "--target-dir",
        ])
        .arg(&target)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .unwrap()
        .success();
    assert!(ok, "building the module");
    let name = if cfg!(target_os = "macos") {
        "libnutus_pkcs11.dylib"
    } else {
        "libnutus_pkcs11.so"
    };
    target.join("debug").join(name)
}

fn rsa_pkcs8() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol/vectors/import.json");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let k = v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == "rsa-2048")
        .unwrap();
    hex::decode(k["pkcs8"].as_str().unwrap()).unwrap()
}

/// A self-signed certificate for `pkcs8`, made by openssl.
fn certificate(dir: &Path, pkcs8: &[u8]) -> Vec<u8> {
    let key = dir.join("key.der");
    let cert = dir.join("cert.der");
    std::fs::write(&key, pkcs8).unwrap();
    let ok = std::process::Command::new("openssl")
        .args(["req", "-x509", "-new", "-keyform", "DER", "-key"])
        .arg(&key)
        .args([
            "-subj",
            "/CN=nutus test",
            "-days",
            "1",
            "-outform",
            "DER",
            "-out",
        ])
        .arg(&cert)
        .status()
        .unwrap()
        .success();
    assert!(ok, "openssl req");
    std::fs::remove_file(&key).unwrap();
    std::fs::read(cert).unwrap()
}

/// What the fake daemon saw and how it answers.
#[derive(Default)]
struct Seen {
    requests: Vec<serde_json::Value>,
    refuse: bool,
}

fn fake_daemon(
    socket: &Path,
    ec: p256::ecdsa::SigningKey,
    rsa: rsa::PrivateKey,
    seen: Arc<Mutex<Seen>>,
) {
    let listener = UnixListener::bind(socket).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
            let mut s = seen.lock().unwrap();
            s.requests.push(req.clone());
            let reply = if s.refuse {
                serde_json::json!({"ok": false, "error": "signature refused by the phone: declined on the phone"})
            } else {
                let digest = hex::decode(req["digest"].as_str().unwrap()).unwrap();
                let sig = if req["key"] == hex::encode([1u8; 16]) {
                    let s: p256::ecdsa::Signature = ec.sign_prehash(&digest).unwrap();
                    s.to_der().as_bytes().to_vec()
                } else {
                    let input = nutus_core::pkcs11::sign_input(
                        &nutus_core::msg::Alg::Rsa,
                        req["hash"].as_str().unwrap(),
                        &digest,
                    )
                    .unwrap();
                    rsa.sign(rsa::pkcs1v15::Pkcs1v15Sign::new_unprefixed(), &input)
                        .unwrap()
                };
                serde_json::json!({"ok": true, "signature": hex::encode(sig)})
            };
            let mut out = serde_json::to_vec(&reply).unwrap();
            out.push(b'\n');
            stream.write_all(&out).unwrap();
        }
    });
}

#[test]
fn applications_sign_through_the_module() {
    use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey as _};
    let dir = tempfile::tempdir().unwrap();
    let (config, runtime) = (dir.path().join("config"), dir.path().join("run"));
    std::fs::create_dir_all(&runtime).unwrap();

    let ec = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let ec_pkcs8 = ec.to_pkcs8_der().unwrap();
    let cert = certificate(dir.path(), ec_pkcs8.as_bytes());
    token::save(
        &config,
        &TokenKey {
            id: hex::encode([1u8; 16]),
            label: "vpn".into(),
            alg: "ecdsa-p256".into(),
            spki: hex::encode(ec.verifying_key().to_public_key_der().unwrap().as_bytes()),
            cert: Some(hex::encode(&cert)),
        },
    )
    .unwrap();
    let rsa_key = rsa::PrivateKey::from_pkcs8_der(&rsa_pkcs8()).unwrap();
    let rsa_pub = rsa_key.to_public_key();
    token::save(
        &config,
        &TokenKey {
            id: hex::encode([2u8; 16]),
            label: "old-rsa".into(),
            alg: "rsa".into(),
            spki: hex::encode(rsa_pub.to_public_key_der().unwrap().as_bytes()),
            cert: None,
        },
    )
    .unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    fake_daemon(&runtime.join("api.sock"), ec.clone(), rsa_key, seen.clone());

    // The module reads these when it is initialised.
    // SAFETY: the test sets them before any other thread reads the environment.
    unsafe {
        std::env::set_var("NUTUS_CONFIG_DIR", &config);
        std::env::set_var("NUTUS_RUNTIME_DIR", &runtime);
    }
    let p11 = Pkcs11::new(module_path()).unwrap();
    p11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    let slot = p11.get_slots_with_token().unwrap()[0];
    let info = p11.get_token_info(slot).unwrap();
    assert_eq!(info.label(), "nutus");
    assert!(!info.login_required());
    let session = p11.open_rw_session(slot).unwrap();

    // Objects: private and public key for each, the certificate for one.
    let all = session.find_objects(&[]).unwrap();
    assert_eq!(all.len(), 5);
    let certs = session
        .find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
        .unwrap();
    assert_eq!(certs.len(), 1);
    let value = session
        .get_attributes(certs[0], &[AttributeType::Value])
        .unwrap();
    assert_eq!(value, vec![Attribute::Value(cert.clone())]);
    let ec_priv = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(vec![1; 16]),
        ])
        .unwrap()[0];
    let rsa_priv = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Label(b"old-rsa".to_vec()),
        ])
        .unwrap()[0];

    // ECDSA, hashed by the module: r ‖ s, valid for the key.
    let sig = session
        .sign(&Mechanism::EcdsaSha256, ec_priv, b"hello")
        .unwrap();
    assert_eq!(sig.len(), 64);
    let s = p256::ecdsa::Signature::from_slice(&sig).unwrap();
    ec.verifying_key()
        .verify_prehash(&sha2::Sha256::digest(b"hello"), &s)
        .unwrap();
    // CKM_ECDSA over a SHA-384 digest the application made.
    let d384 = sha2::Sha384::digest(b"tls");
    let sig = session.sign(&Mechanism::Ecdsa, ec_priv, &d384).unwrap();
    let s = p256::ecdsa::Signature::from_slice(&sig).unwrap();
    ec.verifying_key().verify_prehash(&d384, &s).unwrap();

    // RSA PKCS#1 v1.5, hashed by the module.
    let sig = session
        .sign(&Mechanism::Sha256RsaPkcs, rsa_priv, b"hello")
        .unwrap();
    assert_eq!(sig.len(), 256);
    rsa_pub
        .verify(
            rsa::pkcs1v15::Pkcs1v15Sign::new::<sha2::Sha256>(),
            &sha2::Sha256::digest(b"hello"),
            &sig,
        )
        .unwrap();

    // What the phone was asked, and what it was told about the asker.
    {
        let s = seen.lock().unwrap();
        assert_eq!(s.requests.len(), 3);
        assert_eq!(s.requests[0]["cmd"], "pkcs11-sign");
        assert_eq!(s.requests[1]["hash"], "sha384");
        let ctx = s.requests[0]["context"].as_array().unwrap();
        assert!(
            ctx.iter()
                .any(|f| f[0] == "mechanism" && f[1] == "CKM_ECDSA_SHA256")
        );
        assert!(ctx.iter().any(|f| f[0] == "app"));
    }

    // Wrong mechanism for the key; a refusal on the phone.
    assert!(matches!(
        session.sign(&Mechanism::RsaPkcs, ec_priv, &[0; 51]),
        Err(Error::Pkcs11(RvError::KeyTypeInconsistent, _))
    ));
    seen.lock().unwrap().refuse = true;
    assert!(matches!(
        session.sign(&Mechanism::EcdsaSha256, ec_priv, b"no"),
        Err(Error::Pkcs11(RvError::FunctionRejected, _))
    ));
}
