// SPDX-License-Identifier: GPL-3.0-or-later
//! `nutus import` parsing against key files written by `ssh-keygen`: the
//! public key nutus derives must be the one `ssh-keygen -y` prints.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::process::Command;

use base64ct::{Base64, Encoding};
use nutus::keyfile::{self, KeyFileError};
use zeroize::Zeroizing;

/// Writes a key with `ssh-keygen`; `None` when this OpenSSH cannot.
fn keygen(dir: &Path, name: &str, args: &[&str], pass: &str) -> Option<std::path::PathBuf> {
    let path = dir.join(name);
    let ok = Command::new("ssh-keygen")
        .args(args)
        .args(["-q", "-N", pass, "-C", "test@nutus", "-f"])
        .arg(&path)
        .status()
        .ok()?
        .success();
    ok.then_some(path)
}

/// The public key blob `ssh-keygen -y` derives.
fn expected_blob(path: &Path, pass: &str) -> Vec<u8> {
    let out = Command::new("ssh-keygen")
        .args(["-y", "-P", pass, "-f"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let line = String::from_utf8(out.stdout).unwrap();
    Base64::decode_vec(line.split_whitespace().nth(1).unwrap()).unwrap()
}

fn check(dir: &Path, name: &str, args: &[&str], pass: &str, alg: &str) {
    let Some(path) = keygen(dir, name, args, pass) else {
        eprintln!("skipping {name}: ssh-keygen cannot write it");
        return;
    };
    let text = std::fs::read(&path).unwrap();
    let p = pass.to_owned();
    let k =
        keyfile::parse(&text, || Ok(Zeroizing::new(p))).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(k.alg().as_str(), alg, "{name}");
    assert_eq!(k.blob().unwrap(), expected_blob(&path, pass), "{name}");
}

#[test]
fn ssh_keygen_formats() {
    if Command::new("ssh-keygen").arg("-?").output().is_err() {
        eprintln!("no ssh-keygen: skipping");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let d = d.path();
    check(d, "ed25519", &["-t", "ed25519"], "", "ed25519");
    check(
        d,
        "ed25519-pass",
        &["-t", "ed25519"],
        "correct horse",
        "ed25519",
    );
    check(d, "p256", &["-t", "ecdsa", "-b", "256"], "", "ecdsa-p256");
    check(
        d,
        "p384",
        &["-t", "ecdsa", "-b", "384"],
        "pw-test",
        "ecdsa-p384",
    );
    check(d, "p521", &["-t", "ecdsa", "-b", "521"], "", "ecdsa-p521");
    check(d, "rsa", &["-t", "rsa", "-b", "2048"], "pw-test", "rsa");
    check(d, "rsa3072", &["-t", "rsa", "-b", "3072"], "", "rsa");
    check(
        d,
        "rsa-pem",
        &["-t", "rsa", "-b", "2048", "-m", "PEM"],
        "",
        "rsa",
    );
    check(
        d,
        "p256-pem",
        &["-t", "ecdsa", "-b", "256", "-m", "PEM"],
        "",
        "ecdsa-p256",
    );
    check(
        d,
        "p384-pkcs8",
        &["-t", "ecdsa", "-b", "384", "-m", "PKCS8"],
        "",
        "ecdsa-p384",
    );
    check(
        d,
        "rsa-pkcs8",
        &["-t", "rsa", "-b", "2048", "-m", "PKCS8"],
        "",
        "rsa",
    );
    check(
        d,
        "ed25519-pkcs8",
        &["-t", "ed25519", "-m", "PKCS8"],
        "",
        "ed25519",
    );
}

#[test]
fn passphrase_and_format_errors() {
    if Command::new("ssh-keygen").arg("-?").output().is_err() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let path = keygen(d.path(), "k", &["-t", "ed25519"], "right").unwrap();
    let text = std::fs::read(&path).unwrap();
    let e = keyfile::parse(&text, || Ok(Zeroizing::new("wrong".into()))).unwrap_err();
    assert!(matches!(e, KeyFileError::Passphrase), "{e}");
    // Not asked for unencrypted keys.
    let path = keygen(d.path(), "plain", &["-t", "ed25519"], "").unwrap();
    let text = std::fs::read(&path).unwrap();
    keyfile::parse(&text, || panic!("asked for a passphrase")).unwrap();
    // Legacy encrypted PEM gets a hint.
    if let Some(path) = keygen(
        d.path(),
        "enc-pem",
        &["-t", "rsa", "-b", "2048", "-m", "PEM"],
        "pw-test",
    ) {
        let text = std::fs::read(&path).unwrap();
        let e = keyfile::parse(&text, || Ok(Zeroizing::new("pw-test".into()))).unwrap_err();
        assert!(matches!(e, KeyFileError::EncryptedPem), "{e}");
    }
    assert!(matches!(
        keyfile::parse(b"hello", || unreachable!()),
        Err(KeyFileError::Format)
    ));
    // A public key is not a private key.
    let public = std::fs::read(d.path().join("plain.pub")).unwrap();
    assert!(keyfile::parse(&public, || unreachable!()).is_err());
}

#[test]
fn small_rsa_is_refused() {
    if Command::new("ssh-keygen").arg("-?").output().is_err() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    // Recent OpenSSH refuses to write RSA-1024; nothing to test then.
    let Some(path) = keygen(d.path(), "rsa1024", &["-t", "rsa", "-b", "1024"], "") else {
        return;
    };
    let text = std::fs::read(&path).unwrap();
    let e = keyfile::parse(&text, || unreachable!()).unwrap_err();
    assert!(matches!(e, KeyFileError::Import(_)), "{e}");
}

/// SEC1 keys with explicit curve parameters (as LibreSSL can write them):
/// accepted for P-256 and P-384 when the public key matches, refused for
/// other curves of the same size.
#[test]
fn sec1_with_explicit_parameters() {
    let d = tempfile::tempdir().unwrap();
    let explicit = |curve: &str| -> Option<Vec<u8>> {
        let out = Command::new("openssl")
            .args([
                "ecparam",
                "-name",
                curve,
                "-param_enc",
                "explicit",
                "-genkey",
                "-noout",
            ])
            .current_dir(d.path())
            .output()
            .ok()?;
        out.status.success().then_some(out.stdout)
    };
    let Some(p256) = explicit("prime256v1") else {
        eprintln!("no openssl: skipping");
        return;
    };
    assert!(String::from_utf8_lossy(&p256).contains("BEGIN EC PRIVATE KEY"));
    let no_pass =
        || -> Result<Zeroizing<String>, KeyFileError> { panic!("asked for a passphrase") };
    assert_eq!(
        keyfile::parse(&p256, no_pass).unwrap().alg().as_str(),
        "ecdsa-p256"
    );
    let p384 = explicit("secp384r1").unwrap();
    assert_eq!(
        keyfile::parse(&p384, no_pass).unwrap().alg().as_str(),
        "ecdsa-p384"
    );
    // The same inside PKCS#8 (`ssh-keygen -m PKCS8` with LibreSSL).
    let topk8 = |pem: &[u8]| -> Vec<u8> {
        let mut c = Command::new("openssl")
            .args(["pkcs8", "-topk8", "-nocrypt"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut c.stdin.take().unwrap(), pem).unwrap();
        c.wait_with_output().unwrap().stdout
    };
    let p384_pkcs8 = topk8(&p384);
    assert!(String::from_utf8_lossy(&p384_pkcs8).contains("BEGIN PRIVATE KEY"));
    assert_eq!(
        keyfile::parse(&p384_pkcs8, no_pass).unwrap().alg().as_str(),
        "ecdsa-p384"
    );
    let k1 = explicit("secp256k1").unwrap();
    assert!(keyfile::parse(&topk8(&k1), no_pass).is_err());
    assert!(matches!(
        keyfile::parse(&k1, no_pass),
        Err(KeyFileError::Unsupported(_))
    ));
}
