// SPDX-License-Identifier: GPL-3.0-or-later
//! The SSH agent against the fake phone over loopback: listing, signing a
//! user-authentication request with `session-bind` bindings (`ssh.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::sync::Arc;

use common::{FakePhone, Served};
use nutus::link::{self, LinkStatus, Timing};
use nutus::pairing::{self, Offer};
use nutus::ssh_agent::{self, KeyCache};
use nutus::transport::loopback;
use nutus_core::hybrid::StaticIdentity;
use nutus_core::msg::{Alg, KeyInfo, KeyOrigin, Protection, Purpose, Storage};
use nutus_core::ssh;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};

const P256_SPKI_PREFIX: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";

fn phone_key(id: u8) -> (KeyInfo, p256::ecdsa::SigningKey) {
    phone_key_for(id, Purpose::SshAuth)
}

fn phone_key_for(id: u8, purpose: Purpose) -> (KeyInfo, p256::ecdsa::SigningKey) {
    let signer = p256::ecdsa::SigningKey::from_slice(&[id; 32]).unwrap();
    let point = signer.verifying_key().to_sec1_point(false);
    let spki = [
        hex::decode(P256_SPKI_PREFIX).unwrap(),
        point.as_bytes().to_vec(),
    ]
    .concat();
    (
        KeyInfo {
            key_id: vec![id; 16],
            alg: Alg::EcdsaP256,
            purpose,
            protection: Protection::Window,
            storage: Storage::StrongBox,
            origin: KeyOrigin::Generated,
            label: format!("key {id}"),
            created: 1_700_000_000,
            public_key: Some(spki),
            totp_origins: Vec::new(),
            retiring: false,
        },
        signer,
    )
}

/// A paired fake phone with SSH keys, a running link and the agent socket.
async fn agent(
    keys: Vec<(KeyInfo, p256::ecdsa::SigningKey)>,
) -> (tempfile::TempDir, std::path::PathBuf, Arc<FakePhone>) {
    let laptop = StaticIdentity::generate().unwrap();
    let offer = Offer::new(&laptop, "laptop", "https://ntfy.sh").unwrap();
    let qr = offer.qr.clone();
    let (l, p) = loopback::pair();
    let mut phone = FakePhone::new("Pixel 9");
    phone.ssh = keys;
    let (_, paired) = tokio::join!(
        phone.pair(&qr, &p, true),
        pairing::respond(&laptop, &offer, &l, |_| async { true })
    );
    let paired = paired.unwrap();
    drop((l, p));

    let phone = Arc::new(phone);
    let (l, p) = loopback::pair();
    let ph = Arc::clone(&phone);
    tokio::spawn(async move {
        let mut s = Served::default();
        ph.serve(&p, &mut s).await;
    });
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (st_tx, st_rx) = watch::channel(LinkStatus::default());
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
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("agent.sock");
    let cache = KeyCache::load(Some(dir.path().join("ssh-keys.json")));
    // The test writes its own session bindings: believe them.
    tokio::spawn(ssh_agent::serve_with(
        ssh_agent::bind(&sock).unwrap(),
        cmd_tx,
        st_rx.clone(),
        cache,
        ssh_agent::BindTrust::Any,
    ));
    let mut st = st_rx;
    st.wait_for(|s| s.connected).await.unwrap();
    (dir, sock, phone)
}

/// One agent request on an open connection.
async fn call(s: &mut UnixStream, msg: &[u8]) -> Vec<u8> {
    s.write_all(&u32::try_from(msg.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    s.write_all(msg).await.unwrap();
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await.unwrap();
    let mut out = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut out).await.unwrap();
    out
}

struct Host {
    signer: ed25519_dalek::SigningKey,
    blob: Vec<u8>,
}

fn host(seed: u8) -> Host {
    let signer = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let mut blob = Vec::new();
    ssh::put_string(&mut blob, b"ssh-ed25519");
    ssh::put_string(&mut blob, signer.verifying_key().as_bytes());
    Host { signer, blob }
}

/// A `session-bind@openssh.com` extension message.
fn bind_msg(h: &Host, session_id: &[u8], forwarded: bool, tamper: bool) -> Vec<u8> {
    use signature::Signer;
    let mut raw = h.signer.sign(session_id).to_bytes().to_vec();
    if tamper {
        raw[0] ^= 1;
    }
    let sig = ssh::ssh_signature(&Alg::Ed25519, &raw, 0).unwrap();
    let mut m = vec![27];
    ssh::put_string(&mut m, b"session-bind@openssh.com");
    ssh::put_string(&mut m, &h.blob);
    ssh::put_string(&mut m, session_id);
    ssh::put_string(&mut m, &sig);
    m.push(u8::from(forwarded));
    m
}

fn userauth(session_id: &[u8], key: &[u8]) -> Vec<u8> {
    let mut d = Vec::new();
    ssh::put_string(&mut d, session_id);
    d.push(50);
    ssh::put_string(&mut d, b"alice");
    ssh::put_string(&mut d, b"ssh-connection");
    ssh::put_string(&mut d, b"publickey");
    d.push(1);
    ssh::put_string(&mut d, b"ecdsa-sha2-nistp256");
    ssh::put_string(&mut d, key);
    d
}

fn sign_msg(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = vec![13];
    ssh::put_string(&mut m, key);
    ssh::put_string(&mut m, data);
    m.extend_from_slice(&0u32.to_be_bytes());
    m
}

async fn list(sock: &Path) -> Vec<(Vec<u8>, String)> {
    ssh_agent::client_list(sock).await.unwrap()
}

#[tokio::test]
async fn lists_and_signs_a_bound_login() {
    let (_dir, sock, phone) = agent(vec![phone_key(1), phone_key(2)]).await;
    let keys = list(&sock).await;
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].1, "key 1 (nutus)");
    let key = keys[0].0.clone();

    let dest = host(9);
    let sid = [7u8; 32];
    let mut s = UnixStream::connect(&sock).await.unwrap();
    assert_eq!(
        call(&mut s, &bind_msg(&dest, &sid, false, false)).await,
        [6]
    );
    let data = userauth(&sid, &key);
    let r = call(&mut s, &sign_msg(&key, &data)).await;
    assert_eq!(r[0], 14, "sign response");
    let mut rd = ssh::Reader::new(&r[1..]);
    let sig = rd.string().unwrap();
    ssh::verify(&ssh::parse_key(&key).unwrap(), &data, sig).unwrap();

    let seen = phone.ssh_seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].destination.as_ref().unwrap().fingerprint,
        ssh::fingerprint(&dest.blob)
    );
    assert!(seen[0].hops.is_empty());
}

#[tokio::test]
async fn forwarded_chain_reaches_the_phone() {
    let (_dir, sock, phone) = agent(vec![phone_key(1)]).await;
    let key = list(&sock).await[0].0.clone();
    let (hop, dest) = (host(3), host(4));
    let (s1, s2) = ([1u8; 32], [2u8; 32]);
    let mut s = UnixStream::connect(&sock).await.unwrap();
    assert_eq!(call(&mut s, &bind_msg(&hop, &s1, true, false)).await, [6]);
    assert_eq!(call(&mut s, &bind_msg(&dest, &s2, false, false)).await, [6]);
    let r = call(&mut s, &sign_msg(&key, &userauth(&s2, &key))).await;
    assert_eq!(r[0], 14);
    let seen = phone.ssh_seen.lock().unwrap().clone();
    assert_eq!(seen[0].hops.len(), 1);
    assert_eq!(seen[0].hops[0].fingerprint, ssh::fingerprint(&hop.blob));
    assert_eq!(
        seen[0].destination.as_ref().unwrap().fingerprint,
        ssh::fingerprint(&dest.blob)
    );
}

#[tokio::test]
async fn refuses_what_does_not_check() {
    let (_dir, sock, phone) = agent(vec![phone_key(1)]).await;
    let key = list(&sock).await[0].0.clone();
    let dest = host(9);

    // A binding whose signature does not verify: refused, and the
    // connection refuses to sign afterwards.
    let mut s = UnixStream::connect(&sock).await.unwrap();
    assert_eq!(
        call(&mut s, &bind_msg(&dest, &[1; 32], false, true)).await,
        [5]
    );
    assert_eq!(
        call(&mut s, &sign_msg(&key, &userauth(&[1; 32], &key))).await,
        [5]
    );

    // Session of the request differs from the bound one.
    let mut s = UnixStream::connect(&sock).await.unwrap();
    assert_eq!(
        call(&mut s, &bind_msg(&dest, &[1; 32], false, false)).await,
        [6]
    );
    assert_eq!(
        call(&mut s, &sign_msg(&key, &userauth(&[2; 32], &key))).await,
        [5]
    );

    // SSHSIG blobs, unknown keys, and adding keys.
    let mut s = UnixStream::connect(&sock).await.unwrap();
    let mut sshsig = b"SSHSIG".to_vec();
    sshsig.extend_from_slice(&userauth(&[1; 32], &key));
    assert_eq!(call(&mut s, &sign_msg(&key, &sshsig)).await, [5]);
    let other = host(5).blob;
    assert_eq!(
        call(&mut s, &sign_msg(&other, &userauth(&[1; 32], &other))).await,
        [5]
    );
    assert_eq!(call(&mut s, &[17]).await, [5]);

    // Unbound: signed, destination unknown.
    let r = call(&mut s, &sign_msg(&key, &userauth(&[3; 32], &key))).await;
    assert_eq!(r[0], 14);
    let seen = phone.ssh_seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "only the unbound request reached the phone");
    assert!(seen[0].destination.is_none());
}

#[tokio::test]
async fn lists_from_the_cache_while_the_phone_is_away() {
    let dir = tempfile::tempdir().unwrap();
    let cache_file = dir.path().join("ssh-keys.json");
    let (k, _) = phone_key(1);
    std::fs::write(&cache_file, serde_json::to_vec(&vec![k]).unwrap()).unwrap();
    let sock = dir.path().join("agent.sock");
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<link::Command>(4);
    // No phone: every command is refused.
    tokio::spawn(async move {
        while let Some(c) = cmd_rx.recv().await {
            c.refuse("no phone connected");
        }
    });
    let (_st_tx, st_rx) = watch::channel(LinkStatus::default());
    tokio::spawn(ssh_agent::serve(
        ssh_agent::bind(&sock).unwrap(),
        cmd_tx,
        st_rx,
        KeyCache::load(Some(cache_file)),
    ));
    let keys = list(&sock).await;
    assert_eq!(keys.len(), 1);
    let key = keys[0].0.clone();
    let mut s = UnixStream::connect(&sock).await.unwrap();
    assert_eq!(
        call(&mut s, &sign_msg(&key, &userauth(&[1; 32], &key))).await,
        [5]
    );
}

/// `ssh-keygen -Y` with the agent at `sock`: what Git runs to sign.
fn keygen(sock: &Path, args: &[&str], input: &[u8]) -> std::process::Output {
    use std::io::Write;
    let mut child = std::process::Command::new("ssh-keygen")
        .args(args)
        .env("SSH_AUTH_SOCK", sock)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("ssh-keygen (OpenSSH) is needed for this test");
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn git_signs_through_ssh_keygen() {
    let (dir, sock, phone) = agent(vec![phone_key(1), phone_key_for(2, Purpose::GitSsh)]).await;
    let keys = list(&sock).await;
    assert_eq!(keys[1].1, "key 2 (nutus, git signing)");
    // Git passes the public key in a file (`user.signingkey` "key::...").
    let line = |blob: &[u8]| {
        format!(
            "ecdsa-sha2-nistp256 {}",
            ssh::authorized_key(&ssh::parse_key(blob).unwrap(), "")
                .split(' ')
                .nth(1)
                .unwrap()
        )
    };
    let git_pub = dir.path().join("git.pub");
    std::fs::write(&git_pub, line(&keys[1].0)).unwrap();
    let signers = dir.path().join("allowed_signers");
    std::fs::write(
        &signers,
        format!("me@example.com namespaces=\"git\" {}\n", line(&keys[1].0)),
    )
    .unwrap();

    let s = sock.clone();
    let p = git_pub.clone();
    let sign = move |ns: &'static str| {
        let (s, p) = (s.clone(), p.clone());
        tokio::task::spawn_blocking(move || {
            keygen(
                &s,
                &["-Y", "sign", "-n", ns, "-f", p.to_str().unwrap()],
                b"tree 0\n",
            )
        })
    };
    let out = sign("git").await.unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sig = dir.path().join("commit.sig");
    std::fs::write(&sig, &out.stdout).unwrap();
    let (s2, a, f) = (sock.clone(), signers.clone(), sig.clone());
    let verify = tokio::task::spawn_blocking(move || {
        keygen(
            &s2,
            &[
                "-Y",
                "verify",
                "-f",
                a.to_str().unwrap(),
                "-I",
                "me@example.com",
                "-n",
                "git",
                "-s",
                f.to_str().unwrap(),
            ],
            b"tree 0\n",
        )
    })
    .await
    .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let seen = phone.sshsig_seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].namespace, "git");

    // Another namespace: refused by the agent before the phone.
    let out = sign("file").await.unwrap();
    assert!(!out.status.success());
    assert_eq!(phone.sshsig_seen.lock().unwrap().len(), 1);

    // The SSH key never signs SSHSIG data, the Git key never logs in.
    let ssh_pub = dir.path().join("ssh.pub");
    std::fs::write(&ssh_pub, line(&keys[0].0)).unwrap();
    let (s3, p3) = (sock.clone(), ssh_pub.clone());
    let out = tokio::task::spawn_blocking(move || {
        keygen(
            &s3,
            &["-Y", "sign", "-n", "git", "-f", p3.to_str().unwrap()],
            b"x",
        )
    })
    .await
    .unwrap();
    assert!(!out.status.success());
    let mut c = UnixStream::connect(&sock).await.unwrap();
    assert_eq!(
        call(
            &mut c,
            &sign_msg(&keys[1].0, &userauth(&[1; 32], &keys[1].0))
        )
        .await,
        [5]
    );
}

/// One key imported twice, once per purpose: the agent lists the same
/// public key twice and must pick the copy whose purpose fits.
#[tokio::test(flavor = "multi_thread")]
async fn same_key_for_logins_and_git() {
    let (git, signer) = phone_key_for(1, Purpose::GitSsh);
    let mut ssh_copy = git.clone();
    ssh_copy.key_id = vec![2; 16];
    ssh_copy.purpose = Purpose::SshAuth;
    // The Git copy comes first, as it did when the login copy was refused.
    let (dir, sock, phone) = agent(vec![(git, signer.clone()), (ssh_copy, signer)]).await;
    let keys = list(&sock).await;
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].0, keys[1].0);
    let key = keys[0].0.clone();

    // A login uses the SSH copy.
    let sid = [7u8; 32];
    let mut s = UnixStream::connect(&sock).await.unwrap();
    assert_eq!(
        call(&mut s, &bind_msg(&host(9), &sid, false, false)).await,
        [6]
    );
    let data = userauth(&sid, &key);
    let r = call(&mut s, &sign_msg(&key, &data)).await;
    assert_eq!(r[0], 14, "sign response");
    let sig = ssh::Reader::new(&r[1..]).string().unwrap();
    ssh::verify(&ssh::parse_key(&key).unwrap(), &data, sig).unwrap();
    assert_eq!(phone.ssh_seen.lock().unwrap().len(), 1);

    // A Git signature uses the Git copy.
    let line = format!(
        "ecdsa-sha2-nistp256 {}",
        ssh::authorized_key(&ssh::parse_key(&key).unwrap(), "")
            .split(' ')
            .nth(1)
            .unwrap()
    );
    let git_pub = dir.path().join("git.pub");
    std::fs::write(&git_pub, line).unwrap();
    let s = sock.clone();
    let out = tokio::task::spawn_blocking(move || {
        keygen(
            &s,
            &["-Y", "sign", "-n", "git", "-f", git_pub.to_str().unwrap()],
            b"tree 0\n",
        )
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(phone.sshsig_seen.lock().unwrap().len(), 1);
}
