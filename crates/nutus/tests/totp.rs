// SPDX-License-Identifier: GPL-3.0-or-later
//! TOTP through the daemon's local API and the native messaging host, against
//! the fake phone over loopback.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::{FakePhone, Served};
use nutus::api::{self, Request};
use nutus::link::{self, LinkStatus, Timing};
use nutus::native_host;
use nutus::pairing::{self, Offer};
use nutus::transport::loopback;
use nutus_core::hybrid::StaticIdentity;
use nutus_core::msg::{Alg, KeyInfo, KeyOrigin, Protection, Purpose, Storage};
use tokio::sync::{mpsc, watch};

const MS: &str = "https://login.microsoftonline.com";

fn account(id: u8, label: &str, origins: &[&str]) -> (KeyInfo, Vec<u8>) {
    (
        KeyInfo {
            key_id: vec![id; 16],
            alg: Alg::HmacSha1,
            purpose: Purpose::Totp,
            protection: Protection::AppPolicy,
            storage: Storage::Tee,
            origin: KeyOrigin::Imported,
            label: label.into(),
            created: 1_700_000_000,
            public_key: None,
            totp_origins: origins.iter().map(|s| (*s).to_owned()).collect(),
            retiring: false,
        },
        b"12345678901234567890".to_vec(),
    )
}

/// A paired phone with TOTP accounts, a running link and the API socket.
async fn daemon(
    accounts: Vec<(KeyInfo, Vec<u8>)>,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    tokio::task::JoinHandle<Served>,
) {
    let laptop = StaticIdentity::generate().unwrap();
    let offer = Offer::new(&laptop, "laptop", "https://ntfy.sh").unwrap();
    let qr = offer.qr.clone();
    let (l, p) = loopback::pair();
    let mut phone = FakePhone::new("Pixel 9");
    phone.totp = accounts;
    let (_, paired) = tokio::join!(
        phone.pair(&qr, &p, true),
        pairing::respond(&laptop, &offer, &l, |_| async { true })
    );
    let paired = paired.unwrap();
    drop((l, p));

    let phone = Arc::new(phone);
    let (l, p) = loopback::pair();
    let served = tokio::spawn(async move {
        let mut s = Served::default();
        phone.serve(&p, &mut s).await;
        s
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
    let sock = dir.path().join("api.sock");
    tokio::spawn(api::serve(api::bind(&sock).unwrap(), cmd_tx, st_rx.clone()));
    let mut st = st_rx;
    st.wait_for(|s| s.connected).await.unwrap();
    (dir, sock, served)
}

#[tokio::test]
async fn code_for_an_allow_listed_site() {
    let (_dir, sock, _) = daemon(vec![account(1, "Contoso", &[MS])]).await;
    let r = api::call(&sock, &Request::TotpAccounts).await.unwrap();
    assert!(r.ok, "{r:?}");
    assert_eq!(r.accounts.unwrap()[0].label, "Contoso");

    // The origin is normalised before matching.
    let r = api::call(
        &sock,
        &Request::Totp {
            origin: "https://Login.MicrosoftOnline.com/".into(),
            account: None,
        },
    )
    .await
    .unwrap();
    assert!(r.ok, "{r:?}");
    let code = r.code.unwrap();
    assert_eq!(code.len(), 6);
    assert!(r.valid_for.unwrap() >= 5);
}

#[tokio::test]
async fn other_sites_get_nothing() {
    let (_dir, sock, _) = daemon(vec![account(1, "Contoso", &[MS])]).await;
    let r = api::call(
        &sock,
        &Request::Totp {
            origin: "https://evil.example".into(),
            account: None,
        },
    )
    .await
    .unwrap();
    assert!(!r.ok);
    assert!(r.code.is_none());
    assert!(r.error.unwrap().contains("no TOTP account"));
}

#[tokio::test]
async fn several_accounts_need_a_choice() {
    let (_dir, sock, _) = daemon(vec![
        account(1, "Contoso", &[MS]),
        account(2, "Fabrikam", &[MS]),
    ])
    .await;
    let ask = |account: Option<String>| Request::Totp {
        origin: MS.into(),
        account,
    };
    let r = api::call(&sock, &ask(None)).await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.accounts.as_ref().unwrap().len(), 2);
    let r = api::call(&sock, &ask(Some(hex::encode([2u8; 16]))))
        .await
        .unwrap();
    assert!(r.ok, "{r:?}");
}

#[tokio::test]
async fn native_host_relays_and_filters() {
    let (_dir, sock, _) = daemon(vec![account(1, "Contoso", &[MS])]).await;
    let r = native_host::handle(
        &sock,
        format!(r#"{{"cmd":"totp","origin":"{MS}"}}"#).as_bytes(),
    )
    .await;
    assert!(r.ok, "{r:?}");
    assert!(r.code.is_some());
    // The browser cannot reach other daemon commands.
    let r = native_host::handle(&sock, br#"{"cmd":"ping"}"#).await;
    assert!(!r.ok);
    let r = native_host::handle(&sock, b"not json").await;
    assert!(!r.ok);
}
