// SPDX-License-Identifier: GPL-3.0-or-later
//! Acceptance check on a real phone (Phase 5): with the phone away from
//! Bluetooth, TOTP and import are refused over ntfy by the phone itself,
//! even when the laptop's own checks are bypassed. Uses the real pairing in
//! the user's config and the public ntfy server, so it only runs on request:
//!
//! ```sh
//! cargo test -p nutus --test ntfy_device -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use nutus::daemon::Target;
use nutus::ntfy::{self, Client};
use nutus::store::{Paths, Store};
use nutus_core::msg::{
    ImportKey, ImportResult, Message, Protection, Purpose, TotpRequest, TotpResponse,
};

fn targets() -> (nutus_core::hybrid::StaticIdentity, Vec<Target>) {
    let mut store = Store::open(Paths::discover().expect("paths")).expect("store");
    let identity = store.identity().expect("identity");
    let targets = store
        .pairings()
        .to_vec()
        .into_iter()
        .filter(|p| p.push_endpoint.is_some())
        .map(|p| {
            let sec = store.secrets_of(&p).expect("secrets");
            Target {
                pairing: p,
                adv_key: sec.adv_key,
                pairing_key: sec.pairing_key,
            }
        })
        .collect();
    (identity, targets)
}

#[tokio::test]
#[ignore = "needs a paired phone away from Bluetooth, and the network"]
async fn phone_refuses_totp_and_import_over_ntfy() {
    let (identity, targets) = targets();
    let target = targets
        .first()
        .expect("a pairing with a push endpoint (set up away-from-Bluetooth in the app)");
    let client = Client::new().expect("client");
    let limit = Duration::from_secs(30);

    let t = Instant::now();
    let pong = ntfy::request(&client, &identity, target, Message::Ping, limit).await;
    println!("ping over ntfy: {pong:?} in {:?}", t.elapsed());
    assert!(matches!(pong, Ok(Message::Pong)));

    // The laptop refuses these before sending; ask the phone directly.
    let totp = TotpRequest {
        account_id: vec![0; 16],
        origin: "https://example.com".into(),
    };
    let r = ntfy::request(
        &client,
        &identity,
        target,
        Message::TotpRequest(totp),
        limit,
    )
    .await;
    println!("TOTP over ntfy: {r:?}");
    match r {
        Ok(Message::TotpResponse(TotpResponse::Failure(f))) => {
            assert_eq!(f.reason.as_deref(), Some("not over ntfy"));
        }
        other => panic!("TOTP not refused: {other:?}"),
    }

    // Empty key material: the phone must refuse on the transport alone.
    let import = ImportKey {
        purpose: Purpose::SshAuth,
        protection: Protection::PerUse,
        label: "nutus-ntfy-acceptance".into(),
        pkcs8: vec![].into(),
        created: None,
    };
    let r = ntfy::request(
        &client,
        &identity,
        target,
        Message::ImportKey(import),
        limit,
    )
    .await;
    println!("import over ntfy: {r:?}");
    match r {
        Ok(Message::ImportResult(ImportResult::Failure(f))) => {
            assert_eq!(f.reason.as_deref(), Some("not over ntfy"));
        }
        other => panic!("import not refused: {other:?}"),
    }

    // Over ntfy the key list leaves TOTP accounts out.
    let r = ntfy::request(
        &client,
        &identity,
        target,
        Message::ListKeys(nutus_core::msg::ListKeys { purpose: None }),
        limit,
    )
    .await;
    match r {
        Ok(Message::Keys(k)) => {
            println!("keys over ntfy: {}", k.keys.len());
            assert!(k.keys.iter().all(|k| k.purpose != Purpose::Totp));
        }
        other => panic!("{other:?}"),
    }
}
