// SPDX-License-Identifier: GPL-3.0-or-later
//! Laptop side of pairing (`protocol/noise.md`, "Pairing"): show a QR code,
//! answer the phone's pair-1, confirm on both sides.

use std::future::Future;
use std::time::Duration;

use bytes::Bytes;
use nutus_core::hybrid::pair::{self, PairResponder};
use nutus_core::hybrid::payload::{PAIRING_SECRET_LEN, PairRespPayload, PairingQr};
use nutus_core::hybrid::{HybridError, StaticIdentity};
use nutus_core::msg::{ID_LEN, LINK_KEY_LEN, Message, PairConfirm};
use zeroize::Zeroizing;

use crate::channel::{self, ChannelError};
use crate::store::{Pairing, PairingSecrets};
use crate::transport::Transport;

/// How long the phone has to send pair-1 and its confirmation.
pub const PAIRING_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum PairError {
    #[error(transparent)]
    Channel(#[from] ChannelError),
    #[error("the phone rejected the pairing")]
    PhoneRejected,
    #[error("pairing rejected here")]
    Rejected,
    #[error("the phone's confirmation has no advertising key")]
    NoAdvKey,
}

impl From<HybridError> for PairError {
    fn from(e: HybridError) -> Self {
        Self::Channel(e.into())
    }
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, HybridError> {
    let mut b = Zeroizing::new([0u8; N]);
    getrandom::fill(b.as_mut()).map_err(|_| HybridError::Random)?;
    Ok(b)
}

/// A QR code on screen, waiting for a phone.
pub struct Offer {
    secret: Zeroizing<[u8; PAIRING_SECRET_LEN]>,
    pub qr: PairingQr,
}

impl std::fmt::Debug for Offer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Offer")
            .field("laptop_name", &self.qr.laptop_name)
            .finish_non_exhaustive()
    }
}

impl Offer {
    pub fn new(
        identity: &StaticIdentity,
        laptop_name: &str,
        ntfy_url: &str,
    ) -> Result<Self, HybridError> {
        let secret = random::<PAIRING_SECRET_LEN>()?;
        let qr = pair::make_qr(identity, &secret, laptop_name, ntfy_url);
        Ok(Self { secret, qr })
    }

    /// The tag the phone advertises while pairing with this offer.
    #[must_use]
    pub fn adv_tag(&self) -> [u8; nutus_core::ble::ADV_TAG_LEN] {
        nutus_core::ble::pairing_adv_tag(self.secret.as_ref())
    }
}

/// What the laptop's user sees before accepting.
#[derive(Clone, Debug)]
pub struct PhoneInfo {
    pub name: String,
    /// SHA-256 of the phone's X25519 key, for display.
    pub fingerprint: String,
    /// The 6-digit code from this handshake ([`pair::pairing_code`]): the
    /// user's phone shows the same one only if it is the device that
    /// answered. Anyone who saw the QR code can answer.
    pub code: String,
}

/// A completed pairing, to be stored.
#[derive(Debug)]
pub struct Paired {
    pub pairing: Pairing,
    pub secrets: PairingSecrets,
}

/// Runs pairing over `link` (already connected to the phone that scanned
/// `offer`). `confirm` asks the user; it runs while the phone's user decides.
pub async fn respond<F, Fut>(
    identity: &StaticIdentity,
    offer: &Offer,
    link: &dyn Transport,
    confirm: F,
) -> Result<Paired, PairError>
where
    F: FnOnce(PhoneInfo) -> Fut,
    Fut: Future<Output = bool>,
{
    let timeout = |what| move |_| ChannelError::Timeout(what);
    let f1 = tokio::time::timeout(PAIRING_TIMEOUT, link.recv())
        .await
        .map_err(timeout("pair-1"))?
        .map_err(ChannelError::from)?;
    let mut responder = PairResponder::new(identity, &offer.secret)?;
    let phone = responder.read_init(&f1.frame)?;
    let pairing_id = random::<ID_LEN>()?;
    let pairing_key = random::<LINK_KEY_LEN>()?;
    let payload = PairRespPayload {
        laptop_kem_public: identity.kem().public_key().to_vec(),
        laptop_name: offer.qr.laptop_name.clone(),
        pairing_id: pairing_id.to_vec(),
        pairing_key: pairing_key.as_slice().into(),
    };
    let (f2, mut session) = responder.finish(&phone, &payload)?;
    link.send(Bytes::from(f2))
        .await
        .map_err(ChannelError::from)?;

    let info = PhoneInfo {
        name: phone.payload.phone_name.clone(),
        fingerprint: fingerprint(&phone.peer.x25519),
        code: pair::pairing_code(session.handshake_hash()),
    };

    // Ask our user while listening for the phone's decision: a rejection on
    // the phone ends pairing here at once.
    let user = confirm(info);
    tokio::pin!(user);
    let mut phone_confirm: Option<PairConfirm> = None;
    let deadline = tokio::time::Instant::now() + PAIRING_TIMEOUT;
    let accepted = loop {
        tokio::select! {
            ok = &mut user => break ok,
            r = tokio::time::timeout_at(deadline, channel::recv(link, &mut session)),
                if phone_confirm.is_none() =>
            {
                let c = phone_decision(r.map_err(timeout("PairConfirm"))??)?;
                if !c.accepted {
                    return Err(PairError::PhoneRejected);
                }
                phone_confirm = Some(c);
            }
        }
    };
    let mine = channel::request(Message::PairConfirm(PairConfirm {
        accepted,
        adv_key: None,
    }))?;
    channel::send(link, &mut session, &mine).await?;
    if !accepted {
        return Err(PairError::Rejected);
    }
    let theirs = match phone_confirm {
        Some(c) => c,
        None => {
            let env = tokio::time::timeout_at(deadline, channel::recv(link, &mut session))
                .await
                .map_err(timeout("PairConfirm"))??;
            phone_decision(env)?
        }
    };
    if !theirs.accepted {
        return Err(PairError::PhoneRejected);
    }
    let adv_key = theirs.adv_key.ok_or(PairError::NoAdvKey)?;
    Ok(Paired {
        pairing: Pairing {
            id: pairing_id.to_vec(),
            phone_name: phone.payload.phone_name,
            phone_x25519: phone.peer.x25519.to_vec(),
            phone_kem_public: phone.peer.kem_public,
            created: channel::now(),
            ntfy: offer.qr.ntfy_url.clone(),
            push_endpoint: None,
            push_address: None,
        },
        secrets: PairingSecrets {
            adv_key: Zeroizing::new(adv_key.into_vec()),
            pairing_key: Zeroizing::new(pairing_key.to_vec()),
        },
    })
}

fn phone_decision(env: nutus_core::msg::Envelope) -> Result<PairConfirm, PairError> {
    match env.msg {
        Message::PairConfirm(c) => Ok(c),
        other => {
            Err(ChannelError::Unexpected(format!("{:?} during pairing", other.type_id())).into())
        }
    }
}

/// Short fingerprint of a static key: the first 8 bytes of its SHA-256 in
/// groups of four hex digits.
#[must_use]
pub fn fingerprint(key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(key)[..8]
        .chunks(2)
        .map(hex::encode)
        .collect::<Vec<_>>()
        .join(":")
}
