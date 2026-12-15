// SPDX-License-Identifier: GPL-3.0-or-later
//! The ntfy fallback (`protocol/ntfy.md`): when no BLE session comes up
//! within 2 s, a request goes as one `oneway` frame to the phone's
//! UnifiedPush endpoint, and the answer comes back on the pairing's `resp`
//! topic. The relay is untrusted: everything is checked here.

use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use futures::StreamExt;
use nutus_core::hybrid::{StaticIdentity, oneway};
use nutus_core::msg::{Message, PUSH_KIND_FCM, PushAddress, decode_envelope, encode_envelope};
use nutus_core::ntfy::{self as rules, MAX_BODY_LEN, MAX_FRAME_LEN, NtfyItem};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::channel;
use crate::daemon::{Fallback, Target};
use crate::link::{Command, LinkStatus};
use crate::store::Pairing;

/// How long a request waits for a BLE session before going over ntfy.
pub const BLE_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, thiserror::Error)]
pub enum NtfyError {
    #[error("ntfy: {0}")]
    Http(String),
    #[error("ntfy server refused: HTTP {0}")]
    Status(u16),
    #[error("ntfy server rate limit reached (HTTP 429); try later or use your own server")]
    RateLimited,
    #[error("request too large for ntfy: {0} bytes")]
    TooLarge(usize),
    #[error(
        "Firebase no longer knows the phone's address; open nutus on the phone and \
         connect once over Bluetooth"
    )]
    Unregistered,
    #[error("the phone did not answer over ntfy in time")]
    Timeout,
    #[error("ntfy subscription ended")]
    Closed,
    #[error(transparent)]
    Noise(#[from] nutus_core::hybrid::HybridError),
    #[error(transparent)]
    Codec(#[from] nutus_core::msg::CodecError),
}

fn http(e: reqwest::Error) -> NtfyError {
    NtfyError::Http(e.without_url().to_string())
}

fn status(r: reqwest::Response) -> Result<reqwest::Response, NtfyError> {
    match r.status().as_u16() {
        200..=299 => Ok(r),
        429 => Err(NtfyError::RateLimited),
        s => Err(NtfyError::Status(s)),
    }
}

/// HTTP to ntfy servers.
#[derive(Clone, Debug)]
pub struct Client {
    http: reqwest::Client,
}

impl Client {
    pub fn new() -> Result<Self, NtfyError> {
        // reqwest is built without a default provider (see Cargo.toml).
        // ring has no post-quantum TLS key exchange; TLS to the relay is
        // defence in depth only, and the Noise layer carries ML-KEM.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .user_agent(concat!("nutus/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .https_only(false)
            .build()
            .map_err(http)?;
        Ok(Self { http })
    }

    /// Wakes the phone: posts [`rules::WAKE`] to its push address. The
    /// request itself waits on the `req` topic.
    pub async fn wake(&self, endpoint: &str) -> Result<(), NtfyError> {
        rules::check_endpoint(endpoint).map_err(|e| NtfyError::Http(e.to_string()))?;
        let r = self
            .http
            .post(endpoint)
            .header("Content-Type", "application/octet-stream")
            .body(rules::WAKE)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(http)?;
        status(r).map(drop)
    }

    /// Wakes a phone through Firebase: `POST <relay>/wake` with its FCM
    /// token (`ntfy.md`).
    pub async fn wake_fcm(&self, relay: &str, token: &str) -> Result<(), NtfyError> {
        rules::check_endpoint(relay).map_err(|e| NtfyError::Http(e.to_string()))?;
        let r = self
            .http
            .post(format!("{}/wake", relay.trim_end_matches('/')))
            .header("Content-Type", "application/json")
            .body(serde_json::json!({ "token": token }).to_string())
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(http)?;
        if r.status().as_u16() == 410 {
            return Err(NtfyError::Unregistered);
        }
        status(r).map(drop)
    }

    /// Publishes a frame to `topic` on `server`, base64-encoded (requests
    /// to `req`; the phone does the same with responses to `resp`).
    pub async fn publish(&self, server: &str, topic: &str, frame: &[u8]) -> Result<(), NtfyError> {
        if frame.len() > MAX_FRAME_LEN {
            return Err(NtfyError::TooLarge(frame.len()));
        }
        let r = self
            .http
            .post(format!("{}/{topic}", server.trim_end_matches('/')))
            .body(Base64::encode_string(frame))
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(http)?;
        status(r).map(drop)
    }

    /// Frames published to `topic` on `server` since `since` (unix time),
    /// as a stream; attachments (bodies over the message limit) are fetched
    /// from the same server only.
    pub async fn subscribe(
        &self,
        server: &str,
        topic: &str,
        since: u64,
    ) -> Result<mpsc::Receiver<Vec<u8>>, NtfyError> {
        let url = format!(
            "{}/{topic}/json?since={since}",
            server.trim_end_matches('/')
        );
        let r = status(self.http.get(url).send().await.map_err(http)?)?;
        let (tx, rx) = mpsc::channel(8);
        let this = self.clone();
        let server = server.to_owned();
        tokio::spawn(async move {
            let mut body = r.bytes_stream();
            let mut buf = Vec::new();
            while let Some(chunk) = body.next().await {
                let Ok(chunk) = chunk else { return };
                buf.extend_from_slice(&chunk);
                while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=nl).collect();
                    if let Some(frame) = this.frame_of(&line, &server).await
                        && tx.send(frame).await.is_err()
                    {
                        return;
                    }
                }
                if buf.len() > MAX_BODY_LEN {
                    return;
                }
            }
        });
        Ok(rx)
    }

    /// The frame in one line of ntfy's JSON stream, if it holds one.
    async fn frame_of(&self, line: &[u8], server: &str) -> Option<Vec<u8>> {
        match rules::parse_line(std::str::from_utf8(line).ok()?, server)? {
            NtfyItem::Frame { frame } => Some(frame),
            NtfyItem::Attachment { url } => {
                let r = self
                    .http
                    .get(url)
                    .timeout(Duration::from_secs(15))
                    .send()
                    .await
                    .ok()?;
                let body = status(r).ok()?.bytes().await.ok()?;
                rules::decode_body(&body)
            }
        }
    }
}

/// One request over ntfy to the phone of `target`; returns its answer.
pub async fn request(
    client: &Client,
    identity: &StaticIdentity,
    target: &Target,
    msg: Message,
    limit: Duration,
) -> Result<Message, String> {
    let wake = Wake::of(&target.pairing).ok_or_else(|| {
        format!(
            "phone {} not connected, and it has not said how to wake it: install a \
             UnifiedPush distributor (the ntfy app) on the phone, or the nutus build \
             with Firebase, and connect once over Bluetooth",
            target.pairing.phone_name
        )
    })?;
    let phone = target.pairing.peer().map_err(|e| e.to_string())?;
    let req_topic = rules::req_topic(&target.pairing_key).map_err(|e| e.to_string())?;
    let topic = rules::resp_topic(&target.pairing_key).map_err(|e| e.to_string())?;
    let env = channel::request(msg).map_err(|e| e.to_string())?;
    let frame = oneway::seal(
        identity,
        &phone,
        &encode_envelope(&env).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    // Subscribe first; `since` covers a response that is quicker still.
    let mut frames = client
        .subscribe(&target.pairing.ntfy, &topic, env.ts.saturating_sub(5))
        .await
        .map_err(|e| e.to_string())?;
    // The request waits on `req`; the wake only tells the phone to look.
    client
        .publish(&target.pairing.ntfy, &req_topic, &frame)
        .await
        .map_err(|e| e.to_string())?;
    match wake {
        Wake::Fcm { relay, token } => client.wake_fcm(relay, token).await,
        Wake::UnifiedPush(endpoint) => client.wake(endpoint).await,
    }
    .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + limit.min(Duration::from_secs(rules::REQUEST_LIMIT_SECS));
    loop {
        let frame = match tokio::time::timeout_at(deadline, frames.recv()).await {
            Err(_) => return Err(NtfyError::Timeout.to_string()),
            Ok(None) => return Err(NtfyError::Closed.to_string()),
            Ok(Some(f)) => f,
        };
        // Anything that does not open, is stale or answers another request
        // is dropped: the topic is public.
        let Ok(plain) = oneway::open(identity, &phone.x25519, &frame) else {
            tracing::debug!("ntfy: dropping a frame that does not open");
            continue;
        };
        let Ok(resp) = decode_envelope(&plain) else {
            continue;
        };
        if resp.id != env.id {
            continue;
        }
        if rules::check_fresh(resp.ts, channel::now()).is_err() {
            tracing::debug!("ntfy: dropping a stale response");
            continue;
        }
        return Ok(resp.msg);
    }
}

/// The wake relay used for a Firebase address that names none.
pub const DEFAULT_WAKE_RELAY: &str = "https://nutus-relay.raffysommy.workers.dev";

/// How to wake the phone of a pairing (`ntfy.md`): a known push address
/// first, the UnifiedPush endpoint otherwise.
#[derive(Debug, PartialEq, Eq)]
pub enum Wake<'a> {
    Fcm { relay: &'a str, token: &'a str },
    UnifiedPush(&'a str),
}

impl<'a> Wake<'a> {
    pub fn of(p: &'a Pairing) -> Option<Self> {
        match &p.push_address {
            Some(a) if a.kind == PUSH_KIND_FCM => Some(Wake::Fcm {
                relay: a.relay.as_deref().unwrap_or(DEFAULT_WAKE_RELAY),
                token: &a.address,
            }),
            _ => p.push_endpoint.as_deref().map(Wake::UnifiedPush),
        }
    }
}

/// Persists how the phone of a pairing said to wake it.
pub type OnEndpoint = Arc<dyn Fn(&Pairing, Option<&str>, Option<&PushAddress>) + Send + Sync>;

/// The daemon's [`Fallback`]: ntfy, after a 2 s grace for BLE.
pub struct NtfyFallback {
    client: Client,
    identity: StaticIdentity,
    /// Back to the daemon, when BLE came up during the grace period.
    requeue: mpsc::Sender<Command>,
    /// Persists an endpoint the phone reported.
    on_endpoint: OnEndpoint,
}

impl std::fmt::Debug for NtfyFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NtfyFallback").finish_non_exhaustive()
    }
}

impl NtfyFallback {
    pub fn new(
        identity: StaticIdentity,
        requeue: mpsc::Sender<Command>,
        on_endpoint: OnEndpoint,
    ) -> Result<Self, NtfyError> {
        Ok(Self {
            client: Client::new()?,
            identity,
            requeue,
            on_endpoint,
        })
    }
}

impl Fallback for NtfyFallback {
    fn serve(&self, targets: &[Target], cmd: Command, mut status: watch::Receiver<LinkStatus>) {
        let client = self.client.clone();
        let identity = self.identity.clone();
        let requeue = self.requeue.clone();
        // The phone most likely to answer: one that can be woken.
        let target = targets
            .iter()
            .find(|t| Wake::of(&t.pairing).is_some())
            .or(targets.first())
            .cloned();
        tokio::spawn(async move {
            let up = matches!(
                tokio::time::timeout(BLE_GRACE, status.wait_for(|s| s.connected)).await,
                Ok(Ok(_))
            );
            if up {
                if let Err(e) = requeue.send(cmd).await {
                    e.0.refuse("the daemon is stopping");
                }
                return;
            }
            let Some(target) = target else {
                cmd.refuse("no paired phone");
                return;
            };
            match cmd {
                Command::Ping { reply } => {
                    let sent = std::time::Instant::now();
                    let r = request(&client, &identity, &target, Message::Ping, BLE_GRACE * 15)
                        .await
                        .and_then(|m| match m {
                            Message::Pong => Ok(sent.elapsed()),
                            other => Err(format!("unexpected response type {}", other.type_id())),
                        });
                    let _ = reply.send(r);
                }
                // Key material, new keys, TOTP and FIDO stay on Bluetooth: never sent.
                Command::Request {
                    msg:
                        Message::ImportKey(_)
                        | Message::RotateKey(_)
                        | Message::TotpRequest(_)
                        | Message::CtapRequest(_),
                    reply,
                    ..
                } => {
                    let _ = reply.send(Err(
                        "the phone is not connected over Bluetooth; this request is never sent \
                         over ntfy"
                            .into(),
                    ));
                }
                Command::Request { msg, limit, reply } => {
                    tracing::info!(phone = target.pairing.phone_name, "request over ntfy");
                    let _ = reply.send(request(&client, &identity, &target, msg, limit).await);
                }
            }
        });
    }

    fn push(&self, pairing: &Pairing, endpoint: Option<&str>, address: Option<&PushAddress>) {
        let endpoint = endpoint.filter(|url| {
            let ok = rules::check_endpoint(url).is_ok();
            if !ok {
                tracing::warn!(
                    phone = pairing.phone_name,
                    "ignoring a push endpoint that is not https"
                );
            }
            ok
        });
        let address = address.filter(|a| {
            let ok = a.address.len() <= 1024
                && a.relay
                    .as_deref()
                    .is_none_or(|r| rules::check_endpoint(r).is_ok());
            if !ok {
                tracing::warn!(
                    phone = pairing.phone_name,
                    "ignoring a malformed push address"
                );
            }
            ok
        });
        if endpoint.is_some() || address.is_some() {
            (self.on_endpoint)(pairing, endpoint, address);
        }
    }
}
