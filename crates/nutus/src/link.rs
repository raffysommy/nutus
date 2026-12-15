// SPDX-License-Identifier: GPL-3.0-or-later
//! One session with a paired phone over one connected link
//! (`protocol/ble.md`, "Session lifetime"): KK handshake, Hello, keepalive
//! pings, rekeying, and requests from the local API. Transport-independent.

use std::collections::HashMap;
use std::time::Duration;

use bytes::Bytes;
use nutus_core::hybrid::frame::{FrameType, frame_type};
use nutus_core::hybrid::session::SessionInitiator;
use nutus_core::hybrid::{PeerKeys, StaticIdentity, TransportSession};
use nutus_core::msg::{Envelope, Hello, Message, PROTOCOL_VERSION, PushAddress};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, timeout};

use crate::channel::{self, ChannelError};
use crate::transport::Transport;

/// Timers of a link. `Default` is the protocol's values.
#[derive(Clone, Debug)]
pub struct Timing {
    /// Idle time before a keepalive ping.
    pub ping_every: Duration,
    /// Unanswered keepalive pings that end the session.
    pub missed_pings: u32,
    /// Session age that triggers a rekey.
    pub rekey_after: Duration,
    /// Frames (both directions) that trigger a rekey.
    pub rekey_frames: u64,
    /// Limit for each handshake step and for a request's answer.
    pub step_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            ping_every: Duration::from_secs(30),
            missed_pings: 3,
            rekey_after: Duration::from_secs(3600),
            rekey_frames: 1 << 16,
            step_timeout: Duration::from_secs(10),
        }
    }
}

/// A request from the local API.
#[derive(Debug)]
// A handful in flight at a time; boxing the message would only add noise.
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// Round trip to the phone.
    Ping {
        reply: oneshot::Sender<Result<Duration, String>>,
    },
    /// A request to the phone and its response message. `limit` bounds the
    /// wait (the phone may ask its user first).
    Request {
        msg: Message,
        limit: Duration,
        reply: oneshot::Sender<Result<Message, String>>,
    },
}

impl Command {
    /// Answers the command with an error without sending anything.
    pub fn refuse(self, why: &str) {
        match self {
            Self::Ping { reply } => {
                let _ = reply.send(Err(why.to_owned()));
            }
            Self::Request { reply, .. } => {
                let _ = reply.send(Err(why.to_owned()));
            }
        }
    }
}

/// What the daemon reports about the current link.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkStatus {
    pub connected: bool,
    pub phone_name: Option<String>,
    /// Name the phone gave in HelloAck (as reported by the phone).
    pub phone_reported_name: Option<String>,
    /// Unix time the current session started.
    pub session_since: Option<u64>,
    pub rekeys: u32,
    pub last_rtt_ms: Option<u64>,
    /// The phone's UnifiedPush endpoint from HelloAck (`ntfy.md`).
    pub push_endpoint: Option<String>,
    /// The phone's other push address from HelloAck, such as Firebase.
    pub push_address: Option<PushAddress>,
}

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error(transparent)]
    Channel(#[from] ChannelError),
    #[error("{0} unanswered pings")]
    PhoneSilent(u32),
    #[error("phone speaks protocol version {0}")]
    Version(u64),
}

impl From<nutus_core::hybrid::HybridError> for LinkError {
    fn from(e: nutus_core::hybrid::HybridError) -> Self {
        Self::Channel(e.into())
    }
}

impl From<crate::transport::TransportError> for LinkError {
    fn from(e: crate::transport::TransportError) -> Self {
        Self::Channel(e.into())
    }
}

/// Runs the KK handshake as initiator.
pub async fn handshake(
    identity: &StaticIdentity,
    phone: &PeerKeys,
    link: &dyn Transport,
    limit: Duration,
) -> Result<TransportSession, LinkError> {
    let (init, s1) = SessionInitiator::start(identity, phone)?;
    link.send(Bytes::from(s1)).await?;
    let r = timeout(limit, link.recv())
        .await
        .map_err(|_| ChannelError::Timeout("session-2"))??;
    Ok(init.finish(&r.frame)?)
}

struct Pending {
    sent: Instant,
    deadline: Instant,
    reply: Option<Reply>,
}

enum Reply {
    Ping(oneshot::Sender<Result<Duration, String>>),
    Message(oneshot::Sender<Result<Message, String>>),
}

impl Reply {
    fn fail(self, why: &str) {
        match self {
            Self::Ping(r) => {
                let _ = r.send(Err(why.to_owned()));
            }
            Self::Message(r) => {
                let _ = r.send(Err(why.to_owned()));
            }
        }
    }
}

/// One session on a connected link, until the link fails. `status` is
/// updated as it goes; on return the caller marks the link down.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    identity: &StaticIdentity,
    phone: &PeerKeys,
    phone_name: &str,
    laptop_name: &str,
    link: &dyn Transport,
    commands: &mut mpsc::Receiver<Command>,
    status: &watch::Sender<LinkStatus>,
    timing: &Timing,
) -> Result<(), LinkError> {
    let mut session = handshake(identity, phone, link, timing.step_timeout).await?;
    let mut started = Instant::now();
    let mut frames: u64 = 2;

    let hello = channel::request(Message::Hello(Hello {
        versions: vec![PROTOCOL_VERSION],
        name: laptop_name.to_owned(),
        capabilities: Vec::new(),
    }))?;
    channel::send(link, &mut session, &hello).await?;
    let ack = timeout(timing.step_timeout, channel::recv(link, &mut session))
        .await
        .map_err(|_| ChannelError::Timeout("HelloAck"))??;
    let (reported, push_endpoint, push_address) = match ack.msg {
        Message::HelloAck(a) if ack.id == hello.id => {
            if a.version != PROTOCOL_VERSION {
                return Err(LinkError::Version(a.version));
            }
            (a.name, a.push_endpoint, a.push_address)
        }
        other => {
            return Err(
                ChannelError::Unexpected(format!("type {} for Hello", other.type_id())).into(),
            );
        }
    };
    frames += 2;
    status.send_modify(|s| {
        *s = LinkStatus {
            connected: true,
            phone_name: Some(phone_name.to_owned()),
            phone_reported_name: Some(reported),
            session_since: Some(channel::now()),
            rekeys: 0,
            last_rtt_ms: None,
            push_endpoint,
            push_address,
        };
    });
    tracing::info!(phone = phone_name, "session established");

    let mut pending: HashMap<Vec<u8>, Pending> = HashMap::new();
    let mut missed: u32 = 0;
    // Something went unanswered: ping now rather than at the idle interval.
    let mut probe = false;
    let mut last_activity = Instant::now();
    let mut rekey: Option<(SessionInitiator, Instant)> = None;

    loop {
        let rekey_due = rekey.is_none()
            && pending.values().all(|p| p.reply.is_none())
            && (started.elapsed() >= timing.rekey_after || frames >= timing.rekey_frames);
        if rekey_due {
            let (init, s1) = SessionInitiator::start(identity, phone)?;
            link.send(Bytes::from(s1)).await?;
            rekey = Some((init, Instant::now() + timing.step_timeout));
            tracing::debug!("rekey started");
        }
        // Once a ping is unanswered the next ones follow at the step
        // timeout, so a phone whose app stopped (its Bluetooth stack can keep
        // the connection) is noticed in seconds rather than minutes.
        let ping_at = if probe {
            Instant::now()
        } else if missed > 0 {
            last_activity + timing.step_timeout
        } else {
            last_activity + timing.ping_every
        };
        let rekey_deadline = rekey.as_ref().map(|(_, d)| *d);
        let expire_at = pending
            .values()
            .filter(|p| p.reply.is_some())
            .map(|p| p.deadline)
            .min();

        tokio::select! {
            cmd = commands.recv(), if rekey.is_none() => {
                let (msg, limit, reply) = match cmd {
                    Some(Command::Ping { reply }) => (Message::Ping, timing.step_timeout, Reply::Ping(reply)),
                    Some(Command::Request { msg, limit, reply }) => (msg, limit, Reply::Message(reply)),
                    // The daemon is shutting down.
                    None => return Ok(()),
                };
                let env = channel::request(msg)?;
                channel::send(link, &mut session, &env).await?;
                frames += 1;
                let sent = Instant::now();
                pending.insert(env.id.clone(), Pending { sent, deadline: sent + limit, reply: Some(reply) });
            }
            () = async {
                match expire_at {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            } => {
                let now = Instant::now();
                for p in pending.values_mut() {
                    if p.deadline <= now && let Some(r) = p.reply.take() {
                        r.fail("the phone did not answer in time");
                        probe = true;
                    }
                }
            }
            () = tokio::time::sleep_until(ping_at), if rekey.is_none() => {
                // Forget requests past their deadline.
                let now = Instant::now();
                pending.retain(|_, p| {
                    if p.deadline > now {
                        return true;
                    }
                    if let Some(r) = p.reply.take() {
                        r.fail("the phone did not answer");
                    }
                    false
                });
                if missed >= timing.missed_pings {
                    return Err(LinkError::PhoneSilent(missed));
                }
                let env = channel::request(Message::Ping)?;
                channel::send(link, &mut session, &env).await?;
                frames += 1;
                let sent = Instant::now();
                pending.insert(env.id.clone(), Pending { sent, deadline: sent + timing.step_timeout, reply: None });
                missed += 1;
                probe = false;
                last_activity = Instant::now();
            }
            () = async {
                match rekey_deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            } => {
                return Err(ChannelError::Timeout("session-2 (rekey)").into());
            }
            r = link.recv() => {
                let r = r?;
                if frame_type(&r.frame)? == FrameType::Session2 {
                    let Some((init, _)) = rekey.take() else {
                        return Err(ChannelError::Unexpected("session-2 outside a rekey".into()).into());
                    };
                    session = init.finish(&r.frame)?;
                    started = Instant::now();
                    frames = 0;
                    status.send_modify(|s| {
                        s.rekeys += 1;
                        s.session_since = Some(channel::now());
                    });
                    tracing::debug!("rekeyed");
                    continue;
                }
                let env = channel::open(&mut session, &r.frame)?;
                frames += 1;
                last_activity = Instant::now();
                missed = 0;
                probe = false;
                let rekeying = rekey.is_some();
                handle(link, &mut session, &mut frames, &mut pending, status, rekeying, env).await?;
            }
        }
    }
}

async fn handle(
    link: &dyn Transport,
    session: &mut TransportSession,
    frames: &mut u64,
    pending: &mut HashMap<Vec<u8>, Pending>,
    status: &watch::Sender<LinkStatus>,
    rekeying: bool,
    env: Envelope,
) -> Result<(), LinkError> {
    match env.msg {
        Message::Pong => {
            if let Some(p) = pending.remove(&env.id) {
                let rtt = p.sent.elapsed();
                status.send_modify(|s| {
                    s.last_rtt_ms = Some(u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX));
                });
                match p.reply {
                    Some(Reply::Ping(r)) => {
                        let _ = r.send(Ok(rtt));
                    }
                    Some(r @ Reply::Message(_)) => r.fail("unexpected Pong"),
                    None => {}
                }
            }
        }
        // Between session-1 and session-2 nothing is sent; the phone does not
        // ping in this version anyway.
        Message::Ping if rekeying => {}
        Message::Ping => {
            channel::send(link, session, &channel::response(&env, Message::Pong)).await?;
            *frames += 1;
        }
        other => match pending.remove(&env.id) {
            Some(Pending {
                reply: Some(Reply::Message(r)),
                ..
            }) => {
                let _ = r.send(Ok(other));
            }
            Some(Pending { reply: Some(r), .. }) => r.fail("unexpected response"),
            _ => tracing::debug!(type_id = other.type_id(), "ignoring message"),
        },
    }
    Ok(())
}
