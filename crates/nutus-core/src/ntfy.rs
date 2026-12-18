// SPDX-License-Identifier: GPL-3.0-or-later
//! The ntfy transport's pure parts (`protocol/ntfy.md`): the `req` and
//! `resp` topic names, freshness and replay checks, endpoint validation,
//! reading ntfy's JSON stream.

use std::collections::HashMap;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::msg::LINK_KEY_LEN;

/// HMAC label of the `req` topic.
pub const REQ_LABEL: &[u8] = b"nutus/1/ntfy-req";
/// HMAC label of the `resp` topic.
pub const RESP_LABEL: &[u8] = b"nutus/1/ntfy-resp";
/// The body of a wake sent to the phone's push address. The phone ignores
/// the content of push messages: any of them is a wake.
pub const WAKE: &[u8] = b"wake";
/// Topic name length in characters.
pub const TOPIC_LEN: usize = 32;
/// A message's `ts` must be within this many seconds of the receiver's clock.
pub const FRESH_SECS: u64 = 120;
/// How long the laptop waits for a response over ntfy.
pub const REQUEST_LIMIT_SECS: u64 = 60;
/// Largest published body (a frame in base64), and largest attachment read.
pub const MAX_BODY_LEN: usize = 64 * 1024;
/// Largest frame: its base64 fits in [`MAX_BODY_LEN`].
pub const MAX_FRAME_LEN: usize = MAX_BODY_LEN / 4 * 3;

/// Why a message or endpoint was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum NtfyError {
    #[error("message too old or from the future")]
    Stale,
    #[error("request seen before")]
    Replay,
    #[error("the pairing key must be 32 bytes")]
    BadKey,
    #[error("not an https endpoint")]
    BadEndpoint,
}

impl NtfyError {
    /// The short code used in the vectors.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Stale => "stale",
            Self::Replay => "replay",
            Self::BadKey => "bad-key",
            Self::BadEndpoint => "bad-endpoint",
        }
    }
}

/// The `req` topic of a pairing (requests, laptop → phone): the first 32
/// characters of lowercase, unpadded base32 of HMAC-SHA256(pairing key,
/// [`REQ_LABEL`]).
pub fn req_topic(pairing_key: &[u8]) -> Result<String, NtfyError> {
    topic(pairing_key, REQ_LABEL)
}

/// The `resp` topic of a pairing (responses, phone → laptop): as
/// [`req_topic`] with [`RESP_LABEL`].
pub fn resp_topic(pairing_key: &[u8]) -> Result<String, NtfyError> {
    topic(pairing_key, RESP_LABEL)
}

fn topic(pairing_key: &[u8], label: &[u8]) -> Result<String, NtfyError> {
    if pairing_key.len() != LINK_KEY_LEN {
        return Err(NtfyError::BadKey);
    }
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(pairing_key).map_err(|_| NtfyError::BadKey)?;
    mac.update(label);
    let mut t = base32(&mac.finalize().into_bytes());
    t.truncate(TOPIC_LEN);
    Ok(t)
}

/// RFC 4648 base32, lowercase, without padding.
fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buf >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buf << (5 - bits)) & 31) as usize]));
    }
    out
}

/// `ts` within [`FRESH_SECS`] of `now`, either way.
pub fn check_fresh(ts: u64, now: u64) -> Result<(), NtfyError> {
    if ts.abs_diff(now) <= FRESH_SECS {
        Ok(())
    } else {
        Err(NtfyError::Stale)
    }
}

/// The phone's memory of request ids (`ntfy.md`, "Checks").
///
/// Each id is kept until the timestamp it came with leaves the freshness
/// window: after that [`check_fresh`] refuses the frame anyway, so nothing
/// still acceptable is ever forgotten. The phone saves the cache
/// ([`entries`](Self::entries)) and loads it back after a restart
/// ([`remember`](Self::remember)).
#[derive(Debug, Default)]
pub struct ReplayCache {
    /// id → the last receiver time at which its frame is still fresh.
    seen: HashMap<Vec<u8>, u64>,
}

impl ReplayCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts a request once: fresh, and its id not seen while a frame
    /// with it could still be fresh. A refused request is not remembered.
    pub fn check(&mut self, id: &[u8], ts: u64, now: u64) -> Result<(), NtfyError> {
        check_fresh(ts, now)?;
        self.forget_expired(now);
        if self.seen.contains_key(id) {
            return Err(NtfyError::Replay);
        }
        self.seen.insert(id.to_vec(), ts.saturating_add(FRESH_SECS));
        Ok(())
    }

    /// Remembers `id` until `expiry` (receiver time), as saved from
    /// [`entries`](Self::entries); the later expiry wins.
    pub fn remember(&mut self, id: &[u8], expiry: u64) {
        let e = self.seen.entry(id.to_vec()).or_insert(expiry);
        *e = (*e).max(expiry);
    }

    /// The ids still remembered at `now`, with their expiry, for saving.
    pub fn entries(&mut self, now: u64) -> Vec<(Vec<u8>, u64)> {
        self.forget_expired(now);
        let mut v: Vec<_> = self.seen.iter().map(|(k, e)| (k.clone(), *e)).collect();
        v.sort();
        v
    }

    fn forget_expired(&mut self, now: u64) {
        self.seen.retain(|_, expiry| now <= *expiry);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// An endpoint the laptop may post requests to: `https://host…`, or
/// `http://` to a loopback host (tests).
pub fn check_endpoint(url: &str) -> Result<(), NtfyError> {
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        let host = authority_host(r);
        if !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
            return Err(NtfyError::BadEndpoint);
        }
        r
    } else {
        return Err(NtfyError::BadEndpoint);
    };
    let host = authority_host(rest);
    let bad = |c: char| c.is_whitespace() || c.is_control() || c == '@';
    if host.is_empty() || url.chars().any(bad) || url.len() > 2048 {
        return Err(NtfyError::BadEndpoint);
    }
    Ok(())
}

/// What one line of ntfy's JSON stream (`GET <server>/<topic>/json`) holds.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum NtfyItem {
    /// A frame published inline.
    Frame { frame: Vec<u8> },
    /// A frame published as an attachment: read `url` (on the same server)
    /// and pass its body to [`decode_body`].
    Attachment { url: String },
}

/// The frame or attachment in one line of ntfy's JSON stream from
/// `server`; `None` for other events, malformed lines, attachments on
/// another host, and bodies that are not base64 frames.
#[must_use]
pub fn parse_line(line: &str, server: &str) -> Option<NtfyItem> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if v.get("event")?.as_str()? != "message" {
        return None;
    }
    if let Some(url) = v.get("attachment").and_then(|a| a.get("url")) {
        let url = url.as_str()?;
        return attachment_allowed(url, server).then(|| NtfyItem::Attachment {
            url: url.to_owned(),
        });
    }
    decode_body(v.get("message")?.as_str()?.as_bytes()).map(|frame| NtfyItem::Frame { frame })
}

/// A published body (or attachment) as a frame: base64, at most
/// [`MAX_BODY_LEN`] bytes.
#[must_use]
pub fn decode_body(body: &[u8]) -> Option<Vec<u8>> {
    use base64ct::{Base64, Encoding};
    if body.len() > MAX_BODY_LEN {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?.trim();
    Base64::decode_vec(text).ok().filter(|f| !f.is_empty())
}

/// An attachment URL must be on the server the topic is read from: it
/// starts with `<server>/` (scheme, host and port included).
#[must_use]
pub fn attachment_allowed(url: &str, server: &str) -> bool {
    let base = server.trim_end_matches('/');
    !base.is_empty()
        && url.len() > base.len() + 1
        && url.starts_with(base)
        && url.as_bytes()[base.len()] == b'/'
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The host of `host[:port]/path…`.
fn authority_host(rest: &str) -> &str {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.starts_with('[') {
        return authority.split_inclusive(']').next().unwrap_or_default();
    }
    authority.split(':').next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648() {
        // RFC 4648 §10, lowercased and unpadded.
        for (i, o) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            assert_eq!(base32(i.as_bytes()), o);
        }
    }

    #[test]
    fn replay_window_edge() {
        // Seen at t with a timestamp 120 s ahead: still fresh at t + 240.
        let t = 1_800_000_000;
        let mut c = ReplayCache::new();
        c.check(b"d", t + 120, t).unwrap();
        assert_eq!(c.check(b"d", t + 120, t + 240), Err(NtfyError::Replay));
        assert_eq!(c.check(b"d", t + 120, t + 241), Err(NtfyError::Stale));
    }

    #[test]
    fn replay_cache_survives_a_restart() {
        let t = 1_800_000_000;
        let mut c = ReplayCache::new();
        c.check(b"a", t, t).unwrap();
        c.check(b"b", t - 100, t).unwrap();
        let saved = c.entries(t + 30);
        assert_eq!(saved, vec![(b"a".to_vec(), t + 120)]);
        let mut d = ReplayCache::new();
        for (id, expiry) in &saved {
            d.remember(id, *expiry);
        }
        assert_eq!(d.check(b"a", t, t + 60), Err(NtfyError::Replay));
        assert!(d.entries(t + 121).is_empty());
    }

    #[test]
    fn topic() {
        let t = resp_topic(&[7; 32]).unwrap();
        assert_eq!(t.len(), 32);
        assert!(
            t.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
        );
        assert_ne!(t, resp_topic(&[8; 32]).unwrap());
        assert_eq!(resp_topic(&[7; 31]), Err(NtfyError::BadKey));
    }

    #[test]
    fn req_and_resp_topics_differ() {
        let k = [7; 32];
        assert_ne!(req_topic(&k).unwrap(), resp_topic(&k).unwrap());
        assert_eq!(req_topic(&k).unwrap().len(), TOPIC_LEN);
        assert_eq!(req_topic(&[7; 31]), Err(NtfyError::BadKey));
    }

    #[test]
    fn stream_lines() {
        let s = "https://ntfy.sh";
        let frame = |b64: &str| {
            format!(r#"{{"id":"x","time":1,"event":"message","topic":"t","message":"{b64}"}}"#)
        };
        assert_eq!(
            parse_line(&frame("AQID"), s),
            Some(NtfyItem::Frame {
                frame: vec![1, 2, 3]
            })
        );
        // Other events, bad base64, empty bodies, junk.
        assert_eq!(parse_line(r#"{"event":"open","topic":"t"}"#, s), None);
        assert_eq!(parse_line(r#"{"event":"keepalive"}"#, s), None);
        assert_eq!(parse_line(&frame("not base64!"), s), None);
        assert_eq!(parse_line(&frame(""), s), None);
        assert_eq!(parse_line("not json", s), None);
        // Attachments only on the same server.
        let att = |u: &str| {
            format!(r#"{{"event":"message","message":"x","attachment":{{"url":"{u}"}}}}"#)
        };
        assert_eq!(
            parse_line(&att("https://ntfy.sh/file/abc.txt"), s),
            Some(NtfyItem::Attachment {
                url: "https://ntfy.sh/file/abc.txt".into()
            })
        );
        assert_eq!(
            parse_line(&att("https://ntfy.sh/file/abc.txt"), "https://ntfy.sh/"),
            Some(NtfyItem::Attachment {
                url: "https://ntfy.sh/file/abc.txt".into()
            })
        );
        for other in [
            "https://ntfy.sh.evil.com/file/a",
            "http://ntfy.sh/file/a",
            "https://ntfy.sh:8443/file/a",
            "https://evil.com/https://ntfy.sh/a",
            "https://ntfy.sh/",
            "https://ntfy.sh",
        ] {
            assert_eq!(parse_line(&att(other), s), None, "{other}");
        }
    }

    #[test]
    fn body_limits() {
        use base64ct::{Base64, Encoding};
        let max = vec![9; MAX_FRAME_LEN];
        let b64 = Base64::encode_string(&max);
        assert!(b64.len() <= MAX_BODY_LEN);
        assert_eq!(decode_body(b64.as_bytes()), Some(max));
        let over = "A".repeat(MAX_BODY_LEN + 4);
        assert_eq!(decode_body(over.as_bytes()), None);
        assert_eq!(decode_body(b"  AQID\n"), Some(vec![1, 2, 3]));
    }

    #[test]
    fn replay() {
        let mut c = ReplayCache::new();
        let now = 1_800_000_000;
        assert_eq!(c.check(&[1; 16], now, now), Ok(()));
        assert_eq!(c.check(&[1; 16], now, now + 1), Err(NtfyError::Replay));
        assert_eq!(c.check(&[2; 16], now - 121, now), Err(NtfyError::Stale));
        assert_eq!(c.check(&[2; 16], now + 121, now), Err(NtfyError::Stale));
        // A refused request is not remembered.
        assert_eq!(c.check(&[2; 16], now + 120, now), Ok(()));
        // Ids are forgotten once their ts is stale: [1] (ts now) is gone at
        // now + 240, [2] (ts now + 120) is still fresh and kept.
        assert_eq!(c.check(&[3; 16], now + 240, now + 240), Ok(()));
        assert_eq!(c.len(), 2);
        assert_eq!(
            c.check(&[2; 16], now + 120, now + 240),
            Err(NtfyError::Replay)
        );
        assert_eq!(c.check(&[1; 16], now, now + 240), Err(NtfyError::Stale));
    }

    #[test]
    fn endpoints() {
        for ok in [
            "https://ntfy.sh/upAbC123?up=1",
            "https://push.example.org:8443/up",
            "http://localhost:8080/up1",
            "http://127.0.0.1/x",
            "http://[::1]:80/x",
        ] {
            assert_eq!(check_endpoint(ok), Ok(()), "{ok}");
        }
        for bad in [
            "http://ntfy.sh/up",
            "ftp://ntfy.sh/up",
            "https://",
            "https:///path",
            "https://a b/",
            "https://user@evil/",
            "http://localhost.evil.com/x",
            "ntfy.sh/up",
        ] {
            assert_eq!(check_endpoint(bad), Err(NtfyError::BadEndpoint), "{bad}");
        }
    }
}
