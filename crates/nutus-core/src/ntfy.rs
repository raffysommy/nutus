// SPDX-License-Identifier: GPL-3.0-or-later
//! The ntfy transport's pure parts (`protocol/ntfy.md`): the `resp` topic
//! name, freshness and replay checks, endpoint validation.

use std::collections::HashMap;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::msg::LINK_KEY_LEN;

/// HMAC label of the `resp` topic.
pub const RESP_LABEL: &[u8] = b"nutus/1/ntfy-resp";
/// Topic name length in characters.
pub const TOPIC_LEN: usize = 32;
/// A message's `ts` must be within this many seconds of the receiver's clock.
pub const FRESH_SECS: u64 = 120;
/// How long the phone remembers request ids.
pub const REPLAY_SECS: u64 = 2 * FRESH_SECS;
/// How long the laptop waits for a response over ntfy.
pub const REQUEST_LIMIT_SECS: u64 = 60;
/// Largest request frame (the UnifiedPush message limit).
pub const MAX_REQUEST_LEN: usize = 4096;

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

/// The `resp` topic of a pairing: the first 32 characters of lowercase,
/// unpadded base32 of HMAC-SHA256(pairing key, [`RESP_LABEL`]).
pub fn resp_topic(pairing_key: &[u8]) -> Result<String, NtfyError> {
    if pairing_key.len() != LINK_KEY_LEN {
        return Err(NtfyError::BadKey);
    }
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(pairing_key).map_err(|_| NtfyError::BadKey)?;
    mac.update(RESP_LABEL);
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
#[derive(Debug, Default)]
pub struct ReplayCache {
    /// id → when it was seen (receiver's clock).
    seen: HashMap<Vec<u8>, u64>,
}

impl ReplayCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts a request once: fresh, and its id not seen within
    /// [`REPLAY_SECS`]. A refused request is not remembered.
    pub fn check(&mut self, id: &[u8], ts: u64, now: u64) -> Result<(), NtfyError> {
        check_fresh(ts, now)?;
        self.seen
            .retain(|_, at| now.saturating_sub(*at) < REPLAY_SECS);
        if self.seen.contains_key(id) {
            return Err(NtfyError::Replay);
        }
        self.seen.insert(id.to_vec(), now);
        Ok(())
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
    fn replay() {
        let mut c = ReplayCache::new();
        let now = 1_800_000_000;
        assert_eq!(c.check(&[1; 16], now, now), Ok(()));
        assert_eq!(c.check(&[1; 16], now, now + 1), Err(NtfyError::Replay));
        assert_eq!(c.check(&[2; 16], now - 121, now), Err(NtfyError::Stale));
        assert_eq!(c.check(&[2; 16], now + 121, now), Err(NtfyError::Stale));
        // A refused request is not remembered.
        assert_eq!(c.check(&[2; 16], now + 120, now), Ok(()));
        // Ids are forgotten after 240 s; by then their ts is stale anyway.
        assert_eq!(c.check(&[3; 16], now + 240, now + 240), Ok(()));
        assert_eq!(c.len(), 1);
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
