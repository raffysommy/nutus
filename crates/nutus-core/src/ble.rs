// SPDX-License-Identifier: GPL-3.0-or-later
//! BLE link layer (`protocol/ble.md`): GATT UUIDs, fragmentation of frames
//! into GATT writes and notifications, and the rotating advertising tag.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::msg::LINK_KEY_LEN;

/// GATT service the phone exposes and advertises.
pub const SERVICE_UUID: &str = "f3acde1a-5c98-4ba4-a878-e0fb10987b78";
/// Laptop → phone: write without response; encrypted link required.
pub const RX_CHAR_UUID: &str = "f2996749-6c24-490c-bddd-555e1a22b497";
/// Phone → laptop: notify; encrypted link required.
pub const TX_CHAR_UUID: &str = "64a3235b-b48d-4518-836c-f673e21ee22f";

/// Fragment header: flags (1 byte) ‖ sequence number (2 bytes, big-endian).
pub const HEADER_LEN: usize = 3;
/// ATT write and notification overhead (opcode + handle).
pub const ATT_OVERHEAD: usize = 3;
/// The ATT MTU every BLE link supports.
pub const MIN_ATT_MTU: usize = 23;
/// The largest ATT value is 512 bytes.
pub const MAX_ATT_VALUE: usize = 512;
/// Largest reassembled frame: a type byte, an ML-KEM ciphertext and one
/// Noise message.
pub const MAX_FRAME_LEN: usize = 1 + 1088 + 65_535;

/// First fragment of a frame.
pub const FLAG_FIRST: u8 = 0x01;
/// Last fragment of a frame.
pub const FLAG_LAST: u8 = 0x02;

/// Advertising tags rotate every 15 minutes.
pub const ADV_PERIOD_SECS: u64 = 900;
/// Truncated advertising tag length.
pub const ADV_TAG_LEN: usize = 8;
const ADV_LABEL: &[u8] = b"nutus/1/adv";
const PAIR_ADV_LABEL: &[u8] = b"nutus/1/pair-adv";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum BleError {
    #[error("bad fragment: {reason}")]
    BadFragment { reason: String },
    #[error("fragment out of sequence: expected {expected}, got {got}")]
    Sequence { expected: u16, got: u16 },
    #[error("frame longer than {max} bytes")]
    TooLong { max: u64 },
    #[error("invalid ATT MTU {mtu}")]
    BadMtu { mtu: u64 },
    #[error("advertising key must be {LINK_KEY_LEN} bytes")]
    BadKey,
}

fn bad(reason: &str) -> BleError {
    BleError::BadFragment {
        reason: reason.into(),
    }
}

/// Fragment payload size for a negotiated ATT MTU.
pub fn fragment_payload_len(att_mtu: usize) -> Result<usize, BleError> {
    if att_mtu < MIN_ATT_MTU {
        return Err(BleError::BadMtu {
            mtu: att_mtu as u64,
        });
    }
    Ok((att_mtu - ATT_OVERHEAD).min(MAX_ATT_VALUE) - HEADER_LEN)
}

/// Splits frames into fragments for one direction of one link. The
/// sequence number counts fragments in that direction from 0 and wraps.
#[derive(Debug)]
pub struct Fragmenter {
    payload_len: usize,
    next_seq: u16,
}

impl Fragmenter {
    pub fn new(att_mtu: usize) -> Result<Self, BleError> {
        Ok(Self {
            payload_len: fragment_payload_len(att_mtu)?,
            next_seq: 0,
        })
    }

    /// Starts the sequence at `seq` (test vectors).
    pub fn set_next_seq(&mut self, seq: u16) {
        self.next_seq = seq;
    }

    /// Changes the ATT MTU (after an exchange) for the following frames.
    pub fn set_mtu(&mut self, att_mtu: usize) -> Result<(), BleError> {
        self.payload_len = fragment_payload_len(att_mtu)?;
        Ok(())
    }

    pub fn fragment(&mut self, frame: &[u8]) -> Result<Vec<Vec<u8>>, BleError> {
        if frame.is_empty() {
            return Err(bad("empty frame"));
        }
        if frame.len() > MAX_FRAME_LEN {
            return Err(BleError::TooLong {
                max: MAX_FRAME_LEN as u64,
            });
        }
        let chunks: Vec<&[u8]> = frame.chunks(self.payload_len).collect();
        let last = chunks.len() - 1;
        Ok(chunks
            .into_iter()
            .enumerate()
            .map(|(i, chunk)| {
                let mut flags = 0;
                if i == 0 {
                    flags |= FLAG_FIRST;
                }
                if i == last {
                    flags |= FLAG_LAST;
                }
                let mut f = Vec::with_capacity(HEADER_LEN + chunk.len());
                f.push(flags);
                f.extend_from_slice(&self.next_seq.to_be_bytes());
                f.extend_from_slice(chunk);
                self.next_seq = self.next_seq.wrapping_add(1);
                f
            })
            .collect())
    }
}

/// Reassembles frames for one direction of one link. Any error is fatal for
/// the link: the caller disconnects.
#[derive(Debug, Default)]
pub struct Reassembler {
    next_seq: u16,
    buf: Option<Vec<u8>>,
}

impl Reassembler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Expects `seq` next (test vectors).
    pub fn set_next_seq(&mut self, seq: u16) {
        self.next_seq = seq;
    }

    /// Adds one fragment; returns the frame when it is complete.
    pub fn push(&mut self, fragment: &[u8]) -> Result<Option<Vec<u8>>, BleError> {
        let [flags, s0, s1, data @ ..] = fragment else {
            return Err(bad("shorter than the header"));
        };
        if flags & !(FLAG_FIRST | FLAG_LAST) != 0 {
            return Err(bad("reserved flag set"));
        }
        if data.is_empty() {
            return Err(bad("empty fragment"));
        }
        let seq = u16::from_be_bytes([*s0, *s1]);
        if seq != self.next_seq {
            return Err(BleError::Sequence {
                expected: self.next_seq,
                got: seq,
            });
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let first = flags & FLAG_FIRST != 0;
        let mut buf = match (first, self.buf.take()) {
            (true, None) => Vec::new(),
            (false, Some(b)) => b,
            (true, Some(_)) => return Err(bad("new frame before the last one ended")),
            (false, None) => return Err(bad("continuation without a first fragment")),
        };
        if buf.len() + data.len() > MAX_FRAME_LEN {
            return Err(BleError::TooLong {
                max: MAX_FRAME_LEN as u64,
            });
        }
        buf.extend_from_slice(data);
        if flags & FLAG_LAST != 0 {
            Ok(Some(buf))
        } else {
            self.buf = Some(buf);
            Ok(None)
        }
    }
}

/// Tag the phone advertises while pairing with the laptop that showed the QR
/// code holding `pairing_secret`: `SHA-256("nutus/1/pair-adv" ‖ secret)[0..8]`.
#[must_use]
pub fn pairing_adv_tag(pairing_secret: &[u8]) -> [u8; ADV_TAG_LEN] {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(PAIR_ADV_LABEL);
    h.update(pairing_secret);
    let full = h.finalize();
    let mut tag = [0u8; ADV_TAG_LEN];
    tag.copy_from_slice(&full[..ADV_TAG_LEN]);
    tag
}

/// The rotation period a Unix time falls in.
#[must_use]
pub fn adv_period(unix_time: u64) -> u64 {
    unix_time / ADV_PERIOD_SECS
}

/// `HMAC-SHA256(adv-key, "nutus/1/adv" ‖ period as u64 big-endian)`,
/// truncated to 8 bytes.
pub fn adv_tag(adv_key: &[u8], period: u64) -> Result<[u8; ADV_TAG_LEN], BleError> {
    if adv_key.len() != LINK_KEY_LEN {
        return Err(BleError::BadKey);
    }
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(adv_key).map_err(|_| BleError::BadKey)?;
    mac.update(ADV_LABEL);
    mac.update(&period.to_be_bytes());
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; ADV_TAG_LEN];
    tag.copy_from_slice(&full[..ADV_TAG_LEN]);
    Ok(tag)
}

/// Whether `tag` matches the period of `unix_time` or one next to it, which
/// allows for clock skew and a rotation during a scan.
pub fn adv_tag_matches(adv_key: &[u8], tag: &[u8], unix_time: u64) -> Result<bool, BleError> {
    let p = adv_period(unix_time);
    for period in [p.saturating_sub(1), p, p.saturating_add(1)] {
        if adv_tag(adv_key, period)?.as_slice() == tag {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_len() {
        assert_eq!(fragment_payload_len(23).unwrap(), 17);
        assert_eq!(fragment_payload_len(185).unwrap(), 179);
        assert_eq!(fragment_payload_len(517).unwrap(), 509);
        assert_eq!(fragment_payload_len(1000).unwrap(), 509);
        assert!(fragment_payload_len(22).is_err());
    }

    #[test]
    fn round_trip() {
        for mtu in [23, 185, 517] {
            let mut f = Fragmenter::new(mtu).unwrap();
            let mut r = Reassembler::new();
            for len in [1, 16, 17, 18, 509, 510, 2000, MAX_FRAME_LEN] {
                let frame: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                let frags = f.fragment(&frame).unwrap();
                let (last, init) = frags.split_last().unwrap();
                for x in init {
                    assert!(x.len() <= mtu - ATT_OVERHEAD);
                    assert_eq!(r.push(x).unwrap(), None);
                }
                assert_eq!(r.push(last).unwrap(), Some(frame));
            }
        }
    }

    #[test]
    fn sequence_wraps() {
        let mut f = Fragmenter::new(23).unwrap();
        let mut r = Reassembler::new();
        f.next_seq = u16::MAX - 1;
        r.next_seq = u16::MAX - 1;
        let frame = [7u8; 60];
        let frags = f.fragment(&frame).unwrap();
        assert_eq!(frags.len(), 4);
        assert_eq!(&frags[2][1..3], &[0, 0]);
        let out: Vec<_> = frags.iter().map(|x| r.push(x).unwrap()).collect();
        assert_eq!(out.last().unwrap().as_deref(), Some(&frame[..]));
    }

    #[test]
    fn rejects() {
        let mut f = Fragmenter::new(23).unwrap();
        let frags = f.fragment(&[1u8; 40]).unwrap();
        // Lost fragment.
        let mut r = Reassembler::new();
        r.push(&frags[0]).unwrap();
        assert!(matches!(r.push(&frags[2]), Err(BleError::Sequence { .. })));
        // Continuation first.
        let mut r = Reassembler::new();
        r.next_seq = 1;
        assert!(r.push(&frags[1]).is_err());
        // Reserved flag, short, empty data.
        let mut r = Reassembler::new();
        assert!(r.push(&[0x05, 0, 0, 1]).is_err());
        assert!(Reassembler::new().push(&[0x03, 0]).is_err());
        assert!(Reassembler::new().push(&[0x03, 0, 0]).is_err());
        assert!(f.fragment(&[]).is_err());
    }

    #[test]
    fn adv_tags() {
        let key = [9u8; 32];
        let t = 1_765_000_000;
        let tag = adv_tag(&key, adv_period(t)).unwrap();
        assert!(adv_tag_matches(&key, &tag, t).unwrap());
        assert!(adv_tag_matches(&key, &tag, t + ADV_PERIOD_SECS).unwrap());
        assert!(!adv_tag_matches(&key, &tag, t + 3 * ADV_PERIOD_SECS).unwrap());
        assert!(!adv_tag_matches(&[8u8; 32], &tag, t).unwrap());
        assert!(adv_tag(&[0u8; 16], 0).is_err());
    }
}
