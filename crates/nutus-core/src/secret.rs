// SPDX-License-Identifier: GPL-3.0-or-later
//! Bytes that are erased when dropped: imported private keys and pairing
//! secrets in protocol messages.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Secret bytes, zeroized on drop and redacted in `Debug`. Over UniFFI they
/// are plain bytes (a `ByteArray` in Kotlin): the copy handed across the
/// boundary is the caller's to wipe.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    #[must_use]
    pub fn new(v: Vec<u8>) -> Self {
        Self(v)
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Moves the bytes out; the caller now owns (and wipes) them.
    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(v: &[u8]) -> Self {
        Self(v.to_vec())
    }
}

impl std::ops::Deref for SecretBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Lowercase hex in JSON, like other byte fields (`hexser`).
impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&Zeroizing::new(hex::encode(&self.0)))
    }
}

impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = Zeroizing::new(String::deserialize(d)?);
        hex::decode(s.as_str())
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "uniffi")]
uniffi::custom_type!(SecretBytes, Vec<u8>, {
    lower: |s| s.into_vec(),
    try_lift: |v| Ok(SecretBytes(v)),
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_and_hex() {
        let s = SecretBytes::from(vec![0xab, 0x01]);
        assert_eq!(format!("{s:?}"), "<redacted>");
        let j = serde_json::to_string(&s).unwrap();
        assert_eq!(j, "\"ab01\"");
        assert_eq!(serde_json::from_str::<SecretBytes>(&j).unwrap(), s);
        assert_eq!(&*s, &[0xab, 0x01]);
    }
}
