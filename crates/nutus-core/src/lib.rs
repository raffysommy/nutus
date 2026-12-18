// SPDX-License-Identifier: GPL-3.0-or-later
//! Nutus protocol core, shared by the laptop daemon and (through UniFFI) the
//! Android app. `protocol/` at the repository root is the source of truth;
//! this crate must pass the vectors in `protocol/vectors/`.

#![cfg_attr(not(feature = "uniffi"), forbid(unsafe_code))]

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!("nutus_core");

pub mod base45;
pub mod ble;
pub mod fido;
pub mod hybrid;
pub mod keyimport;
pub mod msg;
pub mod ntfy;
pub mod openpgp;
pub mod pkcs11;
pub mod policy;
pub mod secret;
pub mod ssh;
pub mod totp;
#[cfg(feature = "test-vectors")]
pub mod vectors;

/// Serde helpers: byte strings as lowercase hex in JSON.
pub(crate) mod hexser {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }

    pub(crate) mod opt {
        use serde::{Deserialize, Deserializer, Serializer};

        #[allow(clippy::ref_option)]
        pub(crate) fn serialize<S: Serializer>(
            b: &Option<Vec<u8>>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match b {
                Some(b) => s.serialize_str(&hex::encode(b)),
                None => s.serialize_none(),
            }
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<Vec<u8>>, D::Error> {
            Option::<String>::deserialize(d)?
                .map(|s| hex::decode(s).map_err(serde::de::Error::custom))
                .transpose()
        }
    }
}
