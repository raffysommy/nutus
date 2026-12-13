// SPDX-License-Identifier: GPL-3.0-or-later
//! Protocol messages and their CBOR encoding.

pub mod codec;
pub mod types;

pub use codec::{CodecError, MAX_MESSAGE_LEN, decode_envelope, diag_bytes, encode_envelope};
pub use types::*;
