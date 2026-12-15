// SPDX-License-Identifier: GPL-3.0-or-later
//! `libnutus_pkcs11`: a PKCS#11 module whose keys live on the phone
//! (docs/design/features.md, "PKCS#11 module"). It shows one token, "nutus", with the keys of
//! purpose `pkcs11` that `nutus pkcs11 add` put in `<config>/pkcs11/`, their
//! public keys and certificates; `C_Sign` asks the phone through the daemon,
//! under the key's normal policy, and checks the answer before returning it.
//!
//! No PIN: the phone asks its owner. Mechanisms: ECDSA P-256 (`CKM_ECDSA`,
//! `CKM_ECDSA_SHA256/384/512`) and RSA PKCS#1 v1.5 (`CKM_RSA_PKCS`,
//! `CKM_SHA256/384/512_RSA_PKCS`). No RSA-PSS: the phone's Keystore cannot
//! make it over a digest computed elsewhere.
//!
//! `module` and `stubs` are the only unsafe code in the project: the C
//! interface leaves no other way.

pub mod client;
#[allow(unsafe_code)]
mod module;
pub mod state;
#[allow(unsafe_code, non_snake_case, clippy::too_many_arguments)]
mod stubs;
pub mod token;
