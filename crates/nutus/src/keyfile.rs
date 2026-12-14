// SPDX-License-Identifier: GPL-3.0-or-later
//! Private key files for `nutus import` (DESIGN.md, "Importing existing SSH
//! keys"): OpenSSH `openssh-key-v1` (bcrypt-pbkdf passphrase included), and
//! PEM PKCS#1, PKCS#8 and SEC1. Everything becomes PKCS#8 DER, which is what
//! `ImportKey` carries; the shared core then checks it as the phone will.

use std::fmt;

use nutus_core::keyimport::{self, ImportedKey};
use nutus_core::msg::Alg;
use p256::pkcs8::{EncodePrivateKey, SecretDocument};
use rsa::pkcs1::DecodeRsaPrivateKey;
use ssh_key::private::{EcdsaKeypair, KeypairData};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error("not a private key file nutus can read (OpenSSH, or PEM PKCS#1, PKCS#8 or SEC1)")]
    Format,
    #[error("wrong passphrase")]
    Passphrase,
    #[error(
        "encrypted PEM files are not supported: convert to the OpenSSH format first \
         (`ssh-keygen -p -f FILE` keeps the passphrase and rewrites the file)"
    )]
    EncryptedPem,
    #[error("unsupported key type: {0}")]
    Unsupported(String),
    #[error("{0}")]
    Import(#[from] keyimport::ImportError),
    #[error("{0}")]
    Prompt(String),
}

/// A key ready for `ImportKey`. The PKCS#8 is zeroized on drop.
pub struct ParsedKey {
    pub pkcs8: Zeroizing<Vec<u8>>,
    pub key: ImportedKey,
    /// The OpenSSH comment, when the file had one.
    pub comment: Option<String>,
}

impl fmt::Debug for ParsedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedKey")
            .field("pkcs8", &"<redacted>")
            .field("alg", &self.key.alg)
            .field("comment", &self.comment)
            .finish_non_exhaustive()
    }
}

impl ParsedKey {
    /// The public key in SSH wire format.
    ///
    /// # Errors
    /// Never for keys [`parse`] returned.
    pub fn blob(&self) -> Result<Vec<u8>, KeyFileError> {
        let k = nutus_core::ssh::key_from_spki(&self.key.public_key)
            .map_err(|e| KeyFileError::Unsupported(e.to_string()))?;
        Ok(nutus_core::ssh::key_blob(&k))
    }

    #[must_use]
    pub fn alg(&self) -> &Alg {
        &self.key.alg
    }
}

/// Parses a private key file. `passphrase` is called only for encrypted
/// OpenSSH keys.
///
/// # Errors
/// See [`KeyFileError`].
pub fn parse(
    text: &[u8],
    passphrase: impl FnOnce() -> Result<Zeroizing<String>, KeyFileError>,
) -> Result<ParsedKey, KeyFileError> {
    let text = std::str::from_utf8(text).map_err(|_| KeyFileError::Format)?;
    if text.contains("Proc-Type: 4,ENCRYPTED") {
        return Err(KeyFileError::EncryptedPem);
    }
    let start = text.find("-----BEGIN ").ok_or(KeyFileError::Format)?;
    let pem = text[start..].trim();
    let label = pem_rfc7468::decode_label(pem.as_bytes()).map_err(|_| KeyFileError::Format)?;
    let (pkcs8, comment) = match label {
        "OPENSSH PRIVATE KEY" => openssh(pem, passphrase)?,
        "ENCRYPTED PRIVATE KEY" => return Err(KeyFileError::EncryptedPem),
        _ => {
            let (_, der) =
                pem_rfc7468::decode_vec(pem.as_bytes()).map_err(|_| KeyFileError::Format)?;
            let der = Zeroizing::new(der);
            let pkcs8 = match label {
                "PRIVATE KEY" => Zeroizing::new(der.to_vec()),
                "RSA PRIVATE KEY" => doc(rsa::PrivateKey::from_pkcs1_der(&der)
                    .map_err(|_| KeyFileError::Format)?
                    .to_pkcs8_der())?,
                "EC PRIVATE KEY" => sec1(&der)?,
                other => return Err(KeyFileError::Unsupported(format!("PEM \"{other}\""))),
            };
            (pkcs8, None)
        }
    };
    let key = keyimport::inspect_pkcs8(&pkcs8)?;
    let pkcs8 = keyimport::canonical_pkcs8(&pkcs8)?;
    Ok(ParsedKey {
        pkcs8,
        key,
        comment,
    })
}

fn doc(r: Result<SecretDocument, p256::pkcs8::Error>) -> Result<Zeroizing<Vec<u8>>, KeyFileError> {
    r.map(|d| Zeroizing::new(d.as_bytes().to_vec()))
        .map_err(|_| KeyFileError::Format)
}

/// SEC1 `ECPrivateKey`: the curve is in its parameters; each decoder checks it.
fn sec1(der: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyFileError> {
    if let Ok(k) = p256::SecretKey::from_sec1_der(der) {
        return doc(k.to_pkcs8_der());
    }
    if let Ok(k) = p384::SecretKey::from_sec1_der(der) {
        return doc(k.to_pkcs8_der());
    }
    if let Ok(k) = p521::SecretKey::from_sec1_der(der) {
        return doc(k.to_pkcs8_der());
    }
    Err(KeyFileError::Unsupported(
        "EC curve (P-256, P-384 and P-521 only)".into(),
    ))
}

fn openssh(
    pem: &str,
    passphrase: impl FnOnce() -> Result<Zeroizing<String>, KeyFileError>,
) -> Result<(Zeroizing<Vec<u8>>, Option<String>), KeyFileError> {
    let mut key = ssh_key::PrivateKey::from_openssh(pem).map_err(|_| KeyFileError::Format)?;
    if key.is_encrypted() {
        let pass = passphrase()?;
        key = key
            .decrypt(pass.as_bytes())
            .map_err(|_| KeyFileError::Passphrase)?;
    }
    let comment = Some(key.comment().as_str_lossy().to_owned()).filter(|c| !c.is_empty());
    let pkcs8 = match key.key_data() {
        KeypairData::Ed25519(kp) => {
            let seed = Zeroizing::new(kp.private.to_bytes());
            doc(ed25519_dalek::SigningKey::from_bytes(&seed).to_pkcs8_der())?
        }
        KeypairData::Ecdsa(kp) => {
            let bad = |_| KeyFileError::Format;
            match kp {
                EcdsaKeypair::NistP256 { private, .. } => {
                    doc(p256::SecretKey::from_slice(private.as_slice())
                        .map_err(bad)?
                        .to_pkcs8_der())?
                }
                EcdsaKeypair::NistP384 { private, .. } => {
                    doc(p384::SecretKey::from_slice(private.as_slice())
                        .map_err(bad)?
                        .to_pkcs8_der())?
                }
                EcdsaKeypair::NistP521 { private, .. } => {
                    doc(p521::SecretKey::from_slice(private.as_slice())
                        .map_err(bad)?
                        .to_pkcs8_der())?
                }
            }
        }
        KeypairData::Rsa(kp) => doc(rsa::PrivateKey::try_from(kp)
            .map_err(|_| KeyFileError::Format)?
            .to_pkcs8_der())?,
        other => {
            let name = other
                .algorithm()
                .map_or_else(|_| "unknown".to_owned(), |a| a.to_string());
            return Err(KeyFileError::Unsupported(name));
        }
    };
    Ok((pkcs8, comment))
}

/// Asks for the passphrase on the terminal.
///
/// # Errors
/// No terminal.
pub fn prompt_passphrase(path: &str) -> Result<Zeroizing<String>, KeyFileError> {
    rpassword::prompt_password(format!("Passphrase for {path}: "))
        .map(Zeroizing::new)
        .map_err(|e| KeyFileError::Prompt(format!("cannot read the passphrase: {e}")))
}
