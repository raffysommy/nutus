// SPDX-License-Identifier: GPL-3.0-or-later
//! `nutus pkcs11`: which phone keys the PKCS#11 module offers, with their
//! certificates (`nutus_pkcs11::token`).

use std::path::{Path, PathBuf};

use nutus::api::{self, KeyView, Request};
use nutus::store::Paths;
use nutus_pkcs11::token::{self, CertInfo, TokenKey};

use crate::{Error, api_ok};

/// The module's file name.
const MODULE: &str = if cfg!(target_os = "macos") {
    "libnutus_pkcs11.dylib"
} else {
    "libnutus_pkcs11.so"
};

/// Where the module is likely installed: next to this program (a Cargo
/// build or a tarball), then where the packages put it.
pub fn module_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    [
        dir.join(MODULE),
        dir.join("../lib/nutus").join(MODULE),
        PathBuf::from("/usr/lib/nutus").join(MODULE),
    ]
    .into_iter()
    .find(|p| p.exists())
    .and_then(|p| p.canonicalize().ok())
}

fn uri(label: &str) -> String {
    let mut out = String::new();
    for b in label.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    format!("pkcs11:token=nutus;object={out}")
}

/// The phone's `pkcs11` key named by label or id prefix.
async fn phone_key(paths: &Paths, wanted: &str) -> Result<KeyView, Error> {
    let r = api_ok(api::call(&paths.socket(), &Request::Keys).await?)?;
    let lower = wanted.to_ascii_lowercase();
    let mut keys: Vec<KeyView> = r
        .keys
        .unwrap_or_default()
        .into_iter()
        .filter(|k| k.purpose == "pkcs11" && !k.retiring)
        .filter(|k| k.label == wanted || k.id.starts_with(&lower))
        .collect();
    match keys.len() {
        1 => Ok(keys.remove(0)),
        0 => Err(format!(
            "no pkcs11 key on the phone matches {wanted:?}: create one in the app \
             (Keys, purpose \"Certificates and other apps\") or import one with \
             `nutus import --purpose pkcs11`"
        )
        .into()),
        _ => Err(format!("{wanted:?} matches several keys; use the id from `nutus keys`").into()),
    }
}

/// Offers a phone key through the module; `cert` adds or replaces its
/// certificate (PEM or DER), which must be for that key.
pub async fn add(paths: &Paths, wanted: &str, cert: Option<&Path>) -> Result<(), Error> {
    let k = phone_key(paths, wanted).await?;
    let spki = k
        .spki
        .clone()
        .ok_or("the phone did not send the public key")?;
    let existing = token::load_all(&paths.config)
        .into_iter()
        .find(|t| t.id == k.id);
    let cert = match cert {
        Some(file) => {
            let bytes = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let info = CertInfo::parse(&bytes)?;
            info.check_key(&hex::decode(&spki)?)?;
            Some(hex::encode(info.der))
        }
        None => existing.and_then(|e| e.cert),
    };
    let entry = TokenKey {
        id: k.id.clone(),
        label: k.label.clone(),
        alg: k.alg.clone(),
        spki,
        cert,
    };
    token::save(&paths.config, &entry)?;
    println!(
        "{} ({}) is on the nutus token{}",
        k.label,
        k.alg,
        if entry.cert.is_some() {
            ", with its certificate"
        } else {
            "; add its certificate with --cert FILE"
        }
    );
    println!("key URI: {}", uri(&k.label));
    println!("Applications already running see it after a restart.");
    print_module();
    Ok(())
}

pub fn remove(paths: &Paths, wanted: &str) -> Result<(), Error> {
    let lower = wanted.to_ascii_lowercase();
    let matching: Vec<TokenKey> = token::load_all(&paths.config)
        .into_iter()
        .filter(|t| t.label == wanted || t.id.starts_with(&lower))
        .collect();
    match matching.as_slice() {
        [one] => {
            token::remove(&paths.config, &one.id)?;
            println!(
                "{} removed from the token (still on the phone; delete it in the app)",
                one.label
            );
            Ok(())
        }
        [] => Err(format!("no key on the token matches {wanted:?}").into()),
        _ => Err(format!("{wanted:?} matches several keys; use the id").into()),
    }
}

pub fn list(paths: &Paths) -> Result<(), Error> {
    let keys = token::load_all(&paths.config);
    if keys.is_empty() {
        println!("no keys on the nutus token; add one with `nutus pkcs11 add LABEL`");
    }
    for k in &keys {
        let cert = k
            .cert
            .as_deref()
            .and_then(|c| hex::decode(c).ok())
            .map_or("no certificate", |_| "certificate");
        println!("{}  {}  {}  {cert}", &k.id[..8], k.alg, uri(&k.label));
    }
    print_module();
    Ok(())
}

fn print_module() {
    match module_path() {
        Some(p) => println!("module: {}", p.display()),
        None => println!("module: {MODULE} (not found next to nutus or in /usr/lib/nutus)"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn uris() {
        assert_eq!(super::uri("vpn"), "pkcs11:token=nutus;object=vpn");
        assert_eq!(
            super::uri("work key/1"),
            "pkcs11:token=nutus;object=work%20key%2F1"
        );
    }
}
