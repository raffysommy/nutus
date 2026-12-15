// SPDX-License-Identifier: GPL-3.0-or-later
//! `nutus git setup` (docs/design/features.md, "Git signing"): Git signs with SSH
//! signatures through the agent, with a `git-ssh` key of the phone.
//!
//! Git runs `gpg.ssh.program` (`ssh-keygen` by default) with the user's
//! `SSH_AUTH_SOCK`, which may be another agent. nutus sets the program to
//! its `nutus-ssh-keygen` link, which runs `ssh-keygen` with the nutus agent.

use std::path::Path;

use nutus_core::msg::{KeyInfo, Purpose};
use nutus_core::ssh;

/// The link to the `nutus` binary that runs `ssh-keygen` with the nutus agent.
pub const SSH_KEYGEN_LINK: &str = "nutus-ssh-keygen";

/// A Git signing key and its public key line (`ecdsa-sha2-nistp256 AAAA…`).
#[derive(Clone, Debug)]
pub struct SigningKey {
    pub info: KeyInfo,
    pub line: String,
    /// `SHA256:…`
    pub fingerprint: String,
}

/// The phone's Git signing keys (purpose `git-ssh`, not retiring).
#[must_use]
pub fn signing_keys(keys: &[KeyInfo]) -> Vec<SigningKey> {
    keys.iter()
        .filter(|k| k.purpose == Purpose::GitSsh && !k.retiring)
        .filter_map(|k| {
            let key = ssh::key_from_spki(k.public_key.as_deref()?).ok()?;
            Some(SigningKey {
                info: k.clone(),
                line: ssh::authorized_key(&key, "").trim_end().to_owned(),
                fingerprint: ssh::fingerprint(&ssh::key_blob(&key)),
            })
        })
        .collect()
}

/// Picks the key: by label or fingerprint prefix when given, else the only one.
pub fn choose(keys: Vec<SigningKey>, wanted: Option<&str>) -> Result<SigningKey, String> {
    let names = |ks: &[SigningKey]| {
        ks.iter()
            .map(|k| format!("{} ({})", k.info.label, k.fingerprint))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if keys.is_empty() {
        return Err(
            "the phone has no Git signing key: create one in the app (purpose \
                    \"Git signing\") and let the daemon connect to the phone"
                .into(),
        );
    }
    let mut matching: Vec<_> = match wanted {
        Some(w) => keys
            .iter()
            .filter(|k| k.info.label == w || k.fingerprint.starts_with(w))
            .cloned()
            .collect(),
        None => keys.clone(),
    };
    match matching.len() {
        1 => Ok(matching.remove(0)),
        0 => Err(format!(
            "no Git signing key matches; the phone has: {}",
            names(&keys)
        )),
        _ => Err(format!(
            "several Git signing keys; choose one with --key: {}",
            names(&matching)
        )),
    }
}

/// `allowed_signers` with `email` allowed to sign Git objects with `line`;
/// other entries are kept, the same entry is not repeated.
#[must_use]
pub fn allowed_signers(existing: &str, email: &str, line: &str) -> String {
    let entry = format!("{email} namespaces=\"git\" {line}");
    let mut out: Vec<&str> = existing.lines().filter(|l| !l.trim().is_empty()).collect();
    if !out.contains(&entry.as_str()) {
        out.push(&entry);
    }
    out.join("\n") + "\n"
}

/// The Git settings (`git config <scope> name value`).
#[must_use]
pub fn settings(line: &str, signers: &Path, program: &Path) -> Vec<(&'static str, String)> {
    vec![
        ("gpg.format", "ssh".into()),
        ("user.signingkey", format!("key::{line}")),
        ("gpg.ssh.allowedSignersFile", signers.display().to_string()),
        ("gpg.ssh.program", program.display().to_string()),
        ("commit.gpgsign", "true".into()),
        ("tag.gpgsign", "true".into()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use nutus_core::msg::{Alg, KeyOrigin, Protection, Storage};

    const SPKI: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    fn key(label: &str, purpose: Purpose) -> KeyInfo {
        KeyInfo {
            key_id: vec![1; 16],
            alg: Alg::EcdsaP256,
            purpose,
            protection: Protection::AppPolicy,
            storage: Storage::StrongBox,
            origin: KeyOrigin::Generated,
            label: label.into(),
            created: 0,
            public_key: Some(hex::decode(SPKI).unwrap()),
            totp_origins: Vec::new(),
            retiring: false,
        }
    }

    #[test]
    fn chooses_git_keys_only() {
        let keys = signing_keys(&[key("ssh", Purpose::SshAuth), key("work", Purpose::GitSsh)]);
        assert_eq!(keys.len(), 1);
        assert!(keys[0].line.starts_with("ecdsa-sha2-nistp256 AAAA"));
        assert_eq!(choose(keys.clone(), None).unwrap().info.label, "work");
        assert_eq!(
            choose(keys.clone(), Some("work")).unwrap().info.label,
            "work"
        );
        assert!(choose(keys, Some("home")).is_err());
        assert!(
            choose(Vec::new(), None)
                .unwrap_err()
                .contains("no Git signing key")
        );
        let two = signing_keys(&[key("a", Purpose::GitSsh), key("b", Purpose::GitSsh)]);
        assert!(choose(two.clone(), None).unwrap_err().contains("--key"));
        assert_eq!(choose(two.clone(), Some("b")).unwrap().info.label, "b");
        assert!(choose(two, Some("SHA256:")).unwrap_err().contains("--key"));
    }

    #[test]
    fn updates_allowed_signers() {
        let once = allowed_signers("", "me@x.org", "ecdsa-sha2-nistp256 AAAA");
        assert_eq!(
            once,
            "me@x.org namespaces=\"git\" ecdsa-sha2-nistp256 AAAA\n"
        );
        assert_eq!(
            allowed_signers(&once, "me@x.org", "ecdsa-sha2-nistp256 AAAA"),
            once
        );
        let other = allowed_signers("you@x.org ssh-ed25519 BBBB\n\n", "me@x.org", "k");
        assert_eq!(
            other,
            "you@x.org ssh-ed25519 BBBB\nme@x.org namespaces=\"git\" k\n"
        );
    }

    #[test]
    fn git_settings() {
        let s = settings(
            "ssh-ed25519 AAAA",
            Path::new("/c/allowed_signers"),
            Path::new("/b/nutus-ssh-keygen"),
        );
        assert!(s.contains(&("user.signingkey", "key::ssh-ed25519 AAAA".into())));
        assert!(s.contains(&("gpg.ssh.program", "/b/nutus-ssh-keygen".into())));
        assert!(s.contains(&("gpg.format", "ssh".into())));
    }
}
