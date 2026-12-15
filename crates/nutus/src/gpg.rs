// SPDX-License-Identifier: GPL-3.0-or-later
//! OpenPGP signing for Git through the phone (docs/design/features.md,
//! "OpenPGP signatures"): the `nutus-gpg` argument parser, the status lines Git reads,
//! and the local store of OpenPGP keys (fingerprint → phone key, and the
//! armoured certificate to publish).

use std::path::{Path, PathBuf};

use nutus_core::msg::Alg;
use nutus_core::openpgp::PublicKey;
use serde::{Deserialize, Serialize};

/// One OpenPGP key: a phone key with the creation time that fixes its
/// fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Upper-case hex.
    pub fingerprint: String,
    /// The phone's key id, hex.
    pub key_id: String,
    pub label: String,
    pub alg: String,
    /// SubjectPublicKeyInfo DER, hex.
    pub spki: String,
    pub created: u32,
    pub user_ids: Vec<String>,
}

impl Entry {
    /// The OpenPGP public key, rebuilt from the phone key.
    ///
    /// # Errors
    /// The stored key does not parse.
    pub fn public_key(&self) -> Result<PublicKey, String> {
        let spki = hex::decode(&self.spki).map_err(|e| e.to_string())?;
        PublicKey::from_spki(Alg::from_text(&self.alg), &spki, self.created)
            .map_err(|e| e.to_string())
    }
}

/// `<config>/openpgp/`: `keys.json` and one `<fingerprint>.asc` per key.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    #[must_use]
    pub fn new(config: &Path) -> Self {
        Self {
            dir: config.join("openpgp"),
        }
    }

    fn index(&self) -> PathBuf {
        self.dir.join("keys.json")
    }

    #[must_use]
    pub fn cert_path(&self, fingerprint: &str) -> PathBuf {
        self.dir.join(format!("{fingerprint}.asc"))
    }

    /// The stored keys; none when the store does not exist yet.
    ///
    /// # Errors
    /// The index exists but cannot be read.
    pub fn entries(&self) -> Result<Vec<Entry>, String> {
        match std::fs::read_to_string(self.index()) {
            Ok(s) => {
                serde_json::from_str(&s).map_err(|e| format!("{}: {e}", self.index().display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("{}: {e}", self.index().display())),
        }
    }

    /// Adds or replaces a key and its certificate.
    ///
    /// # Errors
    /// The store cannot be written.
    pub fn save(&self, entry: &Entry, armored_cert: &str) -> Result<(), String> {
        let io = |e: std::io::Error| e.to_string();
        std::fs::create_dir_all(&self.dir).map_err(io)?;
        let mut all = self.entries()?;
        all.retain(|e| e.fingerprint != entry.fingerprint);
        all.push(entry.clone());
        let json = serde_json::to_string_pretty(&all).map_err(|e| e.to_string())?;
        std::fs::write(self.cert_path(&entry.fingerprint), armored_cert).map_err(io)?;
        std::fs::write(self.index(), json + "\n").map_err(io)
    }

    /// The armoured certificate of a key.
    ///
    /// # Errors
    /// No certificate stored.
    pub fn cert(&self, fingerprint: &str) -> Result<String, String> {
        std::fs::read_to_string(self.cert_path(fingerprint))
            .map_err(|e| format!("no certificate for {fingerprint}: {e}"))
    }
}

/// Picks a key by fingerprint, long or short key ID (optionally `0x`), a
/// user ID or email, or a label; with no `spec`, the only key.
///
/// # Errors
/// No key, or several, match.
pub fn resolve<'a>(entries: &'a [Entry], spec: Option<&str>) -> Result<&'a Entry, String> {
    let spec = spec.map(str::trim).filter(|s| !s.is_empty());
    let Some(spec) = spec else {
        return match entries {
            [one] => Ok(one),
            [] => Err(NO_KEYS.into()),
            _ => Err("several OpenPGP keys: name one (user.signingkey)".into()),
        };
    };
    let hex = spec
        .strip_prefix("0x")
        .or_else(|| spec.strip_prefix("0X"))
        .unwrap_or(spec)
        .replace(' ', "")
        .to_ascii_uppercase();
    let lower = spec.to_lowercase();
    let email = lower.trim_start_matches('<').trim_end_matches('>');
    let matches: Vec<&Entry> = entries
        .iter()
        .filter(|e| {
            (hex.len() >= 8
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && e.fingerprint.ends_with(&hex))
                || e.label == spec
                || e.user_ids.iter().any(|u| {
                    let u = u.to_lowercase();
                    u == lower || u.contains(&format!("<{email}>"))
                })
        })
        .collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => Err(format!(
            "no nutus OpenPGP key matches {spec:?}; see nutus gpg list"
        )),
        _ => Err(format!(
            "several nutus OpenPGP keys match {spec:?}; use the fingerprint"
        )),
    }
}

pub const NO_KEYS: &str =
    "no OpenPGP keys: create an OpenPGP key in the app and run nutus gpg init, or nutus gpg import";

/// What `nutus-gpg` was asked to do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GpgArgs {
    /// A detached signature (Git's `-bsau KEY`): handled here.
    pub detach_sign: bool,
    pub armor: bool,
    pub local_user: Option<String>,
    pub status_fd: Option<i32>,
    /// Anything else (verification, key listing...): run the real gpg.
    pub pass_through: bool,
}

/// Parses gpg arguments as Git passes them for signing
/// (`--status-fd=2 -bsau KEY`); anything this shim does not handle sets
/// `pass_through`.
#[must_use]
pub fn parse_args(args: &[String]) -> GpgArgs {
    let mut a = GpgArgs::default();
    let (mut sign, mut detach) = (false, false);
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = args.get(i + 1).cloned();
        match arg {
            "--detach-sign" => {
                sign = true;
                detach = true;
            }
            "--sign" => sign = true,
            "--armor" => a.armor = true,
            "--local-user" | "-u" => {
                a.local_user = next;
                i += 1;
            }
            "--status-fd" => {
                a.status_fd = next.and_then(|n| n.parse().ok());
                i += 1;
            }
            "--keyid-format" => i += 1,
            _ if arg.starts_with("--status-fd=") => {
                a.status_fd = arg["--status-fd=".len()..].parse().ok();
            }
            _ if arg.starts_with("--local-user=") => {
                a.local_user = Some(arg["--local-user=".len()..].to_owned());
            }
            _ if arg.starts_with("--keyid-format=") || arg == "--batch" || arg == "--no-tty" => {}
            _ if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 => {
                let flags = &arg[1..];
                for (j, c) in flags.char_indices() {
                    match c {
                        'b' => {
                            sign = true;
                            detach = true;
                        }
                        's' => sign = true,
                        'a' => a.armor = true,
                        'u' => {
                            // The key is the rest of this argument or the next one.
                            let rest = &flags[j + 1..];
                            if rest.is_empty() {
                                a.local_user = next.clone();
                                i += 1;
                            } else {
                                a.local_user = Some(rest.to_owned());
                            }
                            break;
                        }
                        _ => a.pass_through = true,
                    }
                }
            }
            "-" => {}
            _ => a.pass_through = true,
        }
        i += 1;
    }
    a.detach_sign = sign && detach && !a.pass_through;
    if !a.detach_sign {
        a.pass_through = true;
    }
    a
}

/// The status lines GnuPG writes for a detached signature; Git looks for
/// `SIG_CREATED`.
#[must_use]
pub fn status_lines(key: &PublicKey, hash_id: u8, created: u32) -> String {
    let fpr = key.fingerprint_hex();
    format!(
        "[GNUPG:] KEY_CONSIDERED {fpr} 0\n\
         [GNUPG:] BEGIN_SIGNING H{hash_id}\n\
         [GNUPG:] SIG_CREATED D {} {hash_id} 00 {created} {fpr}\n",
        key.pk_algo()
    )
}

/// Context for the phone's approval screen, read from the data Git signs.
/// Reported by the laptop, and shown as such.
#[must_use]
pub fn reported_context(data: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(data);
    let kind = if text.starts_with("tree ") {
        "commit"
    } else if text.starts_with("object ") {
        "tag"
    } else {
        "data"
    };
    let mut out = vec![
        ("client".to_owned(), "nutus-gpg".to_owned()),
        ("object".to_owned(), kind.to_owned()),
    ];
    if kind != "data"
        && let Some(subject) = text.split("\n\n").nth(1).and_then(|m| m.lines().next())
    {
        out.push(("subject".into(), subject.chars().take(80).collect()));
    }
    if let Some(repo) = std::env::current_dir()
        .ok()
        .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
    {
        out.push(("directory".into(), repo));
    }
    out
}

/// The real `gpg` on `PATH`, skipping this program (`nutus-gpg` may be
/// installed under the name `gpg`).
#[must_use]
pub fn real_gpg() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("NUTUS_GPG_PROGRAM") {
        return Some(PathBuf::from(p));
    }
    let me = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok());
    std::env::split_paths(&std::env::var_os("PATH")?)
        .flat_map(|d| [d.join("gpg"), d.join("gpg2")])
        .find(|p| p.is_file() && p.canonicalize().ok() != me)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn git_signing_arguments() {
        let a = parse_args(&args("--status-fd=2 -bsau ABCDEF0123456789"));
        assert_eq!(
            a,
            GpgArgs {
                detach_sign: true,
                armor: true,
                local_user: Some("ABCDEF0123456789".into()),
                status_fd: Some(2),
                pass_through: false,
            }
        );
        let a = parse_args(&args(
            "--status-fd 2 --detach-sign --armor --local-user me@example.org",
        ));
        assert!(a.detach_sign);
        assert_eq!(a.local_user.as_deref(), Some("me@example.org"));
        assert_eq!(
            parse_args(&args("-bsauKEY")).local_user.as_deref(),
            Some("KEY")
        );
    }

    #[test]
    fn everything_else_passes_through() {
        for s in [
            "--keyid-format=long --status-fd=1 --verify /tmp/sig -",
            "--list-keys",
            "-s",
            "--clearsign -u KEY",
            "",
        ] {
            let a = parse_args(&args(s));
            assert!(a.pass_through && !a.detach_sign, "{s}");
        }
    }

    fn entry(fpr: &str, uid: &str, label: &str) -> Entry {
        Entry {
            fingerprint: fpr.into(),
            key_id: "00".into(),
            label: label.into(),
            alg: "ecdsa-p256".into(),
            spki: String::new(),
            created: 0,
            user_ids: vec![uid.into()],
        }
    }

    #[test]
    fn resolves_keys() {
        let e = vec![
            entry(
                "0EA4C13F4311199247959068F0AC10BA189481B8",
                "Ann <ann@example.org>",
                "work",
            ),
            entry(
                "DA7F231CD44442B840F2DB35E09244921CF80361",
                "Bob <bob@example.org>",
                "home",
            ),
        ];
        let fpr = |s: Option<&str>| resolve(&e, s).map(|x| x.fingerprint[..4].to_owned());
        assert_eq!(fpr(Some("F0AC10BA189481B8")).unwrap(), "0EA4");
        assert_eq!(fpr(Some("0xf0ac10ba189481b8")).unwrap(), "0EA4");
        assert_eq!(fpr(Some("bob@example.org")).unwrap(), "DA7F");
        assert_eq!(fpr(Some("<BOB@example.org>")).unwrap(), "DA7F");
        assert_eq!(fpr(Some("home")).unwrap(), "DA7F");
        assert!(resolve(&e, None).is_err());
        assert!(resolve(&e, Some("carol@example.org")).is_err());
        assert!(resolve(&e[..1], None).is_ok());
        assert!(resolve(&[], None).is_err());
    }

    #[test]
    fn context_from_a_commit() {
        let c = reported_context(b"tree 4b82\nauthor a <a@b> 1 +0000\n\nFix the thing\n\nbody\n");
        assert!(c.contains(&("object".into(), "commit".into())));
        assert!(c.contains(&("subject".into(), "Fix the thing".into())));
    }
}
