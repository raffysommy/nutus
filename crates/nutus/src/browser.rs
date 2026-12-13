// SPDX-License-Identifier: GPL-3.0-or-later
//! `nutus setup-browser`: installs the native messaging host manifests for
//! Chrome, Chromium, Brave and Firefox (Linux and macOS), pointing at a
//! `nutus-native-host` link to this binary.

use std::path::{Path, PathBuf};

use serde_json::json;

use crate::native_host::HOST_NAME;

/// Chromium-family ID of the extension as built from `extension/` (fixed by
/// the `key` in its manifest).
pub const CHROME_EXTENSION_ID: &str = "dhfcfkmefdolopadbbmgaapipoojlbpg";
/// Firefox add-on ID (`browser_specific_settings.gecko.id`).
pub const FIREFOX_EXTENSION_ID: &str = "nutus@nutus.dev";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Chromium,
    Firefox,
}

/// A browser's native messaging host directory.
#[derive(Clone, Debug)]
pub struct Target {
    pub browser: &'static str,
    pub family: Family,
    /// The browser's own directory: only browsers that have one get a manifest.
    pub profile: PathBuf,
    pub hosts_dir: PathBuf,
}

/// Where each browser looks, for the current OS.
#[must_use]
pub fn targets(home: &Path) -> Vec<Target> {
    let t = |browser, family, profile: PathBuf, sub: &str| Target {
        browser,
        family,
        hosts_dir: profile.join(sub),
        profile,
    };
    if cfg!(target_os = "macos") {
        let support = home.join("Library/Application Support");
        vec![
            t(
                "Chrome",
                Family::Chromium,
                support.join("Google/Chrome"),
                "NativeMessagingHosts",
            ),
            t(
                "Chromium",
                Family::Chromium,
                support.join("Chromium"),
                "NativeMessagingHosts",
            ),
            t(
                "Brave",
                Family::Chromium,
                support.join("BraveSoftware/Brave-Browser"),
                "NativeMessagingHosts",
            ),
            t(
                "Firefox",
                Family::Firefox,
                support.join("Mozilla"),
                "NativeMessagingHosts",
            ),
        ]
    } else {
        let config = home.join(".config");
        vec![
            t(
                "Chrome",
                Family::Chromium,
                config.join("google-chrome"),
                "NativeMessagingHosts",
            ),
            t(
                "Chromium",
                Family::Chromium,
                config.join("chromium"),
                "NativeMessagingHosts",
            ),
            t(
                "Brave",
                Family::Chromium,
                config.join("BraveSoftware/Brave-Browser"),
                "NativeMessagingHosts",
            ),
            // Also read by the Firefox snap and Flatpak through the
            // WebExtensions portal.
            t(
                "Firefox",
                Family::Firefox,
                home.join(".mozilla"),
                "native-messaging-hosts",
            ),
        ]
    }
}

/// The manifest for one browser family.
#[must_use]
pub fn manifest(family: Family, host: &Path, chrome_ids: &[String]) -> serde_json::Value {
    let mut m = json!({
        "name": HOST_NAME,
        "description": "nutus: TOTP codes from your phone",
        "path": host,
        "type": "stdio",
    });
    match family {
        Family::Chromium => {
            m["allowed_origins"] = chrome_ids
                .iter()
                .map(|id| format!("chrome-extension://{id}/"))
                .collect();
        }
        Family::Firefox => m["allowed_extensions"] = json!([FIREFOX_EXTENSION_ID]),
    }
    m
}

/// What `install` did, for the user.
#[derive(Debug, Default)]
pub struct Report {
    pub host: PathBuf,
    pub written: Vec<(String, PathBuf)>,
    pub skipped: Vec<String>,
}

/// Links `host` to `exe` and writes manifests for every browser present.
pub fn install(
    home: &Path,
    host: &Path,
    exe: &Path,
    extra_chrome_ids: &[String],
) -> std::io::Result<Report> {
    if let Some(dir) = host.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if host.symlink_metadata().is_ok() {
        std::fs::remove_file(host)?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(exe, host)?;
    let mut ids = vec![CHROME_EXTENSION_ID.to_owned()];
    ids.extend(extra_chrome_ids.iter().cloned());
    let mut report = Report {
        host: host.to_owned(),
        ..Report::default()
    };
    for t in targets(home) {
        if !t.profile.is_dir() {
            report.skipped.push(t.browser.to_owned());
            continue;
        }
        std::fs::create_dir_all(&t.hosts_dir)?;
        let path = t.hosts_dir.join(format!("{HOST_NAME}.json"));
        let body = serde_json::to_vec_pretty(&manifest(t.family, host, &ids))
            .map_err(std::io::Error::other)?;
        std::fs::write(&path, body)?;
        report.written.push((t.browser.to_owned(), path));
    }
    Ok(report)
}

/// Removes the manifests and the host link.
pub fn uninstall(home: &Path, host: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut removed = Vec::new();
    for t in targets(home) {
        let path = t.hosts_dir.join(format!("{HOST_NAME}.json"));
        if path.exists() {
            std::fs::remove_file(&path)?;
            removed.push(path);
        }
    }
    if host.symlink_metadata().is_ok() {
        std::fs::remove_file(host)?;
        removed.push(host.to_owned());
    }
    Ok(removed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn installs_only_for_present_browsers() {
        let home = tempfile::tempdir().unwrap();
        let firefox = targets(home.path())
            .into_iter()
            .find(|t| t.family == Family::Firefox)
            .unwrap();
        std::fs::create_dir_all(&firefox.profile).unwrap();
        let host = home.path().join("share/nutus-native-host");
        let exe = home.path().join("nutus");
        std::fs::write(&exe, b"").unwrap();
        let r = install(home.path(), &host, &exe, &[]).unwrap();
        assert_eq!(r.written.len(), 1);
        let m: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&r.written[0].1).unwrap()).unwrap();
        assert_eq!(m["name"], HOST_NAME);
        assert_eq!(m["allowed_extensions"][0], FIREFOX_EXTENSION_ID);
        assert_eq!(std::fs::read_link(&host).unwrap(), exe);
        let removed = uninstall(home.path(), &host).unwrap();
        assert_eq!(removed.len(), 2);
    }

    #[test]
    fn chromium_manifest_lists_ids() {
        let m = manifest(
            Family::Chromium,
            Path::new("/x/nutus-native-host"),
            &["a".repeat(32)],
        );
        assert_eq!(
            m["allowed_origins"][0],
            format!("chrome-extension://{}/", "a".repeat(32))
        );
        assert!(m.get("allowed_extensions").is_none());
    }
}
