// SPDX-License-Identifier: GPL-3.0-or-later
//! Walk-away lock (docs/design/features.md, "Walk-away lock"): when the Bluetooth session to the
//! phone has been gone for a set time, lock the screen. Convenience only,
//! not a security boundary; unlocking stays with the operating system.
//!
//! Off until `nutus walk-away on`; the setting lives in `walk-away.json`
//! and is read each time the link drops, so changes need no restart.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::link::LinkStatus;

/// Lock after this long without the phone unless told otherwise.
pub const DEFAULT_AFTER: Duration = Duration::from_secs(30);
/// Shorter than this, a brief Bluetooth dropout would lock the screen.
pub const MIN_AFTER: Duration = Duration::from_secs(10);

const FILE: &str = "walk-away.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Seconds without the phone before locking.
    pub after_secs: u64,
}

impl Settings {
    pub fn after(&self) -> Duration {
        Duration::from_secs(self.after_secs).max(MIN_AFTER)
    }
}

pub fn path(config: &Path) -> PathBuf {
    config.join(FILE)
}

/// The setting, or `None` when the lock is off (no file, or unreadable).
pub fn load(config: &Path) -> Option<Settings> {
    let bytes = std::fs::read(path(config)).ok()?;
    match serde_json::from_slice(&bytes) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!("{}: {e}; walk-away lock off", path(config).display());
            None
        }
    }
}

/// Turns the lock on (`Some`) or off (`None`).
pub fn save(config: &Path, settings: Option<Settings>) -> std::io::Result<()> {
    let p = path(config);
    match settings {
        Some(s) => {
            std::fs::create_dir_all(config)?;
            let tmp = p.with_extension("json.tmp");
            std::fs::write(&tmp, serde_json::to_vec_pretty(&s)?)?;
            std::fs::rename(tmp, p)
        }
        None => match std::fs::remove_file(p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
}

/// Watches the link: after a session ends, waits `after()` (read then;
/// `None` means off) and calls `lock` unless a session starts meanwhile.
/// Locks at most once per lost session, and never before the first one.
pub async fn watch<A, L>(mut status: watch::Receiver<LinkStatus>, after: A, lock: L)
where
    A: Fn() -> Option<Duration>,
    L: Fn(),
{
    loop {
        // A session, then its end.
        if status.wait_for(|s| s.connected).await.is_err()
            || status.wait_for(|s| !s.connected).await.is_err()
        {
            return;
        }
        let Some(after) = after() else { continue };
        tracing::debug!("phone gone; locking in {after:?} unless it returns");
        tokio::select! {
            () = tokio::time::sleep(after) => {
                tracing::info!("phone gone for {after:?}: locking the screen");
                lock();
            }
            r = status.wait_for(|s| s.connected) => {
                if r.is_err() {
                    return;
                }
                tracing::debug!("phone back before the walk-away lock");
                // Its end is awaited at the top of the loop.
            }
        }
    }
}

/// Locks the screen of this user's graphical session.
pub fn lock_screen() {
    match lock_command().and_then(|mut c| {
        let out = c.output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ))
        }
    }) {
        Ok(()) => {}
        Err(e) => tracing::warn!("cannot lock the screen: {e}"),
    }
}

/// `loginctl lock-session` for the session the daemon runs in, or else the
/// user's graphical session (a systemd user service belongs to none). The
/// desktop (GNOME, KDE, or a locker such as xss-lock) does the locking.
#[cfg(target_os = "linux")]
fn lock_command() -> std::io::Result<std::process::Command> {
    let session = match std::env::var("XDG_SESSION_ID") {
        Ok(id) if !id.is_empty() => id,
        _ => {
            let uid = own_uid();
            let out = std::process::Command::new("loginctl")
                .args(["show-user", &uid, "--property=Display", "--value"])
                .output()?;
            let id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !out.status.success() || id.is_empty() {
                return Err(std::io::Error::other("no graphical session found"));
            }
            id
        }
    };
    let mut c = std::process::Command::new("loginctl");
    c.args(["lock-session", &session]);
    Ok(c)
}

#[cfg(target_os = "linux")]
fn own_uid() -> String {
    // /proc/self belongs to this process's uid; no unsafe needed.
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.uid().to_string())
        .unwrap_or_default()
}

/// Puts the display to sleep, which locks when "Require password after
/// screen saver begins or display is turned off" is set to immediately.
#[cfg(target_os = "macos")]
fn lock_command() -> std::io::Result<std::process::Command> {
    let mut c = std::process::Command::new("pmset");
    c.arg("displaysleepnow");
    Ok(c)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn lock_command() -> std::io::Result<std::process::Command> {
    Err(std::io::Error::other("not supported on this system yet"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    const AFTER: Duration = Duration::from_secs(30);

    fn set(tx: &watch::Sender<LinkStatus>, connected: bool) {
        tx.send_modify(|s| s.connected = connected);
    }

    /// Starts the watcher; returns the status sender and the lock count.
    fn start(after: Option<Duration>) -> (watch::Sender<LinkStatus>, Arc<AtomicU32>) {
        let (tx, rx) = watch::channel(LinkStatus::default());
        let locks = Arc::new(AtomicU32::new(0));
        let l = locks.clone();
        tokio::spawn(watch(
            rx,
            move || after,
            move || {
                l.fetch_add(1, Ordering::SeqCst);
            },
        ));
        (tx, locks)
    }

    async fn wait(d: Duration) {
        tokio::time::sleep(d).await;
    }

    #[tokio::test(start_paused = true)]
    async fn walking_away_locks_once_after_the_set_time() {
        let (tx, locks) = start(Some(AFTER));
        set(&tx, true);
        wait(Duration::from_secs(60)).await;
        set(&tx, false);
        wait(AFTER - Duration::from_secs(1)).await;
        assert_eq!(locks.load(Ordering::SeqCst), 0);
        wait(Duration::from_secs(2)).await;
        assert_eq!(locks.load(Ordering::SeqCst), 1);
        wait(Duration::from_secs(600)).await;
        assert_eq!(locks.load(Ordering::SeqCst), 1, "one lock per absence");
    }

    #[tokio::test(start_paused = true)]
    async fn a_brief_dropout_does_not_lock() {
        let (tx, locks) = start(Some(AFTER));
        set(&tx, true);
        wait(Duration::from_secs(5)).await;
        for _ in 0..5 {
            set(&tx, false);
            wait(Duration::from_secs(20)).await;
            set(&tx, true);
            wait(Duration::from_secs(1)).await;
        }
        wait(Duration::from_secs(600)).await;
        assert_eq!(locks.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn coming_back_rearms_it() {
        let (tx, locks) = start(Some(AFTER));
        set(&tx, true);
        wait(Duration::from_secs(1)).await;
        set(&tx, false);
        wait(Duration::from_secs(40)).await;
        set(&tx, true);
        wait(Duration::from_secs(1)).await;
        set(&tx, false);
        wait(Duration::from_secs(40)).await;
        assert_eq!(locks.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn off_or_never_connected_does_not_lock() {
        let (tx, locks) = start(None);
        set(&tx, true);
        wait(Duration::from_secs(1)).await;
        set(&tx, false);
        wait(Duration::from_secs(600)).await;
        assert_eq!(locks.load(Ordering::SeqCst), 0);

        // The daemon starting without the phone is not walking away.
        let (_tx, locks) = start(Some(AFTER));
        wait(Duration::from_secs(600)).await;
        assert_eq!(locks.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn settings_round_trip_and_floor() {
        let dir = std::env::temp_dir().join(format!("nutus-walkaway-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(load(&dir), None);
        save(&dir, Some(Settings { after_secs: 45 })).unwrap();
        assert_eq!(load(&dir).map(|s| s.after()), Some(Duration::from_secs(45)));
        save(&dir, Some(Settings { after_secs: 1 })).unwrap();
        assert_eq!(load(&dir).map(|s| s.after()), Some(MIN_AFTER));
        save(&dir, None).unwrap();
        save(&dir, None).unwrap();
        assert_eq!(load(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
