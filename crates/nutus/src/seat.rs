// SPDX-License-Identifier: GPL-3.0-or-later
//! Whether this user's graphical session is the active one on its seat.
//!
//! On Linux, logind gives the active seat user access to devices tagged
//! `uaccess`, the virtual FIDO key among them. After a switch to another
//! user, that user would reach this user's key, and keep an open descriptor
//! after switching back. The key therefore exists only while this user's
//! session is the active one (`docs/fido.md`).

use tokio::sync::watch;

/// A receiver that is `true` while this user's session is active. Where
/// the system has no logind (and so no `uaccess`), always `true`.
#[must_use]
pub fn active() -> watch::Receiver<bool> {
    #[cfg(target_os = "linux")]
    {
        let (tx, rx) = watch::channel(false);
        tokio::spawn(linux::follow(tx));
        rx
    }
    #[cfg(not(target_os = "linux"))]
    {
        watch::channel(true).1
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::time::Duration;

    use futures::StreamExt;
    use tokio::sync::watch;
    use zbus::zvariant::OwnedObjectPath;

    /// How long to wait before looking for a session again.
    const RETRY: Duration = Duration::from_secs(5);

    #[zbus::proxy(
        interface = "org.freedesktop.login1.Manager",
        default_service = "org.freedesktop.login1",
        default_path = "/org/freedesktop/login1"
    )]
    trait Manager {
        fn get_session(&self, id: &str) -> zbus::Result<OwnedObjectPath>;
        fn get_user(&self, uid: u32) -> zbus::Result<OwnedObjectPath>;
    }

    #[zbus::proxy(
        interface = "org.freedesktop.login1.User",
        default_service = "org.freedesktop.login1"
    )]
    trait User {
        /// The user's graphical session: (id, object path).
        #[zbus(property)]
        fn display(&self) -> zbus::Result<(String, OwnedObjectPath)>;
    }

    #[zbus::proxy(
        interface = "org.freedesktop.login1.Session",
        default_service = "org.freedesktop.login1"
    )]
    trait Session {
        #[zbus(property)]
        fn active(&self) -> zbus::Result<bool>;
    }

    /// Follows the session's `Active` property until the daemon stops.
    pub(super) async fn follow(tx: watch::Sender<bool>) {
        let conn = match zbus::Connection::system().await {
            Ok(c) => c,
            Err(e) => {
                // No system bus, so no logind and no uaccess: nobody else
                // gets the device.
                tracing::info!("no logind ({e}): the FIDO key does not follow the session");
                let _ = tx.send(true);
                return;
            }
        };
        let mut warned = false;
        loop {
            match session(&conn).await {
                Ok(s) => {
                    warned = false;
                    if let Err(e) = track(&s, &tx).await {
                        tracing::debug!("logind session: {e}");
                    }
                }
                Err(e) if !warned => {
                    warned = true;
                    tracing::info!("no graphical session found ({e}): the FIDO key waits for one");
                }
                Err(_) => {}
            }
            let _ = tx.send(false);
            if tx.is_closed() {
                return;
            }
            tokio::time::sleep(RETRY).await;
        }
    }

    /// The session the daemon runs in, or else the user's graphical one (a
    /// systemd user service belongs to none).
    async fn session(conn: &zbus::Connection) -> zbus::Result<SessionProxy<'static>> {
        let manager = ManagerProxy::new(conn).await?;
        let path = match std::env::var("XDG_SESSION_ID") {
            Ok(id) if !id.is_empty() => manager.get_session(&id).await?,
            _ => {
                let user = UserProxy::builder(conn)
                    .path(manager.get_user(own_uid()).await?)?
                    .build()
                    .await?;
                let (id, path) = user.display().await?;
                if id.is_empty() {
                    return Err(zbus::Error::Failure("no graphical session".into()));
                }
                path
            }
        };
        SessionProxy::builder(conn).path(path)?.build().await
    }

    /// Sends `Active` now and on every change, until the session goes.
    async fn track(s: &SessionProxy<'_>, tx: &watch::Sender<bool>) -> zbus::Result<()> {
        let mut changes = s.receive_active_changed().await;
        let _ = tx.send(s.active().await?);
        while let Some(c) = changes.next().await {
            let _ = tx.send(c.get().await?);
            if tx.is_closed() {
                break;
            }
        }
        Ok(())
    }

    fn own_uid() -> u32 {
        // /proc/self belongs to this process's uid; no unsafe needed.
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid())
    }
}

#[cfg(test)]
mod tests {
    /// Against the machine's own logind: run by hand inside a desktop
    /// session (`cargo test -p nutus seat -- --ignored`).
    #[tokio::test]
    #[ignore = "needs a logind graphical session"]
    async fn this_session_is_active() {
        let mut rx = super::active();
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), rx.wait_for(|a| *a)).await;
        assert!(r.is_ok(), "the session never showed as active");
    }
}
