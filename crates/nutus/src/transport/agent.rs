// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ pairing agent for `nutus pair` on Linux. Bonding (LE Secure
//! Connections, numeric comparison) happens when the laptop first touches
//! the phone's encrypted characteristics; BlueZ then asks its default agent
//! to confirm the six-digit code. Desktop agents are often registered only
//! while a settings panel is open, so `nutus pair` registers its own and
//! asks in the terminal. macOS shows its own dialog.

use std::sync::Arc;

use zbus::zvariant::{ObjectPath, OwnedObjectPath};

const PATH: &str = "/dev/nutus/agent";

/// Asks the user whether `passkey` matches the phone; blocking.
pub type Confirm = Arc<dyn Fn(u32) -> bool + Send + Sync>;

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.bluez.Error")]
enum AgentError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Rejected(String),
}

struct Agent {
    confirm: Confirm,
}

#[zbus::interface(name = "org.bluez.Agent1")]
impl Agent {
    fn release(&self) {}

    async fn request_confirmation(
        &self,
        _device: OwnedObjectPath,
        passkey: u32,
    ) -> Result<(), AgentError> {
        let confirm = Arc::clone(&self.confirm);
        let (tx, rx) = futures::channel::oneshot::channel();
        std::thread::spawn(move || {
            let _ = tx.send(confirm(passkey));
        });
        match rx.await {
            Ok(true) => Ok(()),
            _ => Err(AgentError::Rejected("codes do not match".into())),
        }
    }

    /// "Just Works" consent: only when the phone cannot show a code. Refused,
    /// since the design requires numeric comparison.
    fn request_authorization(&self, _device: OwnedObjectPath) -> Result<(), AgentError> {
        Err(AgentError::Rejected("numeric comparison required".into()))
    }

    fn authorize_service(&self, _device: OwnedObjectPath, _uuid: String) -> Result<(), AgentError> {
        Ok(())
    }

    fn request_pin_code(&self, _device: OwnedObjectPath) -> Result<String, AgentError> {
        Err(AgentError::Rejected("unsupported".into()))
    }

    fn display_pin_code(&self, _device: OwnedObjectPath, _pin: String) -> Result<(), AgentError> {
        Err(AgentError::Rejected("unsupported".into()))
    }

    fn request_passkey(&self, _device: OwnedObjectPath) -> Result<u32, AgentError> {
        Err(AgentError::Rejected("unsupported".into()))
    }

    fn display_passkey(&self, _device: OwnedObjectPath, _passkey: u32, _entered: u16) {}

    fn cancel(&self) {}
}

#[zbus::proxy(
    interface = "org.bluez.AgentManager1",
    default_service = "org.bluez",
    default_path = "/org/bluez"
)]
trait AgentManager {
    fn register_agent(&self, agent: &ObjectPath<'_>, capability: &str) -> zbus::Result<()>;
    fn request_default_agent(&self, agent: &ObjectPath<'_>) -> zbus::Result<()>;
    fn unregister_agent(&self, agent: &ObjectPath<'_>) -> zbus::Result<()>;
}

/// The registered agent; unregistered on [`Registration::unregister`] or
/// when the process exits (BlueZ drops agents of vanished D-Bus clients).
pub struct Registration {
    conn: zbus::Connection,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Registration")
    }
}

/// Registers the agent as BlueZ's default for the duration of pairing.
pub async fn register(confirm: Confirm) -> zbus::Result<Registration> {
    let conn = zbus::Connection::system().await?;
    conn.object_server().at(PATH, Agent { confirm }).await?;
    let path = ObjectPath::try_from(PATH)?;
    let mgr = AgentManagerProxy::new(&conn).await?;
    // DisplayYesNo: we show the code and answer yes or no.
    mgr.register_agent(&path, "DisplayYesNo").await?;
    mgr.request_default_agent(&path).await?;
    Ok(Registration { conn })
}

impl Registration {
    pub async fn unregister(self) {
        if let (Ok(path), Ok(mgr)) = (
            ObjectPath::try_from(PATH),
            AgentManagerProxy::new(&self.conn).await,
        ) {
            let _ = mgr.unregister_agent(&path).await;
        }
    }
}
