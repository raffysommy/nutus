// SPDX-License-Identifier: GPL-3.0-or-later
//! LE-only discovery on Linux. btleplug scans with BlueZ's "auto" transport,
//! which interleaves BR/EDR inquiry with LE scanning. The phone is bonded on
//! both transports (LE Secure Connections derives the BR/EDR key), and with
//! interleaved discovery BlueZ's connection attempts to it were seen to time
//! out for minutes, until an LE-only scan had run. So the daemon starts
//! discovery itself with an LE filter and keeps btleplug for the events.
//!
//! BlueZ keeps one discovery session per D-Bus client; it ends when
//! [`LeDiscovery`] is dropped or its connection closes.

use std::collections::HashMap;

use zbus::zvariant::{OwnedObjectPath, Value};

#[zbus::proxy(interface = "org.bluez.Adapter1", default_service = "org.bluez")]
trait Adapter1 {
    fn set_discovery_filter(&self, filter: HashMap<&str, Value<'_>>) -> zbus::Result<()>;
    fn start_discovery(&self) -> zbus::Result<()>;
    fn stop_discovery(&self) -> zbus::Result<()>;
}

/// A running LE discovery session.
pub struct LeDiscovery {
    adapter: Adapter1Proxy<'static>,
}

impl std::fmt::Debug for LeDiscovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeDiscovery")
            .field("adapter", &self.adapter.inner().path().as_str())
            .finish()
    }
}

impl LeDiscovery {
    /// Starts LE discovery on the adapter named `hci` (such as `hci0`).
    pub async fn start(hci: &str) -> zbus::Result<Self> {
        let conn = zbus::Connection::system().await?;
        let path = OwnedObjectPath::try_from(format!("/org/bluez/{hci}"))
            .map_err(|e| zbus::Error::Failure(e.to_string()))?;
        let adapter = Adapter1Proxy::builder(&conn).path(path)?.build().await?;
        let filter = HashMap::from([
            ("Transport", Value::from("le")),
            ("DuplicateData", Value::from(true)),
        ]);
        adapter.set_discovery_filter(filter).await?;
        adapter.start_discovery().await?;
        Ok(Self { adapter })
    }

    /// Stops discovery and waits for BlueZ to confirm.
    pub async fn stop(self) {
        if let Err(e) = self.adapter.stop_discovery().await {
            tracing::debug!("stop discovery: {e}");
        }
    }
}

/// The BlueZ adapter name (`hci0`) from btleplug's adapter description
/// ("hci0 (usb:…)").
pub fn adapter_name(info: &str) -> Option<&str> {
    let name = info.split_whitespace().next()?;
    (name.starts_with("hci") && name[3..].bytes().all(|b| b.is_ascii_digit()) && name.len() > 3)
        .then_some(name)
}

#[cfg(test)]
mod tests {
    use super::adapter_name;

    #[test]
    fn names() {
        assert_eq!(adapter_name("hci0 (usb:v1D6Bp0246d0548)"), Some("hci0"));
        assert_eq!(adapter_name("hci12"), Some("hci12"));
        assert_eq!(adapter_name("hci"), None);
        assert_eq!(adapter_name("CoreBluetooth"), None);
        assert_eq!(adapter_name(""), None);
    }
}
