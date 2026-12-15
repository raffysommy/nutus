// SPDX-License-Identifier: GPL-3.0-or-later
//! Laptop state: the identity and each pairing's secrets in a secret store
//! (the OS keyring, or 0600 files when there is none), and the public
//! pairing data in `pairings.json`.

use std::path::{Path, PathBuf};

use nutus_core::hybrid::kem::SEED_LEN;
use nutus_core::hybrid::{PeerKeys, StaticIdentity, X25519_LEN};
use nutus_core::msg::{LINK_KEY_LEN, PushAddress};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{path}: {err}")]
    Io { path: PathBuf, err: std::io::Error },
    #[error("{path}: {err}")]
    Json {
        path: PathBuf,
        err: serde_json::Error,
    },
    #[error("keyring: {0}")]
    Keyring(String),
    #[error(
        "the {0} secret store holds this laptop's identity but is not available now \
         (no Secret Service in this session?)"
    )]
    StoreUnavailable(&'static str),
    #[error("stored secret {0} is corrupt")]
    Corrupt(String),
    #[error("no home directory")]
    NoHome,
    #[error(transparent)]
    Key(#[from] nutus_core::hybrid::HybridError),
}

type Result<T> = std::result::Result<T, StoreError>;

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> StoreError + '_ {
    move |err| StoreError::Io {
        path: path.to_owned(),
        err,
    }
}

/// Where the laptop keeps its files.
#[derive(Clone, Debug)]
pub struct Paths {
    /// `pairings.json` and, without a keyring, `secrets/`.
    pub config: PathBuf,
    /// The daemon's API socket.
    pub runtime: PathBuf,
}

impl Paths {
    /// `~/.config/nutus` and `$XDG_RUNTIME_DIR/nutus` on Linux;
    /// `~/Library/Application Support/nutus` for both on macOS.
    /// `NUTUS_CONFIG_DIR` and `NUTUS_RUNTIME_DIR` override them.
    pub fn discover() -> Result<Self> {
        let dirs = directories::ProjectDirs::from("", "", "nutus").ok_or(StoreError::NoHome)?;
        let config = std::env::var_os("NUTUS_CONFIG_DIR")
            .map_or_else(|| dirs.config_dir().to_owned(), PathBuf::from);
        let runtime = std::env::var_os("NUTUS_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(|| dirs.runtime_dir().map(Path::to_owned))
            .unwrap_or_else(|| config.clone());
        Ok(Self { config, runtime })
    }

    #[must_use]
    pub fn pairings_file(&self) -> PathBuf {
        self.config.join("pairings.json")
    }
    #[must_use]
    pub fn socket(&self) -> PathBuf {
        self.runtime.join("api.sock")
    }
}

/// Creates `dir` (and parents) with mode 0700.
pub fn private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(io(dir))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(io(dir))?;
    }
    Ok(())
}

/// Writes a file atomically with mode 0600.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(io(&tmp))?;
        f.write_all(data).map_err(io(&tmp))?;
        f.sync_all().map_err(io(&tmp))?;
    }
    std::fs::rename(&tmp, path).map_err(io(path))
}

// ---------------------------------------------------------------------------
// Secret stores

/// Which secret store holds the laptop's secrets. Fixed when the identity is
/// created, so a session without a keyring never silently makes a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreKind {
    Keyring,
    File,
}

impl StoreKind {
    fn name(self) -> &'static str {
        match self {
            Self::Keyring => "keyring",
            Self::File => "file",
        }
    }
}

/// Named binary secrets.
pub trait SecretStore: Send + Sync {
    fn kind(&self) -> StoreKind;
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    fn set(&self, name: &str, secret: &[u8]) -> Result<()>;
    fn delete(&self, name: &str) -> Result<()>;
}

/// The OS keyring (Secret Service, macOS Keychain), service `nutus`.
#[derive(Debug)]
pub struct KeyringStore;

impl KeyringStore {
    const SERVICE: &'static str = "nutus";

    /// Whether the platform keyring can be used in this session.
    #[must_use]
    pub fn available() -> bool {
        keyring::Entry::store_status().is_ok()
    }

    fn entry(name: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(Self::SERVICE, name).map_err(|e| StoreError::Keyring(e.to_string()))
    }
}

impl SecretStore for KeyringStore {
    fn kind(&self) -> StoreKind {
        StoreKind::Keyring
    }
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match Self::entry(name)?.get_secret() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(StoreError::Keyring(e.to_string())),
        }
    }
    fn set(&self, name: &str, secret: &[u8]) -> Result<()> {
        Self::entry(name)?
            .set_secret(secret)
            .map_err(|e| StoreError::Keyring(e.to_string()))
    }
    fn delete(&self, name: &str) -> Result<()> {
        match Self::entry(name)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(StoreError::Keyring(e.to_string())),
        }
    }
}

/// One 0600 file per secret in a 0700 directory: for machines without a
/// keyring (headless, minimal window managers).
#[derive(Debug)]
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
    fn path(&self, name: &str) -> PathBuf {
        // Names are ours ("identity", "pairing-<hex>"); keep them flat.
        self.dir.join(name.replace(['/', '\\'], "_"))
    }
}

impl SecretStore for FileStore {
    fn kind(&self) -> StoreKind {
        StoreKind::File
    }
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let p = self.path(name);
        match std::fs::read(&p) {
            Ok(b) => Ok(Some(Zeroizing::new(b))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::Io { path: p, err: e }),
        }
    }
    fn set(&self, name: &str, secret: &[u8]) -> Result<()> {
        private_dir(&self.dir)?;
        write_private(&self.path(name), secret)
    }
    fn delete(&self, name: &str) -> Result<()> {
        let p = self.path(name);
        match std::fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StoreError::Io { path: p, err: e }),
        }
    }
}

// ---------------------------------------------------------------------------
// Pairings

/// A paired phone, as stored in `pairings.json` (public data only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pairing {
    #[serde(with = "hexs")]
    pub id: Vec<u8>,
    pub phone_name: String,
    #[serde(with = "hexs")]
    pub phone_x25519: Vec<u8>,
    #[serde(with = "hexs")]
    pub phone_kem_public: Vec<u8>,
    /// Unix time of pairing.
    pub created: u64,
    /// The ntfy server from the pairing QR code (`protocol/ntfy.md`).
    #[serde(default = "default_ntfy")]
    pub ntfy: String,
    /// The phone's UnifiedPush endpoint, as it last reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_endpoint: Option<String>,
    /// The phone's other push address (Firebase), as it last reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_address: Option<PushAddress>,
}

/// The ntfy server of pairings made before it was stored.
pub const DEFAULT_NTFY: &str = "https://ntfy.sh";

fn default_ntfy() -> String {
    DEFAULT_NTFY.to_owned()
}

impl Pairing {
    pub fn peer(&self) -> Result<PeerKeys> {
        Ok(PeerKeys {
            x25519: self
                .phone_x25519
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("phone_x25519".into()))?,
            kem_public: self.phone_kem_public.clone(),
        })
    }
    #[must_use]
    pub fn id_hex(&self) -> String {
        hex::encode(&self.id)
    }
    fn secret_name(&self) -> String {
        format!("pairing-{}", self.id_hex())
    }
}

/// A pairing's secrets.
pub struct PairingSecrets {
    /// The phone's BLE advertising key.
    pub adv_key: Zeroizing<Vec<u8>>,
    /// The secret shared by this pairing (ntfy topics derive from it).
    pub pairing_key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PairingSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingSecrets(<redacted>)")
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StateFile {
    format: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_store: Option<StoreKind>,
    #[serde(default)]
    pairings: Vec<Pairing>,
}

/// The laptop's persistent state.
pub struct Store {
    paths: Paths,
    secrets: Box<dyn SecretStore>,
    state: StateFile,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("config", &self.paths.config)
            .field("secret_store", &self.secrets.kind())
            .finish_non_exhaustive()
    }
}

const IDENTITY: &str = "identity";

impl Store {
    /// Opens the state, choosing the secret store on first use: the keyring
    /// when available, else files (or as `NUTUS_SECRET_STORE` says).
    pub fn open(paths: Paths) -> Result<Self> {
        let path = paths.pairings_file();
        let state: StateFile = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|err| StoreError::Json {
                path: path.clone(),
                err,
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StateFile {
                format: 1,
                ..StateFile::default()
            },
            Err(e) => return Err(StoreError::Io { path, err: e }),
        };
        let kind = match (state.secret_store, std::env::var("NUTUS_SECRET_STORE").ok()) {
            (Some(k), _) => k,
            (None, Some(v)) if v == "file" => StoreKind::File,
            (None, Some(v)) if v == "keyring" => StoreKind::Keyring,
            (None, _) if KeyringStore::available() => StoreKind::Keyring,
            (None, _) => StoreKind::File,
        };
        let secrets: Box<dyn SecretStore> = match kind {
            StoreKind::Keyring => {
                if !KeyringStore::available() {
                    return Err(StoreError::StoreUnavailable(kind.name()));
                }
                Box::new(KeyringStore)
            }
            StoreKind::File => Box::new(FileStore::new(paths.config.join("secrets"))),
        };
        Ok(Self::with_secrets(paths, secrets, state))
    }

    fn with_secrets(paths: Paths, secrets: Box<dyn SecretStore>, state: StateFile) -> Self {
        Self {
            paths,
            secrets,
            state,
        }
    }

    /// For tests: state in `dir`, secrets in files.
    pub fn open_files(dir: &Path) -> Result<Self> {
        let paths = Paths {
            config: dir.to_owned(),
            runtime: dir.to_owned(),
        };
        let mut s = Self::with_secrets(
            paths,
            Box::new(FileStore::new(dir.join("secrets"))),
            StateFile::default(),
        );
        s.reload()?;
        Ok(s)
    }

    #[must_use]
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    #[must_use]
    pub fn secret_store(&self) -> StoreKind {
        self.secrets.kind()
    }

    /// Re-reads `pairings.json` (another process may have paired or unpaired).
    pub fn reload(&mut self) -> Result<()> {
        let path = self.paths.pairings_file();
        match std::fs::read(&path) {
            Ok(b) => {
                self.state =
                    serde_json::from_slice(&b).map_err(|err| StoreError::Json { path, err })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::Io { path, err: e }),
        }
        Ok(())
    }

    fn save(&mut self) -> Result<()> {
        self.state.format = 1;
        self.state.secret_store = Some(self.secrets.kind());
        private_dir(&self.paths.config)?;
        let path = self.paths.pairings_file();
        let json = serde_json::to_vec_pretty(&self.state).map_err(|err| StoreError::Json {
            path: path.clone(),
            err,
        })?;
        write_private(&path, &json)
    }

    /// The laptop's identity, created on first use.
    pub fn identity(&mut self) -> Result<StaticIdentity> {
        if let Some(raw) = self.secrets.get(IDENTITY)? {
            if raw.len() != X25519_LEN + SEED_LEN {
                return Err(StoreError::Corrupt(IDENTITY.into()));
            }
            let sk: [u8; X25519_LEN] = raw[..X25519_LEN]
                .try_into()
                .map_err(|_| StoreError::Corrupt(IDENTITY.into()))?;
            let seed: [u8; SEED_LEN] = raw[X25519_LEN..]
                .try_into()
                .map_err(|_| StoreError::Corrupt(IDENTITY.into()))?;
            return Ok(StaticIdentity::from_secrets(&sk, &seed)?);
        }
        let id = StaticIdentity::generate()?;
        let mut raw = Zeroizing::new(Vec::with_capacity(X25519_LEN + SEED_LEN));
        raw.extend_from_slice(
            id.x25519_private()
                .ok_or_else(|| StoreError::Corrupt(IDENTITY.into()))?,
        );
        raw.extend_from_slice(id.kem().seed());
        self.secrets.set(IDENTITY, &raw)?;
        // Record the store now, so a later session uses the same one.
        self.save()?;
        Ok(id)
    }

    #[must_use]
    pub fn pairings(&self) -> &[Pairing] {
        &self.state.pairings
    }

    pub fn secrets_of(&self, p: &Pairing) -> Result<PairingSecrets> {
        let raw = self
            .secrets
            .get(&p.secret_name())?
            .ok_or_else(|| StoreError::Corrupt(p.secret_name()))?;
        if raw.len() != 2 * LINK_KEY_LEN {
            return Err(StoreError::Corrupt(p.secret_name()));
        }
        Ok(PairingSecrets {
            adv_key: Zeroizing::new(raw[..LINK_KEY_LEN].to_vec()),
            pairing_key: Zeroizing::new(raw[LINK_KEY_LEN..].to_vec()),
        })
    }

    /// Adds a pairing (secrets first, so a crash never leaves a pairing
    /// without them). A pairing with the same phone key replaces the old one.
    pub fn add_pairing(&mut self, p: Pairing, secrets: &PairingSecrets) -> Result<()> {
        let mut raw = Zeroizing::new(Vec::with_capacity(2 * LINK_KEY_LEN));
        raw.extend_from_slice(&secrets.adv_key);
        raw.extend_from_slice(&secrets.pairing_key);
        self.secrets.set(&p.secret_name(), &raw)?;
        self.reload()?;
        let old: Vec<Pairing> = self
            .state
            .pairings
            .iter()
            .filter(|q| q.phone_x25519 == p.phone_x25519)
            .cloned()
            .collect();
        self.state
            .pairings
            .retain(|q| q.phone_x25519 != p.phone_x25519);
        self.state.pairings.push(p);
        self.save()?;
        for q in old {
            self.secrets.delete(&q.secret_name())?;
        }
        Ok(())
    }

    /// Records how the phone of pairing `id` said to wake it, replacing
    /// both the endpoint and the address (`ntfy.md`); false if nothing
    /// changed or the pairing is gone.
    pub fn set_push(
        &mut self,
        id: &[u8],
        endpoint: Option<&str>,
        address: Option<&PushAddress>,
    ) -> Result<bool> {
        self.reload()?;
        let Some(p) = self.state.pairings.iter_mut().find(|p| p.id == id) else {
            return Ok(false);
        };
        if p.push_endpoint.as_deref() == endpoint && p.push_address.as_ref() == address {
            return Ok(false);
        }
        p.push_endpoint = endpoint.map(str::to_owned);
        p.push_address = address.cloned();
        self.save()?;
        Ok(true)
    }

    /// Removes the pairing whose id starts with `prefix` (hex) or whose phone
    /// name is `prefix`. Returns it.
    pub fn remove_pairing(&mut self, which: &str) -> Result<Option<Pairing>> {
        self.reload()?;
        let matches: Vec<usize> = self
            .state
            .pairings
            .iter()
            .enumerate()
            .filter(|(_, p)| p.phone_name == which || p.id_hex().starts_with(which))
            .map(|(i, _)| i)
            .collect();
        let [i] = matches[..] else {
            return Ok(None);
        };
        let p = self.state.pairings.remove(i);
        self.save()?;
        self.secrets.delete(&p.secret_name())?;
        Ok(Some(p))
    }
}

/// Hex serde for byte vectors in `pairings.json`.
mod hexs {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn tmp() -> PathBuf {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).unwrap();
        let d = std::env::temp_dir().join(format!("nutus-store-{}", hex::encode(b)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn pairing(id: u8, name: &str, key: u8) -> Pairing {
        Pairing {
            id: vec![id; 16],
            phone_name: name.into(),
            phone_x25519: vec![key; 32],
            phone_kem_public: vec![0; 1184],
            created: 1,
            ntfy: DEFAULT_NTFY.into(),
            push_endpoint: None,
            push_address: None,
        }
    }

    fn secrets() -> PairingSecrets {
        PairingSecrets {
            adv_key: Zeroizing::new(vec![1; 32]),
            pairing_key: Zeroizing::new(vec![2; 32]),
        }
    }

    #[test]
    fn identity_is_stable() {
        let d = tmp();
        let a = Store::open_files(&d).unwrap().identity().unwrap();
        let b = Store::open_files(&d).unwrap().identity().unwrap();
        assert_eq!(a.peer_keys(), b.peer_keys());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&d.join("secrets")), 0o700);
            assert_eq!(mode(&d.join("secrets/identity")), 0o600);
            assert_eq!(mode(&d.join("pairings.json")), 0o600);
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn pairings_add_replace_remove() {
        let d = tmp();
        let mut s = Store::open_files(&d).unwrap();
        s.add_pairing(pairing(1, "pixel", 9), &secrets()).unwrap();
        s.add_pairing(pairing(2, "other", 8), &secrets()).unwrap();
        // Re-pairing the same phone replaces its entry and secrets.
        s.add_pairing(pairing(3, "pixel", 9), &secrets()).unwrap();
        let s2 = Store::open_files(&d).unwrap();
        assert_eq!(s2.pairings().len(), 2);
        assert!(
            !d.join(format!("secrets/pairing-{}", hex::encode([1u8; 16])))
                .exists()
        );
        let p = &s2.pairings()[1];
        assert_eq!(*s2.secrets_of(p).unwrap().adv_key, vec![1; 32]);

        assert_eq!(s.remove_pairing("pixel").unwrap().unwrap().id, vec![3; 16]);
        assert!(s.remove_pairing("pixel").unwrap().is_none());
        assert!(s.remove_pairing("0202").unwrap().is_some());
        assert!(Store::open_files(&d).unwrap().pairings().is_empty());
        std::fs::remove_dir_all(d).unwrap();
    }
}
