// SPDX-License-Identifier: GPL-3.0-or-later
//! The SSH agent (draft-miller-ssh-agent): lists the phone's `ssh-auth`
//! keys and forwards sign requests to the phone with the connection's
//! `session-bind@openssh.com` bindings (`protocol/ssh.md`). Adding,
//! removing and locking keys are refused: the keys live on the phone.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nutus_core::msg::{
    ContextField, FailureStatus, KeyInfo, ListKeys, Message, PayloadKind, Purpose, SessionBind,
    SignPayload, SignRequest, SignResponse,
};
use nutus_core::ssh::{self, Reader};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};

use crate::api::{REQUEST_LIMIT, ask};
use crate::link::{Command, LinkStatus};

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENTC_EXTENSION: u8 = 27;

/// Largest agent message accepted (OpenSSH uses 256 KiB).
const MAX_MESSAGE: usize = 256 * 1024;
/// Bindings kept per connection (OpenSSH keeps 16).
const MAX_BINDS: usize = 16;
/// How long a signature may wait: the phone may ask its user first.
pub const SIGN_LIMIT: Duration = Duration::from_secs(60);
/// How long listing waits for the phone before using the cache.
const LIST_LIMIT: Duration = Duration::from_secs(3);

/// The agent socket next to the API socket.
#[must_use]
pub fn socket(paths: &crate::store::Paths) -> PathBuf {
    paths.runtime.join("agent.sock")
}

/// The phone's `ssh-auth` keys, kept on disk so that listing works while
/// the phone is away (public data only).
#[derive(Clone, Debug)]
pub struct KeyCache {
    path: Option<PathBuf>,
    keys: Arc<Mutex<Vec<KeyInfo>>>,
}

impl KeyCache {
    /// Loads the cache from `path` (missing or unreadable: empty).
    #[must_use]
    pub fn load(path: Option<PathBuf>) -> Self {
        let keys = path
            .as_deref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Vec<KeyInfo>>(&b).ok())
            .unwrap_or_default();
        Self {
            path,
            keys: Arc::new(Mutex::new(keys)),
        }
    }

    /// The cached keys.
    #[must_use]
    pub fn get(&self) -> Vec<KeyInfo> {
        self.keys.lock().map(|k| k.clone()).unwrap_or_default()
    }

    fn set(&self, keys: Vec<KeyInfo>) {
        if let Some(p) = &self.path
            && let Ok(json) = serde_json::to_vec_pretty(&keys)
        {
            let tmp = p.with_extension("tmp");
            if let Err(e) = std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, p)) {
                tracing::warn!("cannot save the key cache {}: {e}", p.display());
            }
        }
        if let Ok(mut k) = self.keys.lock() {
            *k = keys;
        }
    }
}

/// An `ssh-auth` key with its SSH form.
struct AgentKey {
    info: KeyInfo,
    blob: Vec<u8>,
    key: ssh_key::public::KeyData,
}

/// Keys the agent serves: SSH logins and Git signing.
fn agent_purpose(k: &KeyInfo) -> bool {
    matches!(k.purpose, Purpose::SshAuth | Purpose::GitSsh)
}

fn agent_keys(keys: &[KeyInfo]) -> Vec<AgentKey> {
    keys.iter()
        // Git signing keys too: `ssh-keygen -Y sign` checks that the agent
        // lists the key. SSH clients may offer them to servers, which only
        // ask for a signature for keys they accept (GitHub accepts a
        // signing key only for signatures).
        .filter(|k| agent_purpose(k) && !k.retiring)
        .filter_map(|k| {
            let key = ssh::key_from_spki(k.public_key.as_deref()?).ok()?;
            Some(AgentKey {
                blob: ssh::key_blob(&key),
                key,
                info: k.clone(),
            })
        })
        .collect()
}

/// Binds the agent socket (mode 0600 in a 0700 directory).
pub fn bind(path: &Path) -> std::io::Result<UnixListener> {
    let l = crate::api::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(l)
}

/// Whose `session-bind@openssh.com` bindings the agent believes.
///
/// A binding says which host a connection authenticates to and whether it
/// is forwarded, but only the host's signature is verifiable: the
/// `forwarded` flag and the order are the client's word. OpenSSH `ssh` 8.9
/// and later binds every connection before using it, forwarded ones
/// included, so a server that receives the forwarded agent cannot bind it
/// first. With older clients and other programs (paramiko, Go) it can, and
/// its binding would make a forwarded request look like a direct login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindTrust {
    /// Only from OpenSSH `ssh` 8.9 or later, checked by the client's
    /// executable. Others' bindings are ignored: destination unknown.
    OpenSsh,
    /// From every client: for tests, which talk to the agent themselves.
    Any,
}

/// Serves agent clients until the listener fails.
pub async fn serve(
    listener: UnixListener,
    commands: mpsc::Sender<Command>,
    status: watch::Receiver<LinkStatus>,
    cache: KeyCache,
) {
    serve_with(listener, commands, status, cache, BindTrust::OpenSsh).await;
}

/// [`serve`], choosing whose session bindings to believe.
pub async fn serve_with(
    listener: UnixListener,
    commands: mpsc::Sender<Command>,
    status: watch::Receiver<LinkStatus>,
    cache: KeyCache,
    trust: BindTrust,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let ctx = Ctx {
            commands: commands.clone(),
            status: status.clone(),
            cache: cache.clone(),
        };
        tokio::spawn(async move {
            if let Err(e) = connection(stream, ctx, trust).await {
                tracing::debug!("agent client: {e}");
            }
        });
    }
}

struct Ctx {
    commands: mpsc::Sender<Command>,
    status: watch::Receiver<LinkStatus>,
    cache: KeyCache,
}

/// State of one agent connection.
#[derive(Default)]
struct Conn {
    binds: Vec<SessionBind>,
    /// A binding failed to verify: refuse to sign on this connection.
    tainted: bool,
    client: Option<String>,
    /// The client's bindings are believed ([`BindTrust`]).
    binds_trusted: bool,
}

async fn connection(mut stream: UnixStream, ctx: Ctx, trust: BindTrust) -> std::io::Result<()> {
    let binds_trusted = match trust {
        BindTrust::Any => true,
        BindTrust::OpenSsh => match stream.peer_cred().ok().and_then(|c| c.pid()) {
            Some(pid) => binding_client(pid).await,
            None => false,
        },
    };
    let mut conn = Conn {
        client: client_name(&stream),
        binds_trusted,
        ..Conn::default()
    };
    loop {
        let mut len = [0u8; 4];
        match stream.read_exact(&mut len).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_MESSAGE {
            return Err(std::io::Error::other(format!("bad message length {len}")));
        }
        let mut msg = vec![0u8; len];
        stream.read_exact(&mut msg).await?;
        let reply = handle(&ctx, &mut conn, &msg).await;
        let mut out = Vec::with_capacity(reply.len() + 4);
        out.extend_from_slice(&u32::try_from(reply.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&reply);
        stream.write_all(&out).await?;
    }
}

/// An executable by device, inode, modification time and size.
type ExeId = (u64, u64, i64, u64);

/// Whether the process `pid` is OpenSSH `ssh` 8.9 or later, which binds
/// each agent connection before anything else can. Cached per executable.
async fn binding_client(pid: i32) -> bool {
    let Some(exe) = ssh_exe(pid) else {
        return false;
    };
    let id = std::fs::metadata(&exe).ok().map(|m| {
        use std::os::unix::fs::MetadataExt;
        (m.dev(), m.ino(), m.mtime(), m.size())
    });
    let Some(id) = id else { return false };
    static SEEN: Mutex<Vec<(ExeId, bool)>> = Mutex::new(Vec::new());
    let cached = SEEN
        .lock()
        .ok()
        .and_then(|s| s.iter().find(|(k, _)| *k == id).map(|&(_, ok)| ok));
    if let Some(ok) = cached {
        return ok;
    }
    let run = exe.clone();
    let version = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(run)
                .arg("-V")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
        }),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .flatten()
    .unwrap_or_default();
    let ok = openssh_binds_connections(&version);
    tracing::debug!(exe = %exe.display(), version = version.trim(), ok, "agent client");
    if let Ok(mut s) = SEEN.lock() {
        if s.len() >= 16 {
            s.remove(0);
        }
        s.push((id, ok));
    }
    ok
}

/// `OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 ...`: 8.9 or later.
fn openssh_binds_connections(version: &str) -> bool {
    let Some(rest) = version.trim_start().strip_prefix("OpenSSH_") else {
        return false;
    };
    let digits = |s: &str| -> Option<u32> {
        let n: String = s.chars().take_while(char::is_ascii_digit).collect();
        n.parse().ok()
    };
    let mut parts = rest.splitn(2, '.');
    let (Some(major), Some(minor)) = (parts.next().and_then(digits), parts.next().and_then(digits))
    else {
        return false;
    };
    (major, minor) >= (8, 9)
}

/// The executable of the process `pid`, if its name is `ssh`: a path to
/// run and stat. On Linux through /proc, which still works after a package
/// upgrade replaced the binary.
fn ssh_exe(pid: i32) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let link = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let name = link.file_name()?.to_str()?;
        (name.trim_end_matches(" (deleted)") == "ssh")
            .then(|| PathBuf::from(format!("/proc/{pid}/exe")))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = std::process::Command::new("ps")
            .args(["-o", "comm=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        let path = PathBuf::from(String::from_utf8(out.stdout).ok()?.trim());
        (path.is_absolute() && path.file_name().and_then(|n| n.to_str()) == Some("ssh"))
            .then_some(path)
    }
}

/// The agent client's process name (reported context), where the OS says.
fn client_name(stream: &UnixStream) -> Option<String> {
    let pid = stream.peer_cred().ok()?.pid()?;
    #[cfg(target_os = "linux")]
    {
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
        Some(format!("{} (pid {pid})", comm.trim()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Some(format!("pid {pid}"))
    }
}

async fn handle(ctx: &Ctx, conn: &mut Conn, msg: &[u8]) -> Vec<u8> {
    let failure = vec![SSH_AGENT_FAILURE];
    let (&kind, body) = msg.split_first().unwrap_or((&0, &[]));
    match kind {
        SSH_AGENTC_REQUEST_IDENTITIES => identities(ctx).await,
        SSH_AGENTC_SIGN_REQUEST => match sign(ctx, conn, body).await {
            Ok(sig) => {
                let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
                ssh::put_string(&mut out, &sig);
                out
            }
            Err(e) => {
                tracing::warn!("ssh signature refused: {e}");
                failure
            }
        },
        SSH_AGENTC_EXTENSION => match extension(conn, body) {
            Ok(()) => vec![SSH_AGENT_SUCCESS],
            Err(e) => {
                tracing::debug!("agent extension: {e}");
                failure
            }
        },
        _ => failure,
    }
}

/// Current keys: from the phone when it answers quickly, else the cache.
async fn keys(ctx: &Ctx) -> Vec<AgentKey> {
    if ctx.status.borrow().connected {
        // All keys: the agent serves SSH and Git signing keys.
        let list = Message::ListKeys(ListKeys { purpose: None });
        match ask(&ctx.commands, list, LIST_LIMIT).await {
            Ok(Message::Keys(k)) => {
                let keys: Vec<_> = k.keys.into_iter().filter(agent_purpose).collect();
                ctx.cache.set(keys);
            }
            Ok(other) => tracing::debug!("unexpected response type {}", other.type_id()),
            Err(e) => tracing::debug!("listing keys: {e}; using the cache"),
        }
    }
    agent_keys(&ctx.cache.get())
}

async fn identities(ctx: &Ctx) -> Vec<u8> {
    let keys = keys(ctx).await;
    let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
    out.extend_from_slice(&u32::try_from(keys.len()).unwrap_or(0).to_be_bytes());
    for k in &keys {
        ssh::put_string(&mut out, &k.blob);
        ssh::put_string(&mut out, comment(&k.info).as_bytes());
    }
    out
}

async fn sign(ctx: &Ctx, conn: &Conn, body: &[u8]) -> Result<Vec<u8>, String> {
    let mut r = Reader::new(body);
    let blob = r.string().map_err(|e| e.to_string())?;
    let data = r.string().map_err(|e| e.to_string())?;
    let flags = r.u32().map_err(|e| e.to_string())?;
    r.finish().map_err(|e| e.to_string())?;
    if conn.tainted {
        return Err("a host binding on this connection did not verify".into());
    }
    // The cache suffices: the phone checks the key id and purpose anyway.
    let mut cached = agent_keys(&ctx.cache.get());
    if !cached.iter().any(|k| k.blob == blob) {
        cached = keys(ctx).await;
    }
    let sshsig = data.starts_with(ssh::SSHSIG_MAGIC);
    // The same key may be imported twice, once per purpose: take the copy
    // whose purpose fits the request, else any copy (refused below).
    let key = pick(cached, blob, sshsig).ok_or("not a key of the phone")?;
    // One purpose per key: SSHSIG data only for Git keys, logins only for
    // SSH keys. The phone refuses the other combinations too.
    match (sshsig, &key.info.purpose) {
        (true, Purpose::GitSsh) | (false, Purpose::SshAuth) => {}
        (true, _) => return Err(format!("{} is not a Git signing key", key.info.label)),
        (false, _) => {
            return Err(format!(
                "{} is a Git signing key, not for logins",
                key.info.label
            ));
        }
    }
    if sshsig {
        // Check locally what the phone will check, for a clear error here.
        let c = ssh::check_sshsig(data, &key.blob, flags, &[ssh::NAMESPACE_GIT.to_owned()])
            .map_err(|e| e.to_string())?;
        tracing::info!(
            key = key.info.label,
            namespace = c.namespace,
            "asking the phone to sign"
        );
    } else {
        let check =
            ssh::check_auth(data, &key.blob, flags, &conn.binds).map_err(|e| e.to_string())?;
        log_auth(&key, &check);
    }
    // Not connected over BLE: the daemon tries ntfy after a short grace.
    let reported = conn
        .client
        .as_ref()
        .map(|c| {
            vec![ContextField {
                name: "client".into(),
                value: c.clone(),
            }]
        })
        .unwrap_or_default();
    let req = SignRequest {
        key_id: key.info.key_id.clone(),
        purpose: key.info.purpose.clone(),
        payload: SignPayload {
            kind: if sshsig {
                PayloadKind::Sshsig
            } else {
                PayloadKind::Ssh
            },
            data: data.to_vec(),
            hash_alg: None,
            hash_state: None,
        },
        flags,
        session_binds: if sshsig {
            Vec::new()
        } else {
            conn.binds.clone()
        },
        reported,
    };
    finish(ctx, &key, data, req).await
}

/// The key with public key `blob` for a request: the Git signing copy for
/// SSHSIG data, the SSH copy for a login; any copy when none fits.
fn pick(keys: Vec<AgentKey>, blob: &[u8], sshsig: bool) -> Option<AgentKey> {
    let wanted = if sshsig {
        Purpose::GitSsh
    } else {
        Purpose::SshAuth
    };
    let mut same: Vec<_> = keys.into_iter().filter(|k| k.blob == blob).collect();
    match same.iter().position(|k| k.info.purpose == wanted) {
        Some(i) => Some(same.swap_remove(i)),
        None => same.into_iter().next(),
    }
}

/// What the agent calls a key: its label, marked for Git keys.
fn comment(k: &KeyInfo) -> String {
    if k.purpose == Purpose::GitSsh {
        format!("{} (nutus, git signing)", k.label)
    } else {
        format!("{} (nutus)", k.label)
    }
}

fn log_auth(key: &AgentKey, check: &ssh::AuthCheck) {
    match &check.destination {
        Some(h) => tracing::info!(
            key = key.info.label,
            host = h.fingerprint,
            hops = check.hops.len(),
            "asking the phone to sign"
        ),
        None => tracing::info!(
            key = key.info.label,
            hops = check.hops.len(),
            "asking the phone to sign (destination unknown)"
        ),
    }
}

/// Sends the request and verifies the phone's signature over `data`.
async fn finish(
    ctx: &Ctx,
    key: &AgentKey,
    data: &[u8],
    req: SignRequest,
) -> Result<Vec<u8>, String> {
    match ask(&ctx.commands, Message::SignRequest(req), SIGN_LIMIT).await? {
        Message::SignResponse(SignResponse::Signature { signature }) => {
            ssh::verify(&key.key, data, &signature)
                .map_err(|e| format!("the phone's signature does not verify: {e}"))?;
            Ok(signature)
        }
        Message::SignResponse(SignResponse::Failure(f)) => {
            let what = match f.status {
                FailureStatus::Denied => "declined on the phone",
                FailureStatus::Timeout => "not approved on the phone in time",
                _ => "the phone could not sign",
            };
            Err(match f.reason {
                Some(r) => format!("{what}: {r}"),
                None => what.to_owned(),
            })
        }
        other => Err(format!("unexpected response type {}", other.type_id())),
    }
}

fn extension(conn: &mut Conn, body: &[u8]) -> Result<(), String> {
    let mut r = Reader::new(body);
    let name = r.string().map_err(|e| e.to_string())?;
    if name != b"session-bind@openssh.com" {
        return Err(format!(
            "unsupported extension {}",
            String::from_utf8_lossy(name)
        ));
    }
    let bind = SessionBind {
        host_key: r.string().map_err(|e| e.to_string())?.to_vec(),
        session_id: r.string().map_err(|e| e.to_string())?.to_vec(),
        signature: r.string().map_err(|e| e.to_string())?.to_vec(),
        forwarded: r.bool().map_err(|e| e.to_string())?,
    };
    r.finish().map_err(|e| e.to_string())?;
    if !conn.binds_trusted {
        // Not a client that binds before anyone else can: its bindings may
        // come from a server holding the forwarded agent. Ignore them, so
        // the destination is unknown and the phone asks.
        tracing::debug!("session-bind ignored: the client is not OpenSSH ssh 8.9 or later");
        return Ok(());
    }
    // As OpenSSH's ssh-agent: a connection bound for authentication is not
    // bound again.
    if conn.binds.last().is_some_and(|b| !b.forwarded) {
        return Err("session-bind: already bound for authentication".into());
    }
    if conn.binds.len() >= MAX_BINDS {
        conn.tainted = true;
        return Err("too many session bindings".into());
    }
    match ssh::verify_session_bind(&bind) {
        Ok(fp) => {
            tracing::debug!(host = fp, forwarded = bind.forwarded, "session bound");
            conn.binds.push(bind);
            Ok(())
        }
        Err(e) => {
            conn.tainted = true;
            Err(format!("session-bind: {e}"))
        }
    }
}

/// Keeps the cache fresh while the phone is connected (listing on every
/// connection change).
pub async fn refresh_on_connect(
    commands: mpsc::Sender<Command>,
    mut status: watch::Receiver<LinkStatus>,
    cache: KeyCache,
) {
    loop {
        if status.borrow_and_update().connected {
            let list = Message::ListKeys(ListKeys { purpose: None });
            if let Ok(Message::Keys(k)) = ask(&commands, list, REQUEST_LIMIT).await {
                cache.set(k.keys.into_iter().filter(agent_purpose).collect());
            }
        }
        if status.changed().await.is_err() {
            return;
        }
    }
}

/// Lists an agent's identities: (key blob, comment).
pub async fn client_list(path: &Path) -> std::io::Result<Vec<(Vec<u8>, String)>> {
    let mut s = UnixStream::connect(path).await.map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "cannot reach the agent at {} ({e}); is `nutus daemon` running?",
                path.display()
            ),
        )
    })?;
    s.write_all(&[0, 0, 0, 1, SSH_AGENTC_REQUEST_IDENTITIES])
        .await?;
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(std::io::Error::other("bad agent answer"));
    }
    let mut msg = vec![0u8; len];
    s.read_exact(&mut msg).await?;
    let bad = |_| std::io::Error::other("bad agent answer");
    let mut r = Reader::new(&msg);
    if r.u8().map_err(bad)? != SSH_AGENT_IDENTITIES_ANSWER {
        return Err(std::io::Error::other("the agent refused to list keys"));
    }
    let n = r.u32().map_err(bad)?;
    let mut out = Vec::new();
    for _ in 0..n {
        let blob = r.string().map_err(bad)?.to_vec();
        let comment = String::from_utf8_lossy(r.string().map_err(bad)?).into_owned();
        out.push((blob, comment));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_openssh_8_9_and_later_binds_every_connection() {
        for v in [
            "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024",
            "OpenSSH_8.9p1, LibreSSL 3.3.6",
            "OpenSSH_10.0p2, OpenSSL 3.5.0",
            "OpenSSH_9.0",
        ] {
            assert!(openssh_binds_connections(v), "{v}");
        }
        for v in [
            "OpenSSH_8.8p1, OpenSSL 1.1.1",
            "OpenSSH_7.4p1",
            "Sun_SSH_1.1",
            "",
            "OpenSSH_",
            "OpenSSH_9",
        ] {
            assert!(!openssh_binds_connections(v), "{v}");
        }
    }

    #[tokio::test]
    async fn this_test_is_not_an_ssh_client() {
        assert!(!binding_client(i32::try_from(std::process::id()).unwrap_or(0)).await);
    }
}
