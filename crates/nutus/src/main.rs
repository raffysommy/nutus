// SPDX-License-Identifier: GPL-3.0-or-later
//! `nutus`: one binary, dispatched by argv[0] to the daemon/CLI, the
//! `gpg.program` shim (`nutus-gpg`), the native messaging host
//! (`nutus-native-host`) and Git's `gpg.ssh.program` (`nutus-ssh-keygen`).
//! The gpg shim arrives in a later phase.

use std::path::{Path, PathBuf};

mod gpg_cmd;
mod pkcs11_cmd;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use nutus::api::{self, Request};
use nutus::daemon::{self, Backoff, Target};
use nutus::link::{LinkStatus, Timing};
use nutus::pairing::{self, Offer, PairError};
use nutus::store::{Paths, Store};
use nutus::transport::ble;
use tokio::sync::{mpsc, watch};

#[derive(Debug, PartialEq, Eq)]
enum Personality {
    Cli,
    Gpg,
    NativeHost,
    SshKeygen,
}

fn personality(argv0: &str) -> Personality {
    let name = Path::new(argv0)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    match name {
        "nutus-gpg" => Personality::Gpg,
        "nutus-native-host" => Personality::NativeHost,
        "nutus-ssh-keygen" => Personality::SshKeygen,
        _ => Personality::Cli,
    }
}

/// Keys on your phone, used from this laptop.
#[derive(Debug, Parser)]
#[command(name = "nutus", version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Pair a phone: shows a QR code to scan with the nutus app.
    Pair {
        /// Name the phone shows for this laptop (default: the host name).
        #[arg(long)]
        name: Option<String>,
        /// ntfy server for responses when the phone is away from Bluetooth (docs/ntfy.md).
        #[arg(long, default_value = "https://ntfy.sh")]
        ntfy: String,
    },
    /// Run the daemon in the foreground.
    Daemon,
    /// Round trip to the phone through the daemon.
    Ping {
        /// Number of pings.
        #[arg(short, long, default_value_t = 1)]
        count: u32,
    },
    /// Show the daemon's link state.
    Status,
    /// List paired phones.
    List,
    /// Lock the screen when the phone has been gone for a while (off by
    /// default). Without arguments, shows the setting.
    WalkAway {
        #[arg(value_parser = ["on", "off"])]
        state: Option<String>,
        /// Seconds without the phone before locking (at least 10).
        #[arg(long, default_value_t = 30)]
        after: u64,
    },
    /// Use the phone as a FIDO2 security key and passkey store (Linux; off
    /// by default). Without arguments, shows the setting.
    Fido {
        #[arg(value_parser = ["on", "off"])]
        state: Option<String>,
    },
    /// Forget a paired phone (by name or id prefix).
    Unpair { phone: String },
    /// Keys on the phone, with origin and protection level.
    Keys,
    /// Move an existing private key onto the phone (over Bluetooth only).
    Import {
        /// The private key file (OpenSSH, or PEM PKCS#1, PKCS#8 or SEC1).
        file: std::path::PathBuf,
        /// `ssh-auth` (logins), `git-ssh` (Git signing) or `pkcs11`
        /// (certificates and other PKCS#11 apps; ECDSA P-256 or RSA).
        #[arg(long, default_value = "ssh-auth", value_parser = ["ssh-auth", "git-ssh", "pkcs11"])]
        purpose: String,
        /// `per-use`, `window` or `app-policy` (default: `window` for logins,
        /// `app-policy` otherwise).
        #[arg(long, value_parser = ["per-use", "window", "app-policy"])]
        protection: Option<String>,
        /// Label on the phone (default: the key's comment or the file name).
        #[arg(long)]
        label: Option<String>,
        /// Keep the file without asking whether to delete it.
        #[arg(long)]
        keep: bool,
    },
    /// Replace a key with a new one generated in the phone's hardware; the
    /// old key is marked retiring until you delete it in the app.
    Rotate {
        /// The key: its label, or an id prefix from `nutus keys`.
        key: String,
        /// The new key's algorithm (default: ECDSA P-256, in StrongBox when available).
        #[arg(long, value_parser = ["ecdsa-p256", "ed25519"])]
        alg: Option<String>,
        /// The new key's label (default: derived from the old one).
        #[arg(long)]
        label: Option<String>,
    },
    /// SSH keys on the phone.
    Ssh {
        #[command(subcommand)]
        cmd: SshCmd,
    },
    /// Git commit and tag signing with the phone.
    Git {
        #[command(subcommand)]
        cmd: GitCmd,
    },
    /// Keys for PKCS#11 applications: client certificates in Firefox, VPNs,
    /// cosign (the module libnutus_pkcs11).
    Pkcs11 {
        #[command(subcommand)]
        cmd: Pkcs11Cmd,
    },
    /// OpenPGP signing for Git (nutus-gpg) with a phone key.
    Gpg {
        #[command(subcommand)]
        cmd: GpgCmd,
    },
    /// TOTP codes from the phone.
    Totp {
        #[command(subcommand)]
        cmd: TotpCmd,
    },
    /// Install the native messaging host for the browser extension
    /// (Chrome, Chromium, Brave, Firefox).
    SetupBrowser {
        /// Remove the host and its manifests instead.
        #[arg(long)]
        remove: bool,
        /// Also allow this Chromium extension id (for example a build
        /// installed from a store, whose id differs).
        #[arg(long = "chrome-extension-id")]
        chrome_ids: Vec<String>,
    },
    /// Run the browser's native messaging host on stdio (normally started by
    /// the browser through the `nutus-native-host` link).
    NativeHost {
        /// Arguments the browser passes (caller origin, manifest path).
        #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
        _browser_args: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SshCmd {
    /// Print the phone's SSH keys as `authorized_keys` lines (through the
    /// agent; cached keys while the phone is away).
    Keys,
    /// Use the phone's keys for every host: adds an `IdentityAgent` line for
    /// the nutus agent at the top of ~/.ssh/config, which wins over any
    /// other agent set further down (a copy of the old file is kept).
    Setup {
        /// Take the nutus lines out of ~/.ssh/config again.
        #[arg(long)]
        remove: bool,
    },
}

#[derive(Debug, Subcommand)]
enum GitCmd {
    /// Sign commits and tags with the phone's Git signing key (SSH
    /// signatures): writes the Git settings and an allowed_signers file.
    Setup {
        /// The key's label or fingerprint prefix, when the phone has several.
        #[arg(long)]
        key: Option<String>,
        /// Email for allowed_signers (default: git config user.email).
        #[arg(long)]
        email: Option<String>,
        /// Configure the current repository only, not your global settings.
        #[arg(long)]
        local: bool,
        /// Print what would change without changing it.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
enum GpgCmd {
    /// OpenPGP keys set up on this laptop.
    List,
    /// Make an OpenPGP certificate for an OpenPGP key created in the app:
    /// a user ID certified on the phone.
    Init {
        /// The phone key's label or id prefix, when it has several.
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        name: String,
        /// Use an email address GitHub knows, for Verified.
        #[arg(long)]
        email: String,
    },
    /// Print the armoured certificate (for GitHub and gpg --import).
    Export {
        /// Fingerprint, key ID or email, when there are several keys.
        key: Option<String>,
    },
    /// Move an existing GnuPG key to the phone, keeping its fingerprint.
    /// Bluetooth only. Input: gpg --export-secret-keys --armor KEYID > key.asc
    Import {
        file: PathBuf,
        /// The (sub)key fingerprint to import (default: the primary key).
        #[arg(long)]
        key: Option<String>,
        /// `per-use` or `app-policy` (default).
        #[arg(long, default_value = "app-policy")]
        protection: String,
        /// Label on the phone (default: the first user ID).
        #[arg(long)]
        label: Option<String>,
    },
    /// Sign Git commits and tags with OpenPGP through nutus-gpg.
    Setup {
        /// Fingerprint, key ID or email, when there are several keys.
        #[arg(long)]
        key: Option<String>,
        /// Configure the current repository only, not your global settings.
        #[arg(long)]
        local: bool,
        /// Print what would change without changing it.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
enum Pkcs11Cmd {
    /// Offer a phone key of purpose pkcs11 through the module.
    Add {
        /// The key: its label, or an id prefix from `nutus keys`.
        key: String,
        /// Its X.509 certificate (PEM or DER), kept on this laptop.
        #[arg(long)]
        cert: Option<PathBuf>,
    },
    /// Stop offering a key (it stays on the phone).
    Remove { key: String },
    /// The keys the module offers, their URIs and the module's path.
    List,
}

#[derive(Debug, Subcommand)]
enum TotpCmd {
    /// List the phone's TOTP accounts and the sites each is allowed on.
    List,
    /// Get a code for a site, as the browser extension would.
    Code {
        /// Origin, for example https://login.microsoftonline.com
        origin: String,
        /// Account id (from `nutus totp list`) when several match.
        #[arg(long)]
        account: Option<String>,
    },
}

fn main() -> ExitCode {
    let argv0 = std::env::args().next().unwrap_or_default();
    let cli = match personality(&argv0) {
        Personality::Cli => Cli::parse(),
        Personality::NativeHost => Cli {
            command: Cmd::NativeHost {
                _browser_args: std::env::args().skip(1).collect(),
            },
        },
        Personality::SshKeygen => return ssh_keygen(),
        Personality::Gpg => return gpg_cmd::shim(),
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("NUTUS_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("nutus=info,warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("nutus: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli.command)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nutus: {e}");
            ExitCode::FAILURE
        }
    }
}

type Error = Box<dyn std::error::Error + Send + Sync>;

async fn run(cmd: Cmd) -> Result<(), Error> {
    let paths = Paths::discover()?;
    match cmd {
        Cmd::Pair { name, ntfy } => pair(paths, name, &ntfy).await,
        Cmd::Daemon => run_daemon(paths).await,
        Cmd::Ping { count } => {
            for i in 0..count {
                if i > 0 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                let r = api::call(&paths.socket(), &Request::Ping).await?;
                if !r.ok {
                    return Err(r.error.unwrap_or_default().into());
                }
                let us = r.rtt_us.unwrap_or_default();
                println!("pong in {}.{:03} ms", us / 1000, us % 1000);
            }
            Ok(())
        }
        Cmd::Status => {
            let r = api::call(&paths.socket(), &Request::Status).await?;
            let s = r.status.unwrap_or_default();
            if s.connected {
                println!(
                    "connected to {} (reports itself as {:?})",
                    s.phone.unwrap_or_default(),
                    s.phone_reported_name.unwrap_or_default()
                );
                println!("rekeys this link: {}", s.rekeys);
                if let Some(ms) = s.last_rtt_ms {
                    println!("last round trip: {ms} ms");
                }
            } else {
                println!("no phone connected");
            }
            let agent = nutus::ssh_agent::socket(&paths);
            println!("SSH agent: export SSH_AUTH_SOCK={}", agent.display());
            println!("  or in ~/.ssh/config: IdentityAgent {}", agent.display());
            Ok(())
        }
        Cmd::WalkAway { state, after } => walk_away(&paths, state.as_deref(), after),
        Cmd::Fido { state } => fido(&paths, state.as_deref()),
        Cmd::List => {
            let store = blocking(move || Store::open(paths)).await??;
            if store.pairings().is_empty() {
                println!("no paired phones; run `nutus pair`");
            }
            for p in store.pairings() {
                println!(
                    "{}  {}  key {}",
                    &p.id_hex()[..8],
                    p.phone_name,
                    pairing::fingerprint(&p.phone_x25519)
                );
                match nutus::ntfy::Wake::of(p) {
                    Some(nutus::ntfy::Wake::Fcm { relay, .. }) => println!(
                        "          away from Bluetooth: through {}, woken by Firebase via {relay}",
                        p.ntfy
                    ),
                    Some(nutus::ntfy::Wake::UnifiedPush(_)) => {
                        println!("          away from Bluetooth: through {}", p.ntfy)
                    }
                    None => println!(
                        "          away from Bluetooth: not set up (set it up in the app, then \
                         connect once over Bluetooth)"
                    ),
                }
            }
            Ok(())
        }
        Cmd::Totp { cmd } => totp(&paths, cmd).await,
        Cmd::Keys => keys(&paths).await,
        Cmd::Import {
            file,
            purpose,
            protection,
            label,
            keep,
        } => import(&paths, &file, purpose, protection, label, keep).await,
        Cmd::Rotate { key, alg, label } => rotate(&paths, key, alg, label).await,
        Cmd::Ssh {
            cmd: SshCmd::Setup { remove },
        } => ssh_setup(&paths, remove),
        Cmd::Ssh { cmd: SshCmd::Keys } => {
            let keys = nutus::ssh_agent::client_list(&nutus::ssh_agent::socket(&paths)).await?;
            if keys.is_empty() {
                println!("no SSH keys on the phone; create one in the app");
            }
            for (blob, comment) in keys {
                let key = nutus_core::ssh::parse_key(&blob).map_err(|e| e.to_string())?;
                println!("{}", nutus_core::ssh::authorized_key(&key, &comment));
            }
            Ok(())
        }
        Cmd::Git {
            cmd:
                GitCmd::Setup {
                    key,
                    email,
                    local,
                    dry_run,
                },
        } => git_setup(&paths, key.as_deref(), email, local, dry_run).await,
        Cmd::Pkcs11 { cmd } => match cmd {
            Pkcs11Cmd::Add { key, cert } => pkcs11_cmd::add(&paths, &key, cert.as_deref()).await,
            Pkcs11Cmd::Remove { key } => pkcs11_cmd::remove(&paths, &key),
            Pkcs11Cmd::List => pkcs11_cmd::list(&paths),
        },
        Cmd::Gpg { cmd } => match cmd {
            GpgCmd::List => gpg_cmd::list(&paths).await,
            GpgCmd::Init { key, name, email } => {
                gpg_cmd::init(&paths, key.as_deref(), &name, &email).await
            }
            GpgCmd::Export { key } => gpg_cmd::export(&paths, key.as_deref()).await,
            GpgCmd::Import {
                file,
                key,
                protection,
                label,
            } => gpg_cmd::import(&paths, &file, key.as_deref(), &protection, label).await,
            GpgCmd::Setup {
                key,
                local,
                dry_run,
            } => gpg_cmd::setup(&paths, key.as_deref(), local, dry_run).await,
        },
        Cmd::SetupBrowser { remove, chrome_ids } => setup_browser(remove, &chrome_ids),
        // Messages go to the browser on stdout: nothing else may be printed there.
        Cmd::NativeHost { .. } => Ok(nutus::native_host::run(&paths.socket()).await?),
        Cmd::Unpair { phone } => {
            let mut store = blocking(move || Store::open(paths)).await??;
            match blocking(move || store.remove_pairing(&phone)).await?? {
                Some(p) => {
                    println!(
                        "forgot {}; remove this laptop in the app and the Bluetooth bond in the \
                         system settings too",
                        p.phone_name
                    );
                    Ok(())
                }
                None => Err("no single paired phone matches".into()),
            }
        }
    }
}

fn api_ok(r: api::Response) -> Result<api::Response, Error> {
    if r.ok {
        Ok(r)
    } else {
        Err(r.error.unwrap_or_else(|| "request failed".into()).into())
    }
}

async fn keys(paths: &Paths) -> Result<(), Error> {
    let r = api_ok(api::call(&paths.socket(), &Request::Keys).await?)?;
    let keys = r.keys.unwrap_or_default();
    if keys.is_empty() {
        println!("no keys on the phone; create one in the app or run `nutus import`");
    }
    let width = keys
        .iter()
        .map(|k| k.label.chars().count())
        .max()
        .unwrap_or(0);
    for k in keys {
        println!(
            "{}  {:<width$} {:<8} {:<10} {:<10} {:<9} {}{}",
            &k.id[..8.min(k.id.len())],
            k.label,
            k.purpose,
            k.alg,
            k.protection,
            k.storage,
            k.origin,
            if k.retiring { "  retiring" } else { "" },
        );
    }
    Ok(())
}

/// Largest key file read: OpenSSH RSA-4096 files are about 3.4 KB.
const MAX_KEY_FILE: u64 = 64 * 1024;

async fn import(
    paths: &Paths,
    file: &Path,
    purpose: String,
    protection: Option<String>,
    label: Option<String>,
    keep: bool,
) -> Result<(), Error> {
    use nutus::keyfile;
    use std::io::{IsTerminal, Write};
    let meta = std::fs::metadata(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if meta.len() > MAX_KEY_FILE {
        return Err(format!("{}: too large for a key file", file.display()).into());
    }
    let text = zeroize::Zeroizing::new(
        std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?,
    );
    let shown = file.display().to_string();
    let parsed = keyfile::parse(&text, || keyfile::prompt_passphrase(&shown))?;
    drop(text);
    let blob = parsed.blob()?;
    let fingerprint = nutus_core::ssh::fingerprint(&blob);
    let label = label
        .or_else(|| parsed.comment.clone())
        .or_else(|| file.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "imported".into());
    let protection = protection.unwrap_or_else(|| {
        if purpose == "ssh-auth" {
            "window"
        } else {
            "app-policy"
        }
        .into()
    });
    println!(
        "{} key {fingerprint} ({label}): approve the import on the phone",
        parsed.alg().as_str()
    );
    let req = Request::Import {
        pkcs8: api::SecretHex(hex::encode(&*parsed.pkcs8)),
        purpose: purpose.clone(),
        protection,
        label: label.clone(),
        created: None,
    };
    drop(parsed);
    let r = api_ok(api::call(&paths.socket(), &req).await?)?;
    drop(req);
    let k = r.key.ok_or("the daemon did not return the key")?;
    println!(
        "imported as {label:?}: stored in {}, protection {}",
        k.storage, k.protection
    );
    if purpose == "pkcs11" {
        println!("to offer it to applications: nutus pkcs11 add {label:?} --cert CERT.pem");
    } else {
        let key = nutus_core::ssh::parse_key(&blob).map_err(|e| e.to_string())?;
        println!(
            "{}",
            nutus_core::ssh::authorized_key(&key, &format!("{label} (nutus)"))
        );
    }
    if k.storage == "software" {
        println!(
            "note: this phone cannot keep the key in its secure hardware; it is stored \
             encrypted by a hardware key and exists in app memory while signing"
        );
    }
    if purpose == "git-ssh" {
        println!("to sign commits with it: nutus git setup");
    }
    if keep || !std::io::stdin().is_terminal() {
        println!("kept {}", file.display());
        return Ok(());
    }
    println!(
        "The phone now holds this key. Delete {} from this laptop?\n\
         On SSDs deletion is not reliable: treat the old file as possibly recoverable, \
         and rotate the key (`nutus rotate {label:?}`) when you can.",
        file.display()
    );
    print!("Delete it? [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim().eq_ignore_ascii_case("y") {
        std::fs::remove_file(file).map_err(|e| format!("{}: {e}", file.display()))?;
        println!("deleted {} (the .pub file is kept)", file.display());
    } else {
        println!("kept {}", file.display());
    }
    Ok(())
}

async fn rotate(
    paths: &Paths,
    key: String,
    alg: Option<String>,
    label: Option<String>,
) -> Result<(), Error> {
    println!("approve the new key on the phone");
    let r = api_ok(api::call(&paths.socket(), &Request::Rotate { key, alg, label }).await?)?;
    let k = r.key.ok_or("the daemon did not return the key")?;
    println!(
        "new key {:?} ({}, {}, {}); the old key is marked retiring",
        k.label, k.alg, k.storage, k.protection
    );
    if let Some(line) = &k.authorized_key {
        println!("\nAdd this line to ~/.ssh/authorized_keys on each host:\n{line}");
    }
    let hosts = r.hosts.unwrap_or_default();
    if hosts.is_empty() {
        println!("\nThe old key was not used for any host the phone verified.");
    } else {
        println!("\nThe old key was used for these hosts (host key fingerprints):");
        for h in hosts {
            println!("  {h}");
        }
    }
    if k.purpose == "git-ssh" {
        println!(
            "\nFor Git: add the new key to your forge as a signing key, then `nutus git setup`."
        );
    }
    println!("When every host has the new key, delete the old one in the app.");
    Ok(())
}

async fn totp(paths: &Paths, cmd: TotpCmd) -> Result<(), Error> {
    let req = match &cmd {
        TotpCmd::List => Request::TotpAccounts,
        TotpCmd::Code { origin, account } => Request::Totp {
            origin: origin.clone(),
            account: account.clone(),
        },
    };
    let r = api::call(&paths.socket(), &req).await?;
    if let Some(accounts) = &r.accounts {
        if accounts.is_empty() {
            println!("no TOTP accounts on the phone; add one in the app");
        }
        for a in accounts {
            println!(
                "{}  {}  {}",
                &a.id[..8.min(a.id.len())],
                a.label,
                a.origins.join(", ")
            );
        }
    }
    if !r.ok {
        return Err(r.error.unwrap_or_default().into());
    }
    if let Some(code) = r.code {
        println!("{code}  (valid for {} s)", r.valid_for.unwrap_or_default());
    }
    Ok(())
}

/// Git's `gpg.ssh.program`: `ssh-keygen` with the nutus agent, whatever
/// `SSH_AUTH_SOCK` the user has.
fn ssh_keygen() -> ExitCode {
    let sock = match Paths::discover() {
        Ok(p) => nutus::ssh_agent::socket(&p),
        Err(e) => {
            eprintln!("nutus-ssh-keygen: {e}");
            return ExitCode::from(2);
        }
    };
    let mut cmd = std::process::Command::new("ssh-keygen");
    cmd.args(std::env::args_os().skip(1))
        .env("SSH_AUTH_SOCK", sock);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = cmd.exec();
        eprintln!("nutus-ssh-keygen: cannot run ssh-keygen: {e}");
        ExitCode::from(2)
    }
    #[cfg(not(unix))]
    match cmd.status() {
        Ok(s) => ExitCode::from(u8::try_from(s.code().unwrap_or(2)).unwrap_or(2)),
        Err(e) => {
            eprintln!("nutus-ssh-keygen: cannot run ssh-keygen: {e}");
            ExitCode::from(2)
        }
    }
}

fn git_output(args: &[&str]) -> Result<String, Error> {
    let out = std::process::Command::new("git")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

async fn git_setup(
    paths: &Paths,
    wanted: Option<&str>,
    email: Option<String>,
    local: bool,
    dry_run: bool,
) -> Result<(), Error> {
    use nutus::git;
    // Listing through the agent refreshes the key cache from the phone.
    if let Err(e) = nutus::ssh_agent::client_list(&nutus::ssh_agent::socket(paths)).await {
        eprintln!("note: {e}; using the keys cached when the phone was last connected");
    }
    let cache = nutus::ssh_agent::KeyCache::load(Some(paths.config.join("ssh-keys.json")));
    let key = git::choose(git::signing_keys(&cache.get()), wanted)?;
    let scope = if local { "--local" } else { "--global" };
    let email = match email {
        Some(e) => e,
        None => git_output(&["config", "user.email"])
            .map_err(|_| "no user.email in your Git settings; pass --email")?,
    };
    let signers = paths.config.join("allowed_signers");
    let dirs = directories::ProjectDirs::from("", "", "nutus").ok_or("no home directory")?;
    let program = dirs.data_dir().join(git::SSH_KEYGEN_LINK);
    let settings = git::settings(&key.line, &signers, &program);
    let existing = std::fs::read_to_string(&signers).unwrap_or_default();
    let updated = git::allowed_signers(&existing, &email, &key.line);

    println!("Key: {} ({})", key.info.label, key.fingerprint);
    if dry_run {
        println!("Would link {} -> this nutus binary", program.display());
        println!("Would write {}:\n{updated}", signers.display());
        for (name, value) in &settings {
            println!("Would run: git config {scope} {name} {value:?}");
        }
    } else {
        let exe = std::env::current_exe()?.canonicalize()?;
        if let Some(dir) = program.parent() {
            std::fs::create_dir_all(dir)?;
        }
        if program.symlink_metadata().is_ok() {
            std::fs::remove_file(&program)?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&exe, &program)?;
        std::fs::create_dir_all(&paths.config)?;
        std::fs::write(&signers, updated)?;
        for (name, value) in &settings {
            git_output(&["config", scope, name, value])?;
        }
        let public = paths.config.join("git-signing.pub");
        std::fs::write(&public, format!("{}\n", key.line))?;
        println!(
            "Git now signs {} commits and tags with the phone.",
            if local {
                "this repository's"
            } else {
                "all your"
            }
        );
        println!(
            "On GitHub, add the key as a Signing key (Settings, SSH and GPG keys), or:\n  \
             gh ssh-key add {} --type signing --title \"nutus {}\"",
            public.display(),
            key.info.label
        );
    }
    Ok(())
}

fn ssh_setup(paths: &Paths, remove: bool) -> Result<(), Error> {
    use nutus::ssh_config::{self, Outcome};
    let base = directories::BaseDirs::new().ok_or("no home directory")?;
    let config = ssh_config::path(base.home_dir());
    let socket = nutus::ssh_agent::socket(paths);
    let shown = config.display();
    match ssh_config::apply(&config, &socket, remove).map_err(|e| format!("{shown}: {e}"))? {
        Outcome::Added | Outcome::Updated => {
            println!(
                "{shown}: every host now uses the nutus agent ({})",
                socket.display()
            );
            println!(
                "the previous file is in {shown}.nutus-backup; undo with `nutus ssh setup --remove`"
            );
        }
        Outcome::Unchanged => println!("{shown}: already set up"),
        Outcome::Removed => {
            println!("{shown}: nutus lines removed (previous file in {shown}.nutus-backup)")
        }
        Outcome::NotPresent => println!("{shown}: no nutus lines to remove"),
    }
    Ok(())
}

fn setup_browser(remove: bool, chrome_ids: &[String]) -> Result<(), Error> {
    use nutus::browser;
    let dirs = directories::ProjectDirs::from("", "", "nutus").ok_or("no home directory")?;
    let base = directories::BaseDirs::new().ok_or("no home directory")?;
    let host = dirs.data_dir().join("nutus-native-host");
    if remove {
        for p in browser::uninstall(base.home_dir(), &host)? {
            println!("removed {}", p.display());
        }
        return Ok(());
    }
    for id in chrome_ids {
        if id.len() != 32 || !id.bytes().all(|c| (b'a'..=b'p').contains(&c)) {
            return Err(format!("not a Chromium extension id: {id}").into());
        }
    }
    let exe = std::env::current_exe()?.canonicalize()?;
    let r = browser::install(base.home_dir(), &host, &exe, chrome_ids)?;
    println!("native host: {} -> {}", r.host.display(), exe.display());
    for (b, p) in &r.written {
        println!("{b}: {}", p.display());
    }
    if !r.skipped.is_empty() {
        println!(
            "not installed (browser not found): {}",
            r.skipped.join(", ")
        );
    }
    println!("Now load the nutus extension and enable it on your sites from its toolbar button.");
    Ok(())
}

/// Runs blocking work (keyring, files) off the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Error> {
    Ok(tokio::task::spawn_blocking(f).await?)
}

fn host_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_owned())
        })
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "laptop".into())
}

async fn pair(paths: Paths, name: Option<String>, ntfy: &str) -> Result<(), Error> {
    let (mut store, identity) = blocking(move || -> Result<_, Error> {
        let mut s = Store::open(paths)?;
        let id = s.identity()?;
        Ok((s, id))
    })
    .await??;
    let name = name.unwrap_or_else(host_name);
    let adapter = ble::adapter().await?;
    #[cfg(target_os = "linux")]
    warn_if_bredr(&adapter).await;
    let offer = Offer::new(&identity, &name, ntfy)?;
    let text = offer.qr.to_text()?;
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)?;
    let image = code
        .render::<qrcode::render::unicode::Dense1x2>()
        .dark_color(qrcode::render::unicode::Dense1x2::Light)
        .light_color(qrcode::render::unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    println!("{image}");
    println!("Scan this code in the nutus app (Pair a laptop). This laptop: {name}");
    println!("Waiting for the phone (2 minutes)...");

    #[cfg(target_os = "linux")]
    let agent = nutus::transport::agent::register(std::sync::Arc::new(|passkey| {
        use std::io::Write;
        print!(
            "Bluetooth pairing code {:03} {:03}: does the phone show the same? [y/N] ",
            passkey / 1000,
            passkey % 1000
        );
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).is_ok() && matches!(line.trim(), "y" | "Y" | "yes")
    }))
    .await
    .map_err(|e| format!("cannot register the Bluetooth pairing agent: {e}"))?;
    let want = offer.adv_tag();
    let (peripheral, (), scan) = tokio::time::timeout(
        pairing::PAIRING_TIMEOUT,
        ble::find(&adapter, |tag| (tag == want).then_some(())),
    )
    .await
    .map_err(|_| "no phone came; scan the code within two minutes")??;
    println!("Found the phone; connecting. Accept the Bluetooth pairing request if one appears.");
    let link = ble::BleLink::open(&adapter, peripheral).await;
    scan.stop(&adapter).await;
    let link = link?;
    let paired = pairing::respond(&identity, &offer, &link, |info| async move {
        println!(
            "Phone \"{}\" (key {}) wants to pair.",
            info.name, info.fingerprint
        );
        // Anyone who saw the QR code can answer it: the code proves that the
        // device that answered is the phone in your hand.
        let want = info.code;
        blocking(move || {
            use std::io::Write;
            print!("Type the 6-digit code your phone shows (nothing to refuse): ");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).is_err() {
                return false;
            }
            let typed: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if typed.is_empty() {
                return false;
            }
            let same = typed == want;
            if !same {
                println!(
                    "That is not this pairing's code. If your phone shows no code, another \
                     device answered the QR code: pair again where no one can see the screen."
                );
            }
            same
        })
        .await
        .unwrap_or(false)
    })
    .await;
    link.close().await;
    #[cfg(target_os = "linux")]
    agent.unregister().await;
    let paired = match paired {
        Ok(p) => p,
        Err(PairError::PhoneRejected) => return Err("the phone declined".into()),
        Err(e) => return Err(e.into()),
    };
    let phone = paired.pairing.phone_name.clone();
    blocking(move || store.add_pairing(paired.pairing, &paired.secrets)).await??;
    println!("Paired with {phone}. Start `nutus daemon` (or restart it) to connect.");
    Ok(())
}

/// Warns when classic Bluetooth is on: a first Bluetooth pairing then also
/// creates a classic key, and BlueZ may connect to the phone over classic,
/// where nutus does not run (docs/linux-bluetooth.md). Re-pairing nutus with
/// a phone already bonded over LE only is fine, hence a warning.
#[cfg(target_os = "linux")]
async fn warn_if_bredr(adapter: &btleplug::platform::Adapter) {
    use btleplug::api::Central;
    use nutus::transport::{discovery, mgmt};
    let info = adapter.adapter_info().await.unwrap_or_default();
    let Some(index) = discovery::adapter_name(&info).and_then(mgmt::index) else {
        return;
    };
    match blocking(move || mgmt::read_settings(index, std::time::Duration::from_secs(2))).await {
        Ok(Ok(s)) if s.bredr => println!(
            "Warning: classic Bluetooth (BR/EDR) is on. If the phone is not bonded with this \
             laptop yet, pair over LE only: turn it off first, and on again afterwards:\n  \
             sudo btmgmt power off && sudo btmgmt bredr off && sudo btmgmt power on\n\
             (docs/linux-bluetooth.md)\n"
        ),
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::debug!("cannot read the adapter's settings: {e}"),
        Err(e) => tracing::debug!("{e}"),
    }
}

/// SIGTERM (systemd, `kill`): shut down like Ctrl-C, removing the sockets.
#[cfg(unix)]
async fn terminated() -> std::io::Result<()> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?
        .recv()
        .await;
    Ok(())
}

#[cfg(not(unix))]
async fn terminated() -> std::io::Result<()> {
    std::future::pending().await
}

fn walk_away(paths: &Paths, state: Option<&str>, after: u64) -> Result<(), Error> {
    use nutus::walkaway::{self, MIN_AFTER, Settings};
    match state {
        Some("on") => {
            if after < MIN_AFTER.as_secs() {
                return Err(
                    format!("--after must be at least {} seconds", MIN_AFTER.as_secs()).into(),
                );
            }
            walkaway::save(&paths.config, Some(Settings { after_secs: after }))?;
        }
        Some(_) => walkaway::save(&paths.config, None)?,
        None => {}
    }
    match walkaway::load(&paths.config) {
        Some(s) => println!(
            "walk-away lock: on; the screen locks {} s after the phone leaves",
            s.after().as_secs()
        ),
        None => println!("walk-away lock: off (turn it on with `nutus walk-away on`)"),
    }
    Ok(())
}

fn fido(paths: &Paths, state: Option<&str>) -> Result<(), Error> {
    use nutus::fido;
    match state {
        Some("on") => fido::save(&paths.config, true)?,
        Some(_) => fido::save(&paths.config, false)?,
        None => {}
    }
    if !fido::enabled(&paths.config) {
        println!("FIDO security key: off (turn it on with `nutus fido on`)");
        return Ok(());
    }
    println!(
        "FIDO security key: on; while the phone is connected, browsers and OpenSSH see \
         \"{}\"",
        fido::DEVICE_NAME
    );
    if !cfg!(target_os = "linux") {
        println!("warning: the virtual security key needs Linux (/dev/uhid)");
    } else if let Err(e) = fido::uhid_access() {
        println!("warning: {e}; the daemon cannot create the key (see docs/fido.md)");
    }
    Ok(())
}

async fn run_daemon(paths: Paths) -> Result<(), Error> {
    let (store, identity) = blocking(move || -> Result<_, Error> {
        let mut s = Store::open(paths)?;
        let id = s.identity()?;
        Ok((s, id))
    })
    .await??;
    tracing::info!(secret_store = ?store.secret_store(), "nutus daemon starting");
    let listener = api::bind(&store.paths().socket())?;
    let connector = ble::BleConnector::new().await?;
    let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
    let requeue = cmd_tx.clone();
    let (st_tx, st_rx) = watch::channel(LinkStatus::default());
    let agent_listener = nutus::ssh_agent::bind(&nutus::ssh_agent::socket(store.paths()))?;
    let cache = nutus::ssh_agent::KeyCache::load(Some(store.paths().config.join("ssh-keys.json")));
    tokio::spawn(nutus::ssh_agent::serve(
        agent_listener,
        cmd_tx.clone(),
        st_rx.clone(),
        cache.clone(),
    ));
    tokio::spawn(nutus::ssh_agent::refresh_on_connect(
        cmd_tx.clone(),
        st_rx.clone(),
        cache,
    ));
    let (cmd_tx_fido, st_rx_fido) = (cmd_tx.clone(), st_rx.clone());
    tokio::spawn(api::serve(listener, cmd_tx, st_rx.clone()));
    let config = store.paths().config.clone();
    tokio::spawn(nutus::walkaway::watch(
        st_rx,
        move || nutus::walkaway::load(&config).map(|s| s.after()),
        || {
            tokio::task::spawn_blocking(nutus::walkaway::lock_screen);
        },
    ));

    let fido_config = store.paths().config.clone();
    tokio::spawn(nutus::fido::watch(
        cmd_tx_fido,
        st_rx_fido,
        nutus::seat::active(),
        move || nutus::fido::enabled(&fido_config),
    ));
    let store = std::sync::Arc::new(std::sync::Mutex::new(store));
    let s2 = store.clone();
    let on_endpoint = move |p: &nutus::store::Pairing,
                            url: Option<&str>,
                            addr: Option<&nutus_core::msg::PushAddress>| {
        tokio::task::block_in_place(|| match s2.lock() {
            Ok(mut s) => match s.set_push(&p.id, url, addr) {
                Ok(true) => tracing::info!(phone = p.phone_name, "push address updated"),
                Ok(false) => {}
                Err(e) => tracing::warn!("saving the push endpoint: {e}"),
            },
            Err(_) => tracing::warn!("store lock poisoned"),
        });
    };
    let fallback = nutus::ntfy::NtfyFallback::new(
        identity.clone(),
        requeue,
        std::sync::Arc::new(on_endpoint),
    )?;
    let targets = || {
        tokio::task::block_in_place(|| {
            let Ok(mut s) = store.lock() else {
                return Vec::new();
            };
            if let Err(e) = s.reload() {
                tracing::warn!("{e}");
            }
            let list: Vec<_> = s.pairings().to_vec();
            list.into_iter()
                .filter_map(|p| match s.secrets_of(&p) {
                    Ok(sec) => Some(Target {
                        pairing: p,
                        adv_key: sec.adv_key,
                        pairing_key: sec.pairing_key,
                    }),
                    Err(e) => {
                        tracing::warn!(phone = p.phone_name, "{e}");
                        None
                    }
                })
                .collect()
        })
    };
    let name = host_name();
    let (timing, backoff) = (Timing::default(), Backoff::default());
    tokio::select! {
        () = daemon::run(
            &identity,
            &name,
            targets,
            &connector,
            &mut cmd_rx,
            &st_tx,
            &timing,
            &backoff,
            Some(&fallback),
        ) => {}
        r = tokio::signal::ctrl_c() => r?,
        r = terminated() => r?,
    }
    let paths = store.lock().map_err(|_| "lock")?.paths().clone();
    let _ = std::fs::remove_file(paths.socket());
    let _ = std::fs::remove_file(nutus::ssh_agent::socket(&paths));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_on_argv0() {
        assert_eq!(personality("/usr/bin/nutus"), Personality::Cli);
        assert_eq!(personality("/usr/local/bin/nutus-gpg"), Personality::Gpg);
        assert_eq!(personality("nutus-native-host"), Personality::NativeHost);
        assert_eq!(personality("/x/nutus-ssh-keygen"), Personality::SshKeygen);
        assert_eq!(
            personality("nutus-native-host.exe"),
            Personality::NativeHost
        );
    }

    #[test]
    fn cli_parses() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
