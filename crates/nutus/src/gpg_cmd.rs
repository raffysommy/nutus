// SPDX-License-Identifier: GPL-3.0-or-later
//! `nutus gpg …` and the `nutus-gpg` shim (docs/design/features.md,
//! "OpenPGP signatures").

use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use nutus::api::{self, KeyView, Request};
use nutus::gpg::{self, Entry, Store};
use nutus::store::Paths;
use nutus_core::msg::Alg;
use nutus_core::openpgp::{self, PgpRequest, PublicKey, SigBuilder};
use zeroize::Zeroizing;

use crate::{Error, api_ok, git_output};

/// Largest document signed (Git commits and tags are far smaller).
const MAX_DATA: u64 = 64 * 1024 * 1024;
/// Largest secret key export read.
const MAX_EXPORT: u64 = 1024 * 1024;
/// The shim's link in the data directory, set as `gpg.program`.
pub const GPG_LINK: &str = "nutus-gpg";

fn now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX))
        .unwrap_or_default()
}

/// Asks the phone to sign: it gets the hashed part and the paused hash,
/// reads the signature type and finishes the hash itself. Returns the raw
/// signature, checked against the key and the digest computed here.
async fn phone_sign(
    paths: &Paths,
    entry: &Entry,
    key: &PublicKey,
    builder: &SigBuilder,
    req: &PgpRequest,
    context: Vec<(String, String)>,
) -> Result<Vec<u8>, Error> {
    let hash = builder.hash().name();
    let r = api_ok(
        api::call(
            &paths.socket(),
            &Request::PgpSign {
                key: entry.key_id.clone(),
                hashed_part: hex::encode(&req.hashed_part),
                hash: hash.into(),
                state: req.state.clone(),
                context,
            },
        )
        .await?,
    )?;
    let raw = hex::decode(r.signature.unwrap_or_default())
        .map_err(|_| "the daemon returned no signature")?;
    let input = openpgp::sign_input(key.alg.clone(), hash, &req.digest)?;
    if !openpgp::verify_raw(&key.alg, &hex::decode(&entry.spki)?, &input, &raw) {
        return Err("the phone's signature does not verify with this key".into());
    }
    Ok(raw)
}

// --- nutus-gpg ------------------------------------------------------------

/// `nutus-gpg`: makes detached signatures with the phone; runs the real
/// `gpg` for everything else (verification, key listing).
pub fn shim() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = gpg::parse_args(&args);
    if parsed.pass_through {
        return pass_through();
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("nutus-gpg: {e}");
            return ExitCode::from(2);
        }
    };
    match rt.block_on(detach_sign(&parsed)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nutus-gpg: {e}");
            ExitCode::from(2)
        }
    }
}

fn pass_through() -> ExitCode {
    let Some(program) = gpg::real_gpg() else {
        eprintln!("nutus-gpg: gpg is not installed; it is needed to verify signatures");
        return ExitCode::from(2);
    };
    let mut cmd = std::process::Command::new(&program);
    cmd.args(std::env::args_os().skip(1));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = cmd.exec();
        eprintln!("nutus-gpg: cannot run {}: {e}", program.display());
        ExitCode::from(2)
    }
    #[cfg(not(unix))]
    match cmd.status() {
        Ok(s) => ExitCode::from(u8::try_from(s.code().unwrap_or(2)).unwrap_or(2)),
        Err(e) => {
            eprintln!("nutus-gpg: cannot run {}: {e}", program.display());
            ExitCode::from(2)
        }
    }
}

async fn detach_sign(a: &gpg::GpgArgs) -> Result<(), Error> {
    let paths = Paths::discover()?;
    let entries = Store::new(&paths.config).entries()?;
    let entry = gpg::resolve(&entries, a.local_user.as_deref())?;
    let key = entry.public_key()?;
    let mut data = Vec::new();
    std::io::stdin().take(MAX_DATA).read_to_end(&mut data)?;
    let created = now();
    let builder = SigBuilder::binary(&key, created);
    let req = builder.request_document(&data)?;
    let raw = phone_sign(
        &paths,
        entry,
        &key,
        &builder,
        &req,
        gpg::reported_context(&data),
    )
    .await?;
    let packet = builder.packet(&req.digest, &raw)?;
    let mut out = std::io::stdout().lock();
    if a.armor {
        out.write_all(openpgp::armor(openpgp::ARMOR_SIGNATURE, &packet).as_bytes())?;
    } else {
        out.write_all(&packet)?;
    }
    out.flush()?;
    let status = gpg::status_lines(&key, builder.hash().id(), created);
    match a.status_fd {
        Some(1) => out.write_all(status.as_bytes())?,
        Some(_) => std::io::stderr().write_all(status.as_bytes())?,
        None => {}
    }
    Ok(())
}

// --- nutus gpg ------------------------------------------------------------

pub async fn list(paths: &Paths) -> Result<(), Error> {
    let entries = Store::new(&paths.config).entries()?;
    if entries.is_empty() {
        println!("{}", gpg::NO_KEYS);
    }
    for e in entries {
        println!("{}  {}  {}", e.fingerprint, e.label, e.user_ids.join(", "));
    }
    Ok(())
}

async fn phone_keys(paths: &Paths) -> Result<Vec<KeyView>, Error> {
    let r = api_ok(api::call(&paths.socket(), &Request::Keys).await?)?;
    Ok(r.keys.unwrap_or_default())
}

/// The phone's `openpgp` key named by label or id prefix (or the only one).
fn choose_phone_key(keys: Vec<KeyView>, wanted: Option<&str>) -> Result<KeyView, Error> {
    let mut keys: Vec<KeyView> = keys
        .into_iter()
        .filter(|k| k.purpose == "openpgp")
        .collect();
    if let Some(w) = wanted {
        keys.retain(|k| k.label == w || k.id.starts_with(&w.to_ascii_lowercase()));
    }
    match keys.len() {
        1 => Ok(keys.remove(0)),
        0 => Err(
            "no matching OpenPGP key on the phone: create one in the app (purpose OpenPGP)".into(),
        ),
        _ => Err("several OpenPGP keys on the phone: pass --key LABEL".into()),
    }
}

pub async fn init(
    paths: &Paths,
    wanted: Option<&str>,
    name: &str,
    email: &str,
) -> Result<(), Error> {
    let k = choose_phone_key(phone_keys(paths).await?, wanted)?;
    let spki = k
        .spki
        .clone()
        .ok_or("the phone did not send the public key")?;
    // The phone stores the creation time once: the fingerprint never changes.
    let created = u32::try_from(k.created).map_err(|_| "creation time out of range")?;
    let key = PublicKey::from_spki(Alg::from_text(&k.alg), &hex::decode(&spki)?, created)?;
    let user_id = format!("{name} <{email}>");
    let entry = Entry {
        fingerprint: key.fingerprint_hex(),
        key_id: k.id.clone(),
        label: k.label.clone(),
        alg: k.alg.clone(),
        spki,
        created,
        user_ids: vec![user_id.clone()],
    };
    println!(
        "Key: {} ({}), fingerprint {}",
        k.label, k.alg, entry.fingerprint
    );
    println!("Approve the certification on the phone");
    let builder = SigBuilder::certification(&key, now());
    let req = builder.request_user_id(&key, &user_id)?;
    let context = vec![
        ("client".to_owned(), "nutus gpg init".to_owned()),
        ("object".to_owned(), "certification".to_owned()),
        ("user ID".to_owned(), user_id.clone()),
    ];
    let raw = phone_sign(paths, &entry, &key, &builder, &req, context).await?;
    let cert = openpgp::certificate(&key, &user_id, &builder.packet(&req.digest, &raw)?);
    let armored = openpgp::armor(openpgp::ARMOR_PUBLIC_KEY, &cert);
    let store = Store::new(&paths.config);
    store.save(&entry, &armored)?;
    println!(
        "Certificate for {user_id} written to {}",
        store.cert_path(&entry.fingerprint).display()
    );
    next_steps(&entry);
    Ok(())
}

fn next_steps(entry: &Entry) {
    println!(
        "Next:\n  nutus gpg setup            # Git signs with nutus-gpg\n  \
         nutus gpg export | gh gpg-key add -   # or paste it in GitHub, Settings, SSH and GPG keys\n\
         GitHub shows Verified when the committer email is in the user ID: {}",
        entry.user_ids.join(", ")
    );
}

pub async fn export(paths: &Paths, wanted: Option<&str>) -> Result<(), Error> {
    let store = Store::new(&paths.config);
    let entries = store.entries()?;
    let entry = gpg::resolve(&entries, wanted)?;
    print!("{}", store.cert(&entry.fingerprint)?);
    Ok(())
}

pub async fn import(
    paths: &Paths,
    file: &Path,
    wanted: Option<&str>,
    protection: &str,
    label: Option<String>,
) -> Result<(), Error> {
    let meta = std::fs::metadata(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if meta.len() > MAX_EXPORT {
        return Err(format!("{}: too large for a key export", file.display()).into());
    }
    let data = Zeroizing::new(std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?);
    let ring = openpgp::read_secret_keys(&data)?;
    let entry = match wanted {
        Some(w) => {
            let w = w.trim_start_matches("0x").to_ascii_uppercase();
            ring.keys
                .iter()
                .find(|k| k.fingerprint.ends_with(&w))
                .ok_or_else(|| format!("no key {w} in {}", file.display()))?
        }
        None => &ring.keys[0],
    };
    let uid = ring.user_ids.first().cloned().unwrap_or_default();
    println!(
        "{} {} key {}{}",
        if entry.primary { "Primary" } else { "Subkey" },
        entry.alg.as_ref().map_or("unsupported", Alg::as_str),
        entry.fingerprint,
        if uid.is_empty() {
            String::new()
        } else {
            format!(" ({uid})")
        }
    );
    let unlocked = entry.unlock(|| {
        rpassword::prompt_password(format!("Passphrase for {uid}: "))
            .map(Zeroizing::new)
            .map_err(|e| openpgp::OpenPgpError::Packet(format!("cannot read the passphrase: {e}")))
    })?;
    let label = label.unwrap_or_else(|| {
        if uid.is_empty() {
            entry.fingerprint.clone()
        } else {
            uid.clone()
        }
    });
    println!("Approve the import on the phone");
    let r = api_ok(
        api::call(
            &paths.socket(),
            &Request::Import {
                pkcs8: api::SecretHex(hex::encode(&*unlocked.pkcs8)),
                purpose: "openpgp".into(),
                protection: protection.into(),
                label: label.clone(),
                created: Some(u64::from(entry.created)),
            },
        )
        .await?,
    )?;
    drop(unlocked);
    let imported = r.key.ok_or("the daemon returned no key")?;
    // Rebuild the fingerprint from what the phone now holds.
    let k = phone_keys(paths)
        .await?
        .into_iter()
        .find(|k| k.id == imported.id)
        .ok_or("the imported key is not listed by the phone")?;
    let spki = k
        .spki
        .clone()
        .ok_or("the phone did not send the public key")?;
    let created = u32::try_from(k.created).map_err(|_| "creation time out of range")?;
    let key = PublicKey::from_spki(Alg::from_text(&k.alg), &hex::decode(&spki)?, created)?;
    if key.fingerprint_hex() != entry.fingerprint {
        return Err(format!(
            "the phone's key has fingerprint {}, not {}: do not use it for OpenPGP",
            key.fingerprint_hex(),
            entry.fingerprint
        )
        .into());
    }
    let stored = Entry {
        fingerprint: entry.fingerprint.clone(),
        key_id: k.id,
        label: k.label,
        alg: k.alg,
        spki,
        created,
        user_ids: ring.user_ids.clone(),
    };
    Store::new(&paths.config).save(
        &stored,
        &openpgp::armor(openpgp::ARMOR_PUBLIC_KEY, &ring.public_cert),
    )?;
    println!(
        "Imported: stored in {}, protection {}; fingerprint kept: {}",
        imported.storage, imported.protection, stored.fingerprint
    );
    println!(
        "The secret is still in your GnuPG keyring; once signing works, remove it with\n  \
         gpg --delete-secret-keys {}",
        stored.fingerprint
    );
    next_steps(&stored);
    Ok(())
}

pub async fn setup(
    paths: &Paths,
    wanted: Option<&str>,
    local: bool,
    dry_run: bool,
) -> Result<(), Error> {
    let store = Store::new(&paths.config);
    let entries = store.entries()?;
    let entry = gpg::resolve(&entries, wanted)?;
    let dirs = directories::ProjectDirs::from("", "", "nutus").ok_or("no home directory")?;
    let program = dirs.data_dir().join(GPG_LINK);
    let scope = if local { "--local" } else { "--global" };
    let settings = [
        ("gpg.format", "openpgp".to_owned()),
        ("gpg.program", program.display().to_string()),
        ("user.signingkey", entry.fingerprint.clone()),
        ("commit.gpgsign", "true".to_owned()),
        ("tag.gpgsign", "true".to_owned()),
    ];
    println!("Key: {} ({})", entry.fingerprint, entry.user_ids.join(", "));
    if dry_run {
        println!("Would link {} -> this nutus binary", program.display());
        for (name, value) in &settings {
            println!("Would run: git config {scope} {name} {value:?}");
        }
        println!("Would import the certificate into your GnuPG keyring (for verification)");
        return Ok(());
    }
    let exe = std::env::current_exe()?.canonicalize()?;
    if let Some(dir) = program.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if program.symlink_metadata().is_ok() {
        std::fs::remove_file(&program)?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&exe, &program)?;
    for (name, value) in &settings {
        git_output(&["config", scope, name, value])?;
    }
    // Git verifies with gpg: it needs the public key.
    match gpg::real_gpg() {
        Some(g) => {
            let mut child = std::process::Command::new(g)
                .args(["--batch", "--quiet", "--import"])
                .stdin(std::process::Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(store.cert(&entry.fingerprint)?.as_bytes())?;
            }
            if !child.wait()?.success() {
                eprintln!(
                    "note: gpg could not import the certificate; git log --show-signature will not verify"
                );
            }
        }
        None => eprintln!("note: gpg is not installed; Git cannot verify signatures locally"),
    }
    println!(
        "Git now signs {} commits and tags with OpenPGP through the phone.",
        if local {
            "this repository's"
        } else {
            "all your"
        }
    );
    Ok(())
}
