// SPDX-License-Identifier: GPL-3.0-or-later
//! `nutus ssh setup`: points every host in `~/.ssh/config` at the nutus
//! agent, in a marked block at the top of the file (ssh uses the first value
//! it finds, so the block wins over any later `IdentityAgent`).

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const BEGIN: &str = "# Added by nutus (`nutus ssh setup`): SSH keys on your phone for every host.";
const REMOVE: &str = "# Remove with `nutus ssh setup --remove`.";
const END: &str = "# End of nutus";

/// The block for an agent socket at `socket`.
#[must_use]
pub fn block(socket: &Path) -> String {
    format!(
        "{BEGIN}\n{REMOVE}\nIdentityAgent \"{}\"\n{END}\n",
        socket.display()
    )
}

/// `text` without the nutus block (if any), and whether there was one.
#[must_use]
pub fn without_block(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut inside = false;
    let mut found = false;
    for line in text.split_inclusive('\n') {
        let l = line.trim_end();
        if !inside && l == BEGIN {
            inside = true;
            found = true;
            continue;
        }
        if inside {
            if l == END {
                inside = false;
            }
            continue;
        }
        out.push_str(line);
    }
    if inside {
        // No end marker: keep the file as it was rather than guess.
        return (text.to_owned(), false);
    }
    // The blank line the block was separated by.
    if found && out.starts_with('\n') {
        out.remove(0);
    }
    (out, found)
}

/// `text` with the nutus block at the top (replacing an older one).
#[must_use]
pub fn with_block(text: &str, socket: &Path) -> String {
    let (rest, _) = without_block(text);
    if rest.is_empty() {
        block(socket)
    } else {
        format!("{}\n{rest}", block(socket))
    }
}

/// The user's `~/.ssh/config`.
pub fn path(home: &Path) -> PathBuf {
    home.join(".ssh").join("config")
}

/// What [`apply`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Added,
    Updated,
    Unchanged,
    Removed,
    NotPresent,
}

/// Adds (or with `remove`, takes out) the block in the file at `config`,
/// keeping a copy of the previous file next to it as `config.nutus-backup`.
pub fn apply(config: &Path, socket: &Path, remove: bool) -> std::io::Result<Outcome> {
    let old = match fs::read_to_string(config) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let text = old.as_deref().unwrap_or("");
    let (new, outcome) = if remove {
        let (rest, found) = without_block(text);
        (
            rest,
            if found {
                Outcome::Removed
            } else {
                Outcome::NotPresent
            },
        )
    } else {
        let new = with_block(text, socket);
        let outcome = if new == text {
            Outcome::Unchanged
        } else if without_block(text).1 {
            Outcome::Updated
        } else {
            Outcome::Added
        };
        (new, outcome)
    };
    if matches!(outcome, Outcome::Unchanged | Outcome::NotPresent) {
        return Ok(outcome);
    }
    let dir = config.parent().unwrap_or(Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    // ssh refuses a config others can write: keep the old mode, else 0600.
    let mode = fs::metadata(config).map_or(0o600, |m| m.permissions().mode() & 0o777);
    if let Some(old) = &old {
        let backup = config.with_file_name("config.nutus-backup");
        write(&backup, old, mode)?;
    }
    let tmp = config.with_file_name("config.nutus-tmp");
    write(&tmp, &new, mode)?;
    fs::rename(&tmp, config)?;
    Ok(outcome)
}

fn write(path: &Path, text: &str, mode: u32) -> std::io::Result<()> {
    let _ = fs::remove_file(path);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOCK: &str = "/run/user/1000/nutus/agent.sock";

    #[test]
    fn adds_on_top_and_replaces() {
        let user = "Host *\n\tIdentityAgent ~/.1password/agent.sock\n";
        let once = with_block(user, Path::new(SOCK));
        assert!(once.starts_with(BEGIN));
        assert!(once.contains(&format!("IdentityAgent \"{SOCK}\"\n{END}\n\nHost *\n")));
        // Idempotent, and a new socket path replaces the old block.
        assert_eq!(with_block(&once, Path::new(SOCK)), once);
        let moved = with_block(&once, Path::new("/tmp/a b/agent.sock"));
        assert_eq!(moved.matches(BEGIN).count(), 1);
        assert!(moved.contains("IdentityAgent \"/tmp/a b/agent.sock\""));
        // Removing gives back the user's file exactly.
        assert_eq!(without_block(&once), (user.to_owned(), true));
    }

    #[test]
    fn empty_file_and_unterminated_block() {
        assert_eq!(with_block("", Path::new(SOCK)), block(Path::new(SOCK)));
        assert_eq!(
            without_block(&block(Path::new(SOCK))),
            (String::new(), true)
        );
        let broken = format!("{BEGIN}\nIdentityAgent x\nHost a\n");
        assert_eq!(without_block(&broken), (broken.clone(), false));
    }

    #[test]
    fn apply_keeps_a_backup_and_the_mode() {
        let dir = std::env::temp_dir().join(format!("nutus-ssh-config-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let config = path(&dir);
        let sock = Path::new(SOCK);
        assert_eq!(apply(&config, sock, true).unwrap(), Outcome::NotPresent);
        assert_eq!(apply(&config, sock, false).unwrap(), Outcome::Added);
        assert_eq!(
            fs::metadata(config.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        fs::write(&config, "Host x\n  User y\n").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(apply(&config, sock, false).unwrap(), Outcome::Added);
        assert_eq!(apply(&config, sock, false).unwrap(), Outcome::Unchanged);
        assert_eq!(
            fs::metadata(&config).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::read_to_string(config.with_file_name("config.nutus-backup")).unwrap(),
            "Host x\n  User y\n"
        );
        assert_eq!(apply(&config, sock, true).unwrap(), Outcome::Removed);
        assert_eq!(fs::read_to_string(&config).unwrap(), "Host x\n  User y\n");
        fs::remove_dir_all(&dir).unwrap();
    }
}
