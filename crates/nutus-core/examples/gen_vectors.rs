// SPDX-License-Identifier: GPL-3.0-or-later
//! Writes `protocol/vectors/*.json`, or with `--check` fails if they differ
//! from what the current code generates.
//!
//! cargo run -p nutus-core --features test-vectors --example gen_vectors [-- --check]

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let check = std::env::args().any(|a| a == "--check");
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../protocol/vectors");
    let files = match nutus_core::vectors::generate_all() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("generation failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut stale = false;
    for (name, json) in files {
        let path = dir.join(name);
        if check {
            if std::fs::read_to_string(&path).ok().as_deref() != Some(json.as_str()) {
                eprintln!(
                    "{} is stale: regenerate the vectors and review the diff",
                    path.display()
                );
                stale = true;
            }
        } else if let Err(e) = std::fs::write(&path, json) {
            eprintln!("{}: {e}", path.display());
            return ExitCode::FAILURE;
        } else {
            println!("wrote {}", path.display());
        }
    }
    if stale {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
