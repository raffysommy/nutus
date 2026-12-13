// SPDX-License-Identifier: GPL-3.0-or-later
//! `nutus`: one binary, dispatched by argv[0] to the daemon/CLI, the
//! `gpg.program` shim (`nutus-gpg`) and the native messaging host
//! (`nutus-native-host`). Phase 0 has only the dispatch.

use std::path::Path;
use std::process::ExitCode;

#[derive(Debug, PartialEq, Eq)]
enum Personality {
    Cli,
    Gpg,
    NativeHost,
}

fn personality(argv0: &str) -> Personality {
    let name = Path::new(argv0)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    match name {
        "nutus-gpg" => Personality::Gpg,
        "nutus-native-host" => Personality::NativeHost,
        _ => Personality::Cli,
    }
}

fn main() -> ExitCode {
    let argv0 = std::env::args().next().unwrap_or_default();
    let who = match personality(&argv0) {
        Personality::Cli => "nutus",
        Personality::Gpg => "nutus-gpg",
        Personality::NativeHost => "nutus-native-host",
    };
    eprintln!("{who} {}: not implemented yet", env!("CARGO_PKG_VERSION"));
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_on_argv0() {
        assert_eq!(personality("/usr/bin/nutus"), Personality::Cli);
        assert_eq!(personality("/usr/local/bin/nutus-gpg"), Personality::Gpg);
        assert_eq!(personality("nutus-native-host"), Personality::NativeHost);
        assert_eq!(
            personality("nutus-native-host.exe"),
            Personality::NativeHost
        );
    }
}
