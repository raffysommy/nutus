// SPDX-License-Identifier: GPL-3.0-or-later
//! The approval policy (docs/design/keys-and-approvals.md): pure functions of
//! facts the phone supplies, so both platforms and the tests agree on them.

/// How a request reached the phone. Open for later transports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[non_exhaustive]
pub enum Via {
    Ble,
    Ntfy,
}

/// What the phone does with a request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum Decision {
    /// Answer without asking, with a silent notification and an audit entry.
    Allow,
    /// Ask the user (biometric or device credential) first.
    Ask { why: String },
    /// Refuse without asking.
    Refuse { why: String },
}

/// Defaults: TOTP codes per account and hour before the phone asks, and the
/// unlock window that allows automatic codes.
pub const TOTP_CODES_PER_HOUR: u32 = 6;
pub const UNLOCK_WINDOW_SECS: u64 = 3600;

/// Facts for one TOTP request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct TotpFacts {
    pub via: Via,
    /// The request's origin is on the account's allow-list (exact match of
    /// normalised origins).
    pub origin_allowed: bool,
    /// Seconds since the last screen unlock or biometric; `None` if unknown
    /// (for example after the service restarted while locked).
    pub since_unlock: Option<u64>,
    /// "Only if the phone was unlocked in the last N seconds"; normally
    /// [`UNLOCK_WINDOW_SECS`].
    pub unlock_window: u64,
    /// Codes already returned for this account in the past hour.
    pub codes_last_hour: u32,
    /// Automatic approvals are paused (kill switch).
    pub paused: bool,
}

/// TOTP: BLE only, allow-listed origins only, automatic while the phone was
/// recently unlocked and under the rate limit, otherwise ask.
#[must_use]
pub fn totp(f: &TotpFacts) -> Decision {
    if f.via != Via::Ble {
        return Decision::Refuse {
            why: "TOTP codes are given only over Bluetooth".into(),
        };
    }
    if !f.origin_allowed {
        return Decision::Refuse {
            why: "site not on this account's allow-list".into(),
        };
    }
    let ask = |why: &str| Decision::Ask { why: why.into() };
    if f.paused {
        return ask("automatic approvals are paused");
    }
    if f.codes_last_hour >= TOTP_CODES_PER_HOUR {
        return ask("more than 6 codes in the past hour");
    }
    match f.since_unlock {
        Some(s) if s <= f.unlock_window => Decision::Allow,
        _ => ask("phone not unlocked recently"),
    }
}

/// Signatures per 10 minutes before the phone asks, whatever the rule.
pub const SIGNATURES_PER_10_MIN: u32 = 200;

/// Facts for one SSH authentication (`ssh.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SshFacts {
    pub via: Via,
    pub protection: crate::msg::Protection,
    /// The destination verified through `session-bind`: `Some(true)` if its
    /// host key is in this key's known hosts, `Some(false)` if new, `None`
    /// if the destination is unknown.
    pub known_host: Option<bool>,
    /// The agent was forwarded through at least one host.
    pub forwarded: bool,
    /// A trust-always rule of this key matches the verified destination.
    pub trusted: bool,
    pub since_unlock: Option<u64>,
    pub unlock_window: u64,
    /// Signatures this phone made in the past 10 minutes (all keys).
    pub signs_last_10_min: u32,
    pub paused: bool,
    /// Seconds since the user approved this key for this verified host over
    /// ntfy, if ever.
    pub since_host_approval: Option<u64>,
}

/// After an approval over ntfy, the same key and verified host are allowed
/// for this long ("Ask, then 5 minutes for that key and host").
pub const SSH_NTFY_WINDOW_SECS: u64 = 300;

/// SSH authentication (docs/design/keys-and-approvals.md):
///
/// - OpenPGP signatures other than over a document (certifications, key
///   bindings, revocations): always ask, whatever the windows say.
/// - Paused or over the rate limit: ask.
/// - Trust always (app-policy key, verified destination, not forwarded):
///   automatic over any transport.
/// - Per-use keys always ask (the Keystore requires it anyway).
/// - Unknown destination, new host or forwarded agent: ask, showing the
///   verified host key and hops.
/// - Known host over BLE: automatic if the phone was unlocked within the
///   window (window keys: the Keystore enforces the same hour), else ask.
/// - Known host over ntfy: automatic within 5 minutes of an approval for
///   this key and host, else ask (biometric).
#[must_use]
pub fn ssh(f: &SshFacts) -> Decision {
    use crate::msg::Protection;
    let ask = |why: &str| Decision::Ask { why: why.into() };
    if f.paused {
        return ask("automatic approvals are paused");
    }
    if f.signs_last_10_min >= SIGNATURES_PER_10_MIN {
        return ask("more than 200 signatures in 10 minutes");
    }
    if f.trusted && f.protection == Protection::AppPolicy && f.known_host.is_some() && !f.forwarded
    {
        return Decision::Allow;
    }
    if !matches!(f.protection, Protection::Window | Protection::AppPolicy) {
        return ask("this key asks every time");
    }
    match f.known_host {
        None => return ask("destination unknown"),
        Some(false) => return ask("new host"),
        Some(true) => {}
    }
    if f.forwarded {
        return ask("forwarded agent");
    }
    if f.via != Via::Ble {
        if f.since_host_approval
            .is_some_and(|s| s <= SSH_NTFY_WINDOW_SECS)
        {
            return Decision::Allow;
        }
        return ask("phone away");
    }
    match f.since_unlock {
        Some(s) if s <= f.unlock_window => Decision::Allow,
        _ => ask("phone not unlocked recently"),
    }
}

/// How long one approval of a Git signature lets further ones through, for
/// that laptop and key ("one approval opens 10 minutes").
pub const GIT_WINDOW_SECS: u64 = 600;

/// Inputs to the Git signature decision (SSHSIG with an allowed namespace,
/// later also OpenPGP).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct GitFacts {
    pub via: Via,
    pub protection: crate::msg::Protection,
    pub since_unlock: Option<u64>,
    pub unlock_window: u64,
    /// Seconds since the user last approved a signature with this key for
    /// this laptop, if ever.
    pub since_approval: Option<u64>,
    pub signs_last_10_min: u32,
    pub paused: bool,
    /// OpenPGP: the signature type the phone read from the hashed part;
    /// `None` for SSHSIG.
    pub signature_type: Option<u8>,
}

/// Git signatures (docs/design/keys-and-approvals.md):
///
/// - Paused or over the rate limit: ask.
/// - Per-use keys always ask.
/// - Within 10 minutes of an approval for this laptop and key: automatic
///   over any transport.
/// - Over BLE: automatic if the phone was unlocked within the window.
/// - Otherwise ask; the approval opens the 10-minute window.
#[must_use]
pub fn git(f: &GitFacts) -> Decision {
    use crate::msg::Protection;
    let ask = |why: &str| Decision::Ask { why: why.into() };
    if let Some(t) = f.signature_type
        && !crate::openpgp::is_document_signature(t)
    {
        return ask(&format!(
            "OpenPGP {} signature: changes or vouches for keys",
            crate::openpgp::signature_type_name(t)
        ));
    }
    if f.paused {
        return ask("automatic approvals are paused");
    }
    if f.signs_last_10_min >= SIGNATURES_PER_10_MIN {
        return ask("more than 200 signatures in 10 minutes");
    }
    if !matches!(f.protection, Protection::Window | Protection::AppPolicy) {
        return ask("this key asks every time");
    }
    if f.since_approval.is_some_and(|s| s <= GIT_WINDOW_SECS) {
        return Decision::Allow;
    }
    if f.via != Via::Ble {
        return ask("phone away");
    }
    match f.since_unlock {
        Some(s) if s <= f.unlock_window => Decision::Allow,
        _ => ask("phone not unlocked recently"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_rules() {
        use crate::msg::Protection;
        let base = GitFacts {
            via: Via::Ble,
            protection: Protection::AppPolicy,
            since_unlock: Some(60),
            unlock_window: UNLOCK_WINDOW_SECS,
            since_approval: None,
            signs_last_10_min: 0,
            paused: false,
            signature_type: None,
        };
        assert_eq!(git(&base), Decision::Allow);
        for t in [0x00, 0x01] {
            let doc = GitFacts {
                signature_type: Some(t),
                ..base.clone()
            };
            assert_eq!(git(&doc), Decision::Allow);
        }
        for t in [0x13, 0x18, 0x1f, 0x20, 0x28] {
            let key_change = GitFacts {
                signature_type: Some(t),
                since_approval: Some(1),
                ..base.clone()
            };
            assert!(matches!(git(&key_change), Decision::Ask { .. }));
        }
        let locked = GitFacts {
            since_unlock: Some(4000),
            ..base.clone()
        };
        assert!(matches!(git(&locked), Decision::Ask { .. }));
        assert!(matches!(
            git(&GitFacts {
                since_unlock: None,
                ..base.clone()
            }),
            Decision::Ask { .. }
        ));
        // An approval opens 10 minutes, then closes.
        assert_eq!(
            git(&GitFacts {
                since_approval: Some(600),
                ..locked.clone()
            }),
            Decision::Allow
        );
        assert!(matches!(
            git(&GitFacts {
                since_approval: Some(601),
                ..locked.clone()
            }),
            Decision::Ask { .. }
        ));
        // Away from the phone: only the window.
        let away = GitFacts {
            via: Via::Ntfy,
            ..base.clone()
        };
        assert!(matches!(git(&away), Decision::Ask { .. }));
        assert_eq!(
            git(&GitFacts {
                since_approval: Some(5),
                ..away
            }),
            Decision::Allow
        );
        // Per-use, paused and the rate limit always ask.
        for f in [
            GitFacts {
                protection: Protection::PerUse,
                since_approval: Some(1),
                ..base.clone()
            },
            GitFacts {
                paused: true,
                since_approval: Some(1),
                ..base.clone()
            },
            GitFacts {
                signs_last_10_min: 200,
                since_approval: Some(1),
                ..base.clone()
            },
        ] {
            assert!(matches!(git(&f), Decision::Ask { .. }), "{f:?}");
        }
    }

    fn facts() -> TotpFacts {
        TotpFacts {
            via: Via::Ble,
            origin_allowed: true,
            since_unlock: Some(60),
            unlock_window: UNLOCK_WINDOW_SECS,
            codes_last_hour: 0,
            paused: false,
        }
    }

    #[test]
    fn totp_rules() {
        assert_eq!(totp(&facts()), Decision::Allow);
        let refuse = |f: TotpFacts| matches!(totp(&f), Decision::Refuse { .. });
        let ask = |f: TotpFacts| matches!(totp(&f), Decision::Ask { .. });
        assert!(refuse(TotpFacts {
            via: Via::Ntfy,
            ..facts()
        }));
        assert!(refuse(TotpFacts {
            origin_allowed: false,
            paused: true,
            ..facts()
        }));
        assert!(ask(TotpFacts {
            paused: true,
            ..facts()
        }));
        assert!(ask(TotpFacts {
            codes_last_hour: 6,
            ..facts()
        }));
        assert_eq!(
            totp(&TotpFacts {
                codes_last_hour: 5,
                ..facts()
            }),
            Decision::Allow
        );
        assert!(ask(TotpFacts {
            since_unlock: Some(3601),
            ..facts()
        }));
        assert!(ask(TotpFacts {
            since_unlock: None,
            ..facts()
        }));
        assert!(ask(TotpFacts {
            since_unlock: Some(301),
            unlock_window: 300,
            ..facts()
        }));
    }

    fn ssh_facts() -> SshFacts {
        SshFacts {
            via: Via::Ble,
            protection: crate::msg::Protection::Window,
            known_host: Some(true),
            forwarded: false,
            trusted: false,
            since_unlock: Some(60),
            unlock_window: UNLOCK_WINDOW_SECS,
            signs_last_10_min: 0,
            paused: false,
            since_host_approval: None,
        }
    }

    #[test]
    fn ssh_over_ntfy() {
        let away = SshFacts {
            via: Via::Ntfy,
            ..ssh_facts()
        };
        let ask = |f: SshFacts| matches!(ssh(&f), Decision::Ask { .. });
        assert!(ask(away.clone()));
        // An approval for this key and host opens 5 minutes.
        for (s, allowed) in [(0, true), (300, true), (301, false)] {
            let f = SshFacts {
                since_host_approval: Some(s),
                ..away.clone()
            };
            assert_eq!(ssh(&f) == Decision::Allow, allowed, "{s}");
        }
        // Not for new hosts, forwarded agents, per-use keys, paused, or over the limit.
        for f in [
            SshFacts {
                known_host: Some(false),
                ..away.clone()
            },
            SshFacts {
                known_host: None,
                ..away.clone()
            },
            SshFacts {
                forwarded: true,
                ..away.clone()
            },
            SshFacts {
                protection: crate::msg::Protection::PerUse,
                ..away.clone()
            },
            SshFacts {
                paused: true,
                ..away.clone()
            },
            SshFacts {
                signs_last_10_min: 200,
                ..away.clone()
            },
        ] {
            assert!(ask(SshFacts {
                since_host_approval: Some(1),
                ..f
            }));
        }
        // The window is ntfy's: over BLE the unlock rule still applies.
        assert!(ask(SshFacts {
            since_host_approval: Some(1),
            since_unlock: None,
            ..ssh_facts()
        }));
    }

    #[test]
    fn ssh_rules() {
        use crate::msg::Protection;
        let ask = |f: SshFacts| matches!(ssh(&f), Decision::Ask { .. });
        assert_eq!(ssh(&ssh_facts()), Decision::Allow);
        assert_eq!(
            ssh(&SshFacts {
                protection: Protection::AppPolicy,
                ..ssh_facts()
            }),
            Decision::Allow
        );
        assert!(ask(SshFacts {
            protection: Protection::PerUse,
            ..ssh_facts()
        }));
        assert!(ask(SshFacts {
            protection: Protection::Other("x".into()),
            ..ssh_facts()
        }));
        assert!(ask(SshFacts {
            known_host: None,
            ..ssh_facts()
        }));
        assert!(ask(SshFacts {
            known_host: Some(false),
            ..ssh_facts()
        }));
        assert!(ask(SshFacts {
            forwarded: true,
            ..ssh_facts()
        }));
        assert!(ask(SshFacts {
            via: Via::Ntfy,
            ..ssh_facts()
        }));
        assert!(ask(SshFacts {
            since_unlock: Some(3601),
            ..ssh_facts()
        }));
        assert!(ask(SshFacts {
            since_unlock: None,
            ..ssh_facts()
        }));
        assert!(ask(SshFacts {
            paused: true,
            ..ssh_facts()
        }));
        assert!(ask(SshFacts {
            signs_last_10_min: 200,
            ..ssh_facts()
        }));
        // Trust always: app-policy keys, verified and not forwarded, any
        // transport, even long after an unlock; still paused and limited.
        let trusted = SshFacts {
            protection: Protection::AppPolicy,
            trusted: true,
            via: Via::Ntfy,
            since_unlock: None,
            ..ssh_facts()
        };
        assert_eq!(ssh(&trusted), Decision::Allow);
        assert!(ask(SshFacts {
            protection: Protection::Window,
            ..trusted.clone()
        }));
        assert!(ask(SshFacts {
            known_host: None,
            ..trusted.clone()
        }));
        assert!(ask(SshFacts {
            forwarded: true,
            ..trusted.clone()
        }));
        assert!(ask(SshFacts {
            paused: true,
            ..trusted.clone()
        }));
        assert!(ask(SshFacts {
            signs_last_10_min: 200,
            ..trusted
        }));
    }
}
