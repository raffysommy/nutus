// SPDX-License-Identifier: GPL-3.0-or-later
//! The approval policy (DESIGN.md, "Approval policy"): pure functions of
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
