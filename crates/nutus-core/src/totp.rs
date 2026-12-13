// SPDX-License-Identifier: GPL-3.0-or-later
//! TOTP (RFC 6238) without the HMAC: the phone computes the HMAC in its
//! Keystore, where the secret stays; this module parses `otpauth://` URIs,
//! derives the counter and truncates the HMAC to a code. It also normalises
//! the origins an account is allowed on.

use zeroize::Zeroizing;

use crate::msg::Alg;

/// Default and allowed parameters (RFC 6238 and the Key Uri Format).
pub const DEFAULT_PERIOD: u32 = 30;
pub const DEFAULT_DIGITS: u32 = 6;
/// Below this many seconds of validity the next code is returned instead.
pub const MIN_VALIDITY: u32 = 5;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TotpError {
    #[error("not an otpauth://totp URI")]
    NotTotp,
    #[error("the secret is missing or not valid base32")]
    BadSecret,
    #[error("unsupported algorithm {0}")]
    BadAlgorithm(String),
    #[error("digits must be 6 to 8")]
    BadDigits,
    #[error("period must be 1 to 300 seconds")]
    BadPeriod,
    #[error("bad percent-encoding")]
    BadEncoding,
    #[error("not an https origin: {0}")]
    BadOrigin(String),
}

/// A parsed `otpauth://totp/…` URI. The secret is zeroized on drop and
/// redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Otpauth {
    /// Issuer, from the `issuer` parameter or the label prefix; may be empty.
    pub issuer: String,
    /// Account name from the label (often an e-mail address); may be empty.
    pub account: String,
    pub secret: Zeroizing<Vec<u8>>,
    /// `HmacSha1`, `HmacSha256` or `HmacSha512`.
    pub alg: Alg,
    pub digits: u32,
    pub period: u32,
}

impl std::fmt::Debug for Otpauth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Otpauth")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret", &"[redacted]")
            .field("alg", &self.alg)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish()
    }
}

/// Parses an `otpauth://totp/[issuer:]account?secret=…[&issuer=…]
/// [&algorithm=SHA1|SHA256|SHA512][&digits=6..8][&period=…]` URI.
pub fn parse_otpauth(uri: &str) -> Result<Otpauth, TotpError> {
    let uri = uri.trim();
    let rest = strip_prefix_ci(uri, "otpauth://totp/").ok_or(TotpError::NotTotp)?;
    let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
    let label = percent_decode(label)?;
    let (label_issuer, account) = match label.split_once(':') {
        Some((i, a)) => (i.trim().to_owned(), a.trim().to_owned()),
        None => (String::new(), label.trim().to_owned()),
    };
    let mut secret = None;
    let mut issuer = None;
    let mut alg = Alg::HmacSha1;
    let mut digits = DEFAULT_DIGITS;
    let mut period = DEFAULT_PERIOD;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = Zeroizing::new(percent_decode(v)?);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(decode_secret(&v)?),
            "issuer" => issuer = Some(v.trim().to_owned()),
            "algorithm" => {
                alg = match v.to_ascii_uppercase().as_str() {
                    "SHA1" => Alg::HmacSha1,
                    "SHA256" => Alg::HmacSha256,
                    "SHA512" => Alg::HmacSha512,
                    _ => return Err(TotpError::BadAlgorithm(v.to_string())),
                };
            }
            "digits" => {
                digits = v.parse().map_err(|_| TotpError::BadDigits)?;
                if !(6..=8).contains(&digits) {
                    return Err(TotpError::BadDigits);
                }
            }
            "period" => {
                period = v.parse().map_err(|_| TotpError::BadPeriod)?;
                if !(1..=300).contains(&period) {
                    return Err(TotpError::BadPeriod);
                }
            }
            _ => {}
        }
    }
    Ok(Otpauth {
        issuer: issuer.unwrap_or(label_issuer),
        account,
        secret: secret.ok_or(TotpError::BadSecret)?,
        alg,
        digits,
        period,
    })
}

/// Decodes a base32 secret as typed by a user or found in a URI: case and
/// spaces, hyphens and `=` padding are ignored. At least 10 bytes (80 bits).
pub fn decode_secret(text: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8));
    let mut buf: u64 = 0;
    let mut bits = 0u32;
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            b' ' | b'-' | b'=' => continue,
            _ => return Err(TotpError::BadSecret),
        };
        buf = (buf << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            #[allow(clippy::cast_possible_truncation)]
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    if out.len() < 10 {
        return Err(TotpError::BadSecret);
    }
    Ok(out)
}

/// The counter and remaining validity of the code to return at `unix_time`:
/// the current one, or the next when fewer than [`MIN_VALIDITY`] seconds
/// remain (so the user has time to submit it).
#[must_use]
pub fn code_time(unix_time: u64, period: u32) -> (u64, u32) {
    let p = u64::from(period.max(1));
    let counter = unix_time / p;
    #[allow(clippy::cast_possible_truncation)]
    let left = (p - unix_time % p) as u32;
    if left < MIN_VALIDITY && left < period {
        (counter + 1, left + period)
    } else {
        (counter, left)
    }
}

/// The 8-byte big-endian counter, the HMAC's message.
#[must_use]
pub fn counter_bytes(counter: u64) -> [u8; 8] {
    counter.to_be_bytes()
}

/// RFC 4226 dynamic truncation of an HMAC to `digits` decimal digits.
/// `None` if the HMAC is shorter than 20 bytes or digits is not 6 to 8.
#[must_use]
pub fn truncate(hmac: &[u8], digits: u32) -> Option<String> {
    if hmac.len() < 20 || !(6..=8).contains(&digits) {
        return None;
    }
    let offset = usize::from(hmac[hmac.len() - 1] & 0x0f);
    let b = hmac.get(offset..offset + 4)?;
    let bin = u32::from_be_bytes([b[0] & 0x7f, b[1], b[2], b[3]]);
    let code = bin % 10u32.pow(digits);
    Some(format!("{code:0width$}", width = digits as usize))
}

/// Normalises an origin as browsers serialise it: `https://host[:port]`,
/// lower-case host, no default port, no path. A bare host gets `https://`.
pub fn normalize_origin(text: &str) -> Result<String, TotpError> {
    let bad = || TotpError::BadOrigin(text.to_owned());
    let t = text.trim();
    let rest = match strip_prefix_ci(t, "https://") {
        Some(r) => r,
        None if !t.contains("://") => t,
        None => return Err(bad()),
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', '\\']) {
        return Err(bad());
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().map_err(|_| bad())?;
            (h, (port != 443).then_some(port))
        }
        None => (rest, None),
    };
    let host = host.to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    };
    if host.len() > 253 || !host.contains('.') || !host.split('.').all(label_ok) {
        return Err(bad());
    }
    Ok(match port {
        Some(p) => format!("https://{host}:{p}"),
        None => format!("https://{host}"),
    })
}

/// Origins to propose for a new account, from its issuer. The user confirms
/// or edits them; an empty list means "ask". (Entra ID tenants may use the
/// organisation's name as issuer: the user then adds the Microsoft login.)
#[must_use]
pub fn suggest_origins(issuer: &str) -> Vec<String> {
    const KNOWN: &[(&str, &[&str])] = &[
        (
            "microsoft",
            &[
                "https://login.microsoftonline.com",
                "https://login.live.com",
            ],
        ),
        ("github", &["https://github.com"]),
        ("gitlab", &["https://gitlab.com"]),
        ("google", &["https://accounts.google.com"]),
        ("amazon web services", &["https://signin.aws.amazon.com"]),
        ("aws", &["https://signin.aws.amazon.com"]),
        ("cloudflare", &["https://dash.cloudflare.com"]),
    ];
    let i = issuer.trim().to_ascii_lowercase();
    if let Some((_, o)) = KNOWN
        .iter()
        .find(|(k, _)| i == *k || i.starts_with(&format!("{k} ")))
    {
        return o.iter().map(|s| (*s).to_owned()).collect();
    }
    // An issuer that is itself a host name ("vpn.example.com").
    normalize_origin(&i).map(|o| vec![o]).unwrap_or_default()
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

fn percent_decode(s: &str) -> Result<String, TotpError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = s.get(i + 1..i + 3).ok_or(TotpError::BadEncoding)?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| TotpError::BadEncoding)?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| TotpError::BadEncoding)
}

/// HOTP over a secret held in memory, for vectors and tests only: the phone
/// computes the HMAC in its Keystore.
#[cfg(any(test, feature = "test-vectors"))]
#[must_use]
pub fn hotp_for_test(secret: &[u8], alg: &Alg, counter: u64, digits: u32) -> Option<String> {
    use hmac::{KeyInit, Mac};
    fn mac<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        let mut m = <M as KeyInit>::new_from_slice(key).ok()?;
        m.update(msg);
        Some(m.finalize().into_bytes().to_vec())
    }
    let msg = counter_bytes(counter);
    let h = match alg {
        Alg::HmacSha1 => mac::<hmac::Hmac<sha1::Sha1>>(secret, &msg)?,
        Alg::HmacSha256 => mac::<hmac::Hmac<sha2::Sha256>>(secret, &msg)?,
        Alg::HmacSha512 => mac::<hmac::Hmac<sha2::Sha512>>(secret, &msg)?,
        _ => return None,
    };
    truncate(&h, digits)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const RFC_SECRET_20: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1() {
        // RFC 6238 appendix B, 8 digits.
        for (t, code) in [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            let c = hotp_for_test(RFC_SECRET_20, &Alg::HmacSha1, t / 30, 8).unwrap();
            assert_eq!(c, code, "t={t}");
        }
    }

    #[test]
    fn parse_full_uri() {
        let o = parse_otpauth(
            "otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(o.issuer, "ACME Co");
        assert_eq!(o.account, "john.doe@email.com");
        assert_eq!(o.alg, Alg::HmacSha256);
        assert_eq!((o.digits, o.period), (8, 60));
        assert_eq!(o.secret.len(), 20);
        assert!(!format!("{o:?}").contains("HXDM"));
    }

    #[test]
    fn parse_defaults_and_errors() {
        let o = parse_otpauth("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!((o.issuer.as_str(), o.account.as_str()), ("", "alice"));
        assert_eq!((o.alg, o.digits, o.period), (Alg::HmacSha1, 6, 30));
        assert_eq!(
            parse_otpauth("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"),
            Err(TotpError::NotTotp)
        );
        assert_eq!(parse_otpauth("otpauth://totp/x"), Err(TotpError::BadSecret));
        assert_eq!(
            parse_otpauth("otpauth://totp/x?secret=JBSW"),
            Err(TotpError::BadSecret)
        );
        assert_eq!(
            parse_otpauth("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9"),
            Err(TotpError::BadDigits)
        );
        assert!(matches!(
            parse_otpauth("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5"),
            Err(TotpError::BadAlgorithm(_))
        ));
    }

    #[test]
    fn secret_forgiving() {
        let a = decode_secret("jbsw y3dp-ehpk 3pxp====").unwrap();
        let b = decode_secret("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(a, b);
        assert_eq!(&b[..], b"Hello!\xde\xad\xbe\xef");
        assert_eq!(decode_secret("JBSWY3DPEHPK3PX1"), Err(TotpError::BadSecret));
    }

    #[test]
    fn next_code_near_the_end() {
        assert_eq!(code_time(60, 30), (2, 30));
        assert_eq!(code_time(84, 30), (2, 6));
        assert_eq!(code_time(85, 30), (2, 5));
        assert_eq!(code_time(86, 30), (3, 34));
        assert_eq!(code_time(89, 30), (3, 31));
    }

    #[test]
    fn origins() {
        assert_eq!(
            normalize_origin("Login.MicrosoftOnline.com/").unwrap(),
            "https://login.microsoftonline.com"
        );
        assert_eq!(
            normalize_origin("https://example.com:443").unwrap(),
            "https://example.com"
        );
        assert_eq!(
            normalize_origin("https://example.com:8443").unwrap(),
            "https://example.com:8443"
        );
        for bad in [
            "http://example.com",
            "https://example.com/login",
            "https://user@example.com",
            "https://localhost",
            "https://exa_mple.com",
            "",
        ] {
            assert!(normalize_origin(bad).is_err(), "{bad}");
        }
        assert_eq!(
            suggest_origins("Microsoft"),
            vec![
                "https://login.microsoftonline.com",
                "https://login.live.com"
            ]
        );
        assert_eq!(
            suggest_origins("vpn.example.com"),
            vec!["https://vpn.example.com"]
        );
        assert!(suggest_origins("Contoso").is_empty());
    }

    #[test]
    fn truncation_bounds() {
        assert_eq!(truncate(&[0; 19], 6), None);
        assert_eq!(truncate(&[0; 20], 5), None);
        assert_eq!(truncate(&[0; 20], 6).unwrap(), "000000");
    }
}
