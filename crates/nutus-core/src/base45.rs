// SPDX-License-Identifier: GPL-3.0-or-later
//! Base45 (RFC 9285), used to put the pairing QR code's CBOR into a QR
//! code's alphanumeric mode.

const ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Base45 decoding error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid base45 text")]
pub struct Base45Error;

#[must_use]
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(2) * 3);
    let mut push = |v: usize| out.push(char::from(ALPHABET[v]));
    for chunk in data.chunks(2) {
        match *chunk {
            [a, b] => {
                let n = usize::from(a) * 256 + usize::from(b);
                push(n % 45);
                push(n / 45 % 45);
                push(n / 2025);
            }
            [a] => {
                let n = usize::from(a);
                push(n % 45);
                push(n / 45);
            }
            _ => {}
        }
    }
    out
}

pub fn decode(text: &str) -> Result<Vec<u8>, Base45Error> {
    let digits = text
        .bytes()
        .map(|c| ALPHABET.iter().position(|&a| a == c).ok_or(Base45Error))
        .collect::<Result<Vec<usize>, _>>()?;
    let mut out = Vec::with_capacity(digits.len() / 3 * 2 + 1);
    for chunk in digits.chunks(3) {
        match *chunk {
            [c, d, e] => {
                let n = c + d * 45 + e * 2025;
                let [hi, lo] = u16::try_from(n).map_err(|_| Base45Error)?.to_be_bytes();
                out.extend_from_slice(&[hi, lo]);
            }
            [c, d] => {
                let n = c + d * 45;
                out.push(u8::try_from(n).map_err(|_| Base45Error)?);
            }
            _ => return Err(Base45Error),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 9285 §4.
    const RFC: [(&str, &str); 4] = [
        ("AB", "BB8"),
        ("Hello!!", "%69 VD92EX0"),
        ("base-45", "UJCLQE7W581"),
        ("ietf!", "QED8WEX0"),
    ];

    #[test]
    fn rfc_examples() {
        for (plain, enc) in RFC {
            assert_eq!(encode(plain.as_bytes()), enc);
            assert_eq!(decode(enc).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn rejects_invalid() {
        assert!(decode("GGW").is_err()); // 65536 + ..., out of range
        assert!(decode("A").is_err());
        assert!(decode("ab").is_err()); // lower case is not in the alphabet
    }

    #[test]
    fn round_trip_all_lengths() {
        let data: Vec<u8> = (0..=255).collect();
        for n in 0..data.len() {
            assert_eq!(decode(&encode(&data[..n])).unwrap(), &data[..n]);
        }
    }
}
