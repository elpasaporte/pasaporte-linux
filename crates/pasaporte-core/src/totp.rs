//! Time-based one-time passwords (RFC 6238), configured by an
//! `otpauth://totp/...` URI as authenticator apps and gopass write it.
//!
//! Only TOTP: HOTP needs a counter written back to the store after every use,
//! and this app never writes to the store.

use hmac::{EagerHash, Hmac, KeyInit, Mac};
use percent_encoding::percent_decode_str;
use zeroize::Zeroizing;

const DEFAULT_DIGITS: u32 = 6;
const DEFAULT_PERIOD: u64 = 30;
const SCHEME: &str = "otpauth://";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    /// `None` for an algorithm this cannot compute, rather than a wrong code.
    fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Some(Self::Sha1),
            "SHA256" | "SHA-256" => Some(Self::Sha256),
            "SHA512" | "SHA-512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// A configured generator. Its `Debug` leaves the secret out, and the secret
/// is wiped when it is dropped.
#[derive(Clone)]
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: Algorithm,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

impl std::fmt::Debug for Totp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Totp")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl Totp {
    /// `None` when [uri] is not a TOTP URI this can use.
    pub fn parse(uri: &str) -> Option<Self> {
        // Pasted secrets often keep the spaces they were displayed with.
        let uri = Zeroizing::new(uri.trim().replace(' ', "%20"));
        let rest = uri.get(..SCHEME.len()).filter(|s| s.eq_ignore_ascii_case(SCHEME)).map(|_| &uri[SCHEME.len()..])?;
        let (location, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (kind, label) = location.split_once('/').unwrap_or((location, ""));
        if !kind.eq_ignore_ascii_case("totp") {
            return None;
        }
        let mut secret = None;
        let mut digits = DEFAULT_DIGITS;
        let mut period = DEFAULT_PERIOD;
        let mut algorithm = Algorithm::Sha1;
        let mut issuer = None;
        for (key, value) in query.split('&').filter_map(|part| part.split_once('=')) {
            let value = Zeroizing::new(decode(value));
            match key.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(base32(&value)?),
                "digits" => digits = value.parse().ok().filter(|d| (6..=9).contains(d))?,
                "period" => period = value.parse().ok().filter(|&p| p > 0).unwrap_or(DEFAULT_PERIOD),
                "algorithm" => algorithm = Algorithm::parse(&value)?,
                "issuer" => issuer = Some(value.as_str().to_owned()),
                _ => {}
            }
        }
        let secret = secret.filter(|s: &Zeroizing<Vec<u8>>| !s.is_empty())?;
        let label = decode(label);
        let (label_issuer, account) = label.split_once(':').map_or(("", label.as_str()), |(i, a)| (i, a));
        Some(Self {
            secret,
            digits,
            period,
            algorithm,
            issuer: issuer.or_else(|| non_empty(label_issuer)),
            account: non_empty(account.trim_start()),
        })
    }

    /// The code at [unix_seconds].
    pub fn code(&self, unix_seconds: u64) -> String {
        let counter = (unix_seconds / self.period).to_be_bytes();
        let hash = match self.algorithm {
            Algorithm::Sha1 => hmac::<sha1::Sha1>(&self.secret, &counter),
            Algorithm::Sha256 => hmac::<sha2::Sha256>(&self.secret, &counter),
            Algorithm::Sha512 => hmac::<sha2::Sha512>(&self.secret, &counter),
        };
        let offset = usize::from(hash[hash.len() - 1] & 0x0f);
        let binary = u32::from_be_bytes([hash[offset] & 0x7f, hash[offset + 1], hash[offset + 2], hash[offset + 3]]);
        let code = binary % 10u32.pow(self.digits);
        format!("{code:0width$}", width = self.digits as usize)
    }

    /// Seconds until [code](Self::code) changes, for the countdown beside it.
    pub fn seconds_remaining(&self, unix_seconds: u64) -> u64 {
        self.period - unix_seconds % self.period
    }
}

/// [code] in two groups for reading aloud: `123 456`, `1234 5678`, `1234 56789`.
pub fn grouped(code: &str) -> String {
    let (head, tail) = code.split_at(code.len() / 2);
    if head.is_empty() { tail.to_owned() } else { format!("{head} {tail}") }
}

fn hmac<D: EagerHash>(key: &[u8], message: &[u8]) -> Vec<u8>
where
    Hmac<D>: KeyInit + Mac,
{
    let mut mac = Hmac::<D>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn decode(text: &str) -> String {
    percent_decode_str(&text.replace('+', " ")).decode_utf8_lossy().into_owned()
}

fn non_empty(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_owned())
}

/// RFC 4648 base32, forgiving of the spaces, dashes, lower case and missing
/// padding people paste.
fn base32(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(Vec::new());
    let mut buffer: u16 = 0;
    let mut bits = 0;
    for c in text.chars().filter(|c| !matches!(c, ' ' | '-' | '=')) {
        let value = ALPHABET.iter().position(|&a| char::from(a) == c.to_ascii_uppercase())?;
        // At most 7 bits wait in the buffer, so 5 more always fit.
        buffer = (buffer << 5) | u16::try_from(value).ok()?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(buffer >> bits).ok()?);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE32_NOPAD;

    fn uri(secret: &[u8], algorithm: &str) -> String {
        format!("otpauth://totp/RFC:test?secret={}&digits=8&algorithm={algorithm}", BASE32_NOPAD.encode(secret))
    }

    #[test]
    fn matches_the_rfc_6238_test_vectors() {
        // RFC 6238, appendix B: the seeds and the eight-digit codes.
        let sha1 = Totp::parse(&uri(b"12345678901234567890", "SHA1")).unwrap();
        let sha256 = Totp::parse(&uri(b"12345678901234567890123456789012", "SHA256")).unwrap();
        let sha512 = Totp::parse(&uri(b"1234567890123456789012345678901234567890123456789012345678901234", "SHA512")).unwrap();
        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        for (time, a, b, c) in vectors {
            assert_eq!(sha1.code(time), a, "SHA1 at {time}");
            assert_eq!(sha256.code(time), b, "SHA256 at {time}");
            assert_eq!(sha512.code(time), c, "SHA512 at {time}");
        }
    }

    #[test]
    fn reads_issuer_and_account_from_the_label() {
        let totp = Totp::parse("otpauth://totp/Example%20Co:alice%40example.com?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(totp.issuer.as_deref(), Some("Example Co"));
        assert_eq!(totp.account.as_deref(), Some("alice@example.com"));
        assert_eq!((totp.digits, totp.period, totp.algorithm), (6, 30, Algorithm::Sha1));

        let named = Totp::parse("otpauth://totp/Label:bob?secret=JBSWY3DPEHPK3PXP&issuer=Real").unwrap();
        assert_eq!(named.issuer.as_deref(), Some("Real"));
    }

    #[test]
    fn counts_down_to_the_next_period() {
        let totp = Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=60").unwrap();
        assert_eq!(totp.seconds_remaining(0), 60);
        assert_eq!(totp.seconds_remaining(59), 1);
        assert_eq!(totp.seconds_remaining(60), 60);
    }

    #[test]
    fn groups_a_code_for_reading() {
        assert_eq!(grouped("123456"), "123 456");
        assert_eq!(grouped("12345678"), "1234 5678");
        assert_eq!(grouped("123456789"), "1234 56789");
        assert_eq!(grouped(""), "");
    }

    #[test]
    fn forgives_pasted_secrets() {
        let clean = Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").unwrap();
        let pasted = Totp::parse("  OTPAUTH://TOTP/x?secret=jbsw y3dp-ehpk 3pxp====  ").unwrap();
        assert_eq!(clean.code(1_700_000_000), pasted.code(1_700_000_000));
    }

    #[test]
    fn names_the_algorithm_in_any_spelling() {
        for (name, algorithm) in [("sha1", Algorithm::Sha1), ("SHA-256", Algorithm::Sha256), ("Sha-512", Algorithm::Sha512)] {
            let totp = Totp::parse(&format!("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm={name}")).unwrap();
            assert_eq!(totp.algorithm, algorithm, "{name}");
        }
    }

    #[test]
    fn rejects_what_it_cannot_use() {
        for bad in [
            "",
            "https://example.com",
            "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
            "otpauth://totp/x",
            "otpauth://totp/x?secret=",
            "otpauth://totp/x?secret=not!base32",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=",
        ] {
            assert!(Totp::parse(bad).is_none(), "{bad}");
        }
    }
}
