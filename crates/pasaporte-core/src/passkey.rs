//! gopass's passkeys, read to be shown.
//!
//! gopass 1.17.6 keeps the passkeys of one account in an entry named
//! `passkeys/<rp-id>/<account>`, one `passkey: <json>` line each (schema `v`
//! 1, the private key as base64url PKCS#8). It also reads them from any other
//! folder named `passkeys`. This module reads those lines as gopass does and
//! refuses what gopass would refuse; it never signs and never writes, which is
//! what the browser extension, puente, and pasaporte-android do. The format is
//! the one pasaporte-android's `core/passkey` ports, and the tests read the same
//! lines made by gopass's own Go code.

use data_encoding::BASE64URL_NOPAD;
use serde_json::{Map, Value};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The folder new passkeys go to, gopass's default `passkey.prefix`.
pub const PREFIX: &str = "passkeys";
const LINE_PREFIX: &str = "passkey: ";
const SCHEMA_VERSION: u64 = 1;
const MAX_ID_BYTES: usize = 1023;
const MAX_USER_HANDLE_BYTES: usize = 64;
const MAX_DOMAIN: usize = 253;
const MAX_LABEL: usize = 63;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid passkey: {0}")]
pub struct PasskeyError(String);

fn invalid(message: impl Into<String>) -> PasskeyError {
    PasskeyError(message.into())
}

/// The signature algorithms gopass makes keys for, by COSE id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    EdDsa,
    Rs256,
}

impl Algorithm {
    pub fn cose_id(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::Rs256 => -257,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::EdDsa => "EdDSA",
            Self::Rs256 => "RS256",
        }
    }
}

/// One passkey line. Its `Debug` leaves the private key out, and the line's
/// strings, the private key among them, are wiped when it is dropped.
#[derive(Clone)]
pub struct Passkey {
    pub id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub algorithm: Algorithm,
    /// Zero for a synced passkey; above zero, the passkey counts its uses.
    pub sign_count: u64,
    pub backup_eligible: bool,
    pub backup_state: bool,
    /// gopass's `creationDate`, RFC 3339 as written.
    pub created: Option<String>,
    json: Map<String, Value>,
}

impl Drop for Passkey {
    fn drop(&mut self) {
        self.json.values_mut().for_each(wipe);
    }
}

impl ZeroizeOnDrop for Passkey {}

/// A JSON object whose strings are wiped when it is dropped.
struct WipedJson(Map<String, Value>);

impl Drop for WipedJson {
    fn drop(&mut self) {
        self.0.values_mut().for_each(wipe);
    }
}

/// Wipes the strings of [value], which serde_json cannot do itself.
fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(members) => members.values_mut().for_each(wipe),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

impl std::fmt::Debug for Passkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Passkey({} at {}, {})", self.label(), self.rp_id, self.credential_id())
    }
}

impl Passkey {
    /// Reads one line's JSON, refusing what gopass would refuse too.
    pub fn decode(json: &str) -> Result<Self, PasskeyError> {
        let mut value: Value = serde_json::from_str(json.trim()).map_err(|e| invalid(e.to_string()))?;
        let Value::Object(object) = &mut value else {
            wipe(&mut value);
            return Err(invalid("not a JSON object"));
        };
        // Wiped on every way out, a refusal included.
        let mut object = WipedJson(std::mem::take(object));
        // Go's decoder matches member names in any case.
        let member =
            |name: &str| object.0.get(name).or_else(|| object.0.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v));
        let string = |name: &str| -> Result<String, PasskeyError> {
            match member(name) {
                None | Some(Value::Null) => Ok(String::new()),
                Some(Value::String(s)) => Ok(s.clone()),
                Some(_) => Err(invalid(format!("{name} is not a string"))),
            }
        };
        let bytes = |name: &str| {
            let text = Zeroizing::new(string(name)?);
            base64url(&text).ok_or_else(|| invalid(format!("{name} is not base64url")))
        };
        let boolean = |name: &str| match member(name) {
            None | Some(Value::Null) => Ok(true),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(invalid(format!("{name} is not a boolean"))),
        };
        let number = |name: &str| match member(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(n)) => Ok(Some(n.clone())),
            Some(_) => Err(invalid(format!("{name} is not a number"))),
        };

        let version = number("v")?.and_then(|n| n.as_u64());
        if version != Some(SCHEMA_VERSION) {
            return Err(invalid(format!("unsupported schema version {version:?}")));
        }
        let algorithm = key_algorithm(&Zeroizing::new(bytes("key")?))?;
        let cose = number("coseAlg")?.map_or(Some(0), |n| n.as_i64()).ok_or_else(|| invalid("coseAlg"))?;
        if cose != 0 && cose != algorithm.cose_id() {
            return Err(invalid(format!("algorithm {cose} does not match the {} key", algorithm.name())));
        }
        let sign_count = number("signCount")?
            .map_or(Some(0), |n| n.as_u64())
            .filter(|&c| u32::try_from(c).is_ok())
            .ok_or_else(|| invalid("signature counter"))?;
        let created = Some(string("creationDate")?).filter(|s| !s.is_empty());
        if created.as_deref().is_some_and(|c| !is_rfc3339(c)) {
            return Err(invalid("creation date"));
        }
        let passkey = Self {
            id: bytes("credentialId")?,
            rp_id: string("rpId")?,
            user_handle: bytes("userHandle")?,
            user_name: string("userName")?,
            user_display_name: string("userDisplayName")?,
            algorithm,
            sign_count,
            backup_eligible: boolean("backupEligible")?,
            backup_state: boolean("backupState")?,
            created,
            json: std::mem::take(&mut object.0),
        };
        passkey.validate()?;
        Ok(passkey)
    }

    fn validate(&self) -> Result<(), PasskeyError> {
        if self.id.is_empty() || self.id.len() > MAX_ID_BYTES {
            return Err(invalid(format!("credential ID must have 1 to {MAX_ID_BYTES} bytes")));
        }
        if !is_canonical_domain(&self.rp_id) {
            return Err(invalid(format!("RP ID \"{}\" is not a domain in its canonical form", self.rp_id)));
        }
        if self.user_handle.is_empty() || self.user_handle.len() > MAX_USER_HANDLE_BYTES {
            return Err(invalid(format!("user handle must have 1 to {MAX_USER_HANDLE_BYTES} bytes")));
        }
        Ok(())
    }

    /// The line's JSON, compact, members in the order they were read.
    pub fn encode(&self) -> String {
        Value::Object(self.json.clone()).to_string()
    }

    /// Whether the passkey counts its uses (gopass's opt-in `passkey.signcount`).
    pub fn counting(&self) -> bool {
        self.sign_count > 0
    }

    pub fn credential_id(&self) -> String {
        BASE64URL_NOPAD.encode(&self.id)
    }

    /// `alice (Alice)`, as gopass labels an account.
    pub fn label(&self) -> String {
        let (name, display) = (self.user_name.trim(), self.user_display_name.trim());
        match (name.is_empty(), display.is_empty()) {
            (false, false) if self.user_name != self.user_display_name => {
                format!("{} ({})", self.user_name, self.user_display_name)
            }
            (false, _) => self.user_name.clone(),
            (true, false) => self.user_display_name.clone(),
            (true, true) => self.credential_id(),
        }
    }
}

/// What [read] found: the passkeys, and why the lines it skipped could not be read.
#[derive(Debug, Default)]
pub struct Lines {
    pub passkeys: Vec<Passkey>,
    pub errors: Vec<String>,
}

/// The `passkey:` lines of an entry's decrypted text. The first line is the
/// password, never a field.
pub fn read(text: &str) -> Lines {
    let mut found = Lines::default();
    for (index, line) in text.split('\n').enumerate().skip(1) {
        let Some(json) = line.strip_prefix(LINE_PREFIX) else { continue };
        match Passkey::decode(json) {
            Ok(passkey) => found.passkeys.push(passkey),
            Err(e) => found.errors.push(format!("line {}: {e}", index + 1)),
        }
    }
    found
}

/// The RP ID an entry's name files it under, or `None` when the entry is not
/// in a `passkeys` folder. The name is only an index: the site a passkey is
/// for is the `rpId` inside the encrypted line.
pub fn rp_id_of(name: &str) -> Option<String> {
    let parts: Vec<&str> = name.split('/').collect();
    let [.., folder, rp_id, account] = parts.as_slice() else { return None };
    (folder.eq_ignore_ascii_case(PREFIX) && !rp_id.is_empty() && !account.is_empty()).then(|| rp_id.to_lowercase())
}

/// Base64url as WebAuthn writes it: no padding, but padding accepted.
fn base64url(text: &str) -> Option<Vec<u8>> {
    BASE64URL_NOPAD.decode(text.trim_end_matches('=').as_bytes()).ok()
}

/// A domain as gopass stores an RP ID: ASCII, lower case, labels of letters,
/// digits, `-` and `_`, and not an IP address.
fn is_canonical_domain(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let well_formed = !host.is_empty()
        && host.len() <= MAX_DOMAIN
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        });
    let last = labels.last().copied().unwrap_or("");
    let numeric = match last.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => last.bytes().all(|b| b.is_ascii_digit()),
    };
    well_formed && !numeric
}

/// The shape Go's `time.RFC3339` parses: `2026-12-07T03:43:58Z`, with an
/// optional fraction and a `Z` or `±hh:mm` zone.
fn is_rfc3339(text: &str) -> bool {
    let b = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| b.get(range).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    if !(b.len() >= 20 && digits(0..4) && b[4] == b'-' && digits(5..7) && b[7] == b'-' && digits(8..10)) {
        return false;
    }
    if !(matches!(b[10], b'T' | b't') && digits(11..13) && b[13] == b':' && digits(14..16) && b[16] == b':' && digits(17..19)) {
        return false;
    }
    let mut rest = &text[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction.find(|c: char| !c.is_ascii_digit()).unwrap_or(fraction.len());
        if end == 0 {
            return false;
        }
        rest = &fraction[end..];
    }
    let zone = rest.as_bytes();
    matches!(rest, "Z" | "z")
        || (zone.len() == 6
            && matches!(zone[0], b'+' | b'-')
            && zone[1..3].iter().all(u8::is_ascii_digit)
            && zone[3] == b':'
            && zone[4..6].iter().all(u8::is_ascii_digit))
}

/// The algorithm of a PKCS#8 private key, from its AlgorithmIdentifier.
fn key_algorithm(der: &[u8]) -> Result<Algorithm, PasskeyError> {
    const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    let unreadable = || invalid("key is not a PKCS#8 private key");

    let info = Der::new(der).take(0x30).ok_or_else(unreadable)?;
    let mut info = Der::new(info);
    info.take(0x02).ok_or_else(unreadable)?;
    let identifier = info.take(0x30).ok_or_else(unreadable)?;
    let mut identifier = Der::new(identifier);
    let oid = identifier.take(0x06).ok_or_else(unreadable)?;
    info.take(0x04).ok_or_else(unreadable)?;
    match oid {
        ED25519 => Ok(Algorithm::EdDsa),
        RSA => Ok(Algorithm::Rs256),
        EC_PUBLIC_KEY => match identifier.take(0x06) {
            Some(P256) => Ok(Algorithm::Es256),
            _ => Err(invalid("only P-256 EC keys are supported")),
        },
        _ => Err(invalid("unsupported key algorithm")),
    }
}

/// Just enough DER to walk a PKCS#8 header: definite lengths, one-byte tags.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// The contents of the next element when it has [tag].
    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (&found, rest) = self.0.split_first()?;
        if found != tag {
            return None;
        }
        let (&first, mut rest) = rest.split_first()?;
        let length = if first < 0x80 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return None;
            }
            let length = rest[..count].iter().fold(0usize, |n, &b| (n << 8) | usize::from(b));
            rest = &rest[count..];
            length
        };
        if rest.len() < length {
            return None;
        }
        let (contents, after) = rest.split_at(length);
        self.0 = after;
        Some(contents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIACxXX7f1w-45o-X-jRVVXYNL6t6bKOpQKBN3599kavG";

    fn line(extra: &str) -> String {
        format!(
            r#"{{"v":1,"rpId":"example.com","userName":"alice","userDisplayName":"Alice","userHandle":"dXNlci1oYW5kbGUtMQ","credentialId":"N94a1fgUkEcu_iXJtItmW5zJ-lQLkdy-on31ftZvOFY","key":"{ED25519_KEY}"{extra}}}"#
        )
    }

    #[test]
    fn reads_a_minimal_line() {
        let passkey = Passkey::decode(&line("")).unwrap();
        assert_eq!(passkey.algorithm, Algorithm::EdDsa);
        assert_eq!(passkey.label(), "alice (Alice)");
        assert_eq!((passkey.sign_count, passkey.backup_eligible, passkey.backup_state), (0, true, true));
        assert!(passkey.created.is_none());
        assert!(!format!("{passkey:?}").contains(ED25519_KEY));
    }

    #[test]
    fn matches_member_names_in_any_case() {
        let passkey = Passkey::decode(&line("").replace("\"rpId\"", "\"RPID\"")).unwrap();
        assert_eq!(passkey.rp_id, "example.com");
    }

    #[test]
    fn refuses_what_gopass_refuses() {
        for (bad, why) in [
            (line("").replace("\"v\":1", "\"v\":2"), "schema version"),
            (line(",\"coseAlg\":-7"), "algorithm"),
            (line(",\"signCount\":-1"), "counter"),
            (line(",\"signCount\":4294967296"), "counter"),
            (line(",\"creationDate\":\"yesterday\""), "date"),
            (line("").replace("example.com", "Example.com"), "canonical"),
            (line("").replace("example.com", "127.0.0.1"), "canonical"),
            (line("").replace("dXNlci1oYW5kbGUtMQ", ""), "user handle"),
            (line("").replace("\"alice\"", "7"), "string"),
            (line("").replace(ED25519_KEY, "AAAA"), "PKCS#8"),
            ("[1]".to_owned(), "object"),
        ] {
            let error = Passkey::decode(&bad).unwrap_err().to_string();
            assert!(error.contains(why), "{why}: {error}");
        }
    }

    #[test]
    fn accepts_fractions_and_offsets_in_dates() {
        for date in ["2026-12-07T03:43:58Z", "2026-12-07T03:43:58.123Z", "2026-12-07T03:43:58+01:00"] {
            assert!(is_rfc3339(date), "{date}");
        }
        for date in ["2026-12-07", "2026-12-07T03:43:58", "2026-12-07T03:43:58.Z", "2026-12-07T03:43:58+0100"] {
            assert!(!is_rfc3339(date), "{date}");
        }
    }

    #[test]
    fn reads_the_passkey_lines_of_an_entry() {
        let text = format!("passkey: {}\nuser: x\npasskey: {}\npasskey: nonsense\n", line(""), line(""));
        let found = read(&text);
        assert_eq!(found.passkeys.len(), 1, "the first line is the password");
        assert_eq!(found.errors.len(), 1);
        assert!(found.errors[0].starts_with("line 4: "));
    }

    #[test]
    fn finds_passkey_entries_by_name() {
        assert_eq!(rp_id_of("passkeys/example.com/alice").as_deref(), Some("example.com"));
        assert_eq!(rp_id_of("team/Passkeys/Example.com/bob").as_deref(), Some("example.com"));
        assert_eq!(rp_id_of("passkeys/example.com"), None);
        assert_eq!(rp_id_of("web/example.com/alice"), None);
        assert_eq!(rp_id_of("passkeys//alice"), None);
    }

    #[test]
    fn labels_an_account_as_gopass_does() {
        let mut passkey = Passkey::decode(&line("")).unwrap();
        passkey.user_display_name = "alice".to_owned();
        assert_eq!(passkey.label(), "alice");
        passkey.user_name = String::new();
        assert_eq!(passkey.label(), "alice");
        passkey.user_display_name = String::new();
        assert_eq!(passkey.label(), passkey.credential_id());
    }
}
