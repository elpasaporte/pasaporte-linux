//! The decrypted text of one entry, read the way `pass` and gopass write it.
//!
//! The first line is the password and nothing else. What follows comes in one
//! of gopass's two shapes:
//!
//! - **key-value** (gopass's default, and what `pass` users write by hand):
//!   `key: value` lines, an `otpauth://` URI on a line of its own, and free
//!   text, in any order. A field is a line with `": "` in it whose key (the
//!   text before) is not empty, does not start with whitespace and has no
//!   colon, so `path: //nas/share` is a field and a bare `https://x` is not.
//! - **YAML**: free text (where an `otpauth://` line lives), a `---` line,
//!   then a top-level mapping. Quoted values are unquoted, `|` and `>` blocks
//!   are joined, and a nested list or map is kept as its text.
//!
//! Parsing never fails: a file nobody can make sense of is still a password on
//! its first line and notes after it, which is how `pass show` reads it. This
//! app never writes an entry, so nothing here formats one back.

const OTP_SCHEME: &str = "otpauth://";
const USERNAME_KEYS: [&str; 4] = ["login", "username", "user", "email"];
const URL_KEYS: [&str; 4] = ["url", "website", "site", "uri"];
const SECRET_KEYS: [&str; 8] = ["pin", "cvv", "cvc", "secret", "recovery", "passphrase", "password", "passkey"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub key: String,
    pub value: String,
}

impl Field {
    /// Whether the value is a secret to mask, like the password.
    pub fn is_secret(&self) -> bool {
        let key = self.key.to_lowercase();
        SECRET_KEYS.contains(&key.as_str()) || matches!(key.as_str(), "otpauth" | "totp" | "hotp")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub password: String,
    pub fields: Vec<Field>,
    /// The first `otpauth://` line of the body, when there is one.
    pub otp_line: Option<String>,
    pub notes: String,
    pub yaml: bool,
}

impl Entry {
    pub fn parse(text: &str) -> Self {
        let lines: Vec<&str> = text.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line)).collect();
        let password = lines[0].to_owned();
        let body = &lines[1..];
        let separator = body.iter().position(|line| is_separator(line));
        let mut entry = Self { password, fields: Vec::new(), otp_line: None, notes: String::new(), yaml: separator.is_some() };
        let mut notes = Vec::new();
        let (free, mapping) = match separator {
            Some(at) => (&body[..at], &body[at + 1..]),
            None => (body, &[][..]),
        };
        for line in free {
            if entry.otp_line.is_none() && line.trim_start().starts_with(OTP_SCHEME) {
                entry.otp_line = Some(line.trim().to_owned());
            } else if let (false, Some(field)) = (entry.yaml, key_value(line)) {
                entry.fields.push(field);
            } else {
                notes.push(*line);
            }
        }
        if separator.is_some() {
            entry.fields.extend(yaml_mapping(mapping));
        }
        notes.join("\n").trim_end().clone_into(&mut entry.notes);
        entry
    }

    /// The username, from the first field that conventionally holds one.
    pub fn username(&self) -> Option<&str> {
        self.field(&USERNAME_KEYS)
    }

    /// The site, from the first field that conventionally holds one.
    pub fn url(&self) -> Option<&str> {
        self.field(&URL_KEYS)
    }

    /// The fields to list one by one: all but the username and URL shown above
    /// them, and the passkey lines shown as passkeys.
    pub fn other_fields(&self) -> impl Iterator<Item = &Field> {
        let username = self.fields.iter().position(|f| USERNAME_KEYS.contains(&f.key.to_lowercase().as_str()));
        let url = self.fields.iter().position(|f| URL_KEYS.contains(&f.key.to_lowercase().as_str()));
        self.fields
            .iter()
            .enumerate()
            .filter(move |&(i, f)| Some(i) != username && Some(i) != url && !f.key.eq_ignore_ascii_case("passkey"))
            .map(|(_, f)| f)
    }

    /// The one-time-code URI, looked up in gopass's order: an `otpauth` field,
    /// then an `otpauth://` line in the body, then a `totp` field holding a URI
    /// or only the base32 secret. Keys match in any case.
    pub fn otp(&self) -> Option<String> {
        if let Some(value) = self.otp_field("otpauth") {
            if let Some(rest) = value.strip_prefix("//") {
                return Some(format!("{OTP_SCHEME}{rest}"));
            }
            if value.starts_with(OTP_SCHEME) {
                return Some(value.to_owned());
            }
        }
        if let Some(line) = &self.otp_line {
            return Some(line.clone());
        }
        let value = self.otp_field("totp")?;
        if value.starts_with(OTP_SCHEME) {
            return Some(value.to_owned());
        }
        let secret: String = value.chars().filter(|c| *c != ' ').collect();
        let base32 = secret.trim_end_matches('=');
        (base32.len() >= 16 && base32.chars().all(|c| c.is_ascii_alphabetic() || ('2'..='7').contains(&c)))
            .then(|| format!("{OTP_SCHEME}totp/totp?secret={secret}"))
    }

    fn otp_field(&self, key: &str) -> Option<&str> {
        self.fields.iter().find(|f| f.key.eq_ignore_ascii_case(key) && !f.value.trim().is_empty()).map(|f| f.value.trim())
    }

    fn field(&self, keys: &[&str]) -> Option<&str> {
        self.fields.iter().find(|f| keys.contains(&f.key.to_lowercase().as_str())).map(|f| f.value.as_str())
    }
}

fn key_value(line: &str) -> Option<Field> {
    let (key, value) = line.split_once(": ")?;
    let valid = !key.is_empty() && !key.starts_with(char::is_whitespace) && !key.contains(':');
    valid.then(|| Field { key: key.to_owned(), value: value.to_owned() })
}

fn is_separator(line: &str) -> bool {
    // `---`, then only blanks or a blank and a comment.
    let Some(rest) = line.strip_prefix("---") else { return false };
    let after = rest.trim_start_matches([' ', '\t']);
    after.is_empty() || (after.len() < rest.len() && after.starts_with('#'))
}

/// The top-level `key: value` pairs of a YAML mapping, with what each needs
/// of YAML's scalars; anything else under a key is kept as its text.
fn yaml_mapping(lines: &[&str]) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        if line.trim().is_empty() || line.starts_with('#') || line.starts_with(char::is_whitespace) {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        let start = i;
        while i < lines.len() && (lines[i].starts_with([' ', '\t']) || lines[i].trim().is_empty()) {
            i += 1;
        }
        let block = &lines[start..i];
        let value = if value.starts_with('|') || value.starts_with('>') {
            let folded = value.starts_with('>');
            let text: Vec<&str> = dedent(block);
            let joined = if folded { text.join(" ") } else { text.join("\n") };
            joined.trim_end().to_owned()
        } else if value.is_empty() {
            dedent(block).join("\n").trim_end().to_owned()
        } else {
            unquote(value)
        };
        fields.push(Field { key: unquote(key.trim()), value });
    }
    fields
}

fn dedent<'a>(block: &[&'a str]) -> Vec<&'a str> {
    let indent = block.iter().filter(|l| !l.trim().is_empty()).map(|l| l.len() - l.trim_start().len()).min().unwrap_or(0);
    block.iter().map(|l| l.get(indent..).unwrap_or("")).collect()
}

fn unquote(value: &str) -> String {
    if let Some(inner) = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        return inner.replace("''", "'");
    }
    if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        return inner.replace("\\\"", "\"").replace("\\n", "\n").replace("\\\\", "\\");
    }
    value.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(key: &str, value: &str) -> Field {
        Field { key: key.to_owned(), value: value.to_owned() }
    }

    #[test]
    fn reads_a_key_value_entry() {
        let entry = Entry::parse(
            "hunter2\nusername: alice\nurl: https://example.com\notpauth://totp/x?secret=JBSWY3DPEHPK3PXP\nsee: also\nfree text\n",
        );
        assert_eq!(entry.password, "hunter2");
        assert_eq!(entry.username(), Some("alice"));
        assert_eq!(entry.url(), Some("https://example.com"));
        assert_eq!(entry.otp().as_deref(), Some("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"));
        assert_eq!(entry.other_fields().collect::<Vec<_>>(), [&field("see", "also")]);
        assert_eq!(entry.notes, "free text");
        assert!(!entry.yaml);
    }

    #[test]
    fn a_field_needs_a_clean_key() {
        let entry = Entry::parse("pw\npath: //nas/share\nhttps://example.com\n indented: no\na:b: no\n: no\n");
        assert_eq!(entry.fields, [field("path", "//nas/share")]);
        assert_eq!(entry.notes, "https://example.com\n indented: no\na:b: no\n: no");
    }

    #[test]
    fn a_password_alone_is_an_entry() {
        assert_eq!(Entry::parse("only"), Entry::parse("only\n"));
        let empty = Entry::parse("");
        assert_eq!((empty.password.as_str(), empty.fields.len(), empty.notes.as_str()), ("", 0, ""));
    }

    #[test]
    fn reads_crlf_files() {
        let entry = Entry::parse("pw\r\nuser: bob\r\n");
        assert_eq!((entry.password.as_str(), entry.username()), ("pw", Some("bob")));
    }

    #[test]
    fn reads_a_yaml_entry() {
        let entry = Entry::parse(concat!(
            "s3cret\n",
            "otpauth://totp/y?secret=JBSWY3DPEHPK3PXP\n",
            "body text\n",
            "--- # gopass\n",
            "user: 'o''brien'\n",
            "url: \"https://example.com\"\n",
            "recovery: |\n",
            "  one\n",
            "  two\n",
            "folded: >\n",
            "  a\n",
            "  b\n",
            "# a comment\n",
            "tags:\n",
            "  - x\n",
            "  - y\n",
        ));
        assert!(entry.yaml);
        assert_eq!(entry.username(), Some("o'brien"));
        assert_eq!(entry.url(), Some("https://example.com"));
        assert_eq!(entry.otp().as_deref(), Some("otpauth://totp/y?secret=JBSWY3DPEHPK3PXP"));
        assert_eq!(entry.notes, "body text");
        assert_eq!(
            entry.other_fields().collect::<Vec<_>>(),
            [&field("recovery", "one\ntwo"), &field("folded", "a b"), &field("tags", "- x\n- y")]
        );
    }

    #[test]
    fn finds_the_otp_in_gopass_order() {
        let otpauth_field = Entry::parse("pw\notpauth: //totp/a?secret=JBSWY3DPEHPK3PXP\notpauth://totp/b?secret=JBSWY3DPEHPK3PXP\n");
        assert_eq!(otpauth_field.otp().as_deref(), Some("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"));

        let bare_secret = Entry::parse("pw\nTOTP: JBSW Y3DP EHPK 3PXP\n");
        assert_eq!(bare_secret.otp().as_deref(), Some("otpauth://totp/totp?secret=JBSWY3DPEHPK3PXP"));

        assert_eq!(Entry::parse("pw\ntotp: short\n").otp(), None);
        assert_eq!(Entry::parse("pw\nuser: x\n").otp(), None);
    }

    #[test]
    fn masks_secret_fields() {
        assert!(field("PIN", "1234").is_secret());
        assert!(field("totp", "x").is_secret());
        assert!(!field("email", "a@example.invalid").is_secret());
    }

    #[test]
    fn passkey_lines_are_not_listed_as_fields() {
        let entry = Entry::parse("\npasskey: {\"v\":1}\nnote: kept\n");
        assert_eq!(entry.other_fields().collect::<Vec<_>>(), [&field("note", "kept")]);
    }
}
