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
//!   and plain values that go on over indented lines are joined, a nested list
//!   or map is kept as its text, and comment lines go to the notes.
//!
//! As in gopass, the body is read as YAML only when what follows the `---`
//! line is a mapping; otherwise the whole body is read as key-value, with the
//! `---` line in the notes.
//!
//! Parsing never fails and never drops a line's text; only the `---` line that
//! starts the YAML is not shown. A file nobody can make sense of is still a
//! password on its first line and notes after it, which is how `pass show`
//! reads it. This app never writes an entry, so nothing here formats one back.
//!
//! An [Entry] and its [Field]s wipe their text when dropped.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const OTP_SCHEME: &str = "otpauth://";
const USERNAME_KEYS: [&str; 4] = ["login", "username", "user", "email"];
const URL_KEYS: [&str; 4] = ["url", "website", "site", "uri"];
const SECRET_KEYS: [&str; 8] = ["pin", "cvv", "cvc", "secret", "recovery", "passphrase", "password", "passkey"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub key: String,
    pub value: String,
}

impl Drop for Field {
    fn drop(&mut self) {
        self.key.zeroize();
        self.value.zeroize();
    }
}

impl ZeroizeOnDrop for Field {}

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

impl Drop for Entry {
    fn drop(&mut self) {
        self.password.zeroize();
        self.otp_line.zeroize();
        self.notes.zeroize();
    }
}

impl ZeroizeOnDrop for Entry {}

impl Entry {
    pub fn parse(text: &str) -> Self {
        let lines: Vec<&str> = text.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line)).collect();
        let password = lines[0].to_owned();
        let body = &lines[1..];
        let yaml = body.iter().position(|line| is_separator(line)).and_then(|at| Some((&body[..at], yaml_mapping(&body[at + 1..])?)));
        let mut entry = Self { password, fields: Vec::new(), otp_line: None, notes: String::new(), yaml: yaml.is_some() };
        let mut notes = Vec::new();
        let (free, (mapping, comments)) = yaml.unwrap_or((body, (Vec::new(), Vec::new())));
        for line in free {
            if entry.otp_line.is_none() && line.trim_start().starts_with(OTP_SCHEME) {
                entry.otp_line = Some(line.trim().to_owned());
            } else if let (false, Some(field)) = (entry.yaml, key_value(line)) {
                entry.fields.push(field);
            } else {
                notes.push(*line);
            }
        }
        entry.fields.extend(mapping);
        notes.extend(comments);
        entry.notes = trimmed_end(notes.join("\n"));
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
    /// or only the base32 secret. Keys match in any case. The URI holds the
    /// secret, so the caller should wipe it, as [Zeroizing] does.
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
        let secret: Zeroizing<String> = Zeroizing::new(value.chars().filter(|c| *c != ' ').collect());
        let base32 = secret.trim_end_matches('=');
        (base32.len() >= 16 && base32.chars().all(|c| c.is_ascii_alphabetic() || ('2'..='7').contains(&c)))
            .then(|| format!("{OTP_SCHEME}totp/totp?secret={}", secret.as_str()))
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

/// A YAML mapping's top-level `key: value` pairs, with what each needs of
/// YAML's scalars, and its comment lines; anything else under a key is kept as
/// its text. `None` when [lines] are not a mapping this reads whole: a
/// top-level line that is not a key, an indented line before the first key, or
/// an inline value whose indented lines it cannot join (a quoted or flow value,
/// or one with a `: ` or a comment in them), so that no line is lost.
fn yaml_mapping<'a>(lines: &[&'a str]) -> Option<(Vec<Field>, Vec<&'a str>)> {
    let mut fields = Vec::new();
    let mut comments = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with('#') {
            comments.push(line);
            continue;
        }
        let (key, value) = line.split_once(": ").or_else(|| line.strip_suffix(':').map(|key| (key, "")))?;
        if key.trim().is_empty() || key.starts_with(char::is_whitespace) {
            return None;
        }
        let value = value.trim();
        let start = i;
        // A block sequence may sit at the key's own indentation.
        let sequence = value.is_empty() && lines[i..].iter().find(|l| !l.trim().is_empty()).is_some_and(|l| is_sequence_item(l));
        while i < lines.len()
            && (lines[i].starts_with([' ', '\t']) || lines[i].trim().is_empty() || (sequence && is_sequence_item(lines[i])))
        {
            i += 1;
        }
        let block = &lines[start..i];
        let value = if value.starts_with('|') || value.starts_with('>') {
            let folded = value.starts_with('>');
            let text: Vec<&str> = dedent(block);
            trimmed_end(if folded { text.join(" ") } else { text.join("\n") })
        } else if value.is_empty() {
            trimmed_end(dedent(block).join("\n"))
        } else if block.iter().all(|l| l.trim().is_empty()) {
            unquote(value)
        } else {
            fold_plain(value, block)?
        };
        fields.push(Field { key: unquote(key.trim()), value });
    }
    Some((fields, comments))
}

fn is_sequence_item(line: &str) -> bool {
    line == "-" || line.starts_with("- ")
}

/// A plain scalar that goes on over indented lines, folded as YAML folds it:
/// a line break is a space and a blank line is a line break. `None` for a value
/// this would read differently from YAML.
fn fold_plain(first: &str, block: &[&str]) -> Option<String> {
    if first.starts_with(['\'', '"', '[', '{']) {
        return None;
    }
    let mut out = first.to_owned();
    let mut breaks = 0;
    for line in block {
        let line = line.trim();
        if line.is_empty() {
            breaks += 1;
            continue;
        }
        if line.contains(": ") || line.ends_with(':') || line.starts_with('#') || line.contains(" #") {
            return None;
        }
        if breaks == 0 {
            out.push(' ');
        }
        for _ in 0..breaks {
            out.push('\n');
        }
        breaks = 0;
        out.push_str(line);
    }
    Some(out)
}

/// [text] without its trailing whitespace, in place, so no unwiped copy is left.
fn trimmed_end(mut text: String) -> String {
    text.truncate(text.trim_end().len());
    text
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
        return unescape(inner);
    }
    value.to_owned()
}

/// The escapes of a double-quoted YAML scalar, read left to right so that an
/// escaped backslash is never read again as the start of an escape. One this
/// does not know is kept as written.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(escaped @ ('"' | '\\' | '/')) => out.push(escaped),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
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
        assert_eq!(entry.notes, "body text\n# a comment");
        assert_eq!(
            entry.other_fields().collect::<Vec<_>>(),
            [&field("recovery", "one\ntwo"), &field("folded", "a b"), &field("tags", "- x\n- y")]
        );
    }

    #[test]
    fn reads_the_body_as_key_value_when_no_mapping_follows_the_separator() {
        let entry = Entry::parse("pw\nuser: bob\n---\nsecurity questions below\nmother's maiden\n");
        assert!(!entry.yaml);
        assert_eq!(entry.username(), Some("bob"));
        assert_eq!(entry.notes, "---\nsecurity questions below\nmother's maiden");

        for body in ["---\n  indented first\nkey: value\n", "---\nkey: value\n- a list item\n", "---\nkey: value\na:b\n"] {
            let entry = Entry::parse(&format!("pw\n{body}"));
            assert!(!entry.yaml, "{body}");
            assert_eq!(entry.notes.lines().count() + entry.fields.len(), body.lines().count(), "{body}");
        }
    }

    #[test]
    fn keeps_the_free_text_of_a_yaml_entry_in_the_notes() {
        let entry = Entry::parse("pw\nuser: in the body\n---\nurl: https://example.com\nempty:\n");
        assert!(entry.yaml);
        assert_eq!(entry.notes, "user: in the body");
        assert_eq!(entry.fields, [field("url", "https://example.com"), field("empty", "")]);
    }

    #[test]
    fn keeps_every_line_after_a_yaml_key() {
        let entry = Entry::parse("pw\n---\nuser: bob\n  more text\n\n  after a blank\n# old pin 1234\nurl: x\n");
        assert!(entry.yaml);
        assert_eq!(entry.fields, [field("user", "bob more text\nafter a blank"), field("url", "x")]);
        assert_eq!(entry.notes, "# old pin 1234");

        // YAML would refuse these or read them in ways this does not, so the
        // body is read as key-value and every line stays.
        for body in ["---\nuser: 'bob\n  more'\n", "---\nuser: bob\n  pin: 1234\n", "---\nuser: bob\n  # a comment\n"] {
            let entry = Entry::parse(&format!("pw\n{body}"));
            assert!(!entry.yaml, "{body}");
            assert_eq!(entry.notes.lines().count() + entry.fields.len(), body.lines().count(), "{body}");
        }
    }

    #[test]
    fn reads_a_sequence_at_the_key_indentation() {
        let entry = Entry::parse("pw\n---\nurls:\n- https://a\n- https://b\nuser: bob\n");
        assert!(entry.yaml);
        assert_eq!(entry.fields, [field("urls", "- https://a\n- https://b"), field("user", "bob")]);
    }

    #[test]
    fn decodes_double_quoted_escapes_in_one_pass() {
        let entry = Entry::parse(
            r#"pw
---
path: "C:\\new"
quote: "say \"hi\"\tthen\nleave"
odd: "a\qb\"
"#,
        );
        assert_eq!(entry.fields, [field("path", r"C:\new"), field("quote", "say \"hi\"\tthen\nleave"), field("odd", r"a\qb\")]);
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
