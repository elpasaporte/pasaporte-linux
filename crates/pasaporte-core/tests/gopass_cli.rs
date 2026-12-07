//! The real `gopass` and `gpg` on a throwaway store: a key with no passphrase
//! and a store, both in a temporary folder, made and removed by the test.
//! Ignored by default because it needs both programs; `just test-gopass`
//! runs it.

use std::path::Path;
use std::process::{Command, Stdio};

use pasaporte_core::entry::Entry;
use pasaporte_core::gopass::Gopass;
use pasaporte_core::{passkey, store};

const KEY_PARAMS: &str = "%no-protection
Key-Type: eddsa
Key-Curve: ed25519
Subkey-Type: ecdh
Subkey-Curve: cv25519
Name-Real: Pasaporte Test
Name-Email: test@example.invalid
Expire-Date: 0
%commit
";

/// Ends the test's own gpg-agent, whatever the test's outcome.
struct Agent<'a>(&'a Path);

impl Drop for Agent<'_> {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf").args(["--kill", "gpg-agent"]).env("GNUPGHOME", self.0).status();
    }
}

fn run(command: &mut Command, input: Option<&str>) {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    if let Some(input) = input {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    }
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success(), "{command:?}");
}

#[test]
#[ignore = "needs gopass and gpg; run with `just test-gopass`"]
fn decrypts_and_lists_a_throwaway_store() {
    let dir = tempfile::tempdir().unwrap();
    let gnupg = dir.path().join("gnupg");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir(&gnupg).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&gnupg, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let _agent = Agent(&gnupg);
    let gopass_env = |c: &mut Command| {
        c.env("GNUPGHOME", &gnupg).env("GOPASS_HOMEDIR", &home).env("GOPASS_NO_NOTIFY", "true");
    };

    run(Command::new("gpg").args(["--batch", "--gen-key"]).env("GNUPGHOME", &gnupg).stderr(Stdio::null()), Some(KEY_PARAMS));
    let mut setup = Command::new("gopass");
    gopass_env(&mut setup);
    run(
        setup.args(["--yes", "setup", "--crypto", "gpg", "--storage", "fs", "--name", "Pasaporte Test", "--email", "test@example.invalid"]),
        None,
    );

    let fixture = include_str!("fixtures/gopass-1.17.6.json");
    let line = serde_json::from_str::<serde_json::Value>(fixture).unwrap()["EdDSA"]["line"].as_str().unwrap().to_owned();
    let entries = [
        ("web/example.com", "hunter2\nusername: alice\notpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n".to_owned()),
        ("-leading-dash", "odd\n".to_owned()),
        ("passkeys/example.com/alice", format!("\npasskey: {line}\n")),
    ];
    for (name, text) in &entries {
        let mut insert = Command::new("gopass");
        gopass_env(&mut insert);
        run(insert.args(["insert", "--force", "--", name]), Some(text));
    }

    let gopass = Gopass::at("gopass").env("GNUPGHOME", &gnupg).env("GOPASS_HOMEDIR", &home).env("GOPASS_NO_NOTIFY", "true");
    let root = gopass.store_dir().unwrap();
    assert_eq!(store::entries(&root).unwrap(), ["-leading-dash", "passkeys/example.com/alice", "web/example.com"]);

    let web = Entry::parse(&gopass.show("web/example.com").unwrap());
    assert_eq!((web.password.as_str(), web.username()), ("hunter2", Some("alice")));
    assert!(web.otp().is_some());
    assert_eq!(gopass.show("-leading-dash").unwrap(), "odd\n");
    let passkeys = passkey::read(&gopass.show("passkeys/example.com/alice").unwrap());
    assert_eq!(passkeys.passkeys.len(), 1);
    assert_eq!(passkeys.passkeys[0].encode(), line);
    assert!(gopass.show("missing").is_err());
}
