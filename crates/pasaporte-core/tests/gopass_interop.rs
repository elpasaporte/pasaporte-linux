//! Against `fixtures/gopass-1.17.6.json`: passkeys made by gopass's own
//! `pkg/passkey` v1.17.6 with test keys made for that file, the same fixture
//! pasaporte-android checks. Reading those lines here must give what gopass
//! wrote, and writing them back must give the same bytes.

use pasaporte_core::passkey::{self, Passkey};
use serde_json::Value;

fn fixtures() -> Vec<(String, String)> {
    let text = include_str!("fixtures/gopass-1.17.6.json");
    let Value::Object(all) = serde_json::from_str(text).unwrap() else { panic!("the fixture is an object") };
    all.into_iter().map(|(alg, f)| (alg, f["line"].as_str().unwrap().to_owned())).collect()
}

#[test]
fn reads_every_gopass_line_and_writes_it_back_unchanged() {
    let all = fixtures();
    assert_eq!(all.iter().map(|(alg, _)| alg.as_str()).collect::<Vec<_>>(), ["ES256", "EdDSA", "RS256"]);
    for (alg, line) in all {
        let passkey = Passkey::decode(&line).unwrap();
        assert_eq!(passkey.algorithm.name(), alg);
        assert_eq!(passkey.rp_id, "example.com");
        assert_eq!(passkey.user_name, "alice");
        assert_eq!(passkey.user_display_name, "Alice & Bob");
        assert_eq!(passkey.user_handle, b"user-handle-1");
        assert_eq!(passkey.label(), "alice (Alice & Bob)");
        assert_eq!(passkey.id.len(), 32);
        assert!(!passkey.counting());
        assert!(passkey.created.as_deref().is_some_and(|c| c.starts_with("2026-12-07T03:43:")));
        assert_eq!(passkey.encode(), line, "{alg}");
    }
}

#[test]
fn reads_gopass_lines_inside_an_entry() {
    let lines: Vec<String> = fixtures().into_iter().map(|(_, line)| format!("passkey: {line}")).collect();
    let text = format!("\n{}\n", lines.join("\n"));
    let found = passkey::read(&text);
    assert!(found.errors.is_empty(), "{:?}", found.errors);
    assert_eq!(found.passkeys.len(), 3);
}
