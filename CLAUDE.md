# CLAUDE.md

Guidance for Claude Code working in this repository.

## What this is

Pasaporte for Linux: a GTK 4 and libadwaita app that searches a gopass store, copies passwords and TOTP codes, and shows passkeys. It is part of the `elpasaporte` family with `pasaporte-android` (Android) and `puente` (the browser extension), and follows the taller skill's layout: a pure core and a thin GTK front end.

## Commands: always `just`

```bash
just ci           # rustfmt, clippy and tests without GTK (works on a Mac)
just lint-gui     # clippy with the `gui` feature; needs GTK 4 and libadwaita (Linux)
just test-gopass  # real gopass and gpg on a throwaway store
just run
```

## Rules that matter

- **`pasaporte-core` never imports GTK.** Every rule that needs no window goes there, with tests. The `pasaporte` crate only wires widgets, and builds only with `--features gui`.
- **gopass is the only thing that decrypts.** Run it through `gopass::Gopass` (no stdin, both pipes read, a time limit, its own process group, `--` before the name). Never reimplement OpenPGP or read a key.
- **The app never writes to the store.** No commit, no edit, no counter moved. A passkey with `signCount > 0` is shown, never used.
- **The passkey format is gopass 1.17.6's.** `passkey::Passkey::decode` refuses what gopass refuses, and `encode` gives back the line it read. `tests/fixtures/gopass-1.17.6.json` is the same file as pasaporte-android's `core/passkey` fixture; regenerate it with gopass's `pkg/passkey`, never by hand.
- **Search ranks as pasaporte-android's `Search` does.** Change both apps together, with the same tests.
- **Entry text is never markup.** Rows use `use_markup(false)`, labels too, and status descriptions are escaped.
- **The clipboard clears after `CLIPBOARD_CLEAR_AFTER` (45 s)**, only while it still holds what the app put there, and at once when the window closes. A copied secret carries `x-kde-passwordManagerHint: secret`.
- **GLib sources:** a one-shot timer takes its own `SourceId` out of state before it ends; never remove a source that already fired.
- **State lifetime:** the window's `close-request` handler owns the `Rc<Window>`; every other closure holds it weakly.

## Public-repo hygiene

This repository is public; the store it reads is private. Never commit a key, an entry, a real `.gpg-id`, an email address, a token, or a log from a real store. Tests make their own keys and stores in temporary folders, and `.gitignore` refuses `*.gpg`, `*.asc` and `.gpg-id`.
