# Pasaporte for Linux: "pasaporte" is Spanish for "passport"

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

A Linux desktop app for a [gopass](https://www.gopass.pw/) password store. It searches the store, copies passwords and one-time codes, and shows the passkeys that gopass keeps. It is the desktop companion to [puente](https://github.com/elpasaporte/puente), the browser extension, and part of the [elpasaporte](https://github.com/elpasaporte) family with [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) on Android.

It is written in Rust with GTK 4 and libadwaita, and wears puente's look: its blue accent and a soft aurora behind frosted lists, in light and dark.

## Status

Early. The app reads the store and never writes to it. It has no editing, no sync and no mounted sub-stores yet.

## Features

- **Fuzzy search**: every letter of the query must appear in order; a match that runs together, starts a word or sits in the last part of the name ranks first, with the same rule as pasaporte-android
- **Entries and passkeys on two pages**: entries in `passkeys/<site>/<account>` folders (and any other folder named `passkeys`) are listed apart from the rest
- **Decryption by gopass only**: an entry is opened with `gopass show`, so gpg-agent and your own pinentry ask for the passphrase; Pasaporte never reads a key and never speaks OpenPGP itself
- **The `pass` format**: the first line is the password; `key: value` lines, gopass's YAML body and `otpauth://` URIs are understood
- **One-time codes**: TOTP (RFC 6238, SHA-1, SHA-256 and SHA-512) with a live countdown, found in gopass's order (an `otpauth` field, an `otpauth://` line, a `totp` field)
- **Passkeys**: each `passkey:` line of gopass 1.17.6 is shown with its account, site, algorithm (ES256, EdDSA or RS256) and date; a line gopass would refuse is shown as unreadable, with the reason
- **A careful clipboard**: a copied secret is marked with KDE's `x-kde-passwordManagerHint` so that clipboard managers can skip it, and it is cleared after 45 seconds, as gopass clears it, unless something else was copied since; closing the window clears it at once
- **Masked secrets**: the password, PINs, recovery codes and other secret fields stay masked until you show them; text from an entry is never read as markup

## Install

Pasaporte needs GTK 4.14 or later, libadwaita 1.5 or later, and gopass on the `PATH`. Build it from source with Rust (latest stable) and [just](https://github.com/casey/just):

```bash
just install
```

This installs `pasaporte` into `~/.local/bin`, with its desktop entry and icon. On Arch Linux, `packaging/aur/PKGBUILD` is a template for an AUR package that builds a tagged release.

## Use

| Key | Action |
| --- | --- |
| Type anywhere, or `Ctrl+F` | Search |
| `Enter` | Open the first match |
| `Ctrl+R` or `F5` | Read the store again |
| `Ctrl+W` | Close the window |
| `Ctrl+Q` | Quit |

Pasaporte reads the store in `$PASSWORD_STORE_DIR` when it is set, as `pass` does, else the root store that `gopass config mounts.path` names. It finds gopass in `$PASAPORTE_GOPASS`, then on the `PATH`, then in `/usr/local/bin`, `/usr/bin`, `~/go/bin`, `~/.local/bin` and `~/.nix-profile/bin`.

## Development

The repository is a Cargo workspace with two crates:

- `crates/pasaporte-core` has every rule that needs no window: the store's tree, search, the entry format, TOTP, gopass's passkey lines and the `gopass` CLI; it has no GTK, and its tests run anywhere
- `crates/pasaporte` is the GTK window, behind the `gui` feature, so that `cargo test` and clippy run on a machine without GTK

```bash
just ci
just lint-gui
just test-gopass
just run
```

`just ci` runs rustfmt, clippy and the tests without the window. `just lint-gui` runs clippy over the window too and needs GTK 4 and libadwaita. `just test-gopass` runs gopass and gpg on a throwaway key and store in a temporary folder. CI runs all three on GitHub Actions.

The passkey tests read `crates/pasaporte-core/tests/fixtures/gopass-1.17.6.json`, which gopass's own Go code made with test keys made for it. pasaporte-android checks the same file.

## License

[MIT](LICENSE)
