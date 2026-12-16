# Pasaporte for Linux: "pasaporte" is Spanish for "passport"

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

A Linux desktop app for a [gopass](https://www.gopass.pw/) password store. It searches the store, copies passwords and one-time codes, and shows the passkeys that gopass keeps. It is the desktop companion to [puente](https://github.com/elpasaporte/puente), the browser extension, and part of the [elpasaporte](https://github.com/elpasaporte) family with [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) on Android.

It is written in Rust with GTK 4 and libadwaita, and wears puente's look: its blue accent and a soft aurora behind frosted lists, in light and dark.

## Status

Early. The app reads the store and never writes to it. It has no editing, no sync and no mounted sub-stores yet. There is no release yet and no distribution package.

## Features

- Fuzzy search, ranked as in pasaporte-android
- Entries and passkeys on two pages
- Decryption by gopass only: Pasaporte never reads a key
- TOTP codes with a live countdown
- gopass 1.17.6 passkeys, with their site, account and algorithm
- A clipboard that clears after 45 seconds and marks secrets so that clipboard managers can skip them
- Secrets stay masked until you show them

[docs/design.md](docs/design.md) describes each feature in detail and the layout of the code.

## Install

Build it from source; there is no release to download. Pasaporte needs GTK 4.14 or later, libadwaita 1.5 or later, and gopass on the `PATH`. The build needs Rust (latest stable) and [just](https://github.com/casey/just):

```bash
just install
```

This installs `pasaporte` into `~/.local/bin`, with its desktop entry and icon.

## Use

| Key | Action |
| --- | --- |
| Type anywhere, or `Ctrl+F` | Search |
| `Enter` | Open the first match |
| `Ctrl+R` or `F5` | Read the store again |
| `Ctrl+W` | Close the window |
| `Ctrl+Q` | Quit |

Pasaporte reads the store in `$PASSWORD_STORE_DIR`, else gopass's root store. [docs/design.md](docs/design.md#where-it-finds-the-store-and-gopass) says where it looks for the store and for gopass.

## Build

```bash
just ci           # rustfmt, clippy and the tests, without GTK
just lint-gui     # clippy over the window too; needs GTK 4 and libadwaita
just test-gopass  # real gopass and gpg on a throwaway store
just run
```

## License

[MIT](LICENSE)
