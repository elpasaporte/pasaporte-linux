# pasaporte-linux

<p align="center">
  <img src=".github/assets/banner.webp" alt="pasaporte-linux: a panda and a penguin search a list of keys on a monitor" width="880">
</p>

<p align="center">
  <a href="https://github.com/elpasaporte/pasaporte-linux/actions/workflows/ci.yaml"><img src="https://img.shields.io/github/actions/workflow/status/elpasaporte/pasaporte-linux/ci.yaml?branch=main&style=flat-square&label=ci" alt="ci"></a>
  <a href="https://github.com/elpasaporte/pasaporte-linux/blob/main/Cargo.toml"><img src="https://img.shields.io/badge/Rust-GTK_4-0891b2?style=flat-square" alt="gtk"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat-square" alt="license"></a>
  <a href="https://elpasaporte.github.io"><img src="https://img.shields.io/badge/part_of-El_Pasaporte-312e81?style=flat-square" alt="El Pasaporte"></a>
</p>

*Pasaporte* is Spanish for "passport". This is the Linux desktop app for a [gopass](https://www.gopass.pw/) password store: search the store, and copy a password or a one-time code.

- 🔎 **Fast search**: type a few letters of a name, in order. It ranks the results as the Android app does.
- ⏱️ **One-time codes** with a live countdown.
- 🪪 **Passkeys** that gopass keeps, with their site, account and algorithm.
- 📋 **A careful clipboard**: it clears after 45 seconds, and asks clipboard managers to skip secrets.
- 🙈 **Masked** until you show a secret.
- 🛡️ **gopass decrypts**: Pasaporte never reads a key.

It is written in Rust with GTK 4 and libadwaita, in light and dark. It is part of [El Pasaporte](https://github.com/elpasaporte), with [puente](https://github.com/elpasaporte/puente) for the browser and [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) for the phone.

> [!NOTE]
> The app is young. It reads the store and never writes to it, so it has no editing and no sync, and it doesn't show mounted sub-stores. There is no release or package yet.

## 🚀 Install

You need GTK 4.14 or later, libadwaita 1.5 or later, and gopass on the `PATH`. To build it you also need the latest stable Rust and [just](https://github.com/casey/just).

```bash
git clone https://github.com/elpasaporte/pasaporte-linux
cd pasaporte-linux
just install
```

This installs `pasaporte` into `~/.local/bin`, with its desktop entry and icon.

## ⌨️ Use

| Key | Action |
| --- | --- |
| Type anywhere, or `Ctrl+F` | Search |
| `Enter` | Open the first match |
| `Ctrl+R` or `F5` | Read the store again |
| `Ctrl+W` | Close the window |
| `Ctrl+Q` | Quit |

Pasaporte reads the store in `$PASSWORD_STORE_DIR`, else gopass's root store. [docs/design.md](docs/design.md#where-it-finds-the-store-and-gopass) says where it looks for the store and for gopass.

## 🛠️ Development

```bash
just ci           # rustfmt, clippy and the tests, without GTK
just lint-gui     # clippy over the window too; needs GTK 4 and libadwaita
just test-gopass  # real gopass and gpg on a throwaway store
just run
```

[docs/design.md](docs/design.md) describes each feature in detail and the layout of the code.

## License

[MIT](LICENSE). The illustration in the banner was made with an image model.
