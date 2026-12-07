# Pasaporte for Linux. `just` lists the recipes.

default:
    @just --list

# Formatting, clippy and the tests: what CI runs on every machine.
ci: lint test

# The core's tests; they need no GTK and run on a Mac too.
test:
    cargo test --workspace --locked

# The real gopass and gpg on a throwaway store in a temporary folder.
test-gopass:
    cargo test -p pasaporte-core --locked --test gopass_cli -- --ignored

# rustfmt and clippy without the window, as on a machine with no GTK.
lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --locked -- -D warnings

# clippy with the window too; needs GTK 4 and libadwaita (Linux).
lint-gui:
    cargo clippy --workspace --all-targets --locked --features gui -- -D warnings

# rustfmt over everything.
fmt:
    cargo fmt --all

# Starts the app.
run:
    cargo run -p pasaporte --features gui

# The release binary.
build:
    cargo build --release --locked -p pasaporte --features gui

# Installs for this user: the binary, the desktop entry and the icon.
install: build
    install -Dm755 target/release/pasaporte ~/.local/bin/pasaporte
    install -Dm644 packaging/io.github.elpasaporte.Pasaporte.desktop ~/.local/share/applications/io.github.elpasaporte.Pasaporte.desktop
    install -Dm644 packaging/io.github.elpasaporte.Pasaporte.svg ~/.local/share/icons/hicolor/scalable/apps/io.github.elpasaporte.Pasaporte.svg
