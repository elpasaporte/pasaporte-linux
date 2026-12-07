//! Everything Pasaporte knows about a gopass store that needs no window: the
//! store's tree, fuzzy search, the `pass` entry format, TOTP codes, gopass's
//! passkey lines, and the `gopass` CLI that decrypts. The GTK app is a thin
//! user of it.

pub mod entry;
pub mod gopass;
pub mod passkey;
pub mod search;
pub mod store;
pub mod totp;

use std::time::Duration;

/// How long a copied secret stays on the clipboard, as long as gopass keeps it.
pub const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(45);
