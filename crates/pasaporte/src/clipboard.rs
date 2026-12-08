//! Copying a secret: marked as a password for clipboard managers that honour
//! KDE's hint, and cleared after [CLIPBOARD_CLEAR_AFTER] as gopass clears it,
//! unless something else was copied since.

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use adw::prelude::*;
use gtk::{gdk, glib};
use pasaporte_core::CLIPBOARD_CLEAR_AFTER;

#[derive(Default)]
pub struct SecretClipboard {
    /// The clipboard holding a secret, what this put there, and the timer that
    /// clears it. The timer empties this before it ends, so a source GLib
    /// dropped is never removed again.
    pending: RefCell<Option<Pending>>,
}

struct Pending {
    clipboard: gdk::Clipboard,
    provider: gdk::ContentProvider,
    timer: glib::SourceId,
}

impl SecretClipboard {
    pub fn copy(self: &Rc<Self>, widget: &impl IsA<gtk::Widget>, text: &str) {
        let clipboard = widget.as_ref().clipboard();
        let provider = gdk::ContentProvider::new_union(&[
            gdk::ContentProvider::for_value(&text.to_value()),
            gdk::ContentProvider::for_bytes("x-kde-passwordManagerHint", &glib::Bytes::from_static(b"secret")),
        ]);
        if let Err(error) = clipboard.set_content(Some(&provider)) {
            glib::g_warning!("pasaporte", "could not copy: {error}");
            return;
        }
        self.cancel();
        let this: Weak<Self> = Rc::downgrade(self);
        let timer = glib::timeout_add_local_once(CLIPBOARD_CLEAR_AFTER, move || {
            if let Some(this) = this.upgrade()
                && let Some(Pending { clipboard, provider, timer: _fired }) = this.pending.take()
            {
                clear(&clipboard, &provider);
            }
        });
        self.pending.replace(Some(Pending { clipboard, provider, timer }));
    }

    /// Clears now what this copied, as when the window closes.
    pub fn clear_now(&self) {
        if let Some(Pending { clipboard, provider, timer }) = self.pending.take() {
            timer.remove();
            clear(&clipboard, &provider);
        }
    }

    fn cancel(&self) {
        if let Some(pending) = self.pending.take() {
            pending.timer.remove();
        }
    }
}

/// Empties [clipboard] only while it still holds [provider], the secret this
/// put there: not after another app copied, nor after the person copied other
/// text inside this one.
fn clear(clipboard: &gdk::Clipboard, provider: &gdk::ContentProvider) {
    if clipboard.content().as_ref() == Some(provider) {
        let _ = clipboard.set_content(None::<&gdk::ContentProvider>);
    }
}
