//! The opened entry: its password, login, one-time code, fields, passkeys and
//! notes. Text from the entry is never read as markup.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use adw::prelude::*;
use gtk::{gio, glib};
use pasaporte_core::CLIPBOARD_CLEAR_AFTER;
use pasaporte_core::entry::Entry;
use pasaporte_core::gopass::Gopass;
use pasaporte_core::passkey::{self, Passkey};
use pasaporte_core::totp::{self, Totp};
use zeroize::Zeroizing;

use crate::clipboard::SecretClipboard;

const MASK: &str = "••••••••••••";

pub struct Detail {
    page: adw::NavigationPage,
    title: adw::WindowTitle,
    stack: gtk::Stack,
    error: adw::StatusPage,
    content: gtk::Box,
    clipboard: Rc<SecretClipboard>,
    toasts: adw::ToastOverlay,
    /// Counts opens, so a slow decryption never replaces a newer one.
    request: Cell<u64>,
    /// The one-time code's countdown. It is only ever removed here, never ended
    /// from inside, so the id is still live whenever it is taken.
    otp_timer: RefCell<Option<glib::SourceId>>,
}

impl Detail {
    pub fn new(clipboard: Rc<SecretClipboard>, toasts: adw::ToastOverlay) -> Rc<Self> {
        let title = adw::WindowTitle::new("", "");
        let header = adw::HeaderBar::builder().title_widget(&title).build();

        let empty = adw::StatusPage::builder()
            .icon_name("dialog-password-symbolic")
            .title("Pasaporte")
            .description("Search the store and pick an entry. Ctrl+F searches, Enter opens the first match.")
            .build();
        let loading = gtk::Spinner::builder().spinning(true).width_request(32).height_request(32).halign(gtk::Align::Center).build();
        let error = adw::StatusPage::builder().icon_name("dialog-error-symbolic").build();
        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(24)
            .margin_top(24)
            .margin_bottom(24)
            .margin_start(12)
            .margin_end(12)
            .build();
        let clamp = adw::Clamp::builder().maximum_size(640).child(&content).build();
        let stack = gtk::Stack::builder().transition_type(gtk::StackTransitionType::Crossfade).build();
        stack.add_named(&empty, Some("empty"));
        stack.add_named(&loading, Some("loading"));
        stack.add_named(&error, Some("error"));
        stack.add_named(&gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&clamp).build(), Some("entry"));

        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&stack));
        let page = adw::NavigationPage::new(&view, "Entry");

        Rc::new(Self { page, title, stack, error, content, clipboard, toasts, request: Cell::new(0), otp_timer: RefCell::new(None) })
    }

    pub fn page(&self) -> adw::NavigationPage {
        self.page.clone()
    }

    /// Decrypts [name] with gopass off the main thread, then shows it.
    pub fn open(self: &Rc<Self>, gopass: Gopass, name: &str) {
        let request = self.request.get() + 1;
        self.request.set(request);
        self.leave();
        let (folder, leaf) = name.rsplit_once('/').unwrap_or(("", name));
        self.title.set_title(leaf);
        self.title.set_subtitle(folder);
        self.page.set_title(leaf);
        self.stack.set_visible_child_name("loading");

        let weak = Rc::downgrade(self);
        let name = name.to_owned();
        glib::spawn_future_local(async move {
            let shown = name.clone();
            let decrypted = gio::spawn_blocking(move || gopass.show(&shown).map(Zeroizing::new)).await;
            let Some(this) = weak.upgrade() else { return };
            if this.request.get() != request {
                return;
            }
            match decrypted {
                Ok(Ok(text)) => this.show(&text),
                Ok(Err(error)) => this.fail(&name, &error.to_string()),
                Err(_) => this.fail(&name, "Decrypting failed unexpectedly."),
            }
        });
    }

    /// Stops what runs for the shown entry and drops it, as when the window closes.
    pub fn close(&self) {
        self.request.set(self.request.get() + 1);
        self.leave();
    }

    /// Drops the shown entry: its timer, and its rows with the closures that
    /// hold its secrets.
    fn leave(&self) {
        self.stop_timer();
        while let Some(child) = self.content.first_child() {
            self.content.remove(&child);
        }
    }

    fn fail(&self, name: &str, message: &str) {
        self.error.set_title(&format!("{name} cannot be opened"));
        self.error.set_description(Some(&glib::markup_escape_text(message)));
        self.stack.set_visible_child_name("error");
    }

    fn show(self: &Rc<Self>, text: &str) {
        self.leave();
        let entry = Entry::parse(text);

        let mut login: Vec<gtk::Widget> = Vec::new();
        if !entry.password.is_empty() {
            login.push(self.secret_row("Password", &entry.password).upcast());
        }
        if let Some(username) = entry.username() {
            login.push(self.plain_row("Username", username).upcast());
        }
        if let Some(url) = entry.url() {
            let row = self.plain_row("Website", url);
            if url.starts_with("https://") || url.starts_with("http://") {
                let open = icon_button("send-to-symbolic", "Open in the browser");
                let launcher = gtk::UriLauncher::new(url);
                open.connect_clicked(move |button| {
                    let window = button.root().and_downcast::<gtk::Window>();
                    launcher.launch(window.as_ref(), gio::Cancellable::NONE, |_| {});
                });
                row.add_suffix(&open);
            }
            login.push(row.upcast());
        }
        if let Some(uri) = entry.otp().map(Zeroizing::new) {
            login.push(match Totp::parse(&uri) {
                Some(totp) => self.otp_row(totp).upcast(),
                None => row("One-time code", "This otpauth URI is not a TOTP code Pasaporte can make.").upcast(),
            });
        }
        self.append_group(None, &login);

        let fields = entry
            .other_fields()
            .map(|f| if f.is_secret() { self.secret_row(&f.key, &f.value) } else { self.plain_row(&f.key, &f.value) }.upcast())
            .collect::<Vec<gtk::Widget>>();
        self.append_group(Some("Fields"), &fields);

        let found = passkey::read(text);
        let mut passkeys: Vec<gtk::Widget> = found.passkeys.iter().map(|p| passkey_row(p).upcast()).collect();
        for error in &found.errors {
            let row = row("Unreadable passkey", error);
            row.add_prefix(&gtk::Image::from_icon_name("dialog-warning-symbolic"));
            passkeys.push(row.upcast());
        }
        self.append_group(Some("Passkeys"), &passkeys);

        if !entry.notes.is_empty() {
            let label = gtk::Label::builder()
                .label(&entry.notes)
                .use_markup(false)
                .selectable(true)
                .wrap(true)
                .wrap_mode(gtk::pango::WrapMode::WordChar)
                .xalign(0.0)
                .css_classes(["card", "notes"])
                .build();
            self.append_group(Some("Notes"), &[label.upcast()]);
        }
        self.stack.set_visible_child_name("entry");
    }

    /// A group of [rows], left out when there are none.
    fn append_group(&self, title: Option<&str>, rows: &[gtk::Widget]) {
        if rows.is_empty() {
            return;
        }
        let group = adw::PreferencesGroup::new();
        if let Some(title) = title {
            group.set_title(title);
        }
        for row in rows {
            group.add(row);
        }
        self.content.append(&group);
    }

    fn plain_row(self: &Rc<Self>, title: &str, value: &str) -> adw::ActionRow {
        let row = row(title, value);
        row.set_subtitle_selectable(true);
        row.add_suffix(&self.copy_button(title, Zeroizing::new(value.to_owned())));
        row
    }

    fn secret_row(self: &Rc<Self>, title: &str, value: &str) -> adw::ActionRow {
        let row = row(title, MASK);
        let reveal = gtk::ToggleButton::builder()
            .icon_name("view-reveal-symbolic")
            .tooltip_text("Show")
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        let shown = Zeroizing::new(value.to_owned());
        let weak_row = row.downgrade();
        reveal.connect_toggled(move |button| {
            let Some(row) = weak_row.upgrade() else { return };
            let on = button.is_active();
            row.set_subtitle(if on { shown.as_str() } else { MASK });
            row.set_subtitle_selectable(on);
            button.set_icon_name(if on { "view-conceal-symbolic" } else { "view-reveal-symbolic" });
            button.set_tooltip_text(Some(if on { "Hide" } else { "Show" }));
        });
        row.add_suffix(&reveal);
        row.add_suffix(&self.copy_button(title, Zeroizing::new(value.to_owned())));
        row
    }

    fn otp_row(self: &Rc<Self>, totp: Totp) -> adw::ActionRow {
        let row = row("One-time code", "");
        row.add_css_class("property");
        let countdown = gtk::Label::builder().valign(gtk::Align::Center).build();
        countdown.add_css_class("dim-label");
        countdown.add_css_class("numeric");
        let totp = Rc::new(totp);
        let update = {
            let (row, countdown, totp) = (row.downgrade(), countdown.downgrade(), totp.clone());
            move || {
                let (Some(row), Some(countdown)) = (row.upgrade(), countdown.upgrade()) else { return };
                let now = unix_now();
                row.set_subtitle(&totp::grouped(&totp.code(now)));
                countdown.set_text(&format!("{} s", totp.seconds_remaining(now)));
            }
        };
        update();
        // Ticks while this entry is shown; [stop_timer] ends it.
        let timer = glib::timeout_add_seconds_local(1, move || {
            update();
            glib::ControlFlow::Continue
        });
        self.otp_timer.replace(Some(timer));

        let copy = icon_button("edit-copy-symbolic", "Copy");
        let this: Weak<Self> = Rc::downgrade(self);
        copy.connect_clicked(move |button| {
            if let Some(this) = this.upgrade() {
                this.copy(button, "One-time code", &totp.code(unix_now()));
            }
        });
        row.add_suffix(&countdown);
        row.add_suffix(&copy);
        row
    }

    fn copy_button(self: &Rc<Self>, what: &str, value: Zeroizing<String>) -> gtk::Button {
        let button = icon_button("edit-copy-symbolic", "Copy");
        let this: Weak<Self> = Rc::downgrade(self);
        let what = what.to_owned();
        button.connect_clicked(move |button| {
            if let Some(this) = this.upgrade() {
                this.copy(button, &what, &value);
            }
        });
        button
    }

    fn copy(self: &Rc<Self>, widget: &gtk::Button, what: &str, value: &str) {
        self.clipboard.copy(widget, value);
        let message = format!("{what} copied; the clipboard is cleared in {} seconds", CLIPBOARD_CLEAR_AFTER.as_secs());
        self.toasts.add_toast(adw::Toast::builder().title(message).use_markup(false).timeout(3).build());
    }

    fn stop_timer(&self) {
        if let Some(timer) = self.otp_timer.take() {
            timer.remove();
        }
    }
}

/// A row whose title and subtitle are shown as typed, never as markup.
fn row(title: &str, subtitle: &str) -> adw::ActionRow {
    adw::ActionRow::builder().title(title).subtitle(subtitle).use_markup(false).build()
}

fn passkey_row(passkey: &Passkey) -> adw::ActionRow {
    let mut facts = vec![passkey.rp_id.clone(), passkey.algorithm.name().to_owned()];
    if let Some(created) = &passkey.created {
        facts.push(format!("made {}", &created[..10]));
    }
    if passkey.counting() {
        facts.push(format!("used {} times", passkey.sign_count));
    }
    let row = row(&passkey.label(), &facts.join(" · "));
    row.set_tooltip_text(Some(&format!("Credential ID {}", passkey.credential_id())));
    row.add_prefix(&gtk::Image::from_icon_name("channel-secure-symbolic"));
    row
}

fn icon_button(icon: &str, tooltip: &str) -> gtk::Button {
    gtk::Button::builder().icon_name(icon).tooltip_text(tooltip).valign(gtk::Align::Center).css_classes(["flat"]).build()
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}
