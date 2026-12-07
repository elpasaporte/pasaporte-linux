//! puente's look in GTK: its blue accent and a soft aurora behind frosted
//! lists, in light and dark.

use gtk::gdk;

const BASE: &str = "
@define-color accent_bg_color #3b82f6;
@define-color accent_color #2563eb;
window.pasaporte {
  background-image:
    radial-gradient(circle at 0% 0%, alpha(#6366f1, 0.30), transparent 55%),
    radial-gradient(circle at 100% 15%, alpha(#06b6d4, 0.24), transparent 50%),
    radial-gradient(circle at 50% 100%, alpha(#ec4899, 0.18), transparent 55%);
}
window.pasaporte .content-pane,
window.pasaporte .sidebar-pane,
window.pasaporte headerbar { background: transparent; }
window.pasaporte .boxed-list,
window.pasaporte .navigation-sidebar {
  background-color: alpha(white, 0.55);
  border-radius: 14px;
}
window.pasaporte .notes { padding: 12px; }
";

const DARK: &str = "
@define-color accent_bg_color #3b82f6;
@define-color accent_color #60a5fa;
window.pasaporte .boxed-list,
window.pasaporte .navigation-sidebar { background-color: alpha(white, 0.07); }
";

pub fn load() {
    let Some(display) = gdk::Display::default() else { return };
    let base = gtk::CssProvider::new();
    base.load_from_string(BASE);
    gtk::style_context_add_provider_for_display(&display, &base, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);

    let dark = gtk::CssProvider::new();
    dark.load_from_string(DARK);
    let manager = adw::StyleManager::default();
    let apply = move |manager: &adw::StyleManager| {
        if manager.is_dark() {
            gtk::style_context_add_provider_for_display(&display, &dark, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 1);
        } else {
            gtk::style_context_remove_provider_for_display(&display, &dark);
        }
    };
    apply(&manager);
    manager.connect_dark_notify(apply);
}
