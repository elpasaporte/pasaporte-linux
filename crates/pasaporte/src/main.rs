//! Pasaporte for Linux: a GTK 4 and libadwaita window over pasaporte-core.

mod clipboard;
mod detail;
mod style;
mod window;

use adw::prelude::*;
use gtk::glib;

/// One id everywhere: the desktop file, the icon and the window class.
pub const APP_ID: &str = "io.github.elpasaporte.Pasaporte";

fn main() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_startup(|app| {
        style::load();
        // Closing each window first runs its close-request handler, which
        // clears the clipboard and closes the shown entry; quit alone skips it.
        let quit = gtk::gio::ActionEntry::builder("quit")
            .activate(|app: &adw::Application, _, _| {
                for window in app.windows() {
                    window.close();
                }
                app.quit();
            })
            .build();
        app.add_action_entries([quit]);
        app.set_accels_for_action("app.quit", &["<Control>q"]);
        app.set_accels_for_action("window.close", &["<Control>w"]);
        app.set_accels_for_action("win.search", &["<Control>f"]);
        app.set_accels_for_action("win.reload", &["<Control>r", "F5"]);
    });
    app.connect_activate(window::present);
    app.run()
}
