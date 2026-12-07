//! The window: a sidebar that searches the store's names, entries and
//! passkeys on two pages, and the opened entry beside it.

use std::cell::RefCell;
use std::env;
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};
use pasaporte_core::gopass::Gopass;
use pasaporte_core::{passkey, search, store};

use crate::clipboard::SecretClipboard;
use crate::detail::Detail;

struct Window {
    split: adw::NavigationSplitView,
    search: gtk::SearchEntry,
    pages: adw::ViewStack,
    sidebar: gtk::Stack,
    sidebar_status: adw::StatusPage,
    entries: gtk::StringList,
    passkeys: gtk::StringList,
    names: RefCell<Vec<String>>,
    gopass: RefCell<Option<Gopass>>,
    detail: Rc<Detail>,
    clipboard: Rc<SecretClipboard>,
}

pub fn present(app: &adw::Application) {
    let toasts = adw::ToastOverlay::new();
    let clipboard = Rc::new(SecretClipboard::default());
    let detail = Detail::new(clipboard.clone(), toasts.clone());

    let search = gtk::SearchEntry::builder().placeholder_text("Search the store").hexpand(true).build();
    let entries = gtk::StringList::new(&[]);
    let passkeys = gtk::StringList::new(&[]);
    let pages = adw::ViewStack::new();
    let entries_view = list_view(&entries, "dialog-password-symbolic");
    let passkeys_view = list_view(&passkeys, "channel-secure-symbolic");
    pages.add_titled_with_icon(&scrolled(&entries_view), Some("entries"), "Entries", "dialog-password-symbolic");
    pages.add_titled_with_icon(&scrolled(&passkeys_view), Some("passkeys"), "Passkeys", "channel-secure-symbolic");

    let sidebar_status = adw::StatusPage::builder().icon_name("dialog-password-symbolic").title("Reading the store").build();
    sidebar_status.add_css_class("compact");
    let sidebar = gtk::Stack::new();
    sidebar.add_named(&pages, Some("list"));
    sidebar.add_named(&sidebar_status, Some("status"));
    sidebar.set_visible_child_name("status");

    let reload =
        gtk::Button::builder().icon_name("view-refresh-symbolic").tooltip_text("Read the store again").action_name("win.reload").build();
    let sidebar_header = adw::HeaderBar::new();
    sidebar_header.pack_start(&reload);
    sidebar_header.set_title_widget(Some(&adw::ViewSwitcher::builder().stack(&pages).policy(adw::ViewSwitcherPolicy::Wide).build()));
    let search_bar = gtk::Box::builder().margin_start(12).margin_end(12).margin_bottom(6).build();
    search_bar.append(&search);
    let sidebar_view = adw::ToolbarView::new();
    sidebar_view.add_top_bar(&sidebar_header);
    sidebar_view.add_top_bar(&search_bar);
    sidebar_view.set_content(Some(&sidebar));

    let split = adw::NavigationSplitView::builder()
        .sidebar(&adw::NavigationPage::new(&sidebar_view, "Pasaporte"))
        .content(&detail.page())
        .min_sidebar_width(280.0)
        .max_sidebar_width(380.0)
        .build();
    toasts.set_child(Some(&split));

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("Pasaporte")
        .default_width(960)
        .default_height(640)
        .width_request(360)
        .height_request(400)
        .content(&toasts)
        .build();
    window.add_css_class("pasaporte");
    let narrow = adw::Breakpoint::new(adw::BreakpointCondition::parse("max-width: 640sp").expect("a valid condition"));
    narrow.add_setter(&split, "collapsed", Some(&true.to_value()));
    window.add_breakpoint(narrow);
    search.set_key_capture_widget(Some(&window));

    let this = Rc::new(Window {
        split,
        search: search.clone(),
        pages,
        sidebar,
        sidebar_status,
        entries,
        passkeys,
        names: RefCell::new(Vec::new()),
        gopass: RefCell::new(None),
        detail,
        clipboard,
    });

    for view in [&entries_view, &passkeys_view] {
        let weak = Rc::downgrade(&this);
        view.connect_activate(move |view, position| {
            let Some(this) = weak.upgrade() else { return };
            let name = view.model().and_then(|model| model.item(position)).and_downcast::<gtk::StringObject>();
            if let Some(name) = name {
                this.open(&name.string());
            }
        });
    }
    let weak = Rc::downgrade(&this);
    search.connect_search_changed(move |_| {
        if let Some(this) = weak.upgrade() {
            this.filter();
        }
    });
    let weak = Rc::downgrade(&this);
    search.connect_activate(move |_| {
        if let Some(this) = weak.upgrade() {
            this.open_first();
        }
    });
    let weak = Rc::downgrade(&this);
    this.pages.connect_visible_child_notify(move |_| {
        if let Some(this) = weak.upgrade() {
            this.filter();
        }
    });

    let weak = Rc::downgrade(&this);
    let focus_search = gio::ActionEntry::builder("search")
        .activate(move |_: &adw::ApplicationWindow, _, _| {
            if let Some(this) = weak.upgrade() {
                this.search.grab_focus();
            }
        })
        .build();
    let weak = Rc::downgrade(&this);
    let reload = gio::ActionEntry::builder("reload")
        .activate(move |_: &adw::ApplicationWindow, _, _| {
            if let Some(this) = weak.upgrade() {
                this.reload();
            }
        })
        .build();
    window.add_action_entries([focus_search, reload]);

    this.reload();
    // The window's own handler keeps the state alive as long as the window;
    // every other closure holds it weakly, so closing frees it.
    window.connect_close_request(move |_| {
        this.clipboard.clear_now();
        this.detail.close();
        glib::Propagation::Proceed
    });
    window.present();
}

impl Window {
    /// Finds gopass and the store, and lists the store's names, off the main thread.
    fn reload(self: &Rc<Self>) {
        self.show_status("Reading the store", None);
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let loaded = gio::spawn_blocking(load).await;
            let Some(this) = weak.upgrade() else { return };
            match loaded {
                Ok(Ok((gopass, names))) => {
                    this.gopass.replace(Some(gopass));
                    this.names.replace(names);
                    this.sidebar.set_visible_child_name("list");
                    this.filter();
                }
                Ok(Err(message)) => this.show_status("The store cannot be read", Some(&message)),
                Err(_) => this.show_status("The store cannot be read", Some("Reading it failed unexpectedly.")),
            }
        });
    }

    fn show_status(&self, title: &str, description: Option<&str>) {
        self.sidebar_status.set_title(title);
        self.sidebar_status.set_description(description.map(glib::markup_escape_text).as_deref());
        self.sidebar.set_visible_child_name("status");
    }

    /// The lists, ranked by what is typed: passkey entries on their own page.
    fn filter(&self) {
        let names = self.names.borrow();
        let ranked = search::rank(&self.search.text(), &names);
        let (passkeys, entries): (Vec<&str>, Vec<&str>) = ranked.into_iter().partition(|name| passkey::rp_id_of(name).is_some());
        self.entries.splice(0, self.entries.n_items(), &entries);
        self.passkeys.splice(0, self.passkeys.n_items(), &passkeys);
    }

    fn open_first(&self) {
        // `search-changed` waits a moment after typing; Enter must not.
        self.filter();
        let list = if self.pages.visible_child_name().as_deref() == Some("passkeys") { &self.passkeys } else { &self.entries };
        if let Some(name) = list.string(0) {
            self.open(&name);
        }
    }

    fn open(&self, name: &str) {
        let Some(gopass) = self.gopass.borrow().clone() else { return };
        self.detail.open(gopass, name);
        self.split.set_show_content(true);
    }
}

/// gopass, and the names in the store it reads: `$PASSWORD_STORE_DIR` when
/// set, as for `pass`, else the root store from gopass's config.
fn load() -> Result<(Gopass, Vec<String>), String> {
    let gopass = Gopass::find().map_err(|e| e.to_string())?;
    let root = match env::var_os("PASSWORD_STORE_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => gopass.store_dir().map_err(|e| e.to_string())?,
    };
    let names = store::entries(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    Ok((gopass, names))
}

fn scrolled(child: &impl IsA<gtk::Widget>) -> gtk::ScrolledWindow {
    gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(child).build()
}

/// A list of entry names: the last part large, its folder below it.
fn list_view(model: &gtk::StringList, icon: &'static str) -> gtk::ListView {
    let factory = gtk::SignalListItemFactory::new();
    factory.connect_setup(move |_, item| {
        let item = item.downcast_ref::<gtk::ListItem>().expect("a list item");
        let leaf = gtk::Label::builder().xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).build();
        let folder = gtk::Label::builder().xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::Start).build();
        folder.add_css_class("dim-label");
        folder.add_css_class("caption");
        let labels = gtk::Box::builder().orientation(gtk::Orientation::Vertical).valign(gtk::Align::Center).build();
        labels.append(&leaf);
        labels.append(&folder);
        let row = gtk::Box::builder().spacing(12).margin_top(6).margin_bottom(6).margin_start(6).margin_end(6).build();
        row.append(&gtk::Image::from_icon_name(icon));
        row.append(&labels);
        item.set_child(Some(&row));
    });
    factory.connect_bind(|_, item| {
        let item = item.downcast_ref::<gtk::ListItem>().expect("a list item");
        let Some(name) = item.item().and_downcast::<gtk::StringObject>() else { return };
        let Some(labels) = item.child().and_then(|row| row.last_child()) else { return };
        let (Some(leaf), Some(folder)) =
            (labels.first_child().and_downcast::<gtk::Label>(), labels.last_child().and_downcast::<gtk::Label>())
        else {
            return;
        };
        let name = name.string();
        let (dir, base) = name.rsplit_once('/').unwrap_or(("", &name));
        leaf.set_text(base);
        folder.set_text(dir);
        folder.set_visible(!dir.is_empty());
    });
    let selection = gtk::SingleSelection::builder().model(model).autoselect(false).can_unselect(true).build();
    let view = gtk::ListView::builder().model(&selection).factory(&factory).single_click_activate(true).build();
    view.add_css_class("navigation-sidebar");
    view
}
