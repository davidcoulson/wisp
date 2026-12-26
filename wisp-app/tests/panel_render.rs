//! Builds the macOS menu panel on a real menu and draws it to PNG files, without opening anything on screen
//!
//! Runs without the test harness, because AppKit needs the main thread; the files go to `WISP_PANEL_PNG_DIR` or the temporary folder

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() {
    macos::run();
}

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use objc2::rc::Retained;
    use objc2::{MainThreadMarker, MainThreadOnly, msg_send};
    use objc2_app_kit::{
        NSAppearance, NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSApplication, NSBitmapImageFileType, NSBox, NSBoxType, NSColor, NSMenu, NSTitlePosition,
        NSView,
    };
    use objc2_foundation::{NSDictionary, NSPoint, NSRect, NSSize};
    use tray_icon::menu::{CheckMenuItem, ContextMenu, IsMenuItem, Menu, MenuItem, PredefinedMenuItem};
    use wisp_app::ui::i18n::Locale;
    use wisp_app::ui::menu::ConnectResult;
    use wisp_app::ui::menu::panel::{Panel, TunnelRow};
    use wisp_app::ui::menu::panel_view::{self, Focus, History};
    use wisp_helper_ctl::{DaemonStatus, SessionStatus, TrafficSpeed};

    const WIDTH: f64 = 320.0;

    fn session(rx_bps: u64) -> SessionStatus {
        SessionStatus {
            tunnel_ip: String::from("10.0.0.2"),
            profile_name: String::from("Home"),
            endpoint_display: String::from("UDP (vpn.example.com:51820)"),
            wstunnel_enabled: false,
            speed: TrafficSpeed { tx_bps: 640 * 1024, rx_bps },
            tx_bytes: 214 << 20,
            rx_bytes: 1_954_210_120,
            last_handshake_secs: Some(41),
            components: BTreeMap::new(),
        }
    }

    /// Builds one menu the way the app does and returns its rows as one view
    fn column(mtm: MainThreadMarker, daemon: DaemonStatus, connected: bool, open: bool, home: bool, failure: Option<&ConnectResult>) -> Retained<NSBox> {
        let msg = Locale::En.messages();
        let menu = Menu::new();
        let header = MenuItem::new("", true, None);
        let traffic = MenuItem::new("", true, None);
        let caption = MenuItem::new("", false, None);
        let tunnels = [
            CheckMenuItem::new("Home", !home, connected, None),
            CheckMenuItem::new("Home backup", !home, false, None),
        ];
        let settings = MenuItem::new("Settings…", true, None);
        menu.append_items(&[
            &header,
            &traffic,
            &PredefinedMenuItem::separator(),
            &caption,
            &tunnels[0],
            &tunnels[1],
            &settings,
        ])
        .unwrap();

        let panel = Panel::new(&menu, &header, &traffic, &caption).expect("the panel is built on the main thread");
        let last = session(8_808_038);
        let focus = Focus {
            name: Some("Home"),
            last_used: true,
            session: connected.then_some(&last),
            home,
            failure,
            launching: false,
            helper_busy: None,
        };
        let view = panel_view::header(msg, daemon, focus);
        let buttons = view.buttons.len();
        panel.set_header(view, Some(&tunnels[0]), |_| panel.native(&settings));
        assert!(panel.native(&settings).is_some());

        let mut history = History::default();
        let start = Instant::now();
        for second in 0..60u64 {
            let wave = ((second as f64 / 6.0).sin() + 1.4) * 3_000_000.0 + (second % 7) as f64 * 250_000.0;
            history.record(Some(&session(wave as u64)), start + Duration::from_secs(second));
        }
        panel.set_traffic(&traffic, connected.then(|| panel_view::traffic(msg, &last, &history)));
        panel.set_caption(msg.panel().tunnels);
        let rows = tunnels.iter().enumerate().map(|(index, item)| {
            let on = connected && index == 0;
            let row = TunnelRow {
                name: item.text(),
                note: if on { msg.panel().connected } else { "" },
                on,
                enabled: !home,
            };
            (item as &dyn IsMenuItem, row)
        });
        panel.set_tunnels(rows);

        // SAFETY: `muda` returns its own live NSMenu
        let native = unsafe { Retained::retain(menu.ns_menu().cast::<NSMenu>()) }.unwrap();
        let views: Vec<Retained<NSView>> =
            (0..native.numberOfItems()).filter_map(|index| native.itemAtIndex(index)).filter(|item| !item.isHidden()).filter_map(|item| item.view()).collect();
        assert_eq!(views.len(), if connected { 5 } else { 4 }, "header, traffic when connected, caption and two tunnels have views");
        assert_eq!(views[0].subviews().len(), 3 + buttons + usize::from(focus_has_switch(daemon, connected, home, failure)));

        if open {
            let before = views[1].frame().size.height;
            // SAFETY: the row implements this method and returns a BOOL
            let pressed: bool = unsafe { msg_send![&*views[1], accessibilityPerformPress] };
            assert!(pressed && views[1].frame().size.height > before + 100.0, "a press unfolds the details inside the card");
        }

        let height: f64 = views.iter().map(|view| view.frame().size.height).sum::<f64>() + 12.0;
        let column = NSBox::initWithFrame(NSBox::alloc(mtm), NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(WIDTH, height)));
        column.setBoxType(NSBoxType::Custom);
        column.setTitlePosition(NSTitlePosition::NoTitle);
        column.setBorderWidth(0.0);
        column.setCornerRadius(10.0);
        column.setFillColor(&NSColor::windowBackgroundColor());
        column.setContentViewMargins(NSSize::new(0.0, 0.0));
        let mut top = height - 6.0;
        for view in views {
            if let Some(item) = view.enclosingMenuItem() {
                item.setView(None);
            }
            let size = view.frame().size;
            top -= size.height;
            view.setFrame(NSRect::new(NSPoint::new(0.0, top), NSSize::new(WIDTH, size.height)));
            column.addSubview(&view);
        }
        column
    }

    fn focus_has_switch(daemon: DaemonStatus, connected: bool, home: bool, failure: Option<&ConnectResult>) -> bool {
        daemon == DaemonStatus::Ready && (connected || !(home || failure.is_some()))
    }

    pub fn run() {
        let mtm = MainThreadMarker::new().expect("runs on the main thread");
        let app = NSApplication::sharedApplication(mtm);
        let dir = std::env::var_os("WISP_PANEL_PNG_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let refused = ConnectResult::Failed(String::from("Invalid status code: 403"));

        // SAFETY: constants of AppKit
        let appearances = unsafe { [("light", NSAppearanceNameAqua), ("dark", NSAppearanceNameDarkAqua)] };
        for (name, appearance) in appearances {
            app.setAppearance(NSAppearance::appearanceNamed(appearance).as_deref());
            let columns = [
                column(mtm, DaemonStatus::Ready, false, false, true, None),
                column(mtm, DaemonStatus::Ready, false, false, false, None),
                column(mtm, DaemonStatus::Ready, true, false, false, None),
                column(mtm, DaemonStatus::Ready, true, true, false, None),
                column(mtm, DaemonStatus::Ready, false, false, false, Some(&refused)),
                column(mtm, DaemonStatus::Outdated, false, false, false, None),
            ];
            let height = columns.iter().map(|column| column.frame().size.height).fold(0.0, f64::max) + 40.0;
            let sheet =
                NSBox::initWithFrame(NSBox::alloc(mtm), NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(20.0 + (WIDTH + 20.0) * columns.len() as f64, height)));
            sheet.setBoxType(NSBoxType::Custom);
            sheet.setTitlePosition(NSTitlePosition::NoTitle);
            sheet.setBorderWidth(0.0);
            sheet.setFillColor(&NSColor::systemGrayColor());
            sheet.setContentViewMargins(NSSize::new(0.0, 0.0));
            for (index, column) in columns.iter().enumerate() {
                column.setFrameOrigin(NSPoint::new(20.0 + (WIDTH + 20.0) * index as f64, height - 20.0 - column.frame().size.height));
                sheet.addSubview(column);
            }
            sheet.layoutSubtreeIfNeeded();
            let bitmap = sheet.bitmapImageRepForCachingDisplayInRect(sheet.bounds()).expect("a bitmap for the sheet");
            sheet.cacheDisplayInRect_toBitmapImageRep(sheet.bounds(), &bitmap);
            // SAFETY: PNG takes no properties
            let png = unsafe { bitmap.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new()) }.expect("a PNG of the sheet");
            let path = dir.join(format!("wisp-panel-{name}.png"));
            std::fs::write(&path, png.to_vec()).unwrap();
            println!("wrote {}", path.display());
        }
    }
}
