//! Native macOS rows of the status bar menu: the header with the connect switch, the traffic card, and one row per tunnel
//!
//! Each view sits on a `muda` menu item, and a click on it fires that item, so clicks take the same path as in a plain menu

use std::cell::{Cell, RefCell};

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSAccessibility, NSAccessibilityButtonRole, NSApplication, NSAutoresizingMaskOptions, NSBezierPath, NSButton, NSColor, NSControlSize,
    NSControlStateValueOff, NSControlStateValueOn, NSEvent, NSEventTrackingRunLoopMode, NSFont, NSFontWeightSemibold, NSImage, NSImageScaling, NSImageView,
    NSLineBreakMode, NSMenu, NSMenuItem, NSSwitch, NSTextAlignment, NSTextField, NSView,
};
use objc2_foundation::{NSPoint, NSRect, NSRunLoop, NSSize, NSString};
use tray_icon::menu::{ContextMenu, IsMenuItem, Menu, MenuItemKind};

use super::panel_view::{Action, HeaderView, Mark, TrafficView};

const WIDTH: f64 = 320.0;
const MARGIN: f64 = 14.0;
/// Lines the graph up with traffic worth seeing, so that keepalives do not fill it
const GRAPH_FLOOR: f64 = 32.0 * 1024.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRow {
    pub name: String,
    pub note: &'static str,
    pub on: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Content {
    Caption(&'static str),
    Header(HeaderView),
    Traffic(Box<TrafficView>),
    Tunnel(TunnelRow),
}

/// Something drawn behind the labels
enum Shape {
    Fill(NSRect, f64, Retained<NSColor>),
    Graph(NSRect, Vec<u64>),
}

pub struct Ivars {
    content: RefCell<Option<Content>>,
    shapes: RefCell<Vec<Shape>>,
    /// Kept between updates, so that it can finish its animation
    switch: Retained<NSSwitch>,
    /// Items fired by the switch (first) and the buttons
    targets: RefCell<Vec<Retained<NSMenuItem>>>,
    /// Whether the details of the traffic card are shown
    open: Cell<bool>,
}

define_class!(
    // SAFETY: NSView may be subclassed, and `PanelRow` does not implement `Drop`
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[name = "WispPanelRow"]
    #[ivars = Ivars]
    struct PanelRow;

    impl PanelRow {
        #[unsafe(method(isFlipped))]
        fn is_flipped(&self) -> bool {
            true
        }

        #[unsafe(method(acceptsFirstMouse:))]
        fn accepts_first_mouse(&self, _event: Option<&NSEvent>) -> bool {
            true
        }

        /// The labels of a clickable row must not take its clicks
        #[unsafe(method_id(hitTest:))]
        fn hit_test(&self, point: NSPoint) -> Option<Retained<NSView>> {
            let hit: Option<Retained<NSView>> = unsafe { msg_send![super(self), hitTest: point] };
            let clickable = matches!(&*self.ivars().content.borrow(), Some(Content::Traffic(_) | Content::Tunnel(_)));
            if clickable { hit.map(|_| Retained::into_super(self.retain_row())) } else { hit }
        }

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, _event: &NSEvent) {
            self.press();
        }

        #[unsafe(method(accessibilityPerformPress))]
        fn accessibility_press(&self) -> bool {
            self.press()
        }

        #[unsafe(method(pressControl:))]
        fn press_control(&self, sender: &NSView) {
            let index = sender.tag();
            // Everything but the switch and "Try Again" opens a window or a dialog, which the menu would cover
            let closes = matches!(&*self.ivars().content.borrow(), Some(Content::Header(view)) if index > 0 && view.buttons.get(index as usize - 1).is_some_and(|(action, _)| *action != Action::TryAgain));
            if closes && let Some(menu) = self.menu_of_row() {
                menu.cancelTracking();
            }
            let target = self.ivars().targets.borrow().get(index as usize).cloned();
            if let Some(item) = target {
                fire(&item);
            }
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            let bounds = self.bounds();
            if let Some(Content::Tunnel(row)) = &*self.ivars().content.borrow()
                && row.enabled
                && self.enclosingMenuItem().is_some_and(|item| item.isHighlighted())
            {
                NSColor::quaternaryLabelColor().setFill();
                rounded(rect(5.0, 0.0, bounds.size.width - 10.0, bounds.size.height), 7.0).fill();
            }
            for shape in &*self.ivars().shapes.borrow() {
                match shape {
                    Shape::Fill(area, radius, color) => {
                        color.setFill();
                        rounded(*area, *radius).fill();
                    }
                    Shape::Graph(area, history) => draw_graph(*area, history),
                }
            }
        }
    }
);

impl PanelRow {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(Ivars {
            content: RefCell::new(None),
            shapes: RefCell::new(Vec::new()),
            switch: NSSwitch::new(mtm),
            targets: RefCell::new(Vec::new()),
            open: Cell::new(false),
        });
        // SAFETY: the designated initializer of NSView
        let this: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: rect(0.0, 0.0, WIDTH, 24.0)] };
        // The menu may be wider than its rows
        this.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
        let switch = &this.ivars().switch;
        // SAFETY: `pressControl:` takes the sender; the control does not retain its target, which owns it
        unsafe {
            switch.setTarget(Some(&this));
            switch.setAction(Some(sel!(pressControl:)));
        }
        this
    }

    fn retain_row(&self) -> Retained<Self> {
        // SAFETY: `self` is a live object
        unsafe { Retained::retain(std::ptr::from_ref(self).cast_mut()) }.expect("self is not null")
    }

    fn menu_of_row(&self) -> Option<Retained<NSMenu>> {
        // SAFETY: the menu outlives its item during this call
        self.enclosingMenuItem().and_then(|item| unsafe { item.menu() })
    }

    /// Fires the tunnel item, or unfolds the traffic card
    fn press(&self) -> bool {
        let content = self.ivars().content.borrow().clone();
        match content {
            Some(Content::Tunnel(row)) if row.enabled => {
                if let Some(item) = self.enclosingMenuItem() {
                    fire(&item);
                }
                true
            }
            Some(Content::Traffic(view)) => {
                self.ivars().open.set(!self.ivars().open.get());
                self.lay_out(&Content::Traffic(view));
                true
            }
            _ => false,
        }
    }

    fn show(&self, content: Content) {
        if self.ivars().content.borrow().as_ref() == Some(&content) {
            // A click flips the switch even if nothing came of it
            if let Content::Header(HeaderView { switch: Some(on), .. }) = content {
                self.set_switch(on);
            }
            return;
        }
        self.lay_out(&content);
        *self.ivars().content.borrow_mut() = Some(content);
    }

    fn set_switch(&self, on: bool) {
        let state = if on { NSControlStateValueOn } else { NSControlStateValueOff };
        let switch = &self.ivars().switch;
        if switch.state() != state {
            switch.setState(state);
        }
    }

    fn lay_out(&self, content: &Content) {
        for view in self.subviews() {
            view.removeFromSuperview();
        }
        self.ivars().shapes.borrow_mut().clear();
        let height = match content {
            Content::Caption(text) => {
                self.label(text, MARGIN, 4.0, self.inner_width(), 11.0, true, &NSColor::secondaryLabelColor());
                22.0
            }
            Content::Header(view) => self.lay_out_header(view),
            Content::Traffic(view) => self.lay_out_traffic(view),
            Content::Tunnel(row) => self.lay_out_tunnel(row),
        };
        self.setFrameSize(NSSize::new(self.frame().size.width, height));
        self.setNeedsDisplay(true);
    }

    fn lay_out_header(&self, view: &HeaderView) -> f64 {
        const TEXT: f64 = MARGIN + 34.0 + 10.0;
        let (color, glyph, symbol) = match view.mark {
            Mark::On => (NSColor::controlAccentColor(), NSColor::whiteColor(), "shield.fill"),
            Mark::Warning => (NSColor::systemRedColor(), NSColor::whiteColor(), "exclamationmark"),
            Mark::Home => (NSColor::quaternaryLabelColor(), NSColor::labelColor(), "house"),
            Mark::Off => (NSColor::quaternaryLabelColor(), NSColor::labelColor(), "shield.fill"),
        };
        self.disc(MARGIN, 7.0, 34.0, color, &glyph, symbol);

        let switch = &self.ivars().switch;
        let switch_size = switch.fittingSize();
        let mut width = self.frame().size.width - TEXT - MARGIN;
        if let Some(on) = view.switch {
            self.set_switch(on);
            switch.setAccessibilityLabel(Some(&NSString::from_str(view.switch_label)));
            switch.setFrame(rect(self.frame().size.width - MARGIN - switch_size.width, 24.0 - switch_size.height / 2.0, switch_size.width, switch_size.height));
            switch.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMinXMargin);
            self.addSubview(switch);
            width -= switch_size.width + 8.0;
        }
        self.label(view.title, TEXT, 7.0, width, 13.0, true, &NSColor::labelColor());
        let subtitle = self.label(&view.subtitle, TEXT, 24.0, width, 12.0, false, &NSColor::secondaryLabelColor());
        let mut bottom = 41.0;
        if view.mark == Mark::Warning {
            subtitle.setLineBreakMode(NSLineBreakMode::ByWordWrapping);
            subtitle.setMaximumNumberOfLines(3);
            subtitle.setPreferredMaxLayoutWidth(width);
            let height = subtitle.sizeThatFits(NSSize::new(width, 100.0)).height;
            subtitle.setFrameSize(NSSize::new(width, height));
            bottom = 24.0 + height;
        }

        let mut x = TEXT;
        for (index, (_, title)) in view.buttons.iter().enumerate() {
            // SAFETY: as for the switch
            let button = unsafe { NSButton::buttonWithTitle_target_action(&NSString::from_str(title), Some(self), Some(sel!(pressControl:)), self.mtm()) };
            button.setTag(index as isize + 1);
            button.setControlSize(NSControlSize::Small);
            button.setFont(Some(&NSFont::systemFontOfSize(11.0)));
            if index == 0 {
                button.setBezelColor(Some(&NSColor::controlAccentColor()));
            }
            button.sizeToFit();
            let size = button.frame().size;
            button.setFrameOrigin(NSPoint::new(x, bottom + 6.0));
            self.addSubview(&button);
            x += size.width + 8.0;
            if index + 1 == view.buttons.len() {
                bottom += 6.0 + size.height;
            }
        }
        bottom + 8.0
    }

    fn lay_out_traffic(&self, view: &TrafficView) -> f64 {
        const LEFT: f64 = MARGIN + 4.0;
        const DETAILS: f64 = 98.0;
        let open = self.ivars().open.get();
        let (dim, ink) = (NSColor::secondaryLabelColor(), NSColor::labelColor());
        let right = self.frame().size.width - LEFT;
        for (column, (caption, speed)) in view.speeds.iter().enumerate() {
            let x = LEFT + 140.0 * column as f64;
            self.label(caption, x, 9.0, 130.0, 11.0, false, &dim);
            self.label(speed, x, 24.0, 130.0, 17.0, true, &ink);
        }
        self.symbol(if open { "chevron.down" } else { "chevron.right" }, rect(right - 12.0, 10.0, 12.0, 12.0), 10.0, &dim);
        if open {
            for (row, (caption, value)) in view.details.iter().enumerate() {
                let y = DETAILS + 23.0 * row as f64;
                self.label(caption, LEFT, y, 100.0, 12.0, false, &dim);
                let value = self.label(value, LEFT + 104.0, y, right - LEFT - 104.0, 12.0, false, &ink);
                value.setAlignment(NSTextAlignment::Right);
                value.setLineBreakMode(NSLineBreakMode::ByTruncatingMiddle);
            }
        }
        let bottom = if open { DETAILS + 23.0 * view.details.len() as f64 + 2.0 } else { 93.0 };
        let mut shapes = self.ivars().shapes.borrow_mut();
        shapes.push(Shape::Fill(rect(8.0, 0.0, self.frame().size.width - 16.0, bottom), 9.0, NSColor::quaternaryLabelColor()));
        shapes.push(Shape::Graph(rect(LEFT, 52.0, right - LEFT, 32.0), view.history.clone()));

        let lines = view.speeds.iter().chain(if open { &view.details[..] } else { &[] });
        self.describe(&lines.map(|(caption, value)| format!("{caption} {value}")).collect::<Vec<_>>().join(", "));
        self.setAccessibilityExpanded(open);
        bottom + 4.0
    }

    fn lay_out_tunnel(&self, row: &TunnelRow) -> f64 {
        let width = self.inner_width();
        let (disc, glyph) = if row.on {
            (NSColor::controlAccentColor(), NSColor::whiteColor())
        } else {
            (NSColor::quaternaryLabelColor(), NSColor::labelColor())
        };
        self.disc(MARGIN, 4.0, 24.0, disc, &glyph, "shield.fill");
        let note_width = if row.note.is_empty() { 0.0 } else { 100.0 };
        self.label(&row.name, MARGIN + 34.0, 8.0, width - 34.0 - note_width, 13.0, false, &NSColor::labelColor());
        if !row.note.is_empty() {
            let note = self.label(row.note, MARGIN + width - note_width, 8.5, note_width, 12.0, false, &NSColor::secondaryLabelColor());
            note.setAlignment(NSTextAlignment::Right);
        }
        self.setAlphaValue(if row.enabled { 1.0 } else { 0.45 });
        self.describe(&format!("{} {}", row.name, row.note));
        self.setAccessibilityEnabled(row.enabled);
        32.0
    }

    /// Makes the whole row one button for VoiceOver
    fn describe(&self, label: &str) {
        self.setAccessibilityElement(true);
        // SAFETY: a constant of AppKit
        self.setAccessibilityRole(Some(unsafe { NSAccessibilityButtonRole }));
        self.setAccessibilityLabel(Some(&NSString::from_str(label)));
    }

    fn inner_width(&self) -> f64 {
        self.frame().size.width - 2.0 * MARGIN
    }

    #[allow(clippy::too_many_arguments)]
    fn label(&self, text: &str, x: f64, y: f64, width: f64, size: f64, semibold: bool, color: &NSColor) -> Retained<NSTextField> {
        let label = NSTextField::labelWithString(&NSString::from_str(text), self.mtm());
        // SAFETY: a constant of AppKit
        let weight = if semibold { unsafe { NSFontWeightSemibold } } else { 0.0 };
        // Digits of equal width keep the changing numbers steady
        label.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(size, weight)));
        label.setTextColor(Some(color));
        label.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        label.setFrame(rect(x - 2.0, y, width + 4.0, label.fittingSize().height));
        self.addSubview(&label);
        label
    }

    fn disc(&self, x: f64, y: f64, size: f64, fill: Retained<NSColor>, glyph: &NSColor, symbol: &str) {
        let area = rect(x, y, size, size);
        self.ivars().shapes.borrow_mut().push(Shape::Fill(area, size / 2.0, fill));
        self.symbol(symbol, area, size * 0.47, glyph);
    }

    fn symbol(&self, name: &str, area: NSRect, size: f64, color: &NSColor) {
        let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(&NSString::from_str(name), None) else {
            return;
        };
        let view = NSImageView::imageViewWithImage(&image, self.mtm());
        // SAFETY: a constant of AppKit
        let weight = unsafe { NSFontWeightSemibold };
        view.setSymbolConfiguration(Some(&objc2_app_kit::NSImageSymbolConfiguration::configurationWithPointSize_weight(size, weight)));
        view.setImageScaling(NSImageScaling::ScaleNone);
        view.setContentTintColor(Some(color));
        view.setAccessibilityElement(false);
        view.setFrame(area);
        self.addSubview(&view);
    }
}

fn rect(x: f64, y: f64, width: f64, height: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(width, height))
}

fn rounded(area: NSRect, radius: f64) -> Retained<NSBezierPath> {
    NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(area, radius, radius)
}

/// Draws the samples from the right edge, so that a new graph grows to the left
fn draw_graph(area: NSRect, history: &[u64]) {
    let [.., _, _] = history else {
        return;
    };
    let top = history.iter().copied().max().unwrap_or_default() as f64;
    let top = top.max(GRAPH_FLOOR);
    let (right, bottom) = (area.origin.x + area.size.width, area.origin.y + area.size.height);
    let step = area.size.width / 59.0;
    let first = right - step * (history.len() - 1) as f64;
    let line = NSBezierPath::bezierPath();
    for (index, sample) in history.iter().enumerate() {
        let point = NSPoint::new(first + step * index as f64, bottom - 1.0 - (area.size.height - 2.0) * (*sample as f64 / top));
        if index == 0 { line.moveToPoint(point) } else { line.lineToPoint(point) }
    }
    let fill = NSBezierPath::bezierPath();
    fill.appendBezierPath(&line);
    fill.lineToPoint(NSPoint::new(right, bottom));
    fill.lineToPoint(NSPoint::new(first, bottom));
    fill.closePath();
    NSColor::controlAccentColor().colorWithAlphaComponent(0.22).setFill();
    fill.fill();
    NSColor::controlAccentColor().setStroke();
    line.setLineWidth(1.5);
    line.stroke();
}

/// Does what a click on `item` does
fn fire(item: &NSMenuItem) {
    let (Some(action), Some(mtm)) = (item.action(), MainThreadMarker::new()) else {
        return;
    };
    // SAFETY: the action and the target of the item belong together
    unsafe {
        let target = item.target();
        NSApplication::sharedApplication(mtm).sendAction_to_from(action, target.as_deref(), Some(item as &AnyObject));
    }
}

/// Whether the menu is open, which runs its own event loop; a dialog must wait until it ended
pub fn is_menu_open() -> bool {
    // SAFETY: a constant of AppKit
    NSRunLoop::currentRunLoop().currentMode().is_some_and(|mode| *mode == *unsafe { NSEventTrackingRunLoopMode })
}

/// The rows of the menu that show more than a line of text
pub struct Panel {
    mtm: MainThreadMarker,
    menu: Menu,
    header: Retained<PanelRow>,
    traffic: Retained<PanelRow>,
    caption: Retained<PanelRow>,
    tunnels: RefCell<Vec<Retained<PanelRow>>>,
}

impl Panel {
    /// Puts the views on the given items of `menu`
    pub fn new(menu: &Menu, header: &dyn IsMenuItem, traffic: &dyn IsMenuItem, caption: &dyn IsMenuItem) -> Option<Self> {
        let mtm = MainThreadMarker::new()?;
        let panel = Self {
            mtm,
            menu: menu.clone(),
            header: PanelRow::new(mtm),
            traffic: PanelRow::new(mtm),
            caption: PanelRow::new(mtm),
            tunnels: RefCell::default(),
        };
        for (item, view) in [(header, &panel.header), (traffic, &panel.traffic), (caption, &panel.caption)] {
            panel.native(item)?.setView(Some(view));
        }
        Some(panel)
    }

    /// Finds the native item behind `item`, also inside submenus
    pub fn native(&self, item: &dyn IsMenuItem) -> Option<Retained<NSMenuItem>> {
        // SAFETY: `muda` returns its own live NSMenu
        let root = unsafe { Retained::retain(self.menu.ns_menu().cast::<NSMenu>()) }?;
        find(&root, &self.menu.items(), item)
    }

    pub fn set_hidden(&self, item: &dyn IsMenuItem, hidden: bool) {
        if let Some(native) = self.native(item)
            && native.isHidden() != hidden
        {
            native.setHidden(hidden);
        }
    }

    pub fn set_caption(&self, text: &'static str) {
        self.caption.show(Content::Caption(text));
    }

    /// Updates the header; the switch fires `tunnel`, and each button the item for its action
    pub fn set_header(&self, view: HeaderView, tunnel: Option<&dyn IsMenuItem>, target: impl Fn(Action) -> Option<Retained<NSMenuItem>>) {
        let switch = tunnel.and_then(|item| self.native(item)).unwrap_or_else(|| NSMenuItem::new(self.mtm));
        let buttons = view.buttons.iter().map(|(action, _)| target(*action).unwrap_or_else(|| NSMenuItem::new(self.mtm)));
        *self.header.ivars().targets.borrow_mut() = std::iter::once(switch).chain(buttons).collect();
        self.header.show(Content::Header(view));
    }

    /// Shows the traffic of the connected tunnel, or hides the card
    pub fn set_traffic(&self, item: &dyn IsMenuItem, view: Option<TrafficView>) {
        self.set_hidden(item, view.is_none());
        if let Some(view) = view {
            self.traffic.show(Content::Traffic(Box::new(view)));
        }
    }

    pub fn set_tunnels<'a>(&self, rows: impl Iterator<Item = (&'a dyn IsMenuItem, TunnelRow)>) {
        let mut views = self.tunnels.borrow_mut();
        for (index, (item, row)) in rows.enumerate() {
            if views.len() == index {
                views.push(PanelRow::new(self.mtm));
            }
            let view = &views[index];
            view.show(Content::Tunnel(row));
            // The items are replaced when the tunnels change
            if let Some(native) = self.native(item)
                && native.view().is_none()
            {
                // A view belongs to one item only
                if let Some(old) = view.enclosingMenuItem() {
                    old.setView(None);
                }
                native.setView(Some(view));
            }
        }
    }
}

fn find(menu: &NSMenu, items: &[MenuItemKind], wanted: &dyn IsMenuItem) -> Option<Retained<NSMenuItem>> {
    items.iter().enumerate().find_map(|(index, item)| {
        let native = menu.itemAtIndex(index as isize)?;
        if item.id() == wanted.id() {
            return Some(native);
        }
        find(&*native.submenu()?, &item.as_submenu()?.items(), wanted)
    })
}
