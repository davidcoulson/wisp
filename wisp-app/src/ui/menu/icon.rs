use anyhow::{Context, Result};
use tray_icon::menu::Menu;
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

// 18 pt at two pixels per point: the size of the system's own menu bar icons, so macOS does not rescale it
const ICON_SIZE: u32 = 36;

static ICON_TRAY_OFF_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_tray_off.rgba"));
static ICON_TRAY_HOME_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_tray_home.rgba"));
static ICON_TRAY_UDP_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_tray_udp.rgba"));
static ICON_TRAY_WS_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_tray_ws.rgba"));

/// How a connected tunnel reaches its server
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Transport {
    Udp,
    WebSocket,
}

impl Transport {
    /// Returns the name shown to the user
    pub const fn label(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::WebSocket => "WebSocket",
        }
    }
}

/// Native status bar icon view displaying a crossed-out shield while not connected, a shield with a house on the internal network, a shield with a chain link over UDP or with a cloud over WebSocket, and managing deduplicated title/tooltip updates
pub struct StatusIcon {
    inner: TrayIcon,

    last_state: (Option<Transport>, bool),
    last_title: String,
    last_tooltip: String,
}

impl StatusIcon {
    /// Creates a not connected status bar icon attached to `menu` with initial `tooltip`
    pub fn new(menu: Menu, tooltip: &str) -> Result<Self> {
        let icon = build_tray_icon(None, false)?;
        let builder = TrayIconBuilder::new().with_menu(Box::new(menu)).with_tooltip(tooltip);

        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(icon);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(icon);

        let inner = builder.build().context("failed to build status bar tray icon")?;
        Ok(Self {
            inner,
            last_state: (None, false),
            last_title: String::new(),
            last_tooltip: tooltip.to_string(),
        })
    }

    /// Returns whether the host desktop supports displaying text beside the status bar icon
    pub const fn supports_bar_title() -> bool {
        !cfg!(target_os = "windows")
    }

    /// Shows the shield of the connected `transport`, else the house shield when `home`, else the crossed-out shield, skipping redundant redraws
    pub fn set_state(&mut self, transport: Option<Transport>, home: bool) -> Result<()> {
        if self.last_state == (transport, home) {
            return Ok(());
        }
        let icon = Some(build_tray_icon(transport, home)?);

        #[cfg(target_os = "macos")]
        self.inner.set_icon_templated(icon).context("failed to update status bar icon")?;
        #[cfg(not(target_os = "macos"))]
        self.inner.set_icon(icon).context("failed to update status bar icon")?;

        self.last_state = (transport, home);
        Ok(())
    }

    /// Updates the text displayed beside the status bar icon when supported, skipping redundant redraws
    pub fn set_title(&mut self, title: &str) {
        if !Self::supports_bar_title() || self.last_title == title {
            return;
        }
        // Pass `Some("")` to clear existing title text on macOS where `None` is a no-op
        self.inner.set_title(Some(title));
        self.last_title.clear();
        self.last_title.push_str(title);
    }

    /// Updates the hover tooltip text, skipping redundant updates when unchanged
    pub fn set_tooltip(&mut self, tooltip: &str) {
        if self.last_tooltip == tooltip {
            return;
        }
        let _ = self.inner.set_tooltip(Some(tooltip));
        self.last_tooltip.clear();
        self.last_tooltip.push_str(tooltip);
    }
}

fn build_tray_icon(transport: Option<Transport>, home: bool) -> Result<Icon> {
    let raw = match transport {
        None if home => ICON_TRAY_HOME_RGBA,
        None => ICON_TRAY_OFF_RGBA,
        Some(Transport::Udp) => ICON_TRAY_UDP_RGBA,
        Some(Transport::WebSocket) => ICON_TRAY_WS_RGBA,
    };
    #[cfg(target_os = "macos")]
    let pixels = raw.to_vec();
    #[cfg(not(target_os = "macos"))]
    let pixels = tint_rgba(raw, [0xF2, 0xF4, 0xF6]);

    Icon::from_rgba_with_scale(pixels, ICON_SIZE, ICON_SIZE, 2.0).context("failed to construct tray icon from RGBA buffer")
}

#[cfg(any(not(target_os = "macos"), test))]
fn tint_rgba(raw: &[u8], rgb: [u8; 3]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for chunk in raw.as_chunks::<4>().0 {
        let alpha = chunk[3];
        if alpha == 0 {
            out.extend_from_slice(&[0, 0, 0, 0]);
        } else {
            out.extend_from_slice(&[rgb[0], rgb[1], rgb[2], alpha]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tint_rgba_preserves_alpha_and_recolors_visible_pixels() {
        let input = [0, 0, 0, 0, 0, 0, 0, 128, 12, 34, 56, 255];
        let tinted = tint_rgba(&input, [0x22, 0xC5, 0x5E]);
        assert_eq!(tinted, vec![0, 0, 0, 0, 0x22, 0xC5, 0x5E, 128, 0x22, 0xC5, 0x5E, 255]);
    }
}
