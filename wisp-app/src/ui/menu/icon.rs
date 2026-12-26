use anyhow::{Context, Result};
use tray_icon::menu::Menu;
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

const ICON_SIZE: u32 = 44;

static ICON_TRAY_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_tray.rgba"));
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

/// Native status bar icon view displaying the Wisp W mark, a shield while connected over UDP or a shield with a cloud over WebSocket, and managing deduplicated title/tooltip updates
pub struct StatusIcon {
    inner: TrayIcon,

    last_transport: Option<Transport>,
    last_title: String,
    last_tooltip: String,
}

impl StatusIcon {
    /// Creates a dimmed (not connected) status bar icon attached to `menu` with initial `tooltip`
    pub fn new(menu: Menu, tooltip: &str) -> Result<Self> {
        let icon = build_tray_icon(None)?;
        let builder = TrayIconBuilder::new().with_menu(Box::new(menu)).with_tooltip(tooltip);

        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(icon);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(icon);

        let inner = builder.build().context("failed to build status bar tray icon")?;
        Ok(Self {
            inner,
            last_transport: None,
            last_title: String::new(),
            last_tooltip: tooltip.to_string(),
        })
    }

    /// Returns whether the host desktop supports displaying text beside the status bar icon
    pub const fn supports_bar_title() -> bool {
        !cfg!(target_os = "windows")
    }

    /// Shows the shield of the connected `transport` and the dimmed W mark otherwise, skipping redundant redraws
    pub fn set_transport(&mut self, transport: Option<Transport>) -> Result<()> {
        if self.last_transport == transport {
            return Ok(());
        }
        let icon = Some(build_tray_icon(transport)?);

        #[cfg(target_os = "macos")]
        self.inner.set_icon_templated(icon).context("failed to update status bar icon")?;
        #[cfg(not(target_os = "macos"))]
        self.inner.set_icon(icon).context("failed to update status bar icon")?;

        self.last_transport = transport;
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

fn build_tray_icon(transport: Option<Transport>) -> Result<Icon> {
    let raw = match transport {
        None => ICON_TRAY_RGBA,
        Some(Transport::Udp) => ICON_TRAY_UDP_RGBA,
        Some(Transport::WebSocket) => ICON_TRAY_WS_RGBA,
    };
    #[cfg(target_os = "macos")]
    let mut pixels = raw.to_vec();
    #[cfg(not(target_os = "macos"))]
    let mut pixels = tint_rgba(raw, [0xF2, 0xF4, 0xF6]);

    if transport.is_none() {
        dim_rgba(&mut pixels);
    }

    Icon::from_rgba(pixels, ICON_SIZE, ICON_SIZE).context("failed to construct tray icon from RGBA buffer")
}

/// Lowers opacity instead of changing the color, because macOS draws a template icon from its alpha channel only
fn dim_rgba(pixels: &mut [u8]) {
    for alpha in pixels.iter_mut().skip(3).step_by(4) {
        *alpha = (u16::from(*alpha) * 35 / 100) as u8;
    }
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
    fn test_dim_rgba_lowers_only_alpha() {
        let mut pixels = [10, 20, 30, 255, 40, 50, 60, 0];
        dim_rgba(&mut pixels);
        assert_eq!(pixels, [10, 20, 30, 89, 40, 50, 60, 0]);
    }

    #[test]
    fn test_tint_rgba_preserves_alpha_and_recolors_visible_pixels() {
        let input = [0, 0, 0, 0, 0, 0, 0, 128, 12, 34, 56, 255];
        let tinted = tint_rgba(&input, [0x22, 0xC5, 0x5E]);
        assert_eq!(tinted, vec![0, 0, 0, 0, 0x22, 0xC5, 0x5E, 128, 0x22, 0xC5, 0x5E, 255]);
    }
}
