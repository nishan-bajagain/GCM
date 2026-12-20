#![forbid(unsafe_code)]
//! Shared `egui` dark high-contrast theme, state colors, and formatting helpers.

use eframe::egui::{self, Color32, CornerRadius, Visuals};
use gz_shared::{DeviceStatus, SessionStatus};

/// High-contrast semantic colors for GamingZone Manager UIs.
pub mod palette {
    use eframe::egui::Color32;

    /// Deep dark background.
    pub const BG_DARK: Color32 = Color32::from_rgb(15, 18, 25);
    /// Elevated card surface.
    pub const BG_CARD: Color32 = Color32::from_rgb(24, 29, 40);
    /// Available / ready PC green.
    pub const AVAILABLE: Color32 = Color32::from_rgb(34, 197, 94);
    /// Active session blue.
    pub const ACTIVE: Color32 = Color32::from_rgb(59, 130, 246);
    /// Warning threshold amber.
    pub const WARNING: Color32 = Color32::from_rgb(245, 158, 11);
    /// Expired / locked red.
    pub const EXPIRED: Color32 = Color32::from_rgb(239, 68, 68);
    /// Offline / disabled muted slate.
    pub const OFFLINE: Color32 = Color32::from_rgb(100, 116, 139);
    /// Primary text.
    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
    /// Secondary muted text.
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);
}

/// Applies the GamingZone dark high-contrast theme to an `egui::Context`.
pub fn apply_zone_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = palette::BG_DARK;
    visuals.window_fill = palette::BG_CARD;
    visuals.widgets.noninteractive.bg_fill = palette::BG_CARD;
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(34, 41, 56);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(48, 58, 78);
    visuals.widgets.active.bg_fill = palette::ACTIVE;
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    ctx.set_visuals(visuals);
}

/// Formats `total_secs` as `HH:MM:SS` or `MM:SS`.
#[must_use]
pub fn format_countdown(total_secs: u64) -> String {
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours:02}:{mins:02}:{secs:02}")
    } else {
        format!("{mins:02}:{secs:02}")
    }
}

/// Formats minor currency units (e.g. `550` USD -> `"5.50 USD"`).
#[must_use]
pub fn format_minor_currency(minor: i64, currency: &str) -> String {
    let sign = if minor < 0 { "-" } else { "" };
    let abs = minor.unsigned_abs();
    let major = abs / 100;
    let frac = abs % 100;
    format!("{sign}{major}.{frac:02} {currency}")
}

/// Returns the semantic color for a device + session state.
#[must_use]
pub fn status_color(
    online: bool,
    device_status: DeviceStatus,
    session_status: Option<SessionStatus>,
) -> Color32 {
    if !online || device_status != DeviceStatus::Approved {
        return palette::OFFLINE;
    }
    match session_status {
        Some(SessionStatus::Active) => palette::ACTIVE,
        Some(SessionStatus::Warning) => palette::WARNING,
        Some(SessionStatus::Expired) => palette::EXPIRED,
        Some(SessionStatus::Available | SessionStatus::Ended) | None => palette::AVAILABLE,
        Some(SessionStatus::Authorizing) => palette::WARNING,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_helpers_work() {
        assert_eq!(format_countdown(65), "01:05");
        assert_eq!(format_countdown(3661), "01:01:01");
        assert_eq!(format_minor_currency(525, "USD"), "5.25 USD");
    }
}
