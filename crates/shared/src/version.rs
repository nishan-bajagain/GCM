//! Version and size-limit constants shared across GamingZone Manager.

/// Current wire and IPC protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Minimum supported wire and IPC protocol version.
pub const MIN_PROTOCOL_VERSION: u16 = 1;

/// Workspace package version string.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum allowed REST request body size in bytes (1 MiB).
pub const MAX_REST_BODY_BYTES: usize = 1024 * 1024;

/// Maximum allowed WebSocket frame size in bytes (256 KiB).
pub const MAX_WS_FRAME_BYTES: usize = 256 * 1024;

/// Maximum allowed named-pipe IPC frame size in bytes (256 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;
