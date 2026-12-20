#![forbid(unsafe_code)]
//! GamingZone Manager LAN Server library (`lan-server`).

pub mod api;
pub mod config;
pub mod scheduler;
pub mod state;
pub mod ws;

pub use api::build_router;
pub use config::{ServerConfig, ServerKeyMaterial};
pub use scheduler::{run_scheduler, tick_once};
pub use state::AppState;
