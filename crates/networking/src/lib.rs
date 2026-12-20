#![forbid(unsafe_code)]
//! Protocol framing, WebSocket helpers, UDP discovery, and reconnect/backoff policies.

pub mod backoff;
pub mod discovery;
pub mod framing;

use gz_shared::SharedError;
use thiserror::Error;

pub use backoff::ReconnectBackoff;
pub use discovery::{
    sign_discovery_response, verify_discovery_response, DiscoveryRequest, DiscoveryResponse,
    DISCOVERY_PORT,
};
pub use framing::{decode_ws_envelope, encode_ws_envelope, read_ipc_frame, write_ipc_frame};

/// Errors produced by `gz-networking`.
#[derive(Debug, Error)]
pub enum NetworkError {
    /// Shared envelope/framing error.
    #[error(transparent)]
    Shared(#[from] SharedError),
    /// JSON error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Postcard error.
    #[error("postcard error: {0}")]
    Postcard(#[from] postcard::Error),
    /// I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid signature on discovery message.
    #[error("invalid discovery signature")]
    InvalidSignature,
}
