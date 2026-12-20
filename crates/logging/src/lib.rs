#![forbid(unsafe_code)]
//! Structured local logging with rotating file appenders and secret redaction helpers.

use std::path::PathBuf;

use thiserror::Error;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter};

/// Configuration for initializing local rotating logs.
#[derive(Debug, Clone)]
pub struct LogConfig {
    /// Component name used in log filenames (e.g. `"lan-server"`).
    pub component: String,
    /// Directory where rotating log files are stored.
    pub log_dir: PathBuf,
    /// Default `RUST_LOG` filter expression if `RUST_LOG` env var is unset.
    pub default_filter: String,
    /// Emit structured JSON lines to the log file instead of plain text.
    pub json_file_logs: bool,
    /// Also write logs to stderr (useful for interactive tools and tests).
    pub log_to_stderr: bool,
}

impl LogConfig {
    /// Creates a default configuration for a component.
    #[must_use]
    pub fn new(component: impl Into<String>, log_dir: impl Into<PathBuf>) -> Self {
        Self {
            component: component.into(),
            log_dir: log_dir.into(),
            default_filter: "info".to_owned(),
            json_file_logs: true,
            log_to_stderr: false,
        }
    }
}

/// Guard that flushes buffered non-blocking log writes on drop.
pub struct LogGuard {
    _file_guard: WorkerGuard,
}

/// Errors that can occur when initializing logging.
#[derive(Debug, Error)]
pub enum LoggingError {
    /// Failed to create the log directory.
    #[error("failed to create log directory {path}: {source}")]
    CreateDir {
        /// Directory path.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Failed to install the global tracing subscriber.
    #[error("failed to initialize global tracing subscriber: {0}")]
    SubscriberInit(#[from] tracing_subscriber::util::TryInitError),
}

/// Initializes a global `tracing` subscriber writing to a daily rotating file in `config.log_dir`.
///
/// Hold the returned [`LogGuard`] for the lifetime of the process so buffered logs are flushed.
pub fn init_logging(config: &LogConfig) -> Result<LogGuard, LoggingError> {
    std::fs::create_dir_all(&config.log_dir).map_err(|source| LoggingError::CreateDir {
        path: config.log_dir.clone(),
        source,
    })?;

    let file_prefix = format!("{}.log", config.component);
    let file_appender = tracing_appender::rolling::daily(&config.log_dir, file_prefix);
    let (non_blocking, file_guard) = tracing_appender::non_blocking(file_appender);

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(config.default_filter.clone()));

    let file_layer = if config.json_file_logs {
        Some(
            fmt::layer()
                .json()
                .with_writer(non_blocking.clone())
                .with_target(true)
                .with_thread_ids(true),
        )
    } else {
        None
    };

    let text_file_layer = if config.json_file_logs {
        None
    } else {
        Some(
            fmt::layer()
                .with_ansi(false)
                .with_writer(non_blocking)
                .with_target(true),
        )
    };

    let stderr_layer = if config.log_to_stderr {
        Some(fmt::layer().with_writer(std::io::stderr))
    } else {
        None
    };

    tracing_subscriber::registry()
        .with(env_filter)
        .with(file_layer)
        .with(text_file_layer)
        .with(stderr_layer)
        .try_init()?;

    Ok(LogGuard {
        _file_guard: file_guard,
    })
}

/// Returns a safe, non-secret prefix representation for identifiers/hashes in logs.
///
/// Never logs the full value when `prefix_len` is small (e.g., 8 chars of a hardware hash).
#[must_use]
pub fn redact_prefix(value: &str, prefix_len: usize) -> String {
    if value.is_empty() {
        return "<empty>".to_owned();
    }
    let prefix: String = value.chars().take(prefix_len).collect();
    format!("{prefix}...")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_prefix_never_leaks_full_secret() {
        assert_eq!(redact_prefix("", 8), "<empty>");
        assert_eq!(redact_prefix("abcdef1234567890", 6), "abcdef...");
    }

    #[test]
    fn log_config_defaults_are_safe() {
        let cfg = LogConfig::new("lan-server", "logs");
        assert_eq!(cfg.component, "lan-server");
        assert!(cfg.json_file_logs);
        assert!(!cfg.log_to_stderr);
    }
}
