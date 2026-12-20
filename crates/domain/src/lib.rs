#![forbid(unsafe_code)]
//! Pure domain model, session state machine, pricing, and validation (no I/O).

pub mod command_guard;
pub mod error;
pub mod pricing;
pub mod session;

pub use command_guard::{CommandDecision, CommandGuardState};
pub use error::DomainError;
pub use pricing::{calculate_price, PackageSpec, PriceQuote, PricingConfig, RoundingRule};
pub use session::{Session, SessionEvent, SessionEventKind, SessionTransition};
