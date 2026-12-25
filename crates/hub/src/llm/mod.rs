//! Organization-level LLM gateway (ISS-008 MVP).
//!
//! Teams configure one encrypted Anthropic-compatible upstream (DeepSeek in this
//! release) and a model allowlist with micro-CNY unit prices. Members then call
//! `POST /v1/orgs/{slug}/llm/anthropic/v1/messages` with an ordinary Hub access
//! token plus a device signature, and Hub streams upstream SSE straight back
//! while metering tokens into a numeric ledger.
//!
//! Hard rules this module exists to enforce:
//! * **Zero payload retention** — no request or response text is logged or
//!   persisted; the tracer never sees bodies or headers of these routes.
//! * **No key exfiltration** — upstream keys are AES-256-GCM sealed and bound to
//!   their team, and only ever decrypted in memory for one outbound call.
//! * **Bounded cost** — member concurrency, RPM and daily/monthly micro-CNY
//!   ceilings are checked before every upstream call.

pub mod effort;
pub mod error;
pub mod gzip;
pub mod pop;
pub mod proxy;
pub mod routes;
pub mod runtime;
pub mod service;
pub mod usage;
pub mod vault;

pub use error::LlmError;
pub use routes::{catalog, messages};
pub use service::{shanghai_day, LlmGateway, LlmSettings};
pub use vault::MasterKey;
