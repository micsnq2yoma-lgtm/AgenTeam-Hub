//! The speech job owner coordinates bounded media processing, provider work,
//! and durable transitions through the Hub Store.
pub mod blob;
pub mod jobs;
pub mod media;
pub mod segments;
pub mod vendor;

pub mod owner;
pub(crate) mod routes;
