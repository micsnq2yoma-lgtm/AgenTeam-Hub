//! AgenTeam Hub — account service (invite-only phone / email code login).
//!
//! The HTTP contract is defined in AgenTeam-Protocol `hub-api/auth.openapi.yaml`.

pub mod admin;
pub mod api;
pub mod app;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod error;
pub mod http;
pub mod identity;
pub mod mail;
pub mod ratelimit;
pub mod service;
pub mod sms;
pub mod store;
