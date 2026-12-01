//! AgenTeam Hub — account service (invite-only phone / email code login).
//!
//! The HTTP contract is defined in AgenTeam-Protocol `hub-api/auth.openapi.yaml`.

pub mod clock;
pub mod crypto;
pub mod error;
pub mod identity;
pub mod store;
