//! AgenTeam Hub — account service (invite-only phone / email code login) and the
//! Skills center (CI-signed team Skill bundles).
//!
//! HTTP contracts: AgenTeam-Protocol `hub-api/auth.openapi.yaml` and
//! `hub-api/skills.openapi.yaml`.

pub mod admin;
pub mod api;
pub mod app;
pub mod challenge;
pub mod clock;
pub mod config;
pub mod console;
pub mod crypto;
pub mod desktop_updates;
mod device_version;
pub mod error;
pub mod fx;
pub mod http;
pub mod icons;
pub mod identity;
pub mod llm;
pub mod mail;
pub mod ratelimit;
pub mod service;
pub mod skills;
pub mod sms;
pub mod speech;
pub mod store;
pub mod team_bundles;
pub mod teams;
