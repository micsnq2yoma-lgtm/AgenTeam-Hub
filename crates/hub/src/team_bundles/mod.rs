//! Organization team bundles (`Org Team Bundles`, ISS-020).
//!
//! Provides organization-scoped, content-addressed team bundle publishing,
//! versioning, downloading, yanking, soft-deletion, and admin claiming for
//! frozen bundles after member departure — secured by independent Ed25519
//! Device PoP (`AT-TB-POP-1`) and server-side ZIP/DLP verification.

pub mod pop;
pub mod routes;
pub mod validator;
pub mod zip_reader;

use std::sync::Arc;

use crate::clock::Clock;
use crate::store::Store;

/// Dedicated service for organization team bundles (independent of `Option<LlmGateway>`).
pub struct TeamBundleService {
    pub(crate) store: Arc<dyn Store>,
    pub(crate) clock: Arc<dyn Clock>,
}

impl TeamBundleService {
    pub fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }
}
