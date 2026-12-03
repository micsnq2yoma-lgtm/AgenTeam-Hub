//! Speech execution components. The durable S2 job/Store integration is pending
//! contract decisions; these components own neither a job queue nor job state.
pub mod blob;
pub mod jobs;
pub mod media;
pub mod segments;
pub mod vendor;

pub mod owner;
pub(crate) mod routes;
