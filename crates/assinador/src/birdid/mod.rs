//! Provedor Bird ID (Soluti): assinatura PAdES de hashes via API em nuvem.

pub mod client;
pub mod config;
pub mod signer;

pub use config::{BirdIdConfig, BIRDID_DEFAULT_BASE_URL, BIRDID_DEFAULT_PORTAL_URL};
pub use signer::{BirdIdAuthorization, BirdIdCallback, BirdIdOutcome, BirdIdSigner};
