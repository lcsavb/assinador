//! Provedor Bird ID (Soluti): assinatura PAdES de hashes via API em nuvem.

pub mod client;
pub mod config;

pub use config::{BirdIdConfig, BIRDID_DEFAULT_BASE_URL, BIRDID_DEFAULT_PORTAL_URL};
