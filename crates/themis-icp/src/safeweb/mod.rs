//! Provedor SafeWeb PSC (Certificado de Atributo + PAdES).

pub mod client;
pub mod config;
pub mod signer;

pub use client::SafeWebClient;
pub use config::SafeWebConfig;
pub use signer::{CaAuthorization, CaCallback, CaOutcome, SafeWebSigner};
