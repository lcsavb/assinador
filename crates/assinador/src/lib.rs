//! Assinatura digital de PDFs via VIDaaS, SafeWeb e Bird ID (ICP-Brasil).

pub mod adapter;
pub mod birdid;
pub mod client;
pub mod config;
pub mod dispatcher;
pub mod error;
pub mod pades;
pub mod pkce;
pub mod port;
pub mod safeweb;
pub mod signer;

pub use adapter::VidaasSigningAdapter;
pub use birdid::{
    BirdIdAuthorization, BirdIdCallback, BirdIdConfig, BirdIdOutcome, BirdIdSigner,
    BIRDID_DEFAULT_BASE_URL, BIRDID_DEFAULT_PORTAL_URL,
};
pub use client::{TokenGrant, VidaasClient};
pub use dispatcher::SigningDispatcher;
pub use config::{VidaasConfig, VIDAAS_DEFAULT_BASE_URL};
pub use error::{Rejection, SigningError};
pub use pades::{
    verify_integrity, HashRequest, PadesError, PadesProfile, RawHashSigner, SignaturePolicy,
    SignatureReport, SignerCertificate,
};
pub use pkce::generate_code_verifier;
pub use safeweb::config::SAFEWEB_DEFAULT_BASE_URL;
pub use safeweb::{CaAuthorization, CaCallback, CaOutcome, SafeWebConfig, SafeWebSigner};
pub use port::{DocumentSigningError, DocumentSigningPort, SignedDocument, UnsignedDocument};
pub use signer::{AccessToken, Approval, PushAuthorization, VidaasSigner};
