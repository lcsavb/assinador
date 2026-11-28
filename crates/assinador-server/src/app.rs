//! Construção do app axum: estado compartilhado e rotas.

use std::sync::Arc;

use assinador::{SafeWebSigner, VidaasSigner};
use axum::routing::{get, post};
use axum::Router;

use crate::pending::PendingStore;

/// Cada provedor é opcional: o servidor sobe com os que estiverem configurados.
#[derive(Clone)]
pub struct AppState {
    pub vidaas: Option<Arc<VidaasSigner>>,
    pub safeweb: Option<Arc<SafeWebSigner>>,
    pub safeweb_pending: PendingStore,
    pub api_token: Option<String>,
}

impl AppState {
    pub fn new(vidaas: Option<VidaasSigner>, safeweb: Option<SafeWebSigner>) -> Self {
        Self {
            vidaas: vidaas.map(Arc::new),
            safeweb: safeweb.map(Arc::new),
            safeweb_pending: PendingStore::default(),
            api_token: None,
        }
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        // VIDaaS
        .route("/v1/auth/start", post(crate::handlers::auth_start))
        .route("/v1/auth/poll", get(crate::handlers::auth_poll))
        .route("/v1/auth/exchange", post(crate::handlers::auth_exchange))
        // SafeWeb
        .route("/v1/safeweb/auth/start", post(crate::safeweb_handlers::start))
        .route("/v1/safeweb/callback", post(crate::safeweb_handlers::callback))
        .route("/v1/safeweb/auth/poll", get(crate::safeweb_handlers::poll))
        .route("/v1/safeweb/auth/exchange", post(crate::safeweb_handlers::exchange))
        // Ambos (escolha via `provider`)
        .route("/v1/sign", post(crate::handlers::sign))
        .with_state(state)
}
