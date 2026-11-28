//! Construção do app axum: estado compartilhado e rotas.

use std::sync::Arc;

use assinador::{SafeWebSigner, VidaasSigner};
use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;

use crate::error::ApiError;
use crate::pending::PendingStore;

/// Cada provedor é opcional: o servidor sobe com os que estiverem configurados.
#[derive(Clone)]
pub struct AppState {
    pub vidaas: Option<Arc<VidaasSigner>>,
    pub safeweb: Option<Arc<SafeWebSigner>>,
    pub safeweb_pending: PendingStore,
    /// Quando definido, exigido como `Authorization: Bearer <token>` em todas
    /// as rotas, exceto `/health` e o callback da SafeWeb.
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

async fn require_token(State(state): State<AppState>, req: Request, next: Next) -> Result<Response, ApiError> {
    if let Some(expected) = state.api_token.as_deref() {
        let given = req
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if !given.is_some_and(|g| constant_time_eq(g.as_bytes(), expected.as_bytes())) {
            return Err(ApiError::unauthorized());
        }
    }
    Ok(next.run(req).await)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        // VIDaaS
        .route("/v1/auth/start", post(crate::handlers::auth_start))
        .route("/v1/auth/poll", get(crate::handlers::auth_poll))
        .route("/v1/auth/exchange", post(crate::handlers::auth_exchange))
        // SafeWeb
        .route("/v1/safeweb/auth/start", post(crate::safeweb_handlers::start))
        .route("/v1/safeweb/auth/poll", get(crate::safeweb_handlers::poll))
        .route("/v1/safeweb/auth/exchange", post(crate::safeweb_handlers::exchange))
        // Ambos (escolha via `provider`)
        .route("/v1/sign", post(crate::handlers::sign))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_token));

    Router::new()
        .route("/health", get(|| async { "ok" }))
        // Chamado pela própria SafeWeb, que não envia nosso token.
        .route("/v1/safeweb/callback", post(crate::safeweb_handlers::callback))
        .merge(protected)
        .with_state(state)
}
