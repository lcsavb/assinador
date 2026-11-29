//! Construção do app axum: estado compartilhado e rotas.

use std::sync::Arc;

use assinador::{BirdIdSigner, SafeWebSigner, VidaasSigner};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;

use crate::birdid_pending::BirdIdPendingStore;
use crate::error::ApiError;
use crate::pending::PendingStore;

/// Cada provedor é opcional: o servidor sobe com os que estiverem configurados.
#[derive(Clone)]
pub struct AppState {
    pub vidaas: Option<Arc<VidaasSigner>>,
    pub safeweb: Option<Arc<SafeWebSigner>>,
    pub safeweb_pending: PendingStore,
    /// Ligado com [`AppState::with_birdid`].
    pub birdid: Option<Arc<BirdIdSigner>>,
    /// Autorizações Bird ID em andamento (`short_token` → CPF e resultado).
    pub birdid_pending: BirdIdPendingStore,
    /// Quando definido, exigido como `Authorization: Bearer <token>` em todas
    /// as rotas, exceto `/health` e o callback da SafeWeb (e o do Bird ID).
    pub api_token: Option<String>,
}

impl AppState {
    pub fn new(vidaas: Option<VidaasSigner>, safeweb: Option<SafeWebSigner>) -> Self {
        Self {
            vidaas: vidaas.map(Arc::new),
            safeweb: safeweb.map(Arc::new),
            safeweb_pending: PendingStore::default(),
            birdid: None,
            birdid_pending: BirdIdPendingStore::default(),
            api_token: None,
        }
    }

    /// Liga o Bird ID. Construtor encadeável, para `new` não mudar de assinatura:
    /// `AppState::new(vidaas, safeweb).with_birdid(signer)`.
    pub fn with_birdid(mut self, signer: BirdIdSigner) -> Self {
        self.birdid = Some(Arc::new(signer));
        self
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

/// Bird ID exige `ASSINADOR_API_TOKEN`: o `state` do Bird ID é o
/// `short_token`, que aparece no QR code; sem o token de API, qualquer um que
/// visse o QR poderia chamar `/v1/birdid/auth/exchange` e levar o access
/// token. VIDaaS e SafeWeb não passam por esta checagem.
pub fn check_birdid_api_token(
    birdid_configured: bool,
    api_token: Option<&str>,
) -> Result<(), String> {
    if birdid_configured && api_token.is_none_or(str::is_empty) {
        return Err(
            "Bird ID configurado sem ASSINADOR_API_TOKEN: defina um token de API. \
             O state do Bird ID é o short_token que aparece no QR code; sem o token, \
             qualquer pessoa que veja o QR poderia trocá-lo pelo access token em \
             /v1/birdid/auth/exchange"
                .into(),
        );
    }
    Ok(())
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
        // Bird ID
        .route("/v1/birdid/auth/start", post(crate::birdid_handlers::start))
        .route("/v1/birdid/auth/poll", get(crate::birdid_handlers::poll))
        .route("/v1/birdid/auth/exchange", post(crate::birdid_handlers::exchange))
        // Ambos (escolha via `provider`)
        .route("/v1/sign", post(crate::handlers::sign))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_token));

    Router::new()
        .route("/health", get(|| async { "ok" }))
        // Chamado pela própria SafeWeb, que não envia nosso token.
        .route("/v1/safeweb/callback", post(crate::safeweb_handlers::callback))
        // Chamado pelo Bird ID; a troca do JWT dentro dele é a validação.
        // Só nesta rota: o corpo do callback do Bird é pequeno (veja
        // `CALLBACK_BODY_LIMIT`); acima do limite, 413.
        .route(
            "/v1/birdid/callback",
            post(crate::birdid_handlers::callback).layer(DefaultBodyLimit::max(
                crate::birdid_handlers::CALLBACK_BODY_LIMIT,
            )),
        )
        .merge(protected)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::check_birdid_api_token;

    #[test]
    fn birdid_requires_an_api_token() {
        let err = check_birdid_api_token(true, None).unwrap_err();
        assert!(err.contains("ASSINADOR_API_TOKEN"), "{err}");
        assert!(check_birdid_api_token(true, Some("")).is_err());
        assert!(check_birdid_api_token(true, Some("segredo")).is_ok());
    }

    #[test]
    fn other_providers_do_not_need_an_api_token() {
        assert!(check_birdid_api_token(false, None).is_ok());
        assert!(check_birdid_api_token(false, Some("")).is_ok());
    }
}
