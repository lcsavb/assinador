//! Construção do app axum: estado compartilhado e rotas.

use std::sync::Arc;

use themis_icp::{BirdIdSigner, SafeWebSigner, VidaasSigner};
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

/// Variável do token de API.
pub const API_TOKEN_VAR: &str = "THEMIS_API_TOKEN";
/// Nome antigo (de quando o projeto se chamava `assinador`), aceito como
/// alternativa enquanto as implantações migram.
pub const LEGACY_API_TOKEN_VAR: &str = "ASSINADOR_API_TOKEN";
/// Variável do endereço de escuta.
pub const BIND_VAR: &str = "THEMIS_BIND";
/// Nome antigo de [`BIND_VAR`], aceito como alternativa.
pub const LEGACY_BIND_VAR: &str = "ASSINADOR_BIND";

/// Lê `name`; se ausente ou vazia, tenta `legacy`. Devolve o valor e o nome
/// da variável de onde ele veio (para o aviso de descontinuação). Valor vazio
/// conta como ausente (como o token sempre foi lido). `get` é a fonte (em
/// produção, `std::env::var`), para o teste não depender do ambiente do
/// processo.
pub fn env_with_fallback<'a>(
    name: &'a str,
    legacy: &'a str,
    get: impl Fn(&str) -> Option<String>,
) -> Option<(String, &'a str)> {
    [name, legacy]
        .into_iter()
        .find_map(|var| get(var).filter(|v| !v.is_empty()).map(|v| (v, var)))
}

/// Como [`env_with_fallback`], mas valor vazio **conta como definido**: só
/// cai para `legacy` se `name` não existir. Usada no endereço de escuta, em
/// que um valor vazio sempre falhou no bind; tratá-lo como ausente faria o
/// servidor ouvir em `0.0.0.0:8080` sem ninguém pedir.
pub fn env_with_fallback_keep_empty<'a>(
    name: &'a str,
    legacy: &'a str,
    get: impl Fn(&str) -> Option<String>,
) -> Option<(String, &'a str)> {
    [name, legacy]
        .into_iter()
        .find_map(|var| get(var).map(|v| (v, var)))
}

/// Bird ID exige `THEMIS_API_TOKEN` (ou o antigo `ASSINADOR_API_TOKEN`): o
/// `state` do Bird ID é o `short_token`, que aparece no QR code; sem o token
/// de API, qualquer um que visse o QR poderia chamar `/v1/birdid/auth/exchange` e levar o access
/// token. VIDaaS e SafeWeb não passam por esta checagem.
pub fn check_birdid_api_token(
    birdid_configured: bool,
    api_token: Option<&str>,
) -> Result<(), String> {
    if birdid_configured && api_token.is_none_or(str::is_empty) {
        return Err(
            "Bird ID configurado sem THEMIS_API_TOKEN: defina um token de API \
             (o nome antigo ASSINADOR_API_TOKEN também é aceito). \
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
    use super::{
        check_birdid_api_token, env_with_fallback, env_with_fallback_keep_empty, API_TOKEN_VAR,
        BIND_VAR, LEGACY_API_TOKEN_VAR, LEGACY_BIND_VAR,
    };

    #[test]
    fn bind_keeps_an_empty_value_so_the_bind_fails() {
        // Vazio no nome novo não cai para o antigo nem para o default: o bind
        // de "" falha, como antes do rename.
        let got = env_with_fallback_keep_empty(
            BIND_VAR,
            LEGACY_BIND_VAR,
            env(&[("THEMIS_BIND", ""), ("ASSINADOR_BIND", "127.0.0.1:1")]),
        );
        assert_eq!(got, Some((String::new(), "THEMIS_BIND")));
        let got = env_with_fallback_keep_empty(
            BIND_VAR,
            LEGACY_BIND_VAR,
            env(&[("ASSINADOR_BIND", "")]),
        );
        assert_eq!(got, Some((String::new(), "ASSINADOR_BIND")));
        assert!("".parse::<std::net::SocketAddr>().is_err());
    }

    #[test]
    fn bind_prefers_the_new_name_and_falls_back_to_the_legacy_one() {
        let got = env_with_fallback_keep_empty(
            BIND_VAR,
            LEGACY_BIND_VAR,
            env(&[("THEMIS_BIND", "0.0.0.0:1"), ("ASSINADOR_BIND", "0.0.0.0:2")]),
        );
        assert_eq!(got, Some(("0.0.0.0:1".to_string(), "THEMIS_BIND")));
        let got = env_with_fallback_keep_empty(
            BIND_VAR,
            LEGACY_BIND_VAR,
            env(&[("ASSINADOR_BIND", "0.0.0.0:2")]),
        );
        assert_eq!(got, Some(("0.0.0.0:2".to_string(), "ASSINADOR_BIND")));
        assert_eq!(env_with_fallback_keep_empty(BIND_VAR, LEGACY_BIND_VAR, env(&[])), None);
    }

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    }

    #[test]
    fn api_token_prefers_the_new_name() {
        let got = env_with_fallback(
            API_TOKEN_VAR,
            LEGACY_API_TOKEN_VAR,
            env(&[("THEMIS_API_TOKEN", "novo"), ("ASSINADOR_API_TOKEN", "velho")]),
        );
        assert_eq!(got, Some(("novo".to_string(), "THEMIS_API_TOKEN")));
    }

    #[test]
    fn api_token_falls_back_to_the_legacy_name() {
        let got = env_with_fallback(
            API_TOKEN_VAR,
            LEGACY_API_TOKEN_VAR,
            env(&[("ASSINADOR_API_TOKEN", "velho")]),
        );
        assert_eq!(got, Some(("velho".to_string(), "ASSINADOR_API_TOKEN")));
        // Novo definido mas vazio conta como ausente.
        let got = env_with_fallback(
            API_TOKEN_VAR,
            LEGACY_API_TOKEN_VAR,
            env(&[("THEMIS_API_TOKEN", ""), ("ASSINADOR_API_TOKEN", "velho")]),
        );
        assert_eq!(got, Some(("velho".to_string(), "ASSINADOR_API_TOKEN")));
    }

    #[test]
    fn api_token_absent_or_empty_is_none() {
        assert_eq!(env_with_fallback(API_TOKEN_VAR, LEGACY_API_TOKEN_VAR, env(&[])), None);
        assert_eq!(
            env_with_fallback(
                API_TOKEN_VAR,
                LEGACY_API_TOKEN_VAR,
                env(&[("THEMIS_API_TOKEN", ""), ("ASSINADOR_API_TOKEN", "")]),
            ),
            None
        );
    }

    #[test]
    fn birdid_requires_an_api_token() {
        let err = check_birdid_api_token(true, None).unwrap_err();
        assert!(err.contains("THEMIS_API_TOKEN"), "{err}");
        assert!(check_birdid_api_token(true, Some("")).is_err());
        assert!(check_birdid_api_token(true, Some("segredo")).is_ok());
    }

    #[test]
    fn other_providers_do_not_need_an_api_token() {
        assert!(check_birdid_api_token(false, None).is_ok());
        assert!(check_birdid_api_token(false, Some("")).is_ok());
    }
}
