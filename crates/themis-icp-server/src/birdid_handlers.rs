//! Handlers HTTP do fluxo Bird ID (QR code no app Bird ID).
//!
//! start (QR code / push) → callback (Bird → nós, com a troca do JWT) → poll →
//! exchange → `/v1/sign`.
//!
//! A troca do JWT acontece **dentro do callback** (spec, seção 11): só o Bird
//! aceita o JWT em `oauth/token`, então um callback falso recebe 401 e não
//! consegue "queimar" a pendência. Nada aqui loga JWT, access token, CPF ou
//! `short_token`.

use std::sync::Arc;

use themis_icp::{BirdIdCallback, BirdIdOutcome, BirdIdSigner, SigningError};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::AppState;
use crate::birdid_pending::{
    BirdIdApproval, BirdIdPendingKind, BirdIdPendingStatus, BirdIdPendingStore,
};
use crate::error::ApiError;
use crate::safeweb_handlers::DEFAULT_LIFETIME_SECS;

fn birdid(state: &AppState) -> Result<&Arc<BirdIdSigner>, ApiError> {
    state
        .birdid
        .as_ref()
        .ok_or_else(|| ApiError::not_configured("birdid"))
}

#[derive(Deserialize)]
pub struct StartRequest {
    pub cpf: String,
    /// Validade do access token, em segundos (padrão 7 dias).
    pub lifetime: Option<u32>,
}
#[derive(Serialize)]
pub struct StartResponse {
    /// O `short_token` do Bird: identifica a autorização no poll e no exchange.
    pub state: String,
    /// Link `birdid://...` a exibir como QR code.
    pub qr_code: String,
    /// Número que o titular confere no app.
    pub challenge: String,
    /// Validade do QR code, em segundos.
    pub auth_ttl: u32,
    pub push_dispatched: bool,
}

pub async fn start(
    State(state): State<AppState>,
    Json(req): Json<StartRequest>,
) -> Result<Json<StartResponse>, ApiError> {
    let signer = birdid(&state)?;
    // A chave é gerada pelo Bird, então só dá para registrar depois do
    // `start`. Não há corrida: o callback depende de alguém escanear o QR.
    let auth = signer
        .begin_authorization(&req.cpf, req.lifetime.unwrap_or(DEFAULT_LIFETIME_SECS))
        .await
        .map_err(ApiError::from_signing)?;
    state
        .birdid_pending
        .insert(auth.short_token.clone(), req.cpf)
        .map_err(|_| ApiError::birdid_too_many_pending())?;
    Ok(Json(StartResponse {
        state: auth.short_token,
        qr_code: auth.qr_code,
        challenge: auth.challenge,
        auth_ttl: auth.auth_ttl,
        push_dispatched: auth.push_dispatched,
    }))
}

fn callback_error(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

/// Limite do corpo do callback: o Bird manda só `token` e `short_token`
/// (o JWT tem no máximo 4096 bytes), então 16 KiB sobra. Acima disso, 413.
pub const CALLBACK_BODY_LIMIT: usize = 16 * 1024;

/// Chamado pelo Bird ID (sem o token de API). Nesta ordem: corpo coerente,
/// pendência conhecida (senão nenhuma chamada externa), troca do JWT com o
/// CPF guardado no `start` e, por fim, gravação do resultado.
///
/// O corpo é lido como bytes e interpretado como JSON qualquer que seja o
/// `Content-Type`: não sabemos qual o Bird envia, e o RX aceita qualquer um.
pub async fn callback(State(state): State<AppState>, body: Bytes) -> Response {
    let signer = match birdid(&state) {
        Ok(signer) => signer.clone(),
        Err(err) => return err.into_response(),
    };
    let payload: BirdIdCallback = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(err) => {
            // Só o tamanho e a categoria; nunca o corpo (pode trazer o JWT).
            tracing::warn!(
                len = body.len(),
                category = ?err.classify(),
                "birdid callback: unreadable body"
            );
            return callback_error(StatusCode::BAD_REQUEST, "invalid body");
        }
    };
    let (short_token, token) = match payload.outcome() {
        BirdIdOutcome::Approved { short_token, token } => (short_token, token),
        outcome => {
            let why = match outcome {
                BirdIdOutcome::Invalid(why) => why,
                _ => "unsupported outcome",
            };
            tracing::warn!(why, "birdid callback: invalid payload");
            return callback_error(StatusCode::BAD_REQUEST, why);
        }
    };
    let Some(cpf) = state.birdid_pending.pending_context(&short_token) else {
        tracing::warn!("birdid callback: unknown, expired or already resolved state");
        return callback_error(StatusCode::NOT_FOUND, "unknown state");
    };

    // A troca e a gravação rodam numa tarefa própria: se quem chamou
    // desconectar no meio do `oauth/token`, o axum descarta este future, mas
    // a tarefa continua e o resultado aprovado não se perde.
    let store = state.birdid_pending.clone();
    let task = tokio::spawn(async move {
        exchange_and_resolve(&signer, &store, &short_token, &token, &cpf).await
    });
    match task.await {
        Ok(response) => response,
        Err(err) => {
            tracing::error!(
                panic = err.is_panic(),
                "birdid callback: exchange task failed"
            );
            callback_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

/// Troca o JWT (com o CPF da pendência) e grava o resultado.
async fn exchange_and_resolve(
    signer: &BirdIdSigner,
    store: &BirdIdPendingStore,
    short_token: &str,
    token: &str,
    cpf: &str,
) -> Response {
    // Nenhum lock é segurado aqui: `pending_context` devolveu uma cópia do
    // CPF e soltou o `Mutex` antes deste `.await`.
    let status = match signer.exchange(token, cpf).await {
        Ok(access) => BirdIdPendingStatus::Approved(BirdIdApproval {
            access_token: access.value,
            expires_in: access.expires_in,
        }),
        Err(SigningError::HolderMismatch) => BirdIdPendingStatus::Denied {
            reason: "holder_mismatch".into(),
        },
        Err(SigningError::NetworkError) => {
            tracing::warn!("birdid callback: provider unavailable; pending kept");
            return callback_error(StatusCode::BAD_GATEWAY, "provider unavailable");
        }
        // 5xx e 429 são falhas transitórias do Bird: o JWT pode ser bom, então
        // quem chamou deve tentar de novo (502), não ouvir que foi recusado.
        Err(SigningError::Rejected(rejection))
            if rejection.status >= 500 || rejection.status == 429 =>
        {
            tracing::warn!(
                status = rejection.status,
                "birdid callback: provider unavailable; pending kept"
            );
            return callback_error(StatusCode::BAD_GATEWAY, "provider unavailable");
        }
        // 2xx com corpo ilegível (ou cuja leitura caiu): o Bird pode ter
        // aceitado o JWT, então isso não é recusa. A biblioteca já registrou a
        // categoria do erro de parse, sem o corpo.
        Err(SigningError::BadRequest(_)) => {
            tracing::warn!(
                "birdid callback: provider unavailable (unreadable response); pending kept"
            );
            return callback_error(StatusCode::BAD_GATEWAY, "provider unavailable");
        }
        Err(err) => {
            // `Display` do erro não traz corpo nem token.
            tracing::warn!(error = %err, "birdid callback: token rejected; pending kept");
            return callback_error(StatusCode::UNAUTHORIZED, "token rejected");
        }
    };

    let kind = status.kind();
    if store.resolve(short_token, status) {
        tracing::info!(outcome = ?kind, "birdid callback accepted");
        (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
    } else {
        // Outro callback venceu, ou a pendência expirou durante a troca.
        tracing::warn!(outcome = ?kind, "birdid callback: state resolved or expired during exchange");
        callback_error(StatusCode::NOT_FOUND, "unknown state")
    }
}

#[derive(Deserialize)]
pub struct PollQuery {
    pub state: String,
}
#[derive(Serialize)]
pub struct PollResponse {
    /// `pending`, `approved`, `denied` ou `expired`. Nunca traz o token.
    pub status: &'static str,
    /// Só quando `denied`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub async fn poll(
    State(state): State<AppState>,
    Query(q): Query<PollQuery>,
) -> Result<Json<PollResponse>, ApiError> {
    birdid(&state)?;
    let only = |status| PollResponse {
        status,
        reason: None,
    };
    Ok(Json(match state.birdid_pending.kind(&q.state) {
        Some(BirdIdPendingKind::Pending) => only("pending"),
        // Não consome: o token sai só pelo `exchange`.
        Some(BirdIdPendingKind::Approved) => only("approved"),
        // A recusa é final e não tem segredo: entregue uma vez e apagada.
        Some(BirdIdPendingKind::Denied) => match state.birdid_pending.take(&q.state) {
            Some(BirdIdPendingStatus::Denied { reason }) => PollResponse {
                status: "denied",
                reason: Some(reason),
            },
            _ => only("expired"),
        },
        None => only("expired"),
    }))
}

#[derive(Deserialize)]
pub struct ExchangeRequest {
    pub state: String,
}
#[derive(Serialize)]
pub struct ExchangeResponse {
    pub access_token: String,
    pub expires_in: u32,
}

/// Entrega o access token guardado pelo callback, uma única vez.
pub async fn exchange(
    State(state): State<AppState>,
    Json(req): Json<ExchangeRequest>,
) -> Result<Json<ExchangeResponse>, ApiError> {
    birdid(&state)?;
    match state.birdid_pending.take(&req.state) {
        Some(BirdIdPendingStatus::Approved(approval)) => Ok(Json(ExchangeResponse {
            access_token: approval.access_token,
            expires_in: approval.expires_in,
        })),
        Some(BirdIdPendingStatus::Pending) => Err(ApiError::authorization_pending()),
        Some(BirdIdPendingStatus::Denied { .. }) => {
            Err(ApiError::from_signing(SigningError::HolderMismatch))
        }
        None => Err(ApiError::authorization_expired()),
    }
}
