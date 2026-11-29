//! Handlers HTTP do fluxo SafeWeb (Certificado de Atributo).
//!
//! start (push no SafeID) → callback (SafeWeb → nós) → poll → exchange → `/v1/sign`.

use std::sync::Arc;

use themis_icp::{generate_code_verifier, CaCallback, CaOutcome, SafeWebSigner};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::app::AppState;
use crate::error::ApiError;
use crate::pending::PendingStatus;

/// Validade padrão do access token (VIDaaS e SafeWeb): 7 dias (máximo para pessoa física).
pub(crate) const DEFAULT_LIFETIME_SECS: u32 = 604_800;

fn safeweb(state: &AppState) -> Result<&Arc<SafeWebSigner>, ApiError> {
    state.safeweb.as_ref().ok_or_else(|| ApiError::not_configured("safeweb"))
}

#[derive(Deserialize)]
pub struct StartRequest {
    pub cpf: String,
}
#[derive(Serialize)]
pub struct StartResponse {
    pub state: String,
    /// `false`: a SafeWeb aceitou, mas não enviou push (CPF sem SafeID?).
    pub push_dispatched: bool,
}

pub async fn start(
    State(state): State<AppState>,
    Json(req): Json<StartRequest>,
) -> Result<Json<StartResponse>, ApiError> {
    let signer = safeweb(&state)?;
    // Registra o state antes do push para não perder um callback rápido.
    let key = generate_code_verifier();
    state.safeweb_pending.insert(key.clone()).map_err(|_| ApiError::too_many_pending())?;
    match signer.authorize_with_state(&req.cpf, &key).await {
        Ok(push_dispatched) => Ok(Json(StartResponse { state: key, push_dispatched })),
        Err(e) => {
            state.safeweb_pending.remove(&key);
            Err(ApiError::from_signing(e))
        }
    }
}

/// Chamado pela SafeWeb (sem autenticação; o `state` aleatório é o vínculo).
pub async fn callback(
    State(state): State<AppState>,
    Json(payload): Json<CaCallback>,
) -> (StatusCode, Json<Value>) {
    let (key, status) = match payload.outcome() {
        CaOutcome::Approved { state, identifier_ca, expiration_date, serial_number } => {
            (state, PendingStatus::Approved { identifier_ca, expiration_date, serial_number })
        }
        CaOutcome::Denied { state, reason } => {
            // Entrada não autenticada: limita o tamanho antes de guardar/logar.
            (state, PendingStatus::Denied { reason: reason.chars().take(100).collect() })
        }
        outcome => {
            let why = match outcome {
                CaOutcome::Invalid(why) => why,
                _ => "unsupported outcome",
            };
            tracing::warn!(why, "safeweb callback: invalid payload");
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": why })));
        }
    };
    let label = match &status {
        PendingStatus::Approved { .. } => "approved",
        PendingStatus::Denied { .. } => "denied",
        PendingStatus::Pending => "pending",
    };
    if state.safeweb_pending.resolve(&key, status) {
        tracing::info!(outcome = label, "safeweb callback accepted");
        (StatusCode::OK, Json(json!({ "status": "ok" })))
    } else {
        tracing::warn!("safeweb callback: unknown, expired or already resolved state");
        (StatusCode::NOT_FOUND, Json(json!({ "error": "unknown state" })))
    }
}

#[derive(Deserialize)]
pub struct PollQuery {
    pub state: String,
}
#[derive(Serialize)]
pub struct PollResponse {
    /// `pending`, `approved`, `denied` ou `expired`.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier_ca: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub async fn poll(
    State(state): State<AppState>,
    Query(q): Query<PollQuery>,
) -> Result<Json<PollResponse>, ApiError> {
    safeweb(&state)?;
    let empty = |status| PollResponse {
        status,
        identifier_ca: None,
        expiration_date: None,
        serial_number: None,
        reason: None,
    };
    Ok(Json(match state.safeweb_pending.take(&q.state) {
        Some(PendingStatus::Pending) => empty("pending"),
        Some(PendingStatus::Approved { identifier_ca, expiration_date, serial_number }) => PollResponse {
            identifier_ca: Some(identifier_ca),
            expiration_date,
            serial_number,
            ..empty("approved")
        },
        Some(PendingStatus::Denied { reason }) => PollResponse { reason: Some(reason), ..empty("denied") },
        None => empty("expired"),
    }))
}

#[derive(Deserialize)]
pub struct ExchangeRequest {
    pub cpf: String,
    pub identifier_ca: String,
    /// Senha (PIN) do certificado em nuvem SafeWeb.
    pub cert_password: String,
    /// Validade do token em segundos (padrão 7 dias).
    pub lifetime: Option<u32>,
}
#[derive(Serialize)]
pub struct ExchangeResponse {
    pub access_token: String,
    pub expires_in: u32,
}

pub async fn exchange(
    State(state): State<AppState>,
    Json(req): Json<ExchangeRequest>,
) -> Result<Json<ExchangeResponse>, ApiError> {
    let token = safeweb(&state)?
        .exchange(
            &req.cpf,
            &req.identifier_ca,
            &req.cert_password,
            req.lifetime.unwrap_or(DEFAULT_LIFETIME_SECS),
        )
        .await
        .map_err(ApiError::from_signing)?;
    Ok(Json(ExchangeResponse { access_token: token.value, expires_in: token.expires_in }))
}
