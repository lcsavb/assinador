//! Mapeamento de erros da biblioteca para respostas HTTP JSON.

use themis_icp::{DocumentSigningError, SigningError};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub detail: String,
}

impl ApiError {
    pub fn from_signing(err: SigningError) -> Self {
        let (status, code) = match &err {
            SigningError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            SigningError::WrongPassword(_) => (StatusCode::UNAUTHORIZED, "wrong_password"),
            SigningError::NetworkError => (StatusCode::BAD_GATEWAY, "network_error"),
            SigningError::ConfigError(_) => (StatusCode::INTERNAL_SERVER_ERROR, "config_error"),
            SigningError::ValidationError(_) => (StatusCode::UNPROCESSABLE_ENTITY, "validation_error"),
            SigningError::HolderMismatch => (StatusCode::FORBIDDEN, "holder_mismatch"),
            SigningError::InsufficientCredits(_) => (StatusCode::PAYMENT_REQUIRED, "insufficient_credits"),
            _ => (StatusCode::BAD_REQUEST, "bad_request"),
        };
        Self { status, code, detail: err.to_string() }
    }

    pub fn from_document(err: DocumentSigningError) -> Self {
        let (status, code) = match &err {
            DocumentSigningError::AuthenticationError(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            DocumentSigningError::NetworkError(_) => (StatusCode::BAD_GATEWAY, "network_error"),
            DocumentSigningError::InvalidSignedDocument(_) => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_signed_document"),
            DocumentSigningError::InvalidDocument(_) => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_document"),
            DocumentSigningError::InsufficientCredits(_) => (StatusCode::PAYMENT_REQUIRED, "insufficient_credits"),
            _ => (StatusCode::BAD_REQUEST, "provider_error"),
        };
        Self { status, code, detail: err.to_string() }
    }

    pub fn not_configured(provider: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "provider_not_configured",
            detail: format!("Provedor '{provider}' não está configurado neste servidor"),
        }
    }

    pub fn too_many_pending() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "too_many_pending",
            detail: "Muitas autorizações SafeWeb em andamento; tente novamente em instantes".into(),
        }
    }

    /// Limite de pendências do Bird ID (o texto da SafeWeb fica como está).
    pub fn birdid_too_many_pending() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "too_many_pending",
            detail: "Muitas autorizações em andamento; tente novamente em instantes".into(),
        }
    }

    /// `exchange` antes de o titular aprovar no app.
    pub fn authorization_pending() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "authorization_pending",
            detail: "A autorização ainda não foi aprovada no app Bird ID".into(),
        }
    }

    /// `exchange` de autorização desconhecida, expirada ou já entregue.
    pub fn authorization_expired() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "authorization_expired",
            detail: "Autorização expirada ou já utilizada; inicie novamente".into(),
        }
    }

    pub fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            detail: "Token de API ausente ou inválido".into(),
        }
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self { status: StatusCode::BAD_REQUEST, code: "bad_request", detail: detail.into() }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.code, "detail": self.detail }))).into_response()
    }
}
