//! Cliente HTTP de baixo nível para a API SafeWeb PSC (portado do cliquereceita).
//!
//! Fluxo de Certificado de Atributo (CA):
//! 1. `POST /authorize-ca` — dispara o push no app SafeID do titular;
//! 2. a SafeWeb chama o `redirect_uri` com `identifierCA` + `state`;
//! 3. `POST /pwd_authorize` — `identifierCA` + senha do certificado → access token;
//! 4. PAdES por documento: `start` → `apply` → `finish`.

use std::time::Duration;

use base64::Engine;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::config::SafeWebConfig;
use crate::error::{Rejection, SigningError};

#[derive(Clone)]
pub struct SafeWebClient {
    client: reqwest::Client,
    config: SafeWebConfig,
}

#[derive(Serialize)]
struct AuthorizeCaRequest<'a> {
    client_id: &'a str,
    login_hint: &'a str,
    redirect_uri: &'a str,
    state: &'a str,
}

#[derive(Deserialize, Debug)]
pub struct AuthorizeCaResponse {
    pub status: Option<u16>,
    pub message: Option<String>,
    /// `true` quando o push foi de fato enviado a um dispositivo SafeID.
    pub content: Option<bool>,
}

#[derive(Serialize)]
struct PwdAuthorizeRequest<'a> {
    grant_type: &'a str,
    client_id: &'a str,
    client_secret: &'a str,
    username: &'a str,
    password: String,
    lifetime: u32,
    scope: &'a str,
}

#[derive(Deserialize, Debug)]
pub struct PwdAuthorizeResponse {
    pub access_token: String,
    #[allow(dead_code)]
    pub token_type: String,
    pub expires_in: u32,
}

#[derive(Serialize)]
struct PadesStartRequest {
    file: PadesFileContent,
}

#[derive(Serialize)]
struct PadesFileContent {
    content: String,
}

#[derive(Deserialize, Debug)]
pub struct PadesStartResponse {
    pub id: String,
}

#[derive(Serialize)]
struct PadesApplyRequest<'a> {
    id: &'a str,
    signature_policy: u32,
    alias: &'a str,
}

#[derive(Deserialize, Debug)]
pub struct PadesFinishResponse {
    pub content: String,
}

/// Mensagens que a SafeWeb devolve em `pwd_authorize` quando a senha do
/// certificado (ou o segundo fator concatenado a ela) está incorreta.
fn is_wrong_password_message(body: &str) -> bool {
    body.contains("Verifique sua senha e tente novamente.")
        || body.contains("Verifique o segundo fator de autenticação concatenado com a senha e tente novamente.")
}

impl SafeWebClient {
    pub fn new(config: SafeWebConfig) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        Self { client, config }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.config.base_url.trim_end_matches('/'), path)
    }

    /// Envia a requisição e desserializa a resposta, mapeando erros HTTP:
    /// senha errada em `pwd_authorize` vira `WrongPassword`, 401/403 viram
    /// `Unauthorized` e os demais, `Rejected`. Todos levam a `Rejection`, com o
    /// corpo fora da mensagem e dos logs.
    async fn send<T: DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
        step: &'static str,
    ) -> Result<T, SigningError> {
        let resp = req.send().await.map_err(|e| SigningError::network(step, e))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let wrong_password = step == "pwd_authorize" && is_wrong_password_message(&body);
            let rejection = Rejection::logged(step, status, body);
            return Err(match status {
                _ if wrong_password => SigningError::WrongPassword(rejection),
                reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN => {
                    SigningError::Unauthorized(rejection)
                }
                _ => SigningError::Rejected(rejection),
            });
        }
        serde_json::from_str(&body).map_err(|e| {
            // O `Display` do serde_json pode citar valores do corpo.
            tracing::warn!(step, category = ?e.classify(), body_len = body.len(), "safeweb response parse error");
            SigningError::BadRequest(format!("Resposta inválida da SafeWeb em {step}"))
        })
    }

    /// `POST /authorize-ca` — dispara o push no celular do titular.
    pub async fn authorize_ca(&self, cpf: &str, state: &str) -> Result<AuthorizeCaResponse, SigningError> {
        let body = AuthorizeCaRequest {
            client_id: &self.config.client_id,
            login_hint: cpf,
            redirect_uri: &self.config.callback_url,
            state,
        };
        self.send(self.client.post(self.url("authorize-ca")).json(&body), "authorize-ca").await
    }

    /// `POST /pwd_authorize` — a senha enviada é `identifierCA` concatenado
    /// com a senha do certificado.
    pub async fn pwd_authorize(
        &self,
        cpf: &str,
        identifier_ca: &str,
        cert_password: &str,
        lifetime: u32,
    ) -> Result<PwdAuthorizeResponse, SigningError> {
        let body = PwdAuthorizeRequest {
            grant_type: "password",
            client_id: &self.config.client_id,
            client_secret: &self.config.client_secret,
            username: cpf,
            password: format!("{identifier_ca}{cert_password}"),
            lifetime,
            scope: "signature_session",
        };
        self.send(self.client.post(self.url("pwd_authorize")).json(&body), "pwd_authorize").await
    }

    /// `POST /pades-signature/start` — envia o PDF.
    pub async fn pades_start(&self, pdf: &[u8], access_token: &str) -> Result<PadesStartResponse, SigningError> {
        let body = PadesStartRequest {
            file: PadesFileContent { content: base64::engine::general_purpose::STANDARD.encode(pdf) },
        };
        let req = self.client.post(self.url("pades-signature/start")).bearer_auth(access_token).json(&body);
        let started: PadesStartResponse = self.send(req, "pades-signature/start").await?;
        tracing::info!(document_id = %started.id, "safeweb pades start ok");
        Ok(started)
    }

    /// `POST /pades-signature/apply` — aplica a assinatura (sem carimbo visível).
    pub async fn pades_apply(
        &self,
        document_id: &str,
        alias: &str,
        signature_policy: u32,
        access_token: &str,
    ) -> Result<(), SigningError> {
        let body = PadesApplyRequest { id: document_id, signature_policy, alias };
        let req = self.client.post(self.url("pades-signature/apply")).bearer_auth(access_token).json(&body);
        self.send::<serde_json::Value>(req, "pades-signature/apply").await?;
        tracing::info!(document_id = %document_id, "safeweb pades apply ok");
        Ok(())
    }

    /// `GET /pades-signature/finish?documentId=...` — recupera o PDF assinado (base64).
    pub async fn pades_finish(&self, document_id: &str, access_token: &str) -> Result<PadesFinishResponse, SigningError> {
        let req = self
            .client
            .get(self.url("pades-signature/finish"))
            .query(&[("documentId", document_id)])
            .bearer_auth(access_token);
        let finished = self.send(req, "pades-signature/finish").await?;
        tracing::info!(document_id = %document_id, "safeweb pades finish ok");
        Ok(finished)
    }
}
