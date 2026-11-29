//! Cliente HTTP de baixo nível para a API Bird ID (Soluti): descoberta do
//! titular e autorização da sessão de assinatura pelo app (QR code).
//!
//! Fluxo de autorização:
//! 1. `POST {portal}/oauth/start` — devolve `short_token` e o QR code;
//! 2. (opcional) `POST {portal}/oauth/notify` — push no app, se permitido;
//! 3. o Bird chama o `callback_url` com `{token: <JWT>, short_token}`;
//! 4. `GET {portal}/oauth/token` com o JWT como Bearer → access token.

use std::time::Duration;

use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::config::BirdIdConfig;
use crate::error::{Rejection, SigningError};

#[derive(Clone)]
pub struct BirdIdClient {
    client: reqwest::Client,
    config: BirdIdConfig,
}

#[derive(Serialize)]
struct UserDiscoveryRequest<'a> {
    client_id: &'a str,
    client_secret: &'a str,
    /// Tipo do documento: sempre `"CPF"` (titular pessoa física).
    user_cpf_cnpj: &'a str,
    /// O documento em si.
    val_cpf_cnpj: &'a str,
}

#[derive(Deserialize)]
struct UserDiscoveryResponse {
    /// `"S"` = encontrado. (A VIDaaS usa `"Y"`; aqui não vale.)
    status: String,
}

#[derive(Serialize)]
struct OAuthStartRequest<'a> {
    client_id: &'a str,
    client_secret: &'a str,
    username: &'a str,
    scope: &'a str,
    lifetime: u32,
    callback_url: &'a str,
}

/// Resposta de `oauth/start`. Campos desconhecidos (`ws_token`,
/// `client_name`, `envionment`...) são ignorados.
#[derive(Debug, Deserialize)]
pub struct OAuthStartResponse {
    /// Identifica a autorização; vai no QR code e volta no callback.
    pub short_token: String,
    /// Link `birdid://auth-request/<short_token>?env=...` a exibir como QR.
    pub qr_code: String,
    /// Número que o titular confere no app.
    #[serde(default)]
    pub challenge: String,
    /// `true` se a aplicação tem permissão de push (`oauth/notify`).
    #[serde(default)]
    pub can_notify: bool,
    /// `true` se o próprio `start` já enviou o push.
    #[serde(default)]
    pub notified: bool,
    /// Validade do QR code, em segundos.
    #[serde(default)]
    pub auth_ttl: u32,
}

#[derive(Serialize)]
struct OAuthNotifyRequest<'a> {
    username: &'a str,
    short_token: &'a str,
}

#[derive(Debug, Deserialize)]
pub struct OAuthNotifyResponse {
    #[serde(default)]
    pub notified: bool,
}

/// Resposta de `oauth/token`. Sem `Debug`: carrega o access token.
///
/// O CPF do titular vem em `username` (portal) ou em
/// `authorized_identification` (`/v0/oauth/token` da API); use [`holder`](Self::holder).
/// São dois campos, e não um `#[serde(alias)]`, porque com alias uma resposta
/// que trouxesse os dois nomes falharia com "duplicate field".
#[derive(Deserialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub expires_in: u32,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub authorized_identification: Option<String>,
    #[serde(default)]
    pub scope: String,
}

impl OAuthTokenResponse {
    /// CPF do titular: `username` ou, se ausente ou vazio,
    /// `authorized_identification`. `None` se nenhum veio.
    pub fn holder(&self) -> Option<&str> {
        [&self.username, &self.authorized_identification]
            .into_iter()
            .filter_map(|field| field.as_deref())
            .find(|value| !value.is_empty())
    }
}

/// Sinal provisório de falta de créditos do titular (spec, seção 10): só nos
/// passos que usam a chave; corpo que cita crédito, ou 401 com corpo vazio.
/// Será ajustado quando a Soluti informar o sinal exato.
fn is_credit_refusal(step: &'static str, status: StatusCode, body: &str) -> bool {
    if !matches!(step, "certificate-discovery" | "signature") {
        return false;
    }
    let lower = body.to_lowercase();
    let mentions_credit = ["crédito", "credito", "credit"]
        .iter()
        .any(|word| lower.contains(word));
    mentions_credit || (status == StatusCode::UNAUTHORIZED && body.trim().is_empty())
}

impl BirdIdClient {
    pub fn new(config: BirdIdConfig) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        Self { client, config }
    }

    fn api_url(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.config.api_base_url.trim_end_matches('/'),
            path
        )
    }

    fn portal_url(&self, path: &str) -> String {
        format!("{}/{}", self.config.portal_url.trim_end_matches('/'), path)
    }

    /// Envia a requisição e desserializa a resposta, mapeando erros HTTP:
    /// falta de créditos (só nos passos que usam a chave) vira
    /// `InsufficientCredits`, 401/403 viram `Unauthorized` e os demais,
    /// `Rejected`. Todos levam a `Rejection`, com o corpo fora da mensagem e
    /// dos logs.
    async fn send<T: DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
        step: &'static str,
    ) -> Result<T, SigningError> {
        let resp = req
            .send()
            .await
            .map_err(|e| SigningError::network(step, e))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let credits = is_credit_refusal(step, status, &body);
            let rejection = Rejection::logged(step, status, body);
            return Err(match status {
                _ if credits => SigningError::InsufficientCredits(rejection),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    SigningError::Unauthorized(rejection)
                }
                _ => SigningError::Rejected(rejection),
            });
        }
        serde_json::from_str(&body).map_err(|e| {
            // O `Display` do serde_json pode citar valores do corpo.
            tracing::warn!(step, category = ?e.classify(), body_len = body.len(), "birdid response parse error");
            SigningError::BadRequest(format!("Resposta inválida do Bird ID em {step}"))
        })
    }

    /// `POST {api}/v0/oauth/user-discovery` — `true` se o CPF tem conta no Bird ID.
    pub async fn discover_user(&self, cpf: &str) -> Result<bool, SigningError> {
        let body = UserDiscoveryRequest {
            client_id: &self.config.client_id,
            client_secret: &self.config.client_secret,
            user_cpf_cnpj: "CPF",
            val_cpf_cnpj: cpf,
        };
        let req = self
            .client
            .post(self.api_url("v0/oauth/user-discovery"))
            .json(&body);
        let found: UserDiscoveryResponse = self.send(req, "user-discovery").await?;
        Ok(found.status == "S")
    }

    /// `POST {portal}/oauth/start` — abre a autorização e devolve o QR code.
    /// `lifetime_secs` é a validade pedida para o access token.
    pub async fn oauth_start(
        &self,
        cpf: &str,
        lifetime_secs: u32,
    ) -> Result<OAuthStartResponse, SigningError> {
        let body = OAuthStartRequest {
            client_id: &self.config.client_id,
            client_secret: &self.config.client_secret,
            username: cpf,
            scope: "signature_session",
            lifetime: lifetime_secs,
            callback_url: &self.config.callback_url,
        };
        self.send(
            self.client.post(self.portal_url("oauth/start")).json(&body),
            "oauth/start",
        )
        .await
    }

    /// `POST {portal}/oauth/notify` — pede o push no app do titular.
    pub async fn oauth_notify(
        &self,
        cpf: &str,
        short_token: &str,
    ) -> Result<OAuthNotifyResponse, SigningError> {
        let body = OAuthNotifyRequest {
            username: cpf,
            short_token,
        };
        self.send(
            self.client
                .post(self.portal_url("oauth/notify"))
                .json(&body),
            "oauth/notify",
        )
        .await
    }

    /// `GET {portal}/oauth/token` — troca o JWT recebido no callback pelo
    /// access token. O CPF do titular vem na resposta ([`OAuthTokenResponse::holder`]).
    pub async fn oauth_token(&self, jwt: &str) -> Result<OAuthTokenResponse, SigningError> {
        let req = self
            .client
            .get(self.portal_url("oauth/token"))
            .bearer_auth(jwt);
        self.send(req, "oauth/token").await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::matchers::{any, body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::error::tests::capture_logs;

    const CPF: &str = "12345678909";

    fn client_for(server: &MockServer) -> BirdIdClient {
        BirdIdClient::new(BirdIdConfig::new(
            server.uri(),
            server.uri(),
            "cid",
            "sec",
            "https://app.example/cb",
        ))
    }

    #[tokio::test]
    async fn user_discovery_request_has_exact_body_and_s_means_found() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/user-discovery"))
            .and(body_json(json!({
                "client_id": "cid",
                "client_secret": "sec",
                "user_cpf_cnpj": "CPF",
                "val_cpf_cnpj": CPF,
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "S",
                "slots": [{"slot_alias": CPF, "label": "HSM 12345678909"}],
            })))
            .expect(1)
            .mount(&server)
            .await;
        assert!(client_for(&server).discover_user(CPF).await.unwrap());
    }

    #[tokio::test]
    async fn user_discovery_n_or_y_means_not_found() {
        for status in ["N", "Y"] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v0/oauth/user-discovery"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": status})))
                .mount(&server)
                .await;
            assert!(
                !client_for(&server).discover_user(CPF).await.unwrap(),
                "{status}"
            );
        }
    }

    #[tokio::test]
    async fn oauth_start_request_has_exact_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/start"))
            .and(header("content-type", "application/json"))
            .and(body_json(json!({
                "client_id": "cid",
                "client_secret": "sec",
                "username": CPF,
                "scope": "signature_session",
                "lifetime": 604800,
                "callback_url": "https://app.example/cb",
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "challenge": "06",
                "client_name": "RX",
                "short_token": "68113334cb92acb46b91b8a3",
                "ws_token": null,
                "notified": false,
                "can_notify": false,
                "qr_code": "birdid://auth-request/68113334cb92acb46b91b8a3?env=bird_stg",
                "auth_ttl": 300,
                "envionment": "bird_stg",
            })))
            .expect(1)
            .mount(&server)
            .await;
        let started = client_for(&server).oauth_start(CPF, 604800).await.unwrap();
        assert_eq!(started.short_token, "68113334cb92acb46b91b8a3");
        assert_eq!(
            started.qr_code,
            "birdid://auth-request/68113334cb92acb46b91b8a3?env=bird_stg"
        );
        assert_eq!(started.challenge, "06");
        assert!(!started.can_notify);
        assert!(!started.notified);
        assert_eq!(started.auth_ttl, 300);
    }

    #[tokio::test]
    async fn oauth_start_tolerates_missing_optional_fields() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/start"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(
                    json!({"short_token": "st", "qr_code": "birdid://auth-request/st"}),
                ),
            )
            .mount(&server)
            .await;
        let started = client_for(&server).oauth_start(CPF, 600).await.unwrap();
        assert_eq!(started.short_token, "st");
        assert_eq!(started.challenge, "");
        assert!(!started.can_notify);
        assert!(!started.notified);
        assert_eq!(started.auth_ttl, 0);
    }

    #[tokio::test]
    async fn urls_have_no_double_slash_when_bases_end_with_slash() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/start"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(json!({"short_token": "st", "qr_code": "q"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/user-discovery"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "S"})))
            .expect(1)
            .mount(&server)
            .await;
        let base = format!("{}/", server.uri());
        let client = BirdIdClient::new(BirdIdConfig::new(
            base.clone(),
            base,
            "cid",
            "sec",
            "https://app.example/cb",
        ));
        client.oauth_start(CPF, 600).await.unwrap();
        assert!(client.discover_user(CPF).await.unwrap());
    }

    #[tokio::test]
    async fn oauth_notify_request_has_exact_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/notify"))
            .and(body_json(json!({"username": CPF, "short_token": "st"})))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"notified": true})))
            .expect(1)
            .mount(&server)
            .await;
        let notified = client_for(&server).oauth_notify(CPF, "st").await.unwrap();
        assert!(notified.notified);
    }

    #[tokio::test]
    async fn oauth_token_sends_the_jwt_as_bearer() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .and(header("authorization", "Bearer jwt.abc.def"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "username": CPF,
                "access_token": "at",
                "expires_in": 604800,
                "token_type": "bearer",
                "scope": "signature_session service_2fa",
            })))
            .expect(1)
            .mount(&server)
            .await;
        let token = client_for(&server)
            .oauth_token("jwt.abc.def")
            .await
            .unwrap();
        assert_eq!(token.access_token, "at");
        assert_eq!(token.expires_in, 604800);
        assert_eq!(token.holder(), Some(CPF));
        assert_eq!(token.scope, "signature_session service_2fa");
    }

    #[tokio::test]
    async fn oauth_token_reads_the_holder_from_authorized_identification() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "at",
                "expires_in": 600,
                "authorized_identification_type": "CPF",
                "authorized_identification": CPF,
            })))
            .mount(&server)
            .await;
        let token = client_for(&server).oauth_token("jwt").await.unwrap();
        assert_eq!(token.username, None);
        assert_eq!(token.holder(), Some(CPF));
    }

    #[tokio::test]
    async fn oauth_token_with_both_holder_fields_prefers_username() {
        // Com `#[serde(alias)]`, os dois nomes juntos dariam "duplicate field".
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "at",
                "expires_in": 600,
                "username": CPF,
                "authorized_identification": "98765432100",
            })))
            .mount(&server)
            .await;
        let token = client_for(&server).oauth_token("jwt").await.unwrap();
        assert_eq!(token.holder(), Some(CPF));
    }

    #[tokio::test]
    async fn oauth_token_without_holder_or_with_empty_one_has_no_holder() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    json!({"access_token": "at", "expires_in": 600, "username": ""}),
                ),
            )
            .mount(&server)
            .await;
        let token = client_for(&server).oauth_token("jwt").await.unwrap();
        assert_eq!(token.holder(), None);
    }

    #[tokio::test]
    async fn oauth_token_401_is_unauthorized_with_the_rejection() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .respond_with(
                ResponseTemplate::new(401).set_body_json(json!({"error": "x 98765432100"})),
            )
            .mount(&server)
            .await;
        match client_for(&server).oauth_token("jwt").await {
            Err(SigningError::Unauthorized(r)) => {
                assert_eq!(r.step, "oauth/token");
                assert_eq!(r.status, 401);
                assert!(r.body.contains("98765432100"));
            }
            other => panic!("esperava Unauthorized, veio {:?}", other.err()),
        }
    }

    #[tokio::test]
    async fn oauth_token_401_with_empty_body_is_unauthorized_not_credits() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let err = client_for(&server).oauth_token("jwt").await.err().unwrap();
        assert!(matches!(err, SigningError::Unauthorized(_)), "{err:?}");
    }

    #[tokio::test]
    async fn rejections_keep_body_out_of_messages_and_logs() {
        let secret_cpf = "98765432100";
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(500).set_body_string(format!("falhou para {secret_cpf}")),
            )
            .mount(&server)
            .await;
        let client = client_for(&server);
        let (results, logs) = capture_logs(async {
            vec![
                (
                    "user-discovery",
                    client.discover_user(secret_cpf).await.err(),
                ),
                (
                    "oauth/start",
                    client.oauth_start(secret_cpf, 600).await.err(),
                ),
                (
                    "oauth/notify",
                    client.oauth_notify(secret_cpf, "st").await.err(),
                ),
                (
                    "oauth/token",
                    client.oauth_token("jwt.secret.value").await.err(),
                ),
            ]
        })
        .await;
        for (step, err) in results {
            let err = err.unwrap_or_else(|| panic!("{step} deveria falhar"));
            match &err {
                SigningError::Rejected(r) => {
                    assert_eq!(r.step, step);
                    assert_eq!(r.status, 500);
                }
                other => panic!("{step}: esperava Rejected, veio {other:?}"),
            }
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(!text.contains(secret_cpf), "{text}");
            }
        }
        assert!(logs.contains("oauth/start"), "{logs}");
        assert!(
            !logs.contains(secret_cpf) && !logs.contains("jwt.secret.value"),
            "{logs}"
        );
    }

    #[tokio::test]
    async fn invalid_json_is_a_bad_request_without_the_body() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(r#"{"access_token": 98765432100}"#),
            )
            .mount(&server)
            .await;
        let (result, logs) = capture_logs(client_for(&server).oauth_token("jwt")).await;
        let err = result.err().unwrap();
        match &err {
            SigningError::BadRequest(msg) => {
                assert_eq!(msg, "Resposta inválida do Bird ID em oauth/token")
            }
            other => panic!("esperava BadRequest, veio {other:?}"),
        }
        assert!(logs.contains("body_len"), "{logs}");
        for text in [err.to_string(), format!("{err:?}"), logs] {
            assert!(!text.contains("98765432100"), "{text}");
        }
    }

    #[tokio::test]
    async fn network_failure_is_network_error() {
        // Sem proxy: um HTTP_PROXY no ambiente responderia no lugar da porta fechada.
        let client = BirdIdClient {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            config: BirdIdConfig::new(
                "http://127.0.0.1:1",
                "http://127.0.0.1:1",
                "cid",
                "sec",
                "https://app.example/cb",
            ),
        };
        assert!(matches!(
            client.discover_user(CPF).await,
            Err(SigningError::NetworkError)
        ));
        assert!(matches!(
            client.oauth_start(CPF, 600).await,
            Err(SigningError::NetworkError)
        ));
        assert!(matches!(
            client.oauth_notify(CPF, "st").await,
            Err(SigningError::NetworkError)
        ));
        assert!(matches!(
            client.oauth_token("jwt").await,
            Err(SigningError::NetworkError)
        ));
    }

    #[tokio::test]
    async fn send_maps_a_credit_refusal_on_key_use_steps_to_insufficient_credits() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let client = client_for(&server);
        let url = format!("{}/v0/oauth/signature", server.uri());
        let err = client
            .send::<serde_json::Value>(client.client.post(&url), "signature")
            .await
            .err()
            .unwrap();
        match err {
            SigningError::InsufficientCredits(r) => {
                assert_eq!((r.step, r.status), ("signature", 401))
            }
            other => panic!("esperava InsufficientCredits, veio {other:?}"),
        }
        // Mesmo status e corpo num passo de autorização: credencial recusada.
        let err = client
            .send::<serde_json::Value>(client.client.post(&url), "oauth/token")
            .await
            .err()
            .unwrap();
        assert!(matches!(err, SigningError::Unauthorized(_)), "{err:?}");
    }

    #[test]
    fn credit_refusal_only_applies_to_key_use_steps() {
        use reqwest::StatusCode;
        assert!(!is_credit_refusal(
            "oauth/token",
            StatusCode::UNAUTHORIZED,
            ""
        ));
        assert!(!is_credit_refusal(
            "oauth/start",
            StatusCode::BAD_REQUEST,
            "sem crédito"
        ));
        assert!(is_credit_refusal("signature", StatusCode::UNAUTHORIZED, ""));
        assert!(is_credit_refusal(
            "signature",
            StatusCode::UNAUTHORIZED,
            "  \n"
        ));
        assert!(is_credit_refusal(
            "certificate-discovery",
            StatusCode::BAD_REQUEST,
            r#"{"msg":"Créditos insuficientes"}"#
        ));
        assert!(is_credit_refusal(
            "signature",
            StatusCode::PAYMENT_REQUIRED,
            "No CREDIT left"
        ));
        assert!(is_credit_refusal(
            "signature",
            StatusCode::FORBIDDEN,
            "sem creditos"
        ));
        assert!(!is_credit_refusal(
            "signature",
            StatusCode::UNAUTHORIZED,
            r#"{"error":"invalid_token"}"#
        ));
        assert!(!is_credit_refusal(
            "certificate-discovery",
            StatusCode::FORBIDDEN,
            ""
        ));
    }
}
