//! Cliente HTTP de baixo nível para a API Bird ID (Soluti): descoberta do
//! titular e autorização da sessão de assinatura pelo app (QR code).
//!
//! Fluxo de autorização:
//! 1. `POST {portal}/oauth/start` — devolve `short_token` e o QR code;
//! 2. (opcional) `POST {portal}/oauth/notify` — push no app, se permitido;
//! 3. o Bird chama o `callback_url` com `{token: <JWT>, short_token}`;
//! 4. `GET {portal}/oauth/token` com o JWT como Bearer → access token.
//!
//! Com o access token: `GET {api}/v0/oauth/certificate-discovery` lista os
//! certificados do titular e `POST {api}/v0/oauth/signature` assina hashes.

use std::fmt;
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
///
/// `Debug` manual: `short_token` (a chave de correlação do callback) e o
/// `qr_code` (que o contém) aparecem só como tamanho.
#[derive(Deserialize)]
#[non_exhaustive]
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

impl fmt::Debug for OAuthStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthStartResponse")
            .field("short_token_len", &self.short_token.len())
            .field("qr_code_len", &self.qr_code.len())
            .field("challenge", &self.challenge)
            .field("can_notify", &self.can_notify)
            .field("notified", &self.notified)
            .field("auth_ttl", &self.auth_ttl)
            .finish()
    }
}

#[derive(Serialize)]
struct OAuthNotifyRequest<'a> {
    username: &'a str,
    short_token: &'a str,
}

#[derive(Debug, Deserialize)]
#[non_exhaustive]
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
#[non_exhaustive]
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

/// OID do SHA-256 (`hash_algorithm` em `signature`).
const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";

/// Certificado listado por `certificate-discovery`.
///
/// `Debug` manual: o `alias` tem o formato `NOME:CPF[-n]` e o PEM traz o CPF
/// no subject, então nenhum dos dois aparece em `{:?}` (nem em logs).
#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct DiscoveredCertificate {
    /// Identifica o certificado em `signature` (`certificate_alias`).
    pub alias: String,
    /// Certificado X.509 em PEM.
    pub certificate: String,
}

impl fmt::Debug for DiscoveredCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveredCertificate")
            .field("alias_len", &self.alias.len())
            .field("certificate_len", &self.certificate.len())
            .finish_non_exhaustive()
    }
}

/// Resposta de `certificate-discovery`. Sem certificados (`{"status":"N"}`)
/// a lista vem vazia.
#[derive(Deserialize)]
struct CertificateDiscoveryResponse {
    #[serde(default)]
    certificates: Vec<DiscoveredCertificate>,
}

/// Um hash a assinar. Empresta tudo do chamador: o pedido é montado e
/// serializado sem copiar strings.
#[derive(Debug, Clone, Copy)]
pub struct HashToSign<'a> {
    /// Identificador devolvido junto com a assinatura.
    pub id: &'a str,
    /// Rótulo do documento exibido ao titular.
    pub alias: &'a str,
    /// SHA-256 dos atributos assinados.
    pub hash: &'a [u8; 32],
}

#[derive(Serialize)]
struct SignatureRequest<'a> {
    certificate_alias: &'a str,
    hashes: Vec<SignatureHash<'a>>,
}

#[derive(Serialize)]
struct SignatureHash<'a> {
    id: &'a str,
    alias: &'a str,
    hash: String,
    hash_algorithm: &'static str,
    signature_format: &'static str,
}

/// Assinatura RSA crua (PKCS #1 v1.5) de um hash.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct RawSignature {
    pub id: String,
    /// Base64.
    pub raw_signature: String,
}

/// Resposta de `signature`. Produção responde 201 sem `certificate_alias`
/// (a documentação diz 200 com ele); os demais campos são ignorados.
#[derive(Deserialize)]
struct SignatureResponse {
    signatures: Vec<RawSignature>,
}

/// Hash em hexadecimal minúsculo, como o Bird ID espera (confirmado em produção).
pub(crate) fn encode_hash(hash: &[u8; 32]) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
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
    /// `GET {api}/v0/oauth/certificate-discovery` — certificados do titular
    /// dono do access token. Pode incluir certificados vencidos: escolher
    /// qual usar é responsabilidade de quem chama.
    pub async fn certificate_discovery(
        &self,
        access_token: &str,
    ) -> Result<Vec<DiscoveredCertificate>, SigningError> {
        let req = self
            .client
            .get(self.api_url("v0/oauth/certificate-discovery"))
            .bearer_auth(access_token);
        let found: CertificateDiscoveryResponse = self.send(req, "certificate-discovery").await?;
        Ok(found.certificates)
    }

    /// `POST {api}/v0/oauth/signature` — assina os hashes (SHA-256, formato
    /// `RAW`) com o certificado `certificate_alias`. Aceita qualquer 2xx.
    pub async fn sign_hashes(
        &self,
        access_token: &str,
        certificate_alias: &str,
        hashes: &[HashToSign<'_>],
    ) -> Result<Vec<RawSignature>, SigningError> {
        let body = SignatureRequest {
            certificate_alias,
            hashes: hashes
                .iter()
                .map(|h| SignatureHash {
                    id: h.id,
                    alias: h.alias,
                    hash: encode_hash(h.hash),
                    hash_algorithm: SHA256_OID,
                    signature_format: "RAW",
                })
                .collect(),
        };
        let req = self
            .client
            .post(self.api_url("v0/oauth/signature"))
            .bearer_auth(access_token)
            .json(&body);
        let signed: SignatureResponse = self.send(req, "signature").await?;
        Ok(signed.signatures)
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

    // --- Tarefa 9: certificate-discovery e signature ---

    const SIGNER_PEM: &str = include_str!("../../tests/fixtures/test-signer.cert.pem");

    /// SHA-256 de "abc".
    const ABC_SHA256: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];

    #[test]
    fn encode_hash_is_lowercase_hex_of_64_chars() {
        let hex = encode_hash(&ABC_SHA256);
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hex.len(), 64);
        assert_eq!(encode_hash(&[0u8; 32]), "0".repeat(64));
        assert_eq!(encode_hash(&[0xffu8; 32]), "f".repeat(64));
    }

    #[tokio::test]
    async fn certificate_discovery_sends_bearer_and_reads_certificates() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/oauth/certificate-discovery"))
            .and(header("authorization", "Bearer at"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "S",
                "certificates": [{
                    "alias": "MEDICO DE TESTE:12345678909-2",
                    "certificate": "-----BEGIN CERTIFICATE-----\n...",
                }],
            })))
            .expect(1)
            .mount(&server)
            .await;
        let certs = client_for(&server)
            .certificate_discovery("at")
            .await
            .unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].alias, "MEDICO DE TESTE:12345678909-2");
        assert_eq!(certs[0].certificate, "-----BEGIN CERTIFICATE-----\n...");
    }

    #[tokio::test]
    async fn certificate_discovery_without_certificates_is_empty() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/oauth/certificate-discovery"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "N"})))
            .mount(&server)
            .await;
        let certs = client_for(&server)
            .certificate_discovery("at")
            .await
            .unwrap();
        assert!(certs.is_empty());
    }

    #[tokio::test]
    async fn certificate_discovery_pem_shaped_like_production_parses() {
        // Formato real (produção, 2026-11-29): base64 em 64 colunas, LF, última
        // linha do corpo com 48 caracteres, SEM quebra de linha após o END, e
        // '/' escapado como '\/' dentro do JSON.
        let pem = SIGNER_PEM.trim_end();
        assert!(pem.ends_with("-----END CERTIFICATE-----"));
        let body_lines: Vec<&str> = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(body_lines[..body_lines.len() - 1]
            .iter()
            .all(|l| l.len() == 64));
        assert_eq!(body_lines.last().unwrap().len(), 48);
        let escaped = pem.replace('/', "\\/").replace('\n', "\\n");
        let raw = format!(
            r#"{{"status":"S","certificates":[{{"alias":"MEDICO DE TESTE:12345678909-2","certificate":"{escaped}"}},{{"alias":"MEDICO DE TESTE:12345678909","certificate":"{escaped}"}}]}}"#
        );
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/oauth/certificate-discovery"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(raw.into_bytes(), "application/json"),
            )
            .mount(&server)
            .await;
        let certs = client_for(&server)
            .certificate_discovery("at")
            .await
            .unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].certificate, pem);
        let parsed = crate::pades::SignerCertificate::from_pem(&certs[0].certificate).unwrap();
        let expected = crate::pades::SignerCertificate::from_pem(SIGNER_PEM).unwrap();
        assert_eq!(parsed.der(), expected.der());
    }

    #[test]
    fn discovered_certificate_debug_hides_alias_and_pem() {
        let cert = DiscoveredCertificate {
            alias: "MEDICO DE TESTE:12345678909-2".into(),
            certificate: SIGNER_PEM.into(),
        };
        let debug = format!("{cert:?}");
        assert!(debug.starts_with("DiscoveredCertificate"), "{debug}");
        assert!(!debug.contains("12345678909"), "{debug}");
        assert!(!debug.contains("MEDICO"), "{debug}");
        assert!(!debug.contains("BEGIN CERTIFICATE"), "{debug}");
    }

    #[tokio::test]
    async fn signature_request_has_exact_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/signature"))
            .and(header("authorization", "Bearer at"))
            .and(header("content-type", "application/json"))
            .and(body_json(json!({
                "certificate_alias": "A:1",
                "hashes": [{
                    "id": "d1", "alias": "receita",
                    // SHA-256 de "abc" em hexadecimal
                    "hash": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                    "hash_algorithm": "2.16.840.1.101.3.4.2.1",
                    "signature_format": "RAW"
                }]
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "signatures": [{"id": "d1", "raw_signature": "AAEC"}],
                "detail": {"code": 1086, "status": "SIGNED"},
                "status": "success",
            })))
            .expect(1)
            .mount(&server)
            .await;
        let hashes = [HashToSign {
            id: "d1",
            alias: "receita",
            hash: &ABC_SHA256,
        }];
        let sigs = client_for(&server)
            .sign_hashes("at", "A:1", &hashes)
            .await
            .unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].id, "d1");
        assert_eq!(sigs[0].raw_signature, "AAEC");
    }

    #[tokio::test]
    async fn signature_accepts_any_2xx_and_the_documented_shape() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/signature"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificate_alias": "A:1",
                "signatures": [
                    {"id": "d1", "raw_signature": "AAEC"},
                    {"id": "d2", "raw_signature": "AwQF"},
                ],
            })))
            .mount(&server)
            .await;
        let hashes = [
            HashToSign {
                id: "d1",
                alias: "a",
                hash: &ABC_SHA256,
            },
            HashToSign {
                id: "d2",
                alias: "b",
                hash: &[0u8; 32],
            },
        ];
        let sigs = client_for(&server)
            .sign_hashes("at", "A:1", &hashes)
            .await
            .unwrap();
        let ids: Vec<&str> = sigs.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["d1", "d2"]);
        assert_eq!(sigs[1].raw_signature, "AwQF");
    }

    #[tokio::test]
    async fn signature_unescapes_slashes_in_raw_signature() {
        // Produção devolve '/' escapado como '\/' no JSON.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/signature"))
            .respond_with(ResponseTemplate::new(201).set_body_raw(
                r#"{"signatures":[{"id":"1","raw_signature":"ab\/cd+e="}],"detail":{"code":1086,"status":"SIGNED","message":"Successfully signed"},"status":"success","message":"Successfully signed"}"#,
                "application/json",
            ))
            .mount(&server)
            .await;
        let hashes = [HashToSign {
            id: "1",
            alias: "x",
            hash: &ABC_SHA256,
        }];
        let sigs = client_for(&server)
            .sign_hashes("at", "A:1", &hashes)
            .await
            .unwrap();
        assert_eq!(sigs[0].raw_signature, "ab/cd+e=");
    }

    #[tokio::test]
    async fn empty_401_on_key_use_is_insufficient_credits() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let client = client_for(&server);
        let hashes = [HashToSign {
            id: "1",
            alias: "x",
            hash: &ABC_SHA256,
        }];
        let results = [
            (
                "certificate-discovery",
                client.certificate_discovery("at").await.err(),
            ),
            (
                "signature",
                client.sign_hashes("at", "A:1", &hashes).await.err(),
            ),
        ];
        for (step, err) in results {
            match err {
                Some(SigningError::InsufficientCredits(r)) => {
                    assert_eq!((r.step, r.status), (step, 401))
                }
                other => panic!("{step}: esperava InsufficientCredits, veio {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn unauthorized_401_with_a_body_is_unauthorized() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(401).set_body_json(json!({"error": "invalid_token"})),
            )
            .mount(&server)
            .await;
        let client = client_for(&server);
        let hashes = [HashToSign {
            id: "1",
            alias: "x",
            hash: &ABC_SHA256,
        }];
        let err = client.certificate_discovery("at").await.err().unwrap();
        assert!(matches!(err, SigningError::Unauthorized(_)), "{err:?}");
        let err = client
            .sign_hashes("at", "A:1", &hashes)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, SigningError::Unauthorized(_)), "{err:?}");
    }

    #[tokio::test]
    async fn other_errors_are_rejected_without_leaking_the_body() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(400).set_body_json(
                json!({"detail": {"code": 1108, "status": "USERS_EXCEEDED_MAXIMUM_ALLOWED"}}),
            ))
            .mount(&server)
            .await;
        let client = client_for(&server);
        let (result, logs) = capture_logs(client.certificate_discovery("secret-at")).await;
        let err = result.err().unwrap();
        assert!(matches!(err, SigningError::Rejected(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Provedor de assinatura recusou certificate-discovery (HTTP 400)"
        );
        for text in [err.to_string(), logs] {
            assert!(!text.contains("USERS_EXCEEDED"), "{text}");
            assert!(!text.contains("secret-at"), "{text}");
        }
        let hashes = [HashToSign {
            id: "1",
            alias: "x",
            hash: &ABC_SHA256,
        }];
        let (result, logs) =
            capture_logs(client.sign_hashes("secret-at", "MEDICO:98765432100", &hashes)).await;
        let err = result.err().unwrap();
        assert_eq!(
            err.to_string(),
            "Provedor de assinatura recusou signature (HTTP 400)"
        );
        for text in [err.to_string(), format!("{err:?}"), logs] {
            assert!(!text.contains("98765432100"), "{text}");
            assert!(!text.contains("secret-at"), "{text}");
        }
    }

    #[tokio::test]
    async fn key_use_network_failure_is_network_error() {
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
            client.certificate_discovery("at").await,
            Err(SigningError::NetworkError)
        ));
        let hashes = [HashToSign {
            id: "1",
            alias: "x",
            hash: &ABC_SHA256,
        }];
        assert!(matches!(
            client.sign_hashes("at", "A:1", &hashes).await,
            Err(SigningError::NetworkError)
        ));
    }

    #[test]
    fn oauth_start_response_debug_hides_short_token_and_qr_code() {
        let started: OAuthStartResponse = serde_json::from_value(json!({
            "short_token": "68113334cb92acb46b91b8a3",
            "qr_code": "birdid://auth-request/68113334cb92acb46b91b8a3?env=bird",
            "challenge": "42",
            "auth_ttl": 300,
        }))
        .unwrap();
        let shown = format!("{started:?}");
        assert!(!shown.contains("68113334cb92acb46b91b8a3"), "{shown}");
        assert!(!shown.contains("birdid://"), "{shown}");
        assert!(shown.contains("short_token_len: 24"), "{shown}");
        assert!(shown.contains("auth_ttl: 300"), "{shown}");
    }
}
