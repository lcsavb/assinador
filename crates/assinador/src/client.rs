//! Cliente HTTP de baixo nível para a API VIDaaS (portado do rx).
//!
//! O token de cliente (client_credentials) é buscado a cada chamada que o
//! exige — não há cache — de modo que todos os métodos usam `&self` e o cliente
//! é `Clone + Send + Sync`. Logs verbosos do rx foram enxugados.

use crate::config::VidaasConfig;
use crate::error::{Rejection, SigningError};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct VidaasClient {
    client: reqwest::Client,
    config: VidaasConfig,
}

#[derive(Serialize)]
struct UserDiscoveryRequest {
    client_id: String,
    client_secret: String,
    user_cpf_cnpj: String,
    val_cpf_cnpj: bool,
}

#[derive(Deserialize)]
struct UserDiscoveryResponse {
    status: String, // "Y" = encontrado, "N" = não encontrado
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[allow(dead_code)]
    token_type: String,
    expires_in: u32,
    #[serde(default)]
    authorized_identification_type: Option<String>,
    #[serde(default)]
    authorized_identification: Option<String>,
}

/// Resultado do exchange: access token + titular do certificado aprovado.
#[derive(Clone, Debug)]
pub struct TokenGrant {
    pub access_token: String,
    /// Validade em segundos.
    pub expires_in: u32,
    /// `authorized_identification_type`: `"CPF"` ou `"CNPJ"`, se o PSC informou.
    pub holder_document_type: Option<String>,
    /// `authorized_identification`: CPF/CNPJ do titular, só dígitos, se o PSC informou.
    pub holder_document: Option<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct PollAuthResponse {
    #[serde(rename = "authorizationToken")]
    pub authorization_token: Option<String>,
    #[serde(rename = "redirectUrl")]
    pub redirect_url: Option<String>,
}

#[derive(Serialize)]
struct SignatureRequest {
    hashes: Vec<DocumentForSignature>,
}

#[derive(Serialize, Clone)]
pub struct DocumentForSignature {
    pub id: String,
    pub alias: String,
    pub hash: String,
    pub hash_algorithm: String,
    pub signature_format: String,
    pub base64_content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdf_signature_page: Option<bool>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct SignatureResponse {
    pub signatures: Vec<SignatureResult>,
    pub certificate_alias: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct SignatureResult {
    pub id: String,
    pub raw_signature: String,
    #[serde(default)]
    pub file_base64_signed: String,
}

impl VidaasClient {
    pub fn new(config: VidaasConfig) -> Self {
        Self { client: reqwest::Client::new(), config }
    }

    /// Busca um token de cliente (grant `client_credentials`).
    async fn fetch_client_token(&self) -> Result<String, SigningError> {
        let response = self
            .client
            .post(format!("{}/v0/oauth/client_token", self.config.base_url))
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &self.config.client_id),
                ("client_secret", &self.config.client_secret),
            ])
            .send()
            .await
            .map_err(|e| SigningError::network("client_token", e))?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let rejection = Rejection::logged("client_token", status, body);
            // 400/401/403: credenciais do cliente recusadas (RFC 6749 §5.2).
            // O resto (ex.: 5xx) é falha do provedor, não de credencial.
            return Err(match status.as_u16() {
                400 | 401 | 403 => SigningError::Unauthorized(rejection),
                _ => SigningError::Rejected(rejection),
            });
        }
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|_| SigningError::BadRequest("Resposta inválida da VIDaaS em client_token".to_string()))?;
        Ok(token.access_token)
    }

    /// Verifica se um CPF/CNPJ está habilitado no VIDaaS (`status == "Y"`).
    pub async fn discover_user(&self, cpf: &str) -> Result<bool, SigningError> {
        let client_token = self.fetch_client_token().await?;
        let response = self
            .client
            .post(format!("{}/v0/oauth/user-discovery", self.config.base_url))
            .bearer_auth(client_token)
            .json(&UserDiscoveryRequest {
                client_id: self.config.client_id.clone(),
                client_secret: self.config.client_secret.clone(),
                user_cpf_cnpj: cpf.to_string(),
                val_cpf_cnpj: true,
            })
            .send()
            .await
            .map_err(|e| SigningError::network("user-discovery", e))?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigningError::rejected("user-discovery", status, body));
        }
        let body: UserDiscoveryResponse = response
            .json()
            .await
            .map_err(|_| SigningError::BadRequest("Resposta inválida da VIDaaS em user-discovery".to_string()))?;
        Ok(body.status == "Y")
    }

    /// Inicia a autorização push (redirect_uri=push://). Dispara o aviso no
    /// celular do usuário e retorna o `code` de autorização a ser consultado.
    /// `lifetime_secs` é a validade pedida para o token (máx. 7 dias, 604800).
    pub async fn create_push_authorization(
        &self,
        login_hint_cpf: &str,
        code_verifier: &str,
        lifetime_secs: u32,
    ) -> Result<String, SigningError> {
        let client_token = self.fetch_client_token().await?;
        let challenge = crate::pkce::generate_pkce_challenge(code_verifier);
        let url = format!(
            "{}/v0/oauth/authorize?client_id={}&code_challenge={}&code_challenge_method=S256&response_type=code&redirect_uri=push://&scope=signature_session&lifetime={}&login_hint={}",
            self.config.base_url, self.config.client_id, challenge, lifetime_secs, login_hint_cpf
        );

        let response = self
            .client
            .get(url)
            .bearer_auth(client_token)
            .send()
            .await
            .map_err(|e| SigningError::network("authorize", e))?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigningError::rejected("authorize", status, body));
        }

        // Resposta em texto: "code=d402d71c-...".
        let text = response
            .text()
            .await
            .map_err(|_| SigningError::BadRequest("Resposta ilegível da VIDaaS em authorize".to_string()))?;
        text.strip_prefix("code=")
            .map(|c| c.to_string())
            .ok_or_else(|| {
                SigningError::BadRequest("Resposta inválida da VIDaaS em authorize: esperava 'code=...'".to_string())
            })
    }

    /// Consulta o status da autorização. Retorna `(corpo, status_http)`.
    /// `200` = aprovado (token presente); `304` = ainda aguardando.
    pub async fn poll_authentication(
        &self,
        authorization_code: &str,
    ) -> Result<(PollAuthResponse, u16), SigningError> {
        let url = format!(
            "{}/valid/api/v1/trusted-services/authentications?code={}",
            self.config.base_url, authorization_code
        );
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| SigningError::network("authentications", e))?;

        let status = response.status().as_u16();
        match status {
            200 => {
                let body = response.json().await.map_err(|_| {
                    SigningError::BadRequest("Resposta inválida da VIDaaS em authentications".to_string())
                })?;
                Ok((body, status))
            }
            304 => Ok((
                PollAuthResponse { authorization_token: None, redirect_url: None },
                status,
            )),
            _ => {
                let http_status = response.status();
                let body = response.text().await.unwrap_or_default();
                Err(SigningError::rejected("authentications", http_status, body))
            }
        }
    }

    /// Troca o `authorization_token` (retornado no poll após aprovação) +
    /// `verifier` PKCE pelo access token. Atenção: NÃO é o `code` do push — esse
    /// serve só para consultar a aprovação. Retorna `(access_token, expires_in)`.
    pub async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<(String, u32), SigningError> {
        let grant = self.exchange_grant(code, verifier).await?;
        Ok((grant.access_token, grant.expires_in))
    }

    /// Como [`exchange_code`](Self::exchange_code), mas devolve também o titular
    /// do certificado (`authorized_identification`). Use-o para conferir que o
    /// certificado aprovado pertence a quem você espera — o PKCE sozinho não
    /// amarra o token a um CPF.
    pub async fn exchange_grant(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<TokenGrant, SigningError> {
        let response = self
            .client
            .post(format!("{}/v0/oauth/token", self.config.base_url))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("code_verifier", verifier),
                ("client_id", &self.config.client_id),
                ("client_secret", &self.config.client_secret),
            ])
            .send()
            .await
            .map_err(|e| SigningError::network("token", e))?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigningError::rejected("token", status, body));
        }
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|_| SigningError::BadRequest("Resposta inválida da VIDaaS em token".to_string()))?;
        Ok(TokenGrant {
            access_token: token.access_token,
            expires_in: token.expires_in,
            holder_document_type: token.authorized_identification_type,
            holder_document: token.authorized_identification,
        })
    }

    /// Assina um lote de documentos. O `user_token` deve ter sido obtido pelo
    /// fluxo OAuth (exchange). VIDaaS aceita múltiplos itens em `hashes`.
    pub async fn sign_documents(
        &self,
        user_token: &str,
        documents: Vec<DocumentForSignature>,
    ) -> Result<SignatureResponse, SigningError> {
        if documents.is_empty() {
            return Err(SigningError::ValidationError(
                "Nenhum documento para assinar".to_string(),
            ));
        }

        let request = SignatureRequest { hashes: documents };
        let response = self
            .client
            .post(format!("{}/v0/oauth/signatures", self.config.base_url))
            .bearer_auth(user_token)
            .json(&request)
            .send()
            .await
            .map_err(|e| SigningError::network("signatures", e))?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigningError::rejected("signatures", status, body));
        }

        response.json().await.map_err(|e| {
            tracing::warn!(error = %e.without_url(), "vidaas signature response parse failed");
            SigningError::BadRequest("Resposta inválida da VIDaaS em signatures".to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::tests::capture_logs;
    use wiremock::matchers::{body_string, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn config_for(server: &MockServer) -> VidaasConfig {
        VidaasConfig::new(server.uri(), "cid", "secret")
    }

    #[tokio::test]
    async fn discover_user_returns_true_for_status_y() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/client_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "ct", "token_type": "Bearer", "expires_in": 3600
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/user-discovery"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"status": "Y"})))
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        assert!(client.discover_user("12345678900").await.unwrap());
    }

    #[tokio::test]
    async fn push_authorization_parses_code() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/client_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "ct", "token_type": "Bearer", "expires_in": 3600
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v0/oauth/authorize"))
            .respond_with(ResponseTemplate::new(200).set_body_string("code=abc-123"))
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        let code = client.create_push_authorization("12345678900", "verifier", 604800).await.unwrap();
        assert_eq!(code, "abc-123");
    }

    #[tokio::test]
    async fn poll_pending_returns_304_with_none() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/valid/api/v1/trusted-services/authentications"))
            .respond_with(ResponseTemplate::new(304))
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        let (body, status) = client.poll_authentication("abc-123").await.unwrap();
        assert_eq!(status, 304);
        assert!(body.authorization_token.is_none());
    }

    #[tokio::test]
    async fn poll_approved_returns_token() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/valid/api/v1/trusted-services/authentications"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "authorizationToken": "tok", "redirectUrl": "push://done"
            })))
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        let (body, status) = client.poll_authentication("abc-123").await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.authorization_token.as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn exchange_code_returns_access_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "at", "token_type": "Bearer", "expires_in": 604800
            })))
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        let (token, expires) = client.exchange_code("code", "verifier").await.unwrap();
        assert_eq!(token, "at");
        assert_eq!(expires, 604800);
    }

    #[tokio::test]
    async fn exchange_grant_exposes_certificate_holder() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "at", "token_type": "Bearer", "expires_in": 604800,
                "authorized_identification_type": "CPF",
                "authorized_identification": "00011122233"
            })))
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        let grant = client.exchange_grant("code", "verifier").await.unwrap();
        assert_eq!(grant.access_token, "at");
        assert_eq!(grant.expires_in, 604800);
        assert_eq!(grant.holder_document_type.as_deref(), Some("CPF"));
        assert_eq!(grant.holder_document.as_deref(), Some("00011122233"));
    }

    #[tokio::test]
    async fn exchange_grant_tolerates_missing_holder() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "at", "token_type": "Bearer", "expires_in": 60
            })))
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        let grant = client.exchange_grant("code", "verifier").await.unwrap();
        assert_eq!(grant.holder_document, None);
    }

    #[tokio::test]
    async fn sign_documents_rejects_empty_list() {
        let server = MockServer::start().await;
        let client = VidaasClient::new(config_for(&server));
        let err = client.sign_documents("at", vec![]).await.unwrap_err();
        assert!(matches!(err, SigningError::ValidationError(_)));
    }

    #[tokio::test]
    async fn sign_documents_parses_signatures() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/signatures"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "signatures": [{ "id": "d1", "raw_signature": "r", "file_base64_signed": "JVBERi0=" }],
                "certificate_alias": "alias"
            })))
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        let doc = DocumentForSignature {
            id: "d1".into(), alias: "a".into(), hash: "h".into(),
            hash_algorithm: "2.16.840.1.101.3.4.2.1".into(),
            signature_format: "PAdES_AD_RB".into(),
            base64_content: "JVBERi0=".into(), pdf_signature_page: Some(false),
        };
        let resp = client.sign_documents("at", vec![doc]).await.unwrap();
        assert_eq!(resp.signatures.len(), 1);
        assert_eq!(resp.signatures[0].id, "d1");
    }

    async fn mount_client_token(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/v0/oauth/client_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "ct", "token_type": "Bearer", "expires_in": 3600
            })))
            .with_priority(1)
            .mount(server)
            .await;
    }

    // Formato exato: a VIDaaS não tem contrato versionado, então qualquer
    // mudança no que enviamos tem de quebrar um teste.
    #[tokio::test]
    async fn authorize_request_has_exact_query() {
        let server = MockServer::start().await;
        mount_client_token(&server).await;
        Mock::given(method("GET"))
            .and(path("/v0/oauth/authorize"))
            .and(header("authorization", "Bearer ct"))
            .respond_with(ResponseTemplate::new(200).set_body_string("code=abc"))
            .expect(1)
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        client.create_push_authorization("12345678900", "verifier", 3600).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let authorize = requests.iter().find(|r| r.url.path() == "/v0/oauth/authorize").unwrap();
        assert_eq!(
            authorize.url.query(),
            Some(
                "client_id=cid&code_challenge=iMnq5o6zALKXGivsnlom_0F5_WYda32GHkxlV7mq7hQ\
                 &code_challenge_method=S256&response_type=code&redirect_uri=push://\
                 &scope=signature_session&lifetime=3600&login_hint=12345678900"
            )
        );
    }

    #[tokio::test]
    async fn client_token_request_has_exact_form() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/client_token"))
            .and(header("content-type", "application/x-www-form-urlencoded"))
            .and(body_string("grant_type=client_credentials&client_id=cid&client_secret=secret"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "ct", "token_type": "Bearer", "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v0/oauth/authorize"))
            .respond_with(ResponseTemplate::new(200).set_body_string("code=abc"))
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        client.create_push_authorization("12345678900", "verifier", 3600).await.unwrap();
    }

    #[tokio::test]
    async fn poll_request_has_exact_path_and_query() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(304))
            .expect(1)
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        client.poll_authentication("abc-123").await.unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[0].method.as_str(), "GET");
        assert_eq!(requests[0].url.path(), "/valid/api/v1/trusted-services/authentications");
        assert_eq!(requests[0].url.query(), Some("code=abc-123"));
        assert!(!requests[0].headers.contains_key("authorization"));
    }

    async fn client_token_failing_with(status: u16) -> SigningError {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/client_token"))
            .respond_with(ResponseTemplate::new(status).set_body_string(r#"{"error":"invalid_client 98765432100"}"#))
            .mount(&server)
            .await;
        VidaasClient::new(config_for(&server)).discover_user("12345678900").await.unwrap_err()
    }

    #[tokio::test]
    async fn refused_client_token_is_unauthorized_with_the_rejection() {
        for status in [400, 401, 403] {
            let err = client_token_failing_with(status).await;
            let SigningError::Unauthorized(rejection) = &err else { panic!("{status}: {err:?}") };
            assert_eq!((rejection.step, rejection.status), ("client_token", status));
            assert!(rejection.body.contains("invalid_client"));
            assert!(!format!("{err} {err:?}").contains("98765432100"));
        }
    }

    #[tokio::test]
    async fn client_token_outage_is_rejected_not_unauthorized() {
        let err = client_token_failing_with(503).await;
        let SigningError::Rejected(rejection) = &err else { panic!("{err:?}") };
        assert_eq!((rejection.step, rejection.status), ("client_token", 503));
    }

    #[tokio::test]
    async fn token_request_has_exact_form() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/token"))
            .and(header("content-type", "application/x-www-form-urlencoded"))
            .and(body_string(
                "grant_type=authorization_code&code=tok&code_verifier=verifier&client_id=cid&client_secret=secret",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "at", "token_type": "Bearer", "expires_in": 60
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = VidaasClient::new(config_for(&server));
        client.exchange_grant("tok", "verifier").await.unwrap();
    }

    #[tokio::test]
    async fn rejections_keep_body_out_of_messages_and_logs() {
        const BODY: &str = r#"{"error":"titular 98765432100 recusado"}"#;
        let server = MockServer::start().await;
        mount_client_token(&server).await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(400).set_body_string(BODY))
            .mount(&server)
            .await;
        let client = VidaasClient::new(config_for(&server));
        let doc = DocumentForSignature {
            id: "d1".into(), alias: "a".into(), hash: "h".into(),
            hash_algorithm: "x".into(), signature_format: "y".into(),
            base64_content: "JVBERi0=".into(), pdf_signature_page: None,
        };

        let (errors, logs) = capture_logs(async {
            vec![
                client.discover_user("12345678900").await.unwrap_err(),
                client.create_push_authorization("12345678900", "v", 60).await.unwrap_err(),
                client.poll_authentication("c").await.unwrap_err(),
                client.exchange_grant("c", "v").await.unwrap_err(),
                client.sign_documents("at", vec![doc]).await.unwrap_err(),
            ]
        })
        .await;

        let steps: Vec<_> = errors
            .iter()
            .map(|e| match e {
                SigningError::Rejected(r) => {
                    assert_eq!((r.status, r.body.as_str()), (400, BODY));
                    r.step
                }
                other => panic!("esperava Rejected, veio {other:?}"),
            })
            .collect();
        assert_eq!(steps, ["user-discovery", "authorize", "authentications", "token", "signatures"]);
        assert_eq!(errors[3].to_string(), "Provedor de assinatura recusou token (HTTP 400)");
        assert!(logs.contains("body_len"), "{logs}");
        for text in errors.iter().flat_map(|e| [e.to_string(), format!("{e:?}")]).chain([logs]) {
            assert!(!text.contains("98765432100"), "{text}");
        }
    }

    #[tokio::test]
    async fn malformed_push_response_does_not_echo_body() {
        let server = MockServer::start().await;
        mount_client_token(&server).await;
        Mock::given(method("GET"))
            .and(path("/v0/oauth/authorize"))
            .respond_with(ResponseTemplate::new(200).set_body_string("titular 98765432100"))
            .mount(&server)
            .await;
        let client = VidaasClient::new(config_for(&server));
        let err = client.create_push_authorization("1", "v", 60).await.unwrap_err();
        assert!(matches!(err, SigningError::BadRequest(_)), "{err:?}");
        assert!(!err.to_string().contains("98765432100"));
    }
}
