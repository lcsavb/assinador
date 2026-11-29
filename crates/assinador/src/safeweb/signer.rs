//! Fachada SafeWeb: autorização CA (push → callback → pwd_authorize) e
//! assinatura PAdES exposta via `DocumentSigningPort`.

use async_trait::async_trait;
use base64::Engine;
use serde::Deserialize;

use super::client::SafeWebClient;
use super::config::SafeWebConfig;
use crate::error::SigningError;
use crate::pkce::generate_code_verifier;
use crate::port::{DocumentSigningError, DocumentSigningPort, SignedDocument, UnsignedDocument};
use crate::signer::AccessToken;

/// Política de assinatura PAdES AD-RB (a mesma usada em produção no cliquereceita).
const SIGNATURE_POLICY_AD_RB: u32 = 0;

/// Autorização CA iniciada.
pub struct CaAuthorization {
    /// Valor opaco que a SafeWeb devolve no callback; identifica a autorização.
    pub state: String,
    /// `false` quando a SafeWeb aceitou o pedido mas não enviou push
    /// (em geral, o CPF não tem dispositivo SafeID cadastrado).
    pub push_dispatched: bool,
}

/// Corpo que a SafeWeb envia ao `redirect_uri` após a decisão do titular.
#[derive(Debug, Clone, Deserialize)]
pub struct CaCallback {
    #[serde(rename = "identifierCA")]
    pub identifier_ca: Option<String>,
    pub state: Option<String>,
    #[serde(rename = "expirationDate")]
    pub expiration_date: Option<String>,
    #[serde(rename = "serialNumber")]
    pub serial_number: Option<String>,
    pub error: Option<String>,
}

/// Interpretação do callback.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CaOutcome {
    Approved {
        state: String,
        identifier_ca: String,
        expiration_date: Option<String>,
        serial_number: Option<String>,
    },
    Denied { state: String, reason: String },
    /// Faltou `state` ou `identifierCA`.
    Invalid(&'static str),
}

impl CaCallback {
    pub fn outcome(self) -> CaOutcome {
        let non_empty = |v: Option<String>| v.filter(|s| !s.is_empty());
        let Some(state) = non_empty(self.state) else {
            return CaOutcome::Invalid("missing state");
        };
        if let Some(reason) = non_empty(self.error) {
            return CaOutcome::Denied { state, reason };
        }
        match non_empty(self.identifier_ca) {
            Some(identifier_ca) => CaOutcome::Approved {
                state,
                identifier_ca,
                expiration_date: non_empty(self.expiration_date),
                serial_number: non_empty(self.serial_number),
            },
            None => CaOutcome::Invalid("missing identifierCA"),
        }
    }
}

pub struct SafeWebSigner {
    client: SafeWebClient,
}

impl SafeWebSigner {
    pub fn new(cfg: SafeWebConfig) -> Self {
        Self { client: SafeWebClient::new(cfg) }
    }

    /// Passo 1 — dispara o push no app SafeID. O resultado chega depois no
    /// callback, identificado pelo `state` retornado aqui.
    pub async fn begin_authorization(&self, cpf: &str) -> Result<CaAuthorization, SigningError> {
        let state = generate_code_verifier();
        let push_dispatched = self.authorize_with_state(cpf, &state).await?;
        Ok(CaAuthorization { state, push_dispatched })
    }

    /// Como `begin_authorization`, mas com um `state` gerado pelo chamador —
    /// útil para registrá-lo antes do push e não perder um callback rápido.
    /// Retorna `push_dispatched`. O `state` deve ser imprevisível.
    pub async fn authorize_with_state(&self, cpf: &str, state: &str) -> Result<bool, SigningError> {
        let resp = self.client.authorize_ca(cpf, state).await?;
        let push_dispatched = resp.content.unwrap_or(false);
        if !push_dispatched {
            tracing::warn!(status = ?resp.status, "safeweb accepted authorize-ca but sent no push");
        }
        Ok(push_dispatched)
    }

    /// Passo 3 — troca `identifierCA` + senha do certificado pelo access token.
    /// `lifetime` em segundos (máx. 7 dias para pessoa física).
    pub async fn exchange(
        &self,
        cpf: &str,
        identifier_ca: &str,
        cert_password: &str,
        lifetime: u32,
    ) -> Result<AccessToken, SigningError> {
        let resp = self.client.pwd_authorize(cpf, identifier_ca, cert_password, lifetime).await?;
        Ok(AccessToken { value: resp.access_token, expires_in: resp.expires_in })
    }

    async fn sign_one(&self, access_token: &str, doc: &UnsignedDocument) -> Result<SignedDocument, DocumentSigningError> {
        let started = self.client.pades_start(&doc.pdf_bytes, access_token).await.map_err(to_doc_err)?;
        self.client
            .pades_apply(&started.id, &doc.alias, SIGNATURE_POLICY_AD_RB, access_token)
            .await
            .map_err(to_doc_err)?;
        let finished = self.client.pades_finish(&started.id, access_token).await.map_err(to_doc_err)?;

        let cleaned: String = finished.content.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = base64::engine::general_purpose::STANDARD.decode(cleaned).map_err(|e| {
            DocumentSigningError::InvalidSignedDocument(format!("Falha ao decodificar PDF '{}': {e}", doc.id))
        })?;
        if !bytes.starts_with(b"%PDF") {
            return Err(DocumentSigningError::InvalidSignedDocument(format!(
                "SafeWeb devolveu um PDF inválido para '{}'",
                doc.id
            )));
        }
        Ok(SignedDocument { id: doc.id.clone(), signed_pdf_bytes: bytes })
    }
}

fn to_doc_err(err: SigningError) -> DocumentSigningError {
    match err {
        SigningError::Unauthorized(rejection) => DocumentSigningError::AuthenticationError(rejection),
        SigningError::NetworkError => DocumentSigningError::NetworkError(err.to_string()),
        SigningError::Rejected(rejection) => DocumentSigningError::Rejected(rejection),
        other => DocumentSigningError::ProviderError(other.to_string()),
    }
}

#[async_trait]
impl DocumentSigningPort for SafeWebSigner {
    /// A SafeWeb assina um documento por vez (start/apply/finish para cada).
    async fn sign_documents(
        &self,
        access_token: &str,
        documents: Vec<UnsignedDocument>,
    ) -> Result<Vec<SignedDocument>, DocumentSigningError> {
        let mut signed = Vec::with_capacity(documents.len());
        for doc in &documents {
            signed.push(self.sign_one(access_token, doc).await?);
        }
        Ok(signed)
    }

    fn provider_name(&self) -> &'static str {
        "SafeWeb"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::tests::capture_logs;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn signer_for(server: &MockServer) -> SafeWebSigner {
        SafeWebSigner::new(SafeWebConfig::new(server.uri(), "cid", "sec", "https://app.example/cb"))
    }

    #[test]
    fn callback_outcomes() {
        let cb = |json: serde_json::Value| serde_json::from_value::<CaCallback>(json).unwrap().outcome();
        assert_eq!(
            cb(serde_json::json!({"identifierCA": "ica", "state": "s", "expirationDate": "2027-01-01T00:00:00Z"})),
            CaOutcome::Approved {
                state: "s".into(),
                identifier_ca: "ica".into(),
                expiration_date: Some("2027-01-01T00:00:00Z".into()),
                serial_number: None,
            }
        );
        assert_eq!(
            cb(serde_json::json!({"error": "user_denied", "state": "s"})),
            CaOutcome::Denied { state: "s".into(), reason: "user_denied".into() }
        );
        assert_eq!(cb(serde_json::json!({"identifierCA": "ica"})), CaOutcome::Invalid("missing state"));
        assert_eq!(cb(serde_json::json!({"state": "s"})), CaOutcome::Invalid("missing identifierCA"));
    }

    #[tokio::test]
    async fn authorize_ca_request_has_exact_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/authorize-ca"))
            .and(header("content-type", "application/json"))
            .and(body_json(serde_json::json!({
                "client_id": "cid",
                "login_hint": "12345678900",
                "redirect_uri": "https://app.example/cb",
                "state": "st-1"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"status": 200, "content": false})))
            .expect(1)
            .mount(&server)
            .await;
        let dispatched = signer_for(&server).authorize_with_state("12345678900", "st-1").await.unwrap();
        assert!(!dispatched);
    }

    #[tokio::test]
    async fn begin_authorization_sends_callback_and_reports_push() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/authorize-ca"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"status": 200, "content": true})))
            .mount(&server)
            .await;
        let auth = signer_for(&server).begin_authorization("12345678900").await.unwrap();
        assert!(auth.push_dispatched);
        assert_eq!(auth.state.len(), 43);
        // O state devolvido precisa ser exatamente o enviado à SafeWeb, ou o
        // callback real nunca casaria.
        let sent: serde_json::Value =
            serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
        assert_eq!(sent["state"], auth.state);
    }

    #[tokio::test]
    async fn pwd_authorize_request_has_exact_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/pwd_authorize"))
            .and(header("content-type", "application/json"))
            // A senha é identifierCA + senha do certificado.
            .and(body_json(serde_json::json!({
                "grant_type": "password",
                "client_id": "cid",
                "client_secret": "sec",
                "username": "123",
                "password": "ICA1234",
                "lifetime": 3600,
                "scope": "signature_session"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok", "token_type": "Bearer", "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;
        let token = signer_for(&server).exchange("123", "ICA", "1234", 3600).await.unwrap();
        assert_eq!(token.value, "tok");
        assert_eq!(token.expires_in, 3600);
    }

    async fn exchange_with_error_body(status: u16, body: serde_json::Value) -> SigningError {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/pwd_authorize"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&server)
            .await;
        match signer_for(&server).exchange("123", "ICA", "errada", 3600).await {
            Err(e) => e,
            Ok(_) => panic!("exchange deveria falhar"),
        }
    }

    #[tokio::test]
    async fn wrong_password_keeps_the_rejection() {
        let body = serde_json::json!({"message": "Verifique sua senha e tente novamente."});
        let err = exchange_with_error_body(400, body.clone()).await;
        let SigningError::WrongPassword(rejection) = &err else { panic!("{err:?}") };
        assert_eq!((rejection.step, rejection.status), ("pwd_authorize", 400));
        assert_eq!(rejection.body, body.to_string());
        assert_eq!(err.to_string(), "Senha do certificado incorreta");
    }

    #[tokio::test]
    async fn wrong_password_wins_over_an_unauthorized_status() {
        let err = exchange_with_error_body(401, serde_json::json!({"message": "Verifique sua senha e tente novamente."})).await;
        assert!(matches!(err, SigningError::WrongPassword(_)), "{err:?}");
    }

    #[tokio::test]
    async fn second_factor_message_is_a_wrong_password() {
        let err = exchange_with_error_body(
            400,
            serde_json::json!({"message": "Verifique o segundo fator de autenticação concatenado com a senha e tente novamente."}),
        )
        .await;
        assert!(matches!(err, SigningError::WrongPassword(_)), "{err:?}");
    }

    #[tokio::test]
    async fn refused_client_on_pwd_authorize_is_unauthorized_not_a_wrong_password() {
        let err = exchange_with_error_body(401, serde_json::json!({"message": "client bloqueado"})).await;
        let SigningError::Unauthorized(rejection) = &err else { panic!("{err:?}") };
        assert_eq!((rejection.step, rejection.status), ("pwd_authorize", 401));
        assert!(rejection.body.contains("client bloqueado"));
    }

    #[tokio::test]
    async fn other_pwd_authorize_errors_are_rejected() {
        let err = exchange_with_error_body(400, serde_json::json!({"message": "client inválido"})).await;
        assert!(matches!(&err, SigningError::Rejected(r) if r.step == "pwd_authorize" && r.status == 400), "{err:?}");
    }

    // Formato exato de start/apply/finish: a SafeWeb não tem homologação, então
    // estes testes são a única rede antes da produção.
    #[tokio::test]
    async fn signs_via_pades_start_apply_finish() {
        let server = MockServer::start().await;
        Mock::given(method("POST")).and(path("/pades-signature/start"))
            .and(header("authorization", "Bearer at"))
            .and(header("content-type", "application/json"))
            .and(body_json(serde_json::json!({"file": {"content": "JVBERg=="}})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": "doc-x"})))
            .expect(1)
            .mount(&server).await;
        Mock::given(method("POST")).and(path("/pades-signature/apply"))
            .and(header("authorization", "Bearer at"))
            .and(header("content-type", "application/json"))
            // sem `annotations`: nenhum carimbo visível
            .and(body_json(serde_json::json!({"id": "doc-x", "signature_policy": 0, "alias": "receita"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"certificate_alias": "x"})))
            .expect(1)
            .mount(&server).await;
        // base64 de "%PDF-1.7\n", com quebra de linha como a SafeWeb pode enviar
        Mock::given(method("GET")).and(path("/pades-signature/finish"))
            .and(header("authorization", "Bearer at"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"content": "JVBERi0x\r\nLjcK"})))
            .expect(1)
            .mount(&server).await;

        let (signed, logs) = capture_logs(
            signer_for(&server).sign_documents("at", vec![UnsignedDocument { id: "d1".into(), alias: "receita".into(), pdf_bytes: b"%PDF".to_vec() }]),
        )
        .await;
        let signed = signed.unwrap();
        assert_eq!(signed[0].id, "d1");
        assert_eq!(signed[0].signed_pdf_bytes, b"%PDF-1.7\n");

        let requests = server.received_requests().await.unwrap();
        let finish = requests.iter().find(|r| r.url.path() == "/pades-signature/finish").unwrap();
        assert_eq!(finish.url.query(), Some("documentId=doc-x"));
        // O runbook de documentos órfãos depende do document_id de cada passo.
        assert_eq!(logs.matches("document_id=doc-x").count(), 3, "{logs}");
    }

    /// Falha no passo `failing` (start, apply ou finish) com um corpo que traz
    /// um CPF; os passos anteriores respondem com sucesso.
    async fn sign_failing_at(failing: &'static str) -> (DocumentSigningError, String) {
        let server = MockServer::start().await;
        let ok = [
            ("POST", "start", serde_json::json!({"id": "doc-x"})),
            ("POST", "apply", serde_json::json!({})),
            ("GET", "finish", serde_json::json!({"content": "JVBERg=="})),
        ];
        for (verb, step, body) in ok {
            let response = if step == failing {
                ResponseTemplate::new(500).set_body_string(REJECTION_BODY)
            } else {
                ResponseTemplate::new(200).set_body_json(body)
            };
            Mock::given(method(verb))
                .and(path(format!("/pades-signature/{step}")))
                .respond_with(response)
                .mount(&server)
                .await;
            if step == failing {
                break;
            }
        }
        let doc = UnsignedDocument { id: "d1".into(), alias: "a".into(), pdf_bytes: b"%PDF".to_vec() };
        let (result, logs) = capture_logs(signer_for(&server).sign_documents("at", vec![doc])).await;
        (result.unwrap_err(), logs)
    }

    const REJECTION_BODY: &str = r#"{"message":"titular 98765432100 recusado"}"#;

    #[tokio::test]
    async fn pades_rejections_keep_body_out_of_messages_and_logs() {
        for step in ["start", "apply", "finish"] {
            let (err, logs) = sign_failing_at(step).await;
            let DocumentSigningError::Rejected(rejection) = &err else { panic!("{step}: {err:?}") };
            assert_eq!(rejection.step, format!("pades-signature/{step}"));
            assert_eq!((rejection.status, rejection.body.as_str()), (500, REJECTION_BODY));
            assert_eq!(
                err.to_string(),
                format!("Provedor de assinatura recusou pades-signature/{step} (HTTP 500)")
            );
            for text in [format!("{err:?}"), logs] {
                assert!(!text.contains("98765432100"), "{step}: {text}");
            }
        }
    }

    #[tokio::test]
    async fn authorization_rejections_keep_body_out_of_messages_and_logs() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(500).set_body_string(REJECTION_BODY))
            .mount(&server)
            .await;
        let signer = signer_for(&server);
        let (errors, logs) = capture_logs(async {
            let authorize = signer.begin_authorization("12345678900").await.err().unwrap();
            let exchange = signer.exchange("12345678900", "ICA", "senha", 60).await.err().unwrap();
            [authorize, exchange]
        })
        .await;
        for (err, step) in errors.iter().zip(["authorize-ca", "pwd_authorize"]) {
            let SigningError::Rejected(rejection) = err else { panic!("{step}: {err:?}") };
            assert_eq!((rejection.step, rejection.body.as_str()), (step, REJECTION_BODY));
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(!text.contains("98765432100"), "{text}");
            }
        }
        assert!(logs.contains("body_len") && !logs.contains("98765432100"), "{logs}");
    }

    #[tokio::test]
    async fn expired_token_maps_to_authentication_error_with_the_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST")).and(path("/pades-signature/start"))
            .respond_with(ResponseTemplate::new(401).set_body_string(REJECTION_BODY))
            .mount(&server).await;
        let err = signer_for(&server)
            .sign_documents("old", vec![UnsignedDocument { id: "d1".into(), alias: "a".into(), pdf_bytes: b"%PDF".to_vec() }])
            .await
            .unwrap_err();
        let DocumentSigningError::AuthenticationError(rejection) = &err else { panic!("{err:?}") };
        assert_eq!((rejection.step, rejection.status), ("pades-signature/start", 401));
        assert_eq!(rejection.body, REJECTION_BODY);
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains("98765432100"), "{text}");
        }
    }
}
