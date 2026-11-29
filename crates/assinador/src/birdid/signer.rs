//! Fachada Bird ID: autorização por QR code (ou push), interpretação do
//! callback e troca do JWT pelo access token.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;

use super::client::BirdIdClient;
use super::config::BirdIdConfig;
use crate::error::SigningError;
use crate::signer::AccessToken;

/// Autorização iniciada: o que mostrar ao titular.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BirdIdAuthorization {
    /// Identifica a autorização; volta no callback.
    pub short_token: String,
    /// Link `birdid://auth-request/<short_token>?env=...` a exibir como QR.
    pub qr_code: String,
    /// Número que o titular confere no app.
    pub challenge: String,
    /// Validade do QR code, em segundos.
    pub auth_ttl: u32,
    /// `true` se o Bird ID enviou push ao app do titular.
    pub push_dispatched: bool,
}

/// Corpo que o Bird ID envia ao `callback_url`. Sem `Debug`: carrega o JWT.
#[derive(Clone, Deserialize)]
pub struct BirdIdCallback {
    pub token: Option<String>,
    #[serde(alias = "shortToken")]
    pub short_token: Option<String>,
}

/// Interpretação do callback. Sem `Debug`: `Approved` carrega o JWT.
///
/// `Approved` só quer dizer "coerente": a assinatura do JWT **não** é
/// verificada aqui (o Bird ID não publica a chave). A validação real é a
/// troca em [`BirdIdSigner::exchange`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BirdIdOutcome {
    Approved { short_token: String, token: String },
    Invalid(&'static str),
}

impl BirdIdCallback {
    /// Interpreta o callback (spec, seção 11), nesta ordem: `short_token`,
    /// `token`, tamanho do token, formato do JWT e, por fim, se o
    /// `shortToken` do payload é o mesmo `short_token` do corpo.
    ///
    /// Não verifica a assinatura do JWT: isto só descarta lixo antes de gastar
    /// uma chamada ao Bird ID. Quem prova o JWT é [`BirdIdSigner::exchange`].
    pub fn outcome(self) -> BirdIdOutcome {
        let non_empty = |v: Option<String>| v.filter(|s| !s.is_empty());
        let Some(short_token) = non_empty(self.short_token) else {
            return BirdIdOutcome::Invalid("missing short_token");
        };
        let Some(token) = non_empty(self.token) else {
            return BirdIdOutcome::Invalid("missing token");
        };
        if token.len() > MAX_TOKEN_LEN {
            return BirdIdOutcome::Invalid("token too long");
        }
        let Some(claims) = jwt_claims(&token) else {
            return BirdIdOutcome::Invalid("malformed token");
        };
        if claims.short_token.as_str() != Some(short_token.as_str()) {
            return BirdIdOutcome::Invalid("short_token mismatch");
        }
        BirdIdOutcome::Approved { short_token, token }
    }
}

/// Maior `token` aceito no callback (spec, seção 11, item 6).
const MAX_TOKEN_LEN: usize = 4096;

/// O que nos interessa do payload do JWT (`{shortToken, jti, iat, exp}`).
#[derive(Deserialize)]
struct JwtClaims {
    /// `Value` e não `String`: um `shortToken` numérico não deve virar
    /// "malformed token", e sim "short_token mismatch".
    #[serde(rename = "shortToken", default)]
    short_token: serde_json::Value,
}

/// Decodifica o payload (base64url, sem padding) de um JWT de três partes,
/// **sem** verificar a assinatura. `None` se o formato não confere.
fn jwt_claims(token: &str) -> Option<JwtClaims> {
    let mut parts = token.split('.');
    let (Some(_header), Some(payload), Some(_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Só os dígitos: `"123.456.789-09"` → `"12345678909"`.
fn digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

pub struct BirdIdSigner {
    client: BirdIdClient,
}

impl BirdIdSigner {
    pub fn new(cfg: BirdIdConfig) -> Self {
        Self {
            client: BirdIdClient::new(cfg),
        }
    }

    /// `true` se o CPF tem conta no Bird ID.
    pub async fn discover_user(&self, cpf: &str) -> Result<bool, SigningError> {
        self.client.discover_user(cpf).await
    }

    /// Passo 1 — abre a autorização e devolve o QR code a exibir.
    /// `lifetime_secs` é a validade pedida para o access token.
    ///
    /// Se o Bird ID permitir push (`can_notify`) e o `start` ainda não o
    /// tiver enviado, pede o push. Falha no push não derruba a autorização:
    /// o QR code continua valendo e `push_dispatched` fica `false`.
    pub async fn begin_authorization(
        &self,
        cpf: &str,
        lifetime_secs: u32,
    ) -> Result<BirdIdAuthorization, SigningError> {
        let started = self.client.oauth_start(cpf, lifetime_secs).await?;
        let mut push_dispatched = started.notified;
        if !started.notified && started.can_notify {
            push_dispatched = match self.client.oauth_notify(cpf, &started.short_token).await {
                Ok(resp) => resp.notified,
                Err(err) => {
                    // `Display` do erro não traz corpo nem CPF.
                    tracing::warn!(error = %err, "birdid oauth/notify failed; QR code still valid");
                    false
                }
            };
        }
        Ok(BirdIdAuthorization {
            short_token: started.short_token,
            qr_code: started.qr_code,
            challenge: started.challenge,
            auth_ttl: started.auth_ttl,
            push_dispatched,
        })
    }

    /// Passo 3 — troca o JWT do callback pelo access token e confere que o
    /// titular é `expected_cpf` (só os dígitos dos dois lados). Titular
    /// diferente, vazio ou ausente → [`SigningError::HolderMismatch`].
    ///
    /// `expected_cpf` deve vir de quem iniciou a autorização, nunca do callback.
    pub async fn exchange(
        &self,
        token: &str,
        expected_cpf: &str,
    ) -> Result<AccessToken, SigningError> {
        let resp = self.client.oauth_token(token).await?;
        let holder = resp.holder().map(digits).unwrap_or_default();
        if holder.is_empty() || holder != digits(expected_cpf) {
            return Err(SigningError::HolderMismatch);
        }
        Ok(AccessToken {
            value: resp.access_token,
            expires_in: resp.expires_in,
        })
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use serde_json::json;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::error::tests::capture_logs;

    const CPF: &str = "12345678909";

    fn signer_for(server: &MockServer) -> BirdIdSigner {
        BirdIdSigner::new(BirdIdConfig::new(
            server.uri(),
            server.uri(),
            "cid",
            "sec",
            "https://app.example/cb",
        ))
    }

    fn b64url(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// JWT no formato do Bird ID (`header.payload.assinatura`), com
    /// assinatura de mentira: o `outcome` não a verifica.
    fn fake_jwt(short_token: &str) -> String {
        let header = b64url(br#"{"typ":"JWT","alg":"HS256"}"#);
        let payload = json!({"shortToken": short_token, "jti": "j", "iat": 1, "exp": 2});
        let payload = b64url(payload.to_string().as_bytes());
        format!("{header}.{payload}.c2lnbmF0dXJl")
    }

    fn callback(value: serde_json::Value) -> BirdIdCallback {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn callback_outcomes() {
        let jwt = fake_jwt("st");
        let approved = BirdIdOutcome::Approved {
            short_token: "st".into(),
            token: jwt.clone(),
        };

        assert!(callback(json!({"token": jwt, "short_token": "st"})).outcome() == approved);
        // Alias `shortToken`.
        assert!(callback(json!({"token": jwt, "shortToken": "st"})).outcome() == approved);

        let invalid = |value, reason| {
            let outcome = callback(value).outcome();
            assert!(
                outcome == BirdIdOutcome::Invalid(reason),
                "esperado Invalid({reason})"
            );
        };
        invalid(json!({"token": jwt}), "missing short_token");
        invalid(
            json!({"token": jwt, "short_token": ""}),
            "missing short_token",
        );
        // `short_token` é conferido antes de `token`.
        invalid(json!({}), "missing short_token");
        invalid(json!({"short_token": "st"}), "missing token");
        invalid(json!({"short_token": "st", "token": ""}), "missing token");
        invalid(
            json!({"short_token": "st", "token": "a".repeat(4097)}),
            "token too long",
        );
        invalid(
            json!({"short_token": "st", "token": "only.two"}),
            "malformed token",
        );
        invalid(
            json!({"short_token": "st", "token": "a.b.c.d"}),
            "malformed token",
        );
        invalid(
            json!({"short_token": "st", "token": "x.%%%.y"}),
            "malformed token",
        );
        let not_json = format!("x.{}.y", b64url(b"not json"));
        invalid(
            json!({"short_token": "st", "token": not_json}),
            "malformed token",
        );
        invalid(
            json!({"short_token": "other", "token": jwt}),
            "short_token mismatch",
        );
        let no_claim = format!("x.{}.y", b64url(br#"{"jti":"j"}"#));
        invalid(
            json!({"short_token": "st", "token": no_claim}),
            "short_token mismatch",
        );
        let numeric_claim = format!("x.{}.y", b64url(br#"{"shortToken":5}"#));
        invalid(
            json!({"short_token": "5", "token": numeric_claim}),
            "short_token mismatch",
        );
    }

    #[test]
    fn callback_accepts_a_token_of_exactly_4096_chars() {
        let mut jwt = fake_jwt("st");
        jwt.push_str(&"A".repeat(4096 - jwt.len()));
        assert_eq!(jwt.len(), 4096);
        let outcome = callback(json!({"token": jwt, "short_token": "st"})).outcome();
        assert!(matches!(outcome, BirdIdOutcome::Approved { .. }));
    }

    fn start_body(can_notify: bool, notified: bool) -> serde_json::Value {
        json!({
            "short_token": "st",
            "qr_code": "birdid://auth-request/st?env=prod",
            "challenge": "42",
            "can_notify": can_notify,
            "notified": notified,
            "auth_ttl": 300,
        })
    }

    async fn mount_start(server: &MockServer, can_notify: bool, notified: bool) {
        Mock::given(method("POST"))
            .and(path("/oauth/start"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(start_body(can_notify, notified)),
            )
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn begin_authorization_returns_qr_and_no_push_without_permission() {
        let server = MockServer::start().await;
        mount_start(&server, false, false).await;
        Mock::given(method("POST"))
            .and(path("/oauth/notify"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"notified": true})))
            .expect(0)
            .mount(&server)
            .await;

        let auth = signer_for(&server)
            .begin_authorization(CPF, 604800)
            .await
            .unwrap();
        assert_eq!(auth.short_token, "st");
        assert_eq!(auth.qr_code, "birdid://auth-request/st?env=prod");
        assert_eq!(auth.challenge, "42");
        assert_eq!(auth.auth_ttl, 300);
        assert!(!auth.push_dispatched);
    }

    #[tokio::test]
    async fn begin_authorization_notifies_when_allowed() {
        let server = MockServer::start().await;
        mount_start(&server, true, false).await;
        Mock::given(method("POST"))
            .and(path("/oauth/notify"))
            .and(body_json(json!({"username": CPF, "short_token": "st"})))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"notified": true})))
            .expect(1)
            .mount(&server)
            .await;

        let auth = signer_for(&server)
            .begin_authorization(CPF, 604800)
            .await
            .unwrap();
        assert!(auth.push_dispatched);
    }

    #[tokio::test]
    async fn begin_authorization_skips_notify_when_start_already_notified() {
        let server = MockServer::start().await;
        mount_start(&server, true, true).await;
        Mock::given(method("POST"))
            .and(path("/oauth/notify"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"notified": true})))
            .expect(0)
            .mount(&server)
            .await;

        let auth = signer_for(&server)
            .begin_authorization(CPF, 604800)
            .await
            .unwrap();
        assert!(auth.push_dispatched);
    }

    #[tokio::test]
    async fn notify_failure_does_not_fail_the_authorization() {
        let server = MockServer::start().await;
        mount_start(&server, true, false).await;
        Mock::given(method("POST"))
            .and(path("/oauth/notify"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .expect(1)
            .mount(&server)
            .await;

        let signer = signer_for(&server);
        let (result, logs) = capture_logs(signer.begin_authorization(CPF, 604800)).await;
        let auth = result.unwrap();
        assert!(!auth.push_dispatched);
        assert!(logs.contains("oauth/notify failed"), "{logs}");
        assert!(!logs.contains(CPF), "{logs}");
        assert!(!logs.contains("boom"), "{logs}");
        assert_eq!(auth.short_token, "st");
    }

    async fn mount_token(server: &MockServer, jwt: &str, username: &str) {
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .and(header("authorization", format!("Bearer {jwt}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "username": username,
                "access_token": "at",
                "expires_in": 604800,
                "token_type": "bearer",
                "scope": "signature_session",
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn exchange_returns_the_token_when_the_username_matches() {
        let server = MockServer::start().await;
        let jwt = fake_jwt("st");
        mount_token(&server, &jwt, CPF).await;

        let token = signer_for(&server).exchange(&jwt, CPF).await.unwrap();
        assert_eq!(token.value, "at");
        assert_eq!(token.expires_in, 604800);
    }

    // Review Focus 2: a comparação usa só os dígitos dos dois lados.
    #[tokio::test]
    async fn exchange_accepts_a_formatted_cpf() {
        let server = MockServer::start().await;
        let jwt = fake_jwt("st");
        mount_token(&server, &jwt, CPF).await;

        let token = signer_for(&server)
            .exchange(&jwt, "123.456.789-09")
            .await
            .unwrap();
        assert_eq!(token.value, "at");
    }

    #[tokio::test]
    async fn exchange_accepts_a_formatted_username() {
        let server = MockServer::start().await;
        let jwt = fake_jwt("st");
        mount_token(&server, &jwt, "123.456.789-09").await;

        assert!(signer_for(&server).exchange(&jwt, CPF).await.is_ok());
    }

    #[tokio::test]
    async fn exchange_rejects_another_holder() {
        let server = MockServer::start().await;
        let jwt = fake_jwt("st");
        mount_token(&server, &jwt, "98765432100").await;

        let err = signer_for(&server)
            .exchange(&jwt, CPF)
            .await
            .err()
            .expect("deveria falhar");
        assert!(matches!(err, SigningError::HolderMismatch));
        let message = err.to_string();
        assert!(!message.contains(CPF));
        assert!(!message.contains("98765432100"));
        let debug = format!("{err:?}");
        assert!(!debug.contains(CPF));
        assert!(!debug.contains("98765432100"));
    }

    #[tokio::test]
    async fn exchange_rejects_an_empty_username() {
        let server = MockServer::start().await;
        let jwt = fake_jwt("st");
        mount_token(&server, &jwt, "").await;

        let err = signer_for(&server)
            .exchange(&jwt, CPF)
            .await
            .err()
            .expect("deveria falhar");
        assert!(matches!(err, SigningError::HolderMismatch));
    }

    #[tokio::test]
    async fn exchange_rejects_a_response_without_holder() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "at",
                "expires_in": 604800,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = signer_for(&server)
            .exchange(&fake_jwt("st"), CPF)
            .await
            .err()
            .expect("deveria falhar");
        assert!(matches!(err, SigningError::HolderMismatch));
    }

    // Um nome sem dígitos não pode casar com um CPF esperado também sem dígitos.
    #[tokio::test]
    async fn exchange_rejects_when_neither_side_has_digits() {
        let server = MockServer::start().await;
        let jwt = fake_jwt("st");
        mount_token(&server, &jwt, "abc").await;

        let err = signer_for(&server)
            .exchange(&jwt, "")
            .await
            .err()
            .expect("deveria falhar");
        assert!(matches!(err, SigningError::HolderMismatch));
    }

    #[tokio::test]
    async fn exchange_propagates_a_forged_token_as_unauthorized() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(401).set_body_string("invalid token"))
            .expect(1)
            .mount(&server)
            .await;

        let err = signer_for(&server)
            .exchange(&fake_jwt("st"), CPF)
            .await
            .err()
            .expect("deveria falhar");
        assert!(matches!(err, SigningError::Unauthorized(_)));
    }

    #[tokio::test]
    async fn discover_user_delegates() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/oauth/user-discovery"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "S"})))
            .expect(1)
            .mount(&server)
            .await;

        assert!(signer_for(&server).discover_user(CPF).await.unwrap());
    }
}
