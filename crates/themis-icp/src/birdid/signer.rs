//! Fachada Bird ID: autorização por QR code (ou push), interpretação do
//! callback, troca do JWT pelo access token e assinatura PAdES dos PDFs
//! ([`DocumentSigningPort`]).

use std::collections::HashMap;
use std::time::SystemTime;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Deserialize;

use super::client::{BirdIdClient, DiscoveredCertificate, HashToSign};
use super::config::BirdIdConfig;
use crate::error::SigningError;
use crate::pades::{self, HashRequest, PadesProfile, RawHashSigner, SignerCertificate};
use crate::port::{DocumentSigningError, DocumentSigningPort, SignedDocument, UnsignedDocument};
use crate::signer::AccessToken;

/// Autorização iniciada: o que mostrar ao titular.
///
/// `Debug` manual: `short_token` (a chave de correlação do callback) e o
/// `qr_code` (que o contém) aparecem só como tamanho.
#[derive(Clone)]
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

impl std::fmt::Debug for BirdIdAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BirdIdAuthorization")
            .field("short_token_len", &self.short_token.len())
            .field("qr_code_len", &self.qr_code.len())
            .field("challenge", &self.challenge)
            .field("auth_ttl", &self.auth_ttl)
            .field("push_dispatched", &self.push_dispatched)
            .finish()
    }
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

/// Nenhum certificado da conta serve para assinar agora.
const NO_VALID_CERTIFICATE: &str = "Nenhum certificado válido encontrado no Bird ID";

#[async_trait]
impl DocumentSigningPort for BirdIdSigner {
    /// `certificate-discovery` → escolhe o certificado → [`pades::sign_documents`]
    /// com uma única chamada a `signature` para o lote inteiro.
    async fn sign_documents(
        &self,
        access_token: &str,
        documents: Vec<UnsignedDocument>,
    ) -> Result<Vec<SignedDocument>, DocumentSigningError> {
        if documents.is_empty() {
            return Ok(Vec::new());
        }
        let found = self
            .client
            .certificate_discovery(access_token)
            .await
            .map_err(to_doc_err)?;
        let now = SystemTime::now();
        let (alias, certificate) = select_certificate(&found, now)?;
        let hash_signer = BirdIdHashSigner {
            client: &self.client,
            token: access_token,
            alias: &alias,
            modulus_len: rsa_modulus_len(&certificate)?,
        };
        pades::sign_documents(
            &hash_signer,
            &certificate,
            &PadesProfile::ICP_BRASIL_AD_RB,
            now,
            documents,
        )
        .await
    }

    fn provider_name(&self) -> &'static str {
        "BirdID"
    }
}

/// Escolhe entre os certificados devolvidos: válido em `now`, chave RSA, maior notAfter.
/// Crítico: no fluxo QR vêm todos os certificados da conta e o Bird assina até com os vencidos.
fn select_certificate(
    found: &[DiscoveredCertificate],
    now: SystemTime,
) -> Result<(String, SignerCertificate), DocumentSigningError> {
    let readable = found.iter().enumerate().filter_map(|(index, discovered)| {
        match SignerCertificate::from_pem(&discovered.certificate) {
            Ok(certificate) => Some((index, discovered, certificate)),
            Err(_) => {
                // C6: o alias é `NOME:CPF[-n]` e o erro pode citar o PEM;
                // só o índice vai para o log.
                tracing::warn!(
                    index,
                    "birdid certificate-discovery: unreadable PEM skipped"
                );
                None
            }
        }
    });
    let chosen = readable
        .filter(|(_, _, certificate)| certificate.is_valid_at(now) && certificate.has_rsa_key())
        .max_by_key(|(_, _, certificate)| certificate.not_after());
    let Some((index, discovered, certificate)) = chosen else {
        tracing::warn!(
            total = found.len(),
            "birdid certificate-discovery: no valid RSA certificate"
        );
        return Err(DocumentSigningError::ProviderError(
            NO_VALID_CERTIFICATE.to_owned(),
        ));
    };
    tracing::debug!(
        index,
        total = found.len(),
        "birdid certificate-discovery: certificate chosen"
    );
    Ok((discovered.alias.clone(), certificate))
}

/// Conversão na fronteira: o `SigningError` do cliente vira o erro da porta.
fn to_doc_err(err: SigningError) -> DocumentSigningError {
    match err {
        SigningError::Unauthorized(rejection) => {
            DocumentSigningError::AuthenticationError(rejection)
        }
        SigningError::InsufficientCredits(rejection) => {
            DocumentSigningError::InsufficientCredits(rejection)
        }
        SigningError::NetworkError => DocumentSigningError::NetworkError(err.to_string()),
        SigningError::Rejected(rejection) => DocumentSigningError::Rejected(rejection),
        other => DocumentSigningError::ProviderError(other.to_string()),
    }
}

/// O `RawHashSigner` que o módulo `pades` usa: empresta o cliente, o access
/// token e o alias do certificado escolhido, e vive só durante um
/// `sign_documents`.
struct BirdIdHashSigner<'a> {
    client: &'a BirdIdClient,
    token: &'a str,
    alias: &'a str,
    /// Tamanho, em bytes, do módulo RSA do certificado escolhido.
    modulus_len: usize,
}

#[async_trait]
impl RawHashSigner for BirdIdHashSigner<'_> {
    async fn sign_sha256(
        &self,
        requests: &[HashRequest],
    ) -> Result<Vec<Vec<u8>>, DocumentSigningError> {
        let hashes: Vec<HashToSign<'_>> = requests
            .iter()
            .map(|r| HashToSign {
                id: &r.id,
                alias: &r.alias,
                hash: &r.hash,
            })
            .collect();
        let signatures = self
            .client
            .sign_hashes(self.token, self.alias, &hashes)
            .await
            .map_err(to_doc_err)?;

        // Casa por `id`, não por posição: a ordem da resposta não é garantida.
        let mut by_id: HashMap<String, String> = signatures
            .into_iter()
            .map(|s| (s.id, s.raw_signature))
            .collect();
        requests
            .iter()
            .map(|r| {
                let raw = by_id.remove(&r.id).ok_or_else(|| {
                    DocumentSigningError::ProviderError(format!(
                        "O Bird ID não devolveu a assinatura do documento '{}'",
                        r.id
                    ))
                })?;
                decode_raw_signature(&r.id, &raw, self.modulus_len)
            })
            .collect()
    }
}

/// Tamanho do módulo RSA da chave pública de `cert`, em bytes.
fn rsa_modulus_len(cert: &SignerCertificate) -> Result<usize, DocumentSigningError> {
    use der::Encode;
    use rsa::pkcs8::DecodePublicKey;
    use rsa::traits::PublicKeyParts;

    let malformed = || {
        DocumentSigningError::InvalidSignedDocument(
            "Certificado inválido: chave pública RSA malformada".to_owned(),
        )
    };
    let spki = cert
        .parsed()
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| malformed())?;
    let key = rsa::RsaPublicKey::from_public_key_der(&spki).map_err(|_| malformed())?;
    Ok(key.size())
}

/// Decodifica uma `raw_signature`: ignora espaços e quebras de linha e
/// completa com zeros à esquerda até `modulus_len`.
fn decode_raw_signature(
    id: &str,
    raw: &str,
    modulus_len: usize,
) -> Result<Vec<u8>, DocumentSigningError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let mut signature = STANDARD.decode(cleaned).map_err(|_| {
        DocumentSigningError::InvalidSignedDocument(format!(
            "Assinatura em base64 inválido para o documento '{id}'"
        ))
    })?;
    // Um provedor pode omitir o 0x00 à esquerda (o mesmo inteiro); o `rsa`
    // exige o tamanho exato do módulo. Maior que o módulo fica como está e
    // a conferência em `assemble` recusa.
    if signature.len() < modulus_len {
        let mut padded = vec![0; modulus_len - signature.len()];
        padded.append(&mut signature);
        signature = padded;
    }
    Ok(signature)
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

#[cfg(test)]
mod signing_tests {
    use std::time::{Duration, UNIX_EPOCH};

    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use super::*;
    use crate::error::tests::capture_logs;
    use crate::pades::test_support::{
        sample_pdf, sample_pdf_xref_stream, sign_hash_with_test_key, test_certificate,
    };
    use crate::pades::verify_integrity;

    const VALID_PEM: &str = include_str!("../../tests/fixtures/test-signer.cert.pem");
    const EXPIRED_PEM: &str = include_str!("../../tests/fixtures/test-expired.cert.pem");
    /// Espelham a conta real: o vencido sem sufixo, o válido com `-2`.
    const EXPIRED_ALIAS: &str = "MEDICO DE TESTE:12345678909";
    const VALID_ALIAS: &str = "MEDICO DE TESTE:12345678909-2";
    const CPF: &str = "12345678909";
    const DISCOVERY: &str = "/v0/oauth/certificate-discovery";
    const SIGNATURE: &str = "/v0/oauth/signature";

    fn signer_for(server: &MockServer) -> BirdIdSigner {
        BirdIdSigner::new(BirdIdConfig::new(
            server.uri(),
            server.uri(),
            "cid",
            "sec",
            "https://app.example/cb",
        ))
    }

    fn cert(alias: &str, pem: &str) -> DiscoveredCertificate {
        DiscoveredCertificate {
            alias: alias.to_owned(),
            certificate: pem.to_owned(),
        }
    }

    fn expired() -> DiscoveredCertificate {
        cert(EXPIRED_ALIAS, EXPIRED_PEM)
    }

    fn valid() -> DiscoveredCertificate {
        cert(VALID_ALIAS, VALID_PEM)
    }

    fn doc(id: &str) -> UnsignedDocument {
        UnsignedDocument {
            id: id.to_owned(),
            alias: format!("{id}.pdf"),
            pdf_bytes: sample_pdf(),
        }
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// Dublê do Bird: assina de verdade, com a chave de teste, cada hash
    /// recebido — com qualquer `certificate_alias`, como o Bird real.
    #[derive(Default, Clone, Copy)]
    struct SigningBird {
        /// Devolve as assinaturas em ordem inversa.
        reversed: bool,
        /// Quebra o base64 com `\r\n` a cada 64 caracteres.
        wrapped: bool,
        /// Omite a última assinatura.
        drop_last: bool,
        /// Devolve 256 bytes de zeros em vez da assinatura.
        zeros: bool,
        /// Remove os zeros à esquerda da assinatura.
        strip_leading_zeros: bool,
    }

    impl Respond for SigningBird {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let body: Value = request.body_json().expect("corpo JSON");
            let mut signatures: Vec<Value> = body["hashes"]
                .as_array()
                .expect("hashes")
                .iter()
                .map(|h| {
                    let hash: [u8; 32] = hex_decode(h["hash"].as_str().unwrap())
                        .try_into()
                        .expect("32 bytes");
                    let mut sig = if self.zeros {
                        vec![0; 256]
                    } else {
                        sign_hash_with_test_key(&hash)
                    };
                    if self.strip_leading_zeros {
                        let first = sig.iter().position(|b| *b != 0).unwrap_or(sig.len());
                        sig.drain(..first);
                    }
                    let mut b64 = STANDARD.encode(sig);
                    if self.wrapped {
                        b64 = b64
                            .as_bytes()
                            .chunks(64)
                            .map(|c| std::str::from_utf8(c).unwrap())
                            .collect::<Vec<_>>()
                            .join("\r\n");
                    }
                    json!({"id": h["id"], "raw_signature": b64})
                })
                .collect();
            if self.reversed {
                signatures.reverse();
            }
            if self.drop_last {
                signatures.pop();
            }
            ResponseTemplate::new(201).set_body_json(json!({
                "certificate_alias": body["certificate_alias"],
                "signatures": signatures,
            }))
        }
    }

    async fn mount_discovery(server: &MockServer, certs: &[DiscoveredCertificate]) {
        let list: Vec<Value> = certs
            .iter()
            .map(|c| json!({"alias": c.alias, "certificate": c.certificate}))
            .collect();
        Mock::given(method("GET"))
            .and(path(DISCOVERY))
            .and(header("authorization", "Bearer at"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "S",
                "certificates": list,
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    async fn mount_bird(server: &MockServer, bird: SigningBird, times: u64) {
        Mock::given(method("POST"))
            .and(path(SIGNATURE))
            .and(header("authorization", "Bearer at"))
            .respond_with(bird)
            .expect(times)
            .mount(server)
            .await;
    }

    /// Corpo JSON da (única) chamada a `/signature`.
    async fn signature_body(server: &MockServer) -> Value {
        let requests = server.received_requests().await.unwrap();
        let calls: Vec<_> = requests
            .iter()
            .filter(|r| r.url.path() == SIGNATURE)
            .collect();
        assert_eq!(calls.len(), 1);
        calls[0].body_json().unwrap()
    }

    fn assert_signed_by_test_key(signed: &[SignedDocument], ids: &[&str]) {
        let got: Vec<&str> = signed.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(got, ids);
        for d in signed {
            let report = verify_integrity(&d.signed_pdf_bytes).expect(&d.id);
            assert_eq!(report.sub_filter, "PBAD.PAdES");
            assert_eq!(report.signer_certificate_der, test_certificate().der());
        }
    }

    // --- ponta a ponta ---

    #[tokio::test]
    async fn signs_a_pdf_end_to_end_against_a_mock_bird() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[cert("TESTE:1", VALID_PEM)]).await;
        mount_bird(&server, SigningBird::default(), 1).await;

        let signed = signer_for(&server)
            .sign_documents("at", vec![doc("a")])
            .await
            .unwrap();
        assert_signed_by_test_key(&signed, &["a"]);

        let body = signature_body(&server).await;
        assert_eq!(body["certificate_alias"], "TESTE:1");
        let hash = &body["hashes"][0];
        assert_eq!(hash["id"], "a");
        assert_eq!(hash["signature_format"], "RAW");
        let hex = hash["hash"].as_str().unwrap();
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()), "{hex}");
    }

    #[tokio::test]
    async fn batch_uses_one_signature_call() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[valid()]).await;
        mount_bird(&server, SigningBird::default(), 1).await;

        let signed = signer_for(&server)
            .sign_documents("at", vec![doc("um"), doc("dois"), doc("tres")])
            .await
            .unwrap();
        assert_signed_by_test_key(&signed, &["um", "dois", "tres"]);
        assert_eq!(
            signature_body(&server).await["hashes"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
    }

    // Review Focus 4
    #[tokio::test]
    async fn matches_signatures_by_id_even_out_of_order() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[valid()]).await;
        let bird = SigningBird {
            reversed: true,
            ..Default::default()
        };
        mount_bird(&server, bird, 1).await;

        // Conteúdos diferentes → hashes diferentes: com hashes iguais, trocar
        // a ordem não mudaria nada e um casamento por posição passaria.
        let b = UnsignedDocument {
            id: "b".into(),
            alias: "b.pdf".into(),
            pdf_bytes: sample_pdf_xref_stream(),
        };
        let signed = signer_for(&server)
            .sign_documents("at", vec![doc("a"), b])
            .await
            .unwrap();
        assert_signed_by_test_key(&signed, &["a", "b"]);
        let body = signature_body(&server).await;
        assert_ne!(body["hashes"][0]["hash"], body["hashes"][1]["hash"]);
    }

    // Review Focus 4
    #[tokio::test]
    async fn accepts_base64_with_line_breaks() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[valid()]).await;
        let bird = SigningBird {
            wrapped: true,
            ..Default::default()
        };
        mount_bird(&server, bird, 1).await;

        let signed = signer_for(&server)
            .sign_documents("at", vec![doc("a")])
            .await
            .unwrap();
        assert_signed_by_test_key(&signed, &["a"]);
    }

    // Review Focus 4
    #[tokio::test]
    async fn missing_signature_is_an_error_and_returns_nothing() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[valid()]).await;
        let bird = SigningBird {
            drop_last: true,
            ..Default::default()
        };
        mount_bird(&server, bird, 1).await;

        let err = signer_for(&server)
            .sign_documents("at", vec![doc("a"), doc("b")])
            .await
            .expect_err("deveria falhar");
        match err {
            DocumentSigningError::ProviderError(m) => {
                assert_eq!(m, "O Bird ID não devolveu a assinatura do documento 'b'")
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn signature_that_does_not_verify_is_never_returned() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[valid()]).await;
        let bird = SigningBird {
            zeros: true,
            ..Default::default()
        };
        mount_bird(&server, bird, 1).await;

        let err = signer_for(&server)
            .sign_documents("at", vec![doc("a")])
            .await
            .expect_err("deveria falhar");
        assert!(
            matches!(err, DocumentSigningError::InvalidSignedDocument(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn invalid_base64_is_invalid_signed_document() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[valid()]).await;
        Mock::given(method("POST"))
            .and(path(SIGNATURE))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "signatures": [{"id": "a", "raw_signature": "%%%"}],
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = signer_for(&server)
            .sign_documents("at", vec![doc("a")])
            .await
            .expect_err("deveria falhar");
        assert!(
            matches!(err, DocumentSigningError::InvalidSignedDocument(_)),
            "{err:?}"
        );
    }

    const LEADING_ZERO_SEED: u32 = 397;

    /// `sha256(i)` para o primeiro `i` cuja assinatura com a chave de teste
    /// começa com `0x00` (achado uma vez por busca; conferido no teste).
    fn hash_whose_signature_starts_with_zero() -> [u8; 32] {
        Sha256::digest(LEADING_ZERO_SEED.to_be_bytes()).into()
    }

    // Ruling da Tarefa 4: o provedor pode omitir o 0x00 à esquerda.
    #[tokio::test]
    async fn left_pads_a_signature_shorter_than_the_modulus() {
        let hash = hash_whose_signature_starts_with_zero();
        let full = sign_hash_with_test_key(&hash);
        assert_eq!(full[0], 0, "semente desatualizada");

        let server = MockServer::start().await;
        let bird = SigningBird {
            strip_leading_zeros: true,
            ..Default::default()
        };
        mount_bird(&server, bird, 1).await;
        let client = BirdIdClient::new(BirdIdConfig::new(
            server.uri(),
            server.uri(),
            "cid",
            "sec",
            "https://app.example/cb",
        ));
        let hash_signer = BirdIdHashSigner {
            client: &client,
            token: "at",
            alias: VALID_ALIAS,
            modulus_len: 256,
        };
        let requests = [HashRequest {
            id: "a".into(),
            alias: "a.pdf".into(),
            hash,
        }];
        let sigs = hash_signer.sign_sha256(&requests).await.unwrap();
        assert_eq!(sigs, vec![full]);
    }

    #[test]
    fn decode_raw_signature_pads_short_and_keeps_long() {
        assert_eq!(
            decode_raw_signature("a", "AQID", 5).unwrap(),
            vec![0, 0, 1, 2, 3]
        );
        assert_eq!(decode_raw_signature("a", "AQID", 3).unwrap(), vec![1, 2, 3]);
        // Maior que o módulo: fica como está (e `assemble` recusa).
        assert_eq!(decode_raw_signature("a", "AQID", 2).unwrap(), vec![1, 2, 3]);
        assert_eq!(
            decode_raw_signature("a", " AQ\r\nID\n", 3).unwrap(),
            vec![1, 2, 3]
        );
        assert!(matches!(
            decode_raw_signature("a", "%%%", 3),
            Err(DocumentSigningError::InvalidSignedDocument(_))
        ));
    }

    #[test]
    fn rsa_modulus_len_of_the_test_certificate() {
        assert_eq!(rsa_modulus_len(&test_certificate()).unwrap(), 256);
    }

    // --- seleção do certificado (requisito crítico; Review Focus 5) ---

    /// 2022-01-01T00:00:00Z: os dois fixtures valiam.
    fn jan_2022() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_640_995_200)
    }

    #[test]
    fn select_never_picks_the_expired_certificate() {
        for list in [[expired(), valid()], [valid(), expired()]] {
            let (alias, chosen) = select_certificate(&list, SystemTime::now()).unwrap();
            assert_eq!(alias, VALID_ALIAS);
            assert_eq!(chosen.der(), test_certificate().der());
        }
    }

    fn assert_no_valid_certificate(
        result: Result<(String, SignerCertificate), DocumentSigningError>,
    ) {
        match result {
            Err(DocumentSigningError::ProviderError(m)) => {
                assert_eq!(m, "Nenhum certificado válido encontrado no Bird ID")
            }
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("não deveria escolher certificado"),
        }
    }

    #[test]
    fn select_with_only_expired_certificates_is_a_clear_error() {
        assert_no_valid_certificate(select_certificate(&[expired()], SystemTime::now()));
    }

    #[test]
    fn select_with_no_certificates_is_the_same_error() {
        assert_no_valid_certificate(select_certificate(&[], SystemTime::now()));
    }

    #[tokio::test]
    async fn select_ignores_unreadable_pem() {
        let garbage = cert(
            EXPIRED_ALIAS,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        );
        let list = [garbage, valid()];
        let (result, logs) =
            capture_logs(async { select_certificate(&list, SystemTime::now()) }).await;
        let (alias, chosen) = result.unwrap();
        assert_eq!(alias, VALID_ALIAS);
        assert_eq!(chosen.der(), test_certificate().der());
        // C6: o alias (NOME:CPF) nunca vai para o log; só o índice.
        assert!(logs.contains("unreadable"), "{logs}");
        assert!(logs.contains("index=0"), "{logs}");
        assert!(!logs.contains(CPF), "{logs}");
        assert!(!logs.contains("MEDICO"), "{logs}");
    }

    #[test]
    fn select_prefers_the_latest_not_after() {
        for list in [[expired(), valid()], [valid(), expired()]] {
            let (alias, _) = select_certificate(&list, jan_2022()).unwrap();
            assert_eq!(alias, VALID_ALIAS);
        }
        // Sanidade: em 2022 o "vencido" ainda valia sozinho.
        let (alias, _) = select_certificate(&[expired()], jan_2022()).unwrap();
        assert_eq!(alias, EXPIRED_ALIAS);
    }

    #[test]
    fn select_rejects_a_not_yet_valid_certificate() {
        assert_no_valid_certificate(select_certificate(&[valid(), expired()], UNIX_EPOCH));
    }

    #[tokio::test]
    async fn never_signs_with_the_expired_certificate() {
        for list in [[expired(), valid()], [valid(), expired()]] {
            let server = MockServer::start().await;
            mount_discovery(&server, &list).await;
            mount_bird(&server, SigningBird::default(), 1).await;

            let signed = signer_for(&server)
                .sign_documents("at", vec![doc("a")])
                .await
                .unwrap();
            assert_signed_by_test_key(&signed, &["a"]);
            assert_eq!(
                signature_body(&server).await["certificate_alias"],
                VALID_ALIAS
            );
        }
    }

    #[tokio::test]
    async fn only_expired_certificates_calls_no_signature() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[expired()]).await;
        // O dublê assinaria de bom grado, como o Bird real.
        mount_bird(&server, SigningBird::default(), 0).await;

        let err = signer_for(&server)
            .sign_documents("at", vec![doc("a")])
            .await
            .expect_err("deveria falhar");
        assert!(
            matches!(&err, DocumentSigningError::ProviderError(m) if m == "Nenhum certificado válido encontrado no Bird ID"),
            "{err:?}"
        );
    }

    // --- erros ---

    #[tokio::test]
    async fn empty_401_maps_to_insufficient_credits() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(DISCOVERY))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;
        mount_bird(&server, SigningBird::default(), 0).await;

        let err = signer_for(&server)
            .sign_documents("at", vec![doc("a")])
            .await
            .expect_err("deveria falhar");
        assert_eq!(
            err.to_string(),
            "O Bird ID recusou o uso do certificado: créditos de assinatura vencidos ou insuficientes (ou sessão expirada)"
        );
        match err {
            DocumentSigningError::InsufficientCredits(r) => {
                assert_eq!((r.step, r.status), ("certificate-discovery", 401))
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn expired_token_maps_to_authentication_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(DISCOVERY))
            .respond_with(
                ResponseTemplate::new(401).set_body_json(json!({"error": "invalid_token"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let err = signer_for(&server)
            .sign_documents("at", vec![doc("a")])
            .await
            .expect_err("deveria falhar");
        assert!(
            matches!(err, DocumentSigningError::AuthenticationError(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn rejections_keep_body_out_of_messages_and_logs() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[valid()]).await;
        Mock::given(method("POST"))
            .and(path(SIGNATURE))
            .respond_with(
                ResponseTemplate::new(500).set_body_string(format!("falhou para o CPF {CPF}")),
            )
            .expect(1)
            .mount(&server)
            .await;

        let signer = signer_for(&server);
        let (result, logs) = capture_logs(signer.sign_documents("at", vec![doc("a")])).await;
        let err = result.expect_err("deveria falhar");
        match &err {
            DocumentSigningError::Rejected(r) => {
                assert_eq!((r.step, r.status), ("signature", 500));
                assert!(r.body.contains(CPF));
            }
            other => panic!("{other:?}"),
        }
        assert!(!err.to_string().contains(CPF), "{err}");
        assert!(!format!("{err:?}").contains(CPF), "{err:?}");
        assert!(!logs.contains(CPF), "{logs}");
        assert!(!logs.contains("MEDICO"), "{logs}");
    }

    #[tokio::test]
    async fn unreadable_input_pdf_is_invalid_document_and_calls_no_signature() {
        let server = MockServer::start().await;
        mount_discovery(&server, &[valid()]).await;
        mount_bird(&server, SigningBird::default(), 0).await;

        let bad = UnsignedDocument {
            id: "a".into(),
            alias: "a.pdf".into(),
            pdf_bytes: b"x".to_vec(),
        };
        let err = signer_for(&server)
            .sign_documents("at", vec![bad])
            .await
            .expect_err("deveria falhar");
        assert!(
            matches!(err, DocumentSigningError::InvalidDocument(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn empty_batch_calls_nothing() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let signed = signer_for(&server)
            .sign_documents("at", Vec::new())
            .await
            .unwrap();
        assert!(signed.is_empty());
    }

    #[test]
    fn to_doc_err_maps_each_variant() {
        use crate::error::Rejection;
        let r = || Rejection::new("signature", 401, "x");
        assert!(matches!(
            to_doc_err(SigningError::Unauthorized(r())),
            DocumentSigningError::AuthenticationError(_)
        ));
        assert!(matches!(
            to_doc_err(SigningError::InsufficientCredits(r())),
            DocumentSigningError::InsufficientCredits(_)
        ));
        assert!(matches!(
            to_doc_err(SigningError::NetworkError),
            DocumentSigningError::NetworkError(m) if m == "Erro de comunicação com o provedor de assinatura"
        ));
        assert!(matches!(
            to_doc_err(SigningError::Rejected(r())),
            DocumentSigningError::Rejected(_)
        ));
        assert!(matches!(
            to_doc_err(SigningError::BadRequest("Resposta inválida do Bird ID em signature".into())),
            DocumentSigningError::ProviderError(m) if m == "Resposta inválida do Bird ID em signature"
        ));
    }

    #[test]
    fn provider_name_is_birdid() {
        let signer = BirdIdSigner::new(BirdIdConfig::new(
            "http://x",
            "http://x",
            "cid",
            "sec",
            "http://cb",
        ));
        assert_eq!(signer.provider_name(), "BirdID");
    }

    #[test]
    fn authorization_debug_hides_short_token_and_qr_code() {
        let auth = BirdIdAuthorization {
            short_token: "68113334cb92acb46b91b8a3".into(),
            qr_code: "birdid://auth-request/68113334cb92acb46b91b8a3?env=bird".into(),
            challenge: "42".into(),
            auth_ttl: 300,
            push_dispatched: false,
        };
        let shown = format!("{auth:?}");
        assert!(!shown.contains("68113334cb92acb46b91b8a3"), "{shown}");
        assert!(!shown.contains("birdid://"), "{shown}");
        assert!(shown.contains("short_token_len: 24"), "{shown}");
        assert!(shown.contains("challenge: \"42\""), "{shown}");
    }
}
