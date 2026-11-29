//! Fluxo Bird ID no servidor: start → callback (com a troca do JWT) → poll →
//! exchange → `/v1/sign`, contra um Bird simulado com wiremock.

use themis_icp::{BirdIdConfig, BirdIdSigner};
use themis_icp_server::app::{router, AppState};
use themis_icp_server::birdid_pending::BirdIdPendingStore;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::hazmat::PrehashSigner;
use rsa::signature::SignatureEncoding;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::Sha256;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const CPF: &str = "12345678909";
const TEST_CERT_PEM: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../themis-icp/tests/fixtures/test-signer.cert.pem"
));
const TEST_KEY_PK8: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../themis-icp/tests/fixtures/test-signer.key.pk8"
));
const DISCOVERY: &str = "/v0/oauth/certificate-discovery";
const SIGNATURE: &str = "/v0/oauth/signature";

async fn spawn(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router(state)).await.unwrap();
    });
    format!("http://{addr}")
}

fn birdid_only(base_url: &str) -> AppState {
    AppState::new(None, None).with_birdid(BirdIdSigner::new(BirdIdConfig::new(
        base_url,
        base_url,
        "cid",
        "sec",
        "https://themis.example/v1/birdid/callback",
    )))
}

/// JWT no formato do Bird (`{shortToken, jti}`), com assinatura falsa: o
/// servidor não a confere; quem prova o JWT é o `oauth/token` (simulado).
fn fake_jwt_with(short_token: &str, jti: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        json!({"shortToken": short_token, "jti": jti, "iat": 1, "exp": 2})
            .to_string()
            .as_bytes(),
    );
    format!("{header}.{payload}.c2lnbmF0dXJh")
}

fn fake_jwt(short_token: &str) -> String {
    fake_jwt_with(short_token, "jti-1")
}

/// PDF de uma página, montado com `lopdf`.
fn sample_pdf() -> Vec<u8> {
    use lopdf::{dictionary, Document, Object};

    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

/// Dublê do Bird em `signature`: assina de verdade, com a chave de teste,
/// cada hash (hexadecimal) recebido.
struct SigningBird;

impl Respond for SigningBird {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let key = RsaPrivateKey::from_pkcs8_der(TEST_KEY_PK8).unwrap();
        let signer = SigningKey::<Sha256>::new(key);
        let body: Value = request.body_json().unwrap();
        let signatures: Vec<Value> = body["hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                let hex = h["hash"].as_str().unwrap();
                let hash: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                let sig = signer.sign_prehash(&hash).unwrap().to_vec();
                json!({"id": h["id"], "raw_signature": STANDARD.encode(sig)})
            })
            .collect();
        ResponseTemplate::new(201).set_body_json(json!({"signatures": signatures}))
    }
}

async fn mount_start(server: &MockServer, short_token: &str) {
    Mock::given(method("POST"))
        .and(path("/oauth/start"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "challenge": "06",
            "short_token": short_token,
            "notified": false,
            "can_notify": false,
            "qr_code": format!("birdid://auth-request/{short_token}?env=bird_stg"),
            "auth_ttl": 300,
        })))
        .mount(server)
        .await;
}

/// `oauth/token` aceita exatamente `jwt` e devolve `access_token` do `username`.
async fn mount_token_for(
    server: &MockServer,
    jwt: &str,
    username: &str,
    access_token: &str,
    times: u64,
) {
    Mock::given(method("GET"))
        .and(path("/oauth/token"))
        .and(header("authorization", format!("Bearer {jwt}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 604800,
            "username": username,
            "scope": "signature_session",
        })))
        .expect(times)
        .mount(server)
        .await;
}

async fn mount_token(server: &MockServer, username: &str) {
    mount_token_for(server, &fake_jwt("st-1"), username, "at-1", 1).await;
}

async fn mount_discovery(server: &MockServer, access_token: &str) {
    Mock::given(method("GET"))
        .and(path(DISCOVERY))
        .and(header(
            "authorization",
            format!("Bearer {access_token}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "S",
            "certificates": [{"alias": "TESTE:1", "certificate": TEST_CERT_PEM}],
        })))
        .mount(server)
        .await;
}

struct Client {
    base: String,
    http: reqwest::Client,
    api_token: Option<&'static str>,
}

impl Client {
    fn new(base: String) -> Self {
        Self {
            base,
            http: reqwest::Client::new(),
            api_token: None,
        }
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self.api_token {
            Some(t) => req.bearer_auth(t),
            None => req,
        }
    }

    async fn post(&self, route: &str, body: Value) -> (u16, Value) {
        let req = self.http.post(format!("{}{route}", self.base)).json(&body);
        let resp = self.auth(req).send().await.unwrap();
        (
            resp.status().as_u16(),
            resp.json().await.unwrap_or(Value::Null),
        )
    }

    async fn start(&self, cpf: &str) -> (u16, Value) {
        self.post("/v1/birdid/auth/start", json!({ "cpf": cpf }))
            .await
    }

    async fn callback(&self, token: &str, short_token: &str) -> (u16, Value) {
        // Sem o token de API: quem chama é o Bird.
        let resp = self
            .http
            .post(format!("{}/v1/birdid/callback", self.base))
            .json(&json!({ "token": token, "short_token": short_token }))
            .send()
            .await
            .unwrap();
        (
            resp.status().as_u16(),
            resp.json().await.unwrap_or(Value::Null),
        )
    }

    async fn poll(&self, state: &str) -> (u16, Value) {
        let req = self
            .http
            .get(format!("{}/v1/birdid/auth/poll", self.base))
            .query(&[("state", state)]);
        let resp = self.auth(req).send().await.unwrap();
        (
            resp.status().as_u16(),
            resp.json().await.unwrap_or(Value::Null),
        )
    }

    async fn poll_status(&self, state: &str) -> String {
        let (status, body) = self.poll(state).await;
        assert_eq!(status, 200, "{body}");
        body["status"].as_str().unwrap().to_owned()
    }

    async fn exchange(&self, state: &str) -> (u16, Value) {
        self.post("/v1/birdid/auth/exchange", json!({ "state": state }))
            .await
    }

    async fn sign(&self, access_token: &str, pdf: &[u8]) -> (u16, Value) {
        self.post(
            "/v1/sign",
            json!({
                "provider": "birdid",
                "access_token": access_token,
                "documents": [{"id": "d1", "alias": "receita", "pdf_base64": STANDARD.encode(pdf)}],
            }),
        )
        .await
    }
}

/// Servidor Bird ID com uma autorização `st-1` já iniciada para `CPF`.
async fn started(bird: &MockServer) -> Client {
    mount_start(bird, "st-1").await;
    let client = Client::new(spawn(birdid_only(&bird.uri())).await);
    let (status, body) = client.start(CPF).await;
    assert_eq!(status, 200, "{body}");
    client
}

fn token_calls(requests: &[Request]) -> usize {
    requests
        .iter()
        .filter(|r| r.url.path() == "/oauth/token")
        .count()
}

#[tokio::test]
async fn start_callback_poll_exchange_sign_round_trip() {
    let bird = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/start"))
        .and(body_partial_json(
            json!({"username": "123.456.789-09", "lifetime": 604800}),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "challenge": "06",
            "short_token": "st-1",
            "notified": false,
            "can_notify": false,
            "qr_code": "birdid://auth-request/st-1?env=bird_stg",
            "auth_ttl": 300,
        })))
        .expect(1)
        .mount(&bird)
        .await;
    mount_token(&bird, CPF).await;
    mount_discovery(&bird, "at-1").await;
    Mock::given(method("POST"))
        .and(path(SIGNATURE))
        .and(header("authorization", "Bearer at-1"))
        .respond_with(SigningBird)
        .expect(1)
        .mount(&bird)
        .await;

    let client = Client::new(spawn(birdid_only(&bird.uri())).await);

    let (status, start) = client.start("123.456.789-09").await;
    assert_eq!(status, 200, "{start}");
    assert_eq!(start["state"], "st-1");
    assert!(start["qr_code"].as_str().unwrap().starts_with("birdid://"));
    assert_eq!(start["challenge"], "06");
    assert_eq!(start["push_dispatched"], false);
    assert_eq!(start["auth_ttl"], 300);

    assert_eq!(client.poll_status("st-1").await, "pending");
    let (status, body) = client.exchange("st-1").await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"], "authorization_pending");

    let (status, body) = client.callback(&fake_jwt("st-1"), "st-1").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "ok");

    // O poll só informa o estado: nenhum segredo, e não consome.
    let (status, poll) = client.poll("st-1").await;
    assert_eq!(status, 200);
    assert_eq!(poll, json!({"status": "approved"}));
    assert_eq!(client.poll_status("st-1").await, "approved");

    let (status, token) = client.exchange("st-1").await;
    assert_eq!(status, 200, "{token}");
    assert_eq!(token["access_token"], "at-1");
    assert_eq!(token["expires_in"], 604800);

    let (status, body) = client.exchange("st-1").await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"], "authorization_expired");
    assert_eq!(client.poll_status("st-1").await, "expired");

    let (status, signed) = client.sign("at-1", &sample_pdf()).await;
    assert_eq!(status, 200, "{signed}");
    assert_eq!(signed["signed"][0]["id"], "d1");
    let pdf = STANDARD
        .decode(signed["signed"][0]["pdf_base64"].as_str().unwrap())
        .unwrap();
    let report = themis_icp::verify_integrity(&pdf).unwrap();
    assert_eq!(report.sub_filter, "PBAD.PAdES");
}

#[tokio::test]
async fn forged_callbacks_do_not_burn_the_pending_authorization() {
    let bird = MockServer::start().await;
    let refused = fake_jwt_with("st-1", "forjado");
    Mock::given(method("GET"))
        .and(path("/oauth/token"))
        .and(header(
            "authorization",
            format!("Bearer {refused}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(401).set_body_string("invalid token"))
        .expect(1)
        .mount(&bird)
        .await;
    mount_token(&bird, CPF).await;
    let client = started(&bird).await;

    // JWT de outra autorização: recusado sem chamar o Bird.
    let (status, body) = client.callback(&fake_jwt("outro"), "st-1").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(token_calls(&bird.received_requests().await.unwrap()), 0);
    let (status, _) = client.callback("abc", "st-1").await;
    assert_eq!(status, 400);
    assert_eq!(token_calls(&bird.received_requests().await.unwrap()), 0);

    // Bem formado, mas o Bird não o reconhece.
    let (status, body) = client.callback(&refused, "st-1").await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "token rejected");
    assert_eq!(client.poll_status("st-1").await, "pending");

    // O callback verdadeiro continua sendo aceito.
    let (status, body) = client.callback(&fake_jwt("st-1"), "st-1").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(client.poll_status("st-1").await, "approved");
}

#[tokio::test]
async fn provider_outage_during_the_callback_is_502_and_keeps_the_pending() {
    let bird = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&bird)
        .await;
    let client = started(&bird).await;

    let (status, body) = client.callback(&fake_jwt("st-1"), "st-1").await;
    assert_eq!(status, 502, "{body}");
    assert_eq!(body["error"], "provider unavailable");
    assert_eq!(client.poll_status("st-1").await, "pending");
}

/// `oauth/token` responde sempre com `response`; devolve o status e o corpo
/// do callback e confere que a pendência continua pendente.
async fn callback_against_token_response(response: ResponseTemplate) -> (u16, Value) {
    let bird = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth/token"))
        .respond_with(response)
        .expect(1)
        .mount(&bird)
        .await;
    let client = started(&bird).await;
    let result = client.callback(&fake_jwt("st-1"), "st-1").await;
    assert_eq!(client.poll_status("st-1").await, "pending");
    result
}

#[tokio::test]
async fn bird_400_on_the_token_is_401_and_keeps_the_pending() {
    let (status, body) =
        callback_against_token_response(ResponseTemplate::new(400).set_body_string("bad")).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "token rejected");
}

#[tokio::test]
async fn bird_429_on_the_token_is_502_and_keeps_the_pending() {
    let (status, body) = callback_against_token_response(ResponseTemplate::new(429)).await;
    assert_eq!(status, 502, "{body}");
    assert_eq!(body["error"], "provider unavailable");
}

#[tokio::test]
async fn bird_2xx_with_unreadable_token_body_is_502_and_keeps_the_pending() {
    let (status, body) =
        callback_against_token_response(ResponseTemplate::new(200).set_body_string("<html>")).await;
    assert_eq!(status, 502, "{body}");
    assert_eq!(body["error"], "provider unavailable");
}

#[tokio::test]
async fn callback_for_unknown_state_is_404_and_calls_nothing() {
    let bird = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&bird)
        .await;
    let client = started(&bird).await;

    let (status, body) = client.callback(&fake_jwt("nunca"), "nunca").await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"], "unknown state");
}

#[tokio::test]
async fn second_callback_after_approval_is_404() {
    let bird = MockServer::start().await;
    mount_token(&bird, CPF).await;
    let late = fake_jwt_with("st-1", "jti-2");
    mount_token_for(&bird, &late, CPF, "at-2", 0).await;
    let client = started(&bird).await;

    let (status, _) = client.callback(&fake_jwt("st-1"), "st-1").await;
    assert_eq!(status, 200);
    let (status, body) = client.callback(&late, "st-1").await;
    assert_eq!(status, 404, "{body}");

    let (status, token) = client.exchange("st-1").await;
    assert_eq!(status, 200);
    assert_eq!(token["access_token"], "at-1");
}

#[tokio::test]
async fn another_holder_is_denied() {
    let bird = MockServer::start().await;
    mount_token(&bird, "98765432100").await;
    let client = started(&bird).await;

    let (status, body) = client.callback(&fake_jwt("st-1"), "st-1").await;
    assert_eq!(status, 200, "{body}");
    let (_, poll) = client.poll("st-1").await;
    assert_eq!(poll["status"], "denied");
    assert_eq!(poll["reason"], "holder_mismatch");
    assert_eq!(client.poll_status("st-1").await, "expired");
}

#[tokio::test]
async fn another_holder_makes_the_exchange_403() {
    let bird = MockServer::start().await;
    mount_token(&bird, "98765432100").await;
    let client = started(&bird).await;

    let (status, _) = client.callback(&fake_jwt("st-1"), "st-1").await;
    assert_eq!(status, 200);
    let (status, body) = client.exchange("st-1").await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "holder_mismatch");
    let detail = body["detail"].as_str().unwrap();
    assert!(
        !detail.contains(CPF) && !detail.contains("98765432100"),
        "{detail}"
    );
    assert_eq!(client.poll_status("st-1").await, "expired");
}

#[tokio::test]
async fn callback_is_public_but_other_routes_require_the_api_token() {
    let bird = MockServer::start().await;
    mount_start(&bird, "st-1").await;
    let mut state = birdid_only(&bird.uri());
    state.api_token = Some("k".into());
    let mut client = Client::new(spawn(state).await);

    let (status, body) = client.callback(&fake_jwt("x"), "x").await;
    assert_eq!(status, 404, "{body}");

    let (status, body) = client.start(CPF).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "unauthorized");
    let (status, body) = client.poll("st-1").await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "unauthorized");
    let (status, body) = client.exchange("st-1").await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "unauthorized");

    client.api_token = Some("k");
    let (status, _) = client.start(CPF).await;
    assert_eq!(status, 200);
    assert_eq!(client.poll_status("st-1").await, "pending");
}

#[tokio::test]
async fn sign_without_credits_is_402() {
    let bird = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(DISCOVERY))
        .respond_with(ResponseTemplate::new(401))
        .mount(&bird)
        .await;
    let client = Client::new(spawn(birdid_only(&bird.uri())).await);

    let (status, body) = client.sign("at-1", &sample_pdf()).await;
    assert_eq!(status, 402, "{body}");
    assert_eq!(body["error"], "insufficient_credits");
}

#[tokio::test]
async fn sign_with_unreadable_pdf_is_422_invalid_document() {
    let bird = MockServer::start().await;
    mount_discovery(&bird, "at-1").await;
    Mock::given(method("POST"))
        .and(path(SIGNATURE))
        .respond_with(SigningBird)
        .expect(0)
        .mount(&bird)
        .await;
    let client = Client::new(spawn(birdid_only(&bird.uri())).await);

    let (status, body) = client.sign("at-1", b"isto nao e um pdf").await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["error"], "invalid_document");
}

#[tokio::test]
async fn routes_answer_provider_not_configured_without_birdid() {
    let client = Client::new(spawn(AppState::new(None, None)).await);
    let (status, body) = client.start(CPF).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "provider_not_configured");
    let (status, body) = client.poll("st-1").await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "provider_not_configured");
    let (status, body) = client.exchange("st-1").await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "provider_not_configured");
    let (status, body) = client.callback(&fake_jwt("st-1"), "st-1").await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "provider_not_configured");
    let (status, body) = client.sign("at", b"%PDF").await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "provider_not_configured");
}

#[tokio::test]
async fn unknown_provider_message_lists_birdid() {
    let client = Client::new(spawn(AppState::new(None, None)).await);
    let (status, body) = client
        .post(
            "/v1/sign",
            json!({"provider": "outro", "access_token": "t", "documents": []}),
        )
        .await;
    assert_eq!(status, 400);
    assert!(
        body["detail"].as_str().unwrap().contains("'birdid'"),
        "{body}"
    );
}

#[tokio::test]
async fn start_propagates_a_provider_rejection_and_registers_nothing() {
    let bird = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/start"))
        .respond_with(ResponseTemplate::new(500).set_body_string("segredo-do-bird"))
        .mount(&bird)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&bird)
        .await;
    let client = Client::new(spawn(birdid_only(&bird.uri())).await);

    let (status, body) = client.start(CPF).await;
    assert_eq!(status, 400, "{body}");
    assert!(!body.to_string().contains("segredo-do-bird"), "{body}");
    let (status, _) = client.callback(&fake_jwt("st-1"), "st-1").await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn full_store_is_429() {
    let bird = MockServer::start().await;
    mount_start(&bird, "st-1").await;
    let mut state = birdid_only(&bird.uri());
    state.birdid_pending = BirdIdPendingStore::with_capacity(0);
    let client = Client::new(spawn(state).await);

    let (status, body) = client.start(CPF).await;
    assert_eq!(status, 429, "{body}");
    assert_eq!(body["error"], "too_many_pending");
    assert_eq!(
        body["detail"],
        "Muitas autorizações em andamento; tente novamente em instantes"
    );
}

#[tokio::test]
async fn tokens_never_reach_error_details() {
    let bird = MockServer::start().await;
    let refused = fake_jwt_with("st-1", "forjado");
    Mock::given(method("GET"))
        .and(path("/oauth/token"))
        .and(header(
            "authorization",
            format!("Bearer {refused}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(401).set_body_string(refused.clone()))
        .mount(&bird)
        .await;
    mount_token(&bird, CPF).await;
    // O provedor ecoa o access token no corpo do erro.
    Mock::given(method("GET"))
        .and(path(DISCOVERY))
        .respond_with(ResponseTemplate::new(403).set_body_string("at-1 recusado"))
        .mount(&bird)
        .await;
    let client = started(&bird).await;

    let mut errors = vec![
        client.callback(&fake_jwt("outro"), "st-1").await,
        client.callback(&refused, "st-1").await,
        client.exchange("st-1").await,
    ];
    assert_eq!(client.callback(&fake_jwt("st-1"), "st-1").await.0, 200);
    errors.push(client.callback(&fake_jwt("st-1"), "st-1").await);
    assert_eq!(client.exchange("st-1").await.0, 200);
    errors.push(client.exchange("st-1").await);
    errors.push(client.sign("at-1", &sample_pdf()).await);

    for (status, body) in errors {
        assert!(status >= 400, "{status} {body}");
        let text = body.to_string();
        for secret in [
            refused.as_str(),
            &fake_jwt("st-1"),
            &fake_jwt("outro"),
            "at-1",
        ] {
            assert!(!text.contains(secret), "{status} {text}");
        }
    }
}

/// POST cru no callback (sem o token de API), com `Content-Type` à escolha.
async fn raw_callback(base: &str, content_type: &str, body: Vec<u8>) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .post(format!("{base}/v1/birdid/callback"))
        .header("content-type", content_type)
        .body(body)
        .send()
        .await
        .unwrap();
    (
        resp.status().as_u16(),
        resp.json().await.unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn callback_accepts_json_body_under_any_content_type() {
    let bird = MockServer::start().await;
    mount_token(&bird, CPF).await;
    let client = started(&bird).await;

    let body = json!({ "token": fake_jwt("st-1"), "short_token": "st-1" }).to_string();
    let (status, resp) = raw_callback(&client.base, "text/plain", body.into_bytes()).await;
    assert_eq!(status, 200, "{resp}");
    assert_eq!(resp["status"], "ok");
    assert_eq!(client.poll_status("st-1").await, "approved");
}

#[tokio::test]
async fn callback_with_unreadable_body_is_400_and_calls_nothing() {
    let bird = MockServer::start().await;
    mount_token_for(&bird, &fake_jwt("st-1"), CPF, "at-1", 0).await;
    let client = started(&bird).await;

    for (content_type, body) in [
        ("text/plain", &b"isto nao e json"[..]),
        ("application/json", &b"{\"token\":"[..]),
        ("application/json", &b""[..]),
    ] {
        let (status, resp) = raw_callback(&client.base, content_type, body.to_vec()).await;
        assert_eq!(status, 400, "{resp}");
        assert_eq!(resp, json!({"error": "invalid body"}));
    }
    assert_eq!(token_calls(&bird.received_requests().await.unwrap()), 0);
    assert_eq!(client.poll_status("st-1").await, "pending");
}

#[tokio::test]
async fn oversized_callback_body_is_413() {
    let bird = MockServer::start().await;
    mount_token_for(&bird, &fake_jwt("st-1"), CPF, "at-1", 0).await;
    let client = started(&bird).await;

    let padding = "a".repeat(17 * 1024);
    let body =
        json!({ "token": fake_jwt("st-1"), "short_token": "st-1", "x": padding }).to_string();
    let (status, _) = raw_callback(&client.base, "application/json", body.into_bytes()).await;
    assert_eq!(status, 413);
    assert_eq!(token_calls(&bird.received_requests().await.unwrap()), 0);
    assert_eq!(client.poll_status("st-1").await, "pending");
}

#[tokio::test]
async fn caller_disconnecting_mid_exchange_does_not_lose_the_approval() {
    let bird = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({
                    "access_token": "at-1",
                    "token_type": "Bearer",
                    "expires_in": 604800,
                    "username": CPF,
                    "scope": "signature_session",
                }))
                .set_delay(std::time::Duration::from_millis(500)),
        )
        .expect(1)
        .mount(&bird)
        .await;
    let client = started(&bird).await;

    // Quem chama desiste antes de o Bird responder ao `oauth/token`.
    let impatient = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(100))
        .build()
        .unwrap();
    let result = impatient
        .post(format!("{}/v1/birdid/callback", client.base))
        .json(&json!({ "token": fake_jwt("st-1"), "short_token": "st-1" }))
        .send()
        .await;
    assert!(result.is_err(), "the caller should have timed out");

    // A troca segue na tarefa própria e grava a aprovação.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if client.poll_status("st-1").await == "approved" {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "approval was lost");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (status, token) = client.exchange("st-1").await;
    assert_eq!(status, 200, "{token}");
    assert_eq!(token["access_token"], "at-1");
}
