use assinador::{SafeWebConfig, SafeWebSigner, VidaasConfig, VidaasSigner};
use assinador_server::app::{router, AppState};
use base64::Engine;
use wiremock::matchers::{body_partial_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn spawn(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap(); });
    format!("http://{addr}")
}

fn safeweb_only(base_url: &str) -> AppState {
    AppState::new(
        None,
        Some(SafeWebSigner::new(SafeWebConfig {
            base_url: base_url.to_string(),
            client_id: "cid".into(),
            client_secret: "sec".into(),
            callback_url: "https://assinador.example/v1/safeweb/callback".into(),
        })),
    )
}

#[tokio::test]
async fn start_callback_poll_exchange_sign_round_trip() {
    let safeweb = MockServer::start().await;
    Mock::given(method("POST")).and(path("/authorize-ca"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"status": 200, "content": true})))
        .mount(&safeweb).await;
    Mock::given(method("POST")).and(path("/pwd_authorize"))
        .and(body_partial_json(serde_json::json!({"username": "12345678900", "password": "ICA-XYZ1234"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "sw-token", "token_type": "Bearer", "expires_in": 604800 })))
        .mount(&safeweb).await;
    Mock::given(method("POST")).and(path("/pades-signature/start")).and(header("authorization", "Bearer sw-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": "remote-1"})))
        .mount(&safeweb).await;
    Mock::given(method("POST")).and(path("/pades-signature/apply")).and(header("authorization", "Bearer sw-token"))
        .and(body_partial_json(serde_json::json!({"id": "remote-1", "alias": "receita", "signature_policy": 0})))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&safeweb).await;
    Mock::given(method("GET")).and(path("/pades-signature/finish")).and(query_param("documentId", "remote-1"))
        .and(header("authorization", "Bearer sw-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"content": "JVBERi0xLjcK"})))
        .mount(&safeweb).await;

    let base = spawn(safeweb_only(&safeweb.uri())).await;
    let http = reqwest::Client::new();

    let start: serde_json::Value = http.post(format!("{base}/v1/safeweb/auth/start"))
        .json(&serde_json::json!({"cpf": "12345678900"}))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(start["push_dispatched"], true);
    let state = start["state"].as_str().unwrap().to_string();

    let poll: serde_json::Value = http.get(format!("{base}/v1/safeweb/auth/poll"))
        .query(&[("state", &state)]).send().await.unwrap().json().await.unwrap();
    assert_eq!(poll["status"], "pending");

    // A SafeWeb chama o callback depois que o titular aprova no SafeID.
    let cb = http.post(format!("{base}/v1/safeweb/callback"))
        .json(&serde_json::json!({
            "identifierCA": "ICA-XYZ", "state": state,
            "expirationDate": "2027-01-01T00:00:00Z", "serialNumber": "SN-1"
        }))
        .send().await.unwrap();
    assert_eq!(cb.status(), 200);

    let poll: serde_json::Value = http.get(format!("{base}/v1/safeweb/auth/poll"))
        .query(&[("state", &state)]).send().await.unwrap().json().await.unwrap();
    assert_eq!(poll["status"], "approved");
    assert_eq!(poll["identifier_ca"], "ICA-XYZ");
    assert_eq!(poll["serial_number"], "SN-1");

    let exchange: serde_json::Value = http.post(format!("{base}/v1/safeweb/auth/exchange"))
        .json(&serde_json::json!({"cpf": "12345678900", "identifier_ca": "ICA-XYZ", "cert_password": "1234"}))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(exchange["access_token"], "sw-token");

    let pdf_b64 = base64::engine::general_purpose::STANDARD.encode(b"%PDF-1.7\n");
    let signed: serde_json::Value = http.post(format!("{base}/v1/sign"))
        .json(&serde_json::json!({
            "provider": "safeweb",
            "access_token": "sw-token",
            "documents": [{"id": "d1", "alias": "receita", "pdf_base64": pdf_b64}]
        }))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(signed["signed"][0]["id"], "d1");
    assert_eq!(signed["signed"][0]["pdf_base64"], "JVBERi0xLjcK");
}

#[tokio::test]
async fn callback_with_unknown_state_is_rejected() {
    let base = spawn(safeweb_only("http://unused.invalid")).await;
    let resp = reqwest::Client::new().post(format!("{base}/v1/safeweb/callback"))
        .json(&serde_json::json!({"identifierCA": "x", "state": "forged"}))
        .send().await.unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn unconfigured_provider_returns_400() {
    // Servidor só com VIDaaS: rotas SafeWeb e provider=safeweb recusam.
    let state = AppState::new(
        Some(VidaasSigner::new(VidaasConfig {
            base_url: "http://unused.invalid".into(), client_id: "c".into(), client_secret: "s".into(),
        })),
        None,
    );
    let base = spawn(state).await;
    let http = reqwest::Client::new();
    let resp = http.post(format!("{base}/v1/safeweb/auth/start"))
        .json(&serde_json::json!({"cpf": "1"})).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "provider_not_configured");

    let resp = http.post(format!("{base}/v1/sign"))
        .json(&serde_json::json!({"provider": "safeweb", "access_token": "t", "documents": []}))
        .send().await.unwrap();
    assert_eq!(resp.status(), 400);
}

async fn mock_authorize_ca(server: &MockServer, dispatched: bool) {
    Mock::given(method("POST")).and(path("/authorize-ca"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"status": 200, "content": dispatched})))
        .mount(server).await;
}

#[tokio::test]
async fn denial_is_reported_once_then_expired() {
    let safeweb = MockServer::start().await;
    mock_authorize_ca(&safeweb, false).await;
    let base = spawn(safeweb_only(&safeweb.uri())).await;
    let http = reqwest::Client::new();

    let start: serde_json::Value = http.post(format!("{base}/v1/safeweb/auth/start"))
        .json(&serde_json::json!({"cpf": "1"})).send().await.unwrap().json().await.unwrap();
    assert_eq!(start["push_dispatched"], false);
    let state = start["state"].as_str().unwrap().to_string();

    let cb = http.post(format!("{base}/v1/safeweb/callback"))
        .json(&serde_json::json!({"error": "user_denied", "state": state})).send().await.unwrap();
    assert_eq!(cb.status(), 200);
    // Um segundo callback não sobrescreve o resultado.
    let cb2 = http.post(format!("{base}/v1/safeweb/callback"))
        .json(&serde_json::json!({"identifierCA": "late", "state": state})).send().await.unwrap();
    assert_eq!(cb2.status(), 404);

    let poll = |s: String| { let http = http.clone(); let base = base.clone(); async move {
        http.get(format!("{base}/v1/safeweb/auth/poll")).query(&[("state", s)])
            .send().await.unwrap().json::<serde_json::Value>().await.unwrap()
    }};
    let first = poll(state.clone()).await;
    assert_eq!(first["status"], "denied");
    assert_eq!(first["reason"], "user_denied");
    assert_eq!(poll(state).await["status"], "expired");
}

#[tokio::test]
async fn provider_error_detail_does_not_echo_body() {
    let safeweb = MockServer::start().await;
    Mock::given(method("POST")).and(path("/authorize-ca"))
        .respond_with(ResponseTemplate::new(400).set_body_string("segredo-do-provedor"))
        .mount(&safeweb).await;
    let base = spawn(safeweb_only(&safeweb.uri())).await;
    let resp = reqwest::Client::new().post(format!("{base}/v1/safeweb/auth/start"))
        .json(&serde_json::json!({"cpf": "1"})).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    let body = resp.text().await.unwrap();
    assert!(!body.contains("segredo-do-provedor"), "{body}");
}

#[tokio::test]
async fn api_token_protects_everything_but_health_and_callback() {
    let safeweb = MockServer::start().await;
    mock_authorize_ca(&safeweb, true).await;
    let mut state = safeweb_only(&safeweb.uri());
    state.api_token = Some("s3cret".into());
    let base = spawn(state).await;
    let http = reqwest::Client::new();

    assert_eq!(reqwest::get(format!("{base}/health")).await.unwrap().status(), 200);
    let no_token = http.post(format!("{base}/v1/safeweb/auth/start"))
        .json(&serde_json::json!({"cpf": "1"})).send().await.unwrap();
    assert_eq!(no_token.status(), 401);
    let wrong = http.post(format!("{base}/v1/sign")).bearer_auth("nope")
        .json(&serde_json::json!({"access_token": "t", "documents": []})).send().await.unwrap();
    assert_eq!(wrong.status(), 401);

    let ok: serde_json::Value = http.post(format!("{base}/v1/safeweb/auth/start")).bearer_auth("s3cret")
        .json(&serde_json::json!({"cpf": "1"})).send().await.unwrap().json().await.unwrap();
    // O callback vem da SafeWeb, sem nosso token.
    let cb = http.post(format!("{base}/v1/safeweb/callback"))
        .json(&serde_json::json!({"identifierCA": "ica", "state": ok["state"]})).send().await.unwrap();
    assert_eq!(cb.status(), 200);
}

#[tokio::test]
async fn vidaas_routes_refuse_on_safeweb_only_server() {
    let base = spawn(safeweb_only("http://unused.invalid")).await;
    let resp = reqwest::Client::new().post(format!("{base}/v1/auth/start"))
        .json(&serde_json::json!({"cpf": "1"})).send().await.unwrap();
    assert_eq!(resp.status(), 400);
}
