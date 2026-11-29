//! O binário recusa subir com Bird ID configurado e sem `ASSINADOR_API_TOKEN`.

use std::process::Command;

#[test]
fn birdid_without_api_token_refuses_to_start() {
    let output = Command::new(env!("CARGO_BIN_EXE_assinador-server"))
        .env_clear()
        .env("BIRDID_BASE_URL", "http://127.0.0.1:9")
        .env("BIRDID_PORTAL_URL", "http://127.0.0.1:9")
        .env("BIRDID_CLIENT_ID", "cid")
        .env("BIRDID_CLIENT_SECRET", "sec")
        .env(
            "BIRDID_CALLBACK_URL",
            "https://assinador.example/v1/birdid/callback",
        )
        .env("ASSINADOR_API_TOKEN", "")
        // Se a checagem falhasse, o servidor tentaria ouvir aqui (porta
        // efêmera) em vez de travar o teste numa porta fixa.
        .env("ASSINADOR_BIND", "127.0.0.1:0")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ASSINADOR_API_TOKEN"), "{stderr}");
}
