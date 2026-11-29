//! O binário recusa subir com Bird ID configurado e sem `THEMIS_API_TOKEN`;
//! o nome antigo `ASSINADOR_API_TOKEN` ainda satisfaz a checagem.

use std::process::Command;

/// O binário com Bird ID configurado e o ambiente limpo; cada teste completa
/// as variáveis do token e do endereço.
fn server_with_birdid() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_themis-icp-server"));
    cmd.env_clear()
        .env("BIRDID_BASE_URL", "http://127.0.0.1:9")
        .env("BIRDID_PORTAL_URL", "http://127.0.0.1:9")
        .env("BIRDID_CLIENT_ID", "cid")
        .env("BIRDID_CLIENT_SECRET", "sec")
        .env(
            "BIRDID_CALLBACK_URL",
            "https://themis.example/v1/birdid/callback",
        );
    cmd
}

#[test]
fn birdid_without_api_token_refuses_to_start() {
    let output = server_with_birdid()
        .env("THEMIS_API_TOKEN", "")
        .env("ASSINADOR_API_TOKEN", "")
        // Se a checagem falhasse, o servidor tentaria ouvir aqui (porta
        // efêmera) em vez de travar o teste numa porta fixa.
        .env("THEMIS_BIND", "127.0.0.1:0")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("THEMIS_API_TOKEN"), "{stderr}");
}

#[test]
fn legacy_api_token_name_still_passes_the_birdid_check() {
    let output = server_with_birdid()
        .env("ASSINADOR_API_TOKEN", "segredo")
        // Endereço inválido: passada a checagem do Bird ID, o bind falha e o
        // processo sai sozinho, sem ficar ouvindo.
        .env("THEMIS_BIND", "endereco-invalido")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stderr.contains("Bird ID configurado sem"), "{stderr}");
    // Aviso de descontinuação (o tracing escreve no stdout).
    assert!(
        stdout.contains("ASSINADOR_API_TOKEN está descontinuada; use THEMIS_API_TOKEN"),
        "{stdout}"
    );
}
