//! Microserviço HTTP que expõe a assinatura VIDaaS e SafeWeb.

use assinador::{SafeWebConfig, SafeWebSigner, VidaasConfig, VidaasSigner};
use assinador_server::app::{router, AppState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    // Cada provedor sobe se suas variáveis estiverem presentes.
    let vidaas = VidaasConfig::from_env().ok().map(VidaasSigner::new);
    let safeweb = SafeWebConfig::from_env().ok().map(SafeWebSigner::new);
    if vidaas.is_none() && safeweb.is_none() {
        return Err("nenhum provedor configurado: defina VIDAAS_CLIENT_ID/VIDAAS_CLIENT_SECRET \
                    e/ou SAFEWEB_CLIENT_ID/SAFEWEB_CLIENT_SECRET/SAFEWEB_CALLBACK_URL"
            .into());
    }
    tracing::info!(vidaas = vidaas.is_some(), safeweb = safeweb.is_some(), "provedores configurados");

    let mut state = AppState::new(vidaas, safeweb);
    state.api_token = std::env::var("ASSINADOR_API_TOKEN").ok();

    let addr = std::env::var("ASSINADOR_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("assinador-server ouvindo em {addr}");
    axum::serve(listener, router(state)).await?;
    Ok(())
}
