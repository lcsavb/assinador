//! Microserviço HTTP que expõe a assinatura VIDaaS, SafeWeb e Bird ID.

use themis_icp::{
    BirdIdConfig, BirdIdSigner, SafeWebConfig, SafeWebSigner, SigningError, VidaasConfig, VidaasSigner,
};
use themis_icp_server::app::{
    check_birdid_api_token, env_with_fallback, env_with_fallback_keep_empty, router, AppState,
    API_TOKEN_VAR, BIND_VAR, LEGACY_API_TOKEN_VAR, LEGACY_BIND_VAR,
};

/// Fonte real das variáveis.
fn os_env(var: &str) -> Option<String> {
    std::env::var(var).ok()
}

/// Avisos da leitura com fallback (uma vez, aqui na inicialização): o nome
/// antigo está descontinuado; e, se os dois nomes estiverem definidos com
/// valores diferentes, o antigo foi ignorado. Os valores não vão para o log.
fn warn_legacy(found: Option<(String, &str)>, name: &str, legacy: &str) -> Option<String> {
    let (value, from) = found?;
    if from == legacy {
        tracing::warn!("{legacy} está descontinuada; use {name}");
    } else if os_env(legacy).is_some_and(|old| !old.is_empty() && old != value) {
        tracing::warn!("{name} e {legacy} definidas com valores diferentes; vale {name}");
    }
    Some(value)
}

/// Lê a configuração de um provedor. Ausente (nenhuma variável definida) vira
/// `None`; configuração parcial é erro, para não desligar o provedor em silêncio.
fn load<T>(
    name: &str,
    vars: &[&str],
    from_env: impl FnOnce() -> Result<T, SigningError>,
) -> Result<Option<T>, Box<dyn std::error::Error>> {
    let any_set = vars.iter().any(|v| std::env::var(v).is_ok_and(|s| !s.is_empty()));
    if !any_set {
        return Ok(None);
    }
    from_env().map(Some).map_err(|e| format!("configuração {name} incompleta: {e}").into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let vidaas = load("VIDaaS", &["VIDAAS_CLIENT_ID", "VIDAAS_CLIENT_SECRET"], VidaasConfig::from_env)?
        .map(VidaasSigner::new);
    let safeweb = load(
        "SafeWeb",
        &["SAFEWEB_CLIENT_ID", "SAFEWEB_CLIENT_SECRET", "SAFEWEB_CALLBACK_URL"],
        SafeWebConfig::from_env,
    )?
    .map(SafeWebSigner::new);
    let birdid = load(
        "Bird ID",
        &[
            "BIRDID_CLIENT_ID",
            "BIRDID_CLIENT_SECRET",
            "BIRDID_CALLBACK_URL",
            "BIRDID_BASE_URL",
            "BIRDID_PORTAL_URL",
        ],
        BirdIdConfig::from_env,
    )?
    .map(BirdIdSigner::new);
    if vidaas.is_none() && safeweb.is_none() && birdid.is_none() {
        return Err("nenhum provedor configurado: defina VIDAAS_CLIENT_ID/VIDAAS_CLIENT_SECRET \
                    e/ou SAFEWEB_CLIENT_ID/SAFEWEB_CLIENT_SECRET/SAFEWEB_CALLBACK_URL \
                    e/ou BIRDID_CLIENT_ID/BIRDID_CLIENT_SECRET/BIRDID_CALLBACK_URL"
            .into());
    }
    let api_token = warn_legacy(
        env_with_fallback(API_TOKEN_VAR, LEGACY_API_TOKEN_VAR, os_env),
        API_TOKEN_VAR,
        LEGACY_API_TOKEN_VAR,
    );
    check_birdid_api_token(birdid.is_some(), api_token.as_deref())?;
    tracing::info!(
        vidaas = vidaas.is_some(),
        safeweb = safeweb.is_some(),
        birdid = birdid.is_some(),
        api_token = api_token.is_some(),
        "provedores configurados"
    );

    let mut state = AppState::new(vidaas, safeweb);
    if let Some(signer) = birdid {
        state = state.with_birdid(signer);
    }
    state.api_token = api_token;

    // Vazio não é "ausente" aqui: um endereço vazio falha no bind, como antes.
    let addr = warn_legacy(
        env_with_fallback_keep_empty(BIND_VAR, LEGACY_BIND_VAR, os_env),
        BIND_VAR,
        LEGACY_BIND_VAR,
    )
    .unwrap_or_else(|| "0.0.0.0:8080".to_string());
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("themis-icp-server ouvindo em {addr}");
    axum::serve(listener, router(state)).await?;
    Ok(())
}
