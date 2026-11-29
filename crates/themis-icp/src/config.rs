//! Configuração de acesso à API VIDaaS.

use crate::error::SigningError;

/// URL base de produção da API VIDaaS.
pub const VIDAAS_DEFAULT_BASE_URL: &str = "https://certificado.vidaas.com.br";

/// Credenciais e endpoint da API VIDaaS.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VidaasConfig {
    pub base_url: String,
    pub client_id: String,
    pub client_secret: String,
}

impl VidaasConfig {
    pub fn new(base_url: impl Into<String>, client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self { base_url: base_url.into(), client_id: client_id.into(), client_secret: client_secret.into() }
    }

    /// Lê `VIDAAS_BASE_URL` (opcional), `VIDAAS_CLIENT_ID` e
    /// `VIDAAS_CLIENT_SECRET` do ambiente.
    pub fn from_env() -> Result<Self, SigningError> {
        let base_url = std::env::var("VIDAAS_BASE_URL")
            .unwrap_or_else(|_| VIDAAS_DEFAULT_BASE_URL.to_string());
        let client_id = std::env::var("VIDAAS_CLIENT_ID")
            .map_err(|_| SigningError::ConfigError("VIDAAS_CLIENT_ID não definida".to_string()))?;
        let client_secret = std::env::var("VIDAAS_CLIENT_SECRET")
            .map_err(|_| SigningError::ConfigError("VIDAAS_CLIENT_SECRET não definida".to_string()))?;
        Ok(Self { base_url, client_id, client_secret })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_env_errors_without_client_id() {
        // SAFETY: single-threaded test; ensure the var is absent.
        std::env::remove_var("VIDAAS_CLIENT_ID");
        std::env::remove_var("VIDAAS_CLIENT_SECRET");
        let err = VidaasConfig::from_env().unwrap_err();
        assert!(matches!(err, SigningError::ConfigError(_)));
    }
}
