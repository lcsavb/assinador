//! Configuração de acesso à API SafeWeb PSC.

use crate::error::SigningError;

/// URL base de produção da API OAuth da SafeWeb PSC.
pub const SAFEWEB_DEFAULT_BASE_URL: &str =
    "https://pscsafeweb.safewebpss.com.br/Service/Microservice/OAuth/api/v0/oauth";

/// Credenciais, endpoint e URL de callback da SafeWeb.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SafeWebConfig {
    pub base_url: String,
    pub client_id: String,
    pub client_secret: String,
    /// URL (pré-cadastrada na SafeWeb) que recebe o `identifierCA` quando o
    /// titular aprova no app SafeID.
    pub callback_url: String,
}

impl SafeWebConfig {
    pub fn new(
        base_url: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        callback_url: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            callback_url: callback_url.into(),
        }
    }

    /// Lê `SAFEWEB_BASE_URL` (opcional), `SAFEWEB_CLIENT_ID`,
    /// `SAFEWEB_CLIENT_SECRET` e `SAFEWEB_CALLBACK_URL` do ambiente.
    pub fn from_env() -> Result<Self, SigningError> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| SigningError::ConfigError(format!("{name} não definida")))
        };
        let base_url = std::env::var("SAFEWEB_BASE_URL")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| SAFEWEB_DEFAULT_BASE_URL.to_string());
        Ok(Self {
            base_url,
            client_id: var("SAFEWEB_CLIENT_ID")?,
            client_secret: var("SAFEWEB_CLIENT_SECRET")?,
            callback_url: var("SAFEWEB_CALLBACK_URL")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_env_errors_without_client_id() {
        std::env::remove_var("SAFEWEB_CLIENT_ID");
        let err = SafeWebConfig::from_env().unwrap_err();
        assert!(matches!(err, SigningError::ConfigError(_)));
    }
}
