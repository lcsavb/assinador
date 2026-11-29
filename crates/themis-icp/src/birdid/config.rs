//! Configuração de acesso à API Bird ID.

use std::fmt;

use crate::error::SigningError;

/// URL base de produção da API Bird ID (OAuth, certificados e assinatura).
pub const BIRDID_DEFAULT_BASE_URL: &str = "https://api.birdid.com.br";

/// URL de produção do portal Bird ID, que serve a autorização por QR code/push:
/// `oauth/start`, `oauth/notify` e `oauth/token`.
pub const BIRDID_DEFAULT_PORTAL_URL: &str = "https://portalapi.birdid.com.br";

/// Credenciais, endpoints e URL de callback do Bird ID.
///
/// `Debug` é manual: o `client_secret` aparece como `"***"`.
#[derive(Clone)]
#[non_exhaustive]
pub struct BirdIdConfig {
    pub api_base_url: String,
    pub portal_url: String,
    pub client_id: String,
    pub client_secret: String,
    /// URL (pré-cadastrada no Bird ID) que recebe o retorno quando o titular
    /// autoriza a sessão de assinatura.
    pub callback_url: String,
}

impl BirdIdConfig {
    pub fn new(
        api_base_url: impl Into<String>,
        portal_url: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        callback_url: impl Into<String>,
    ) -> Self {
        Self {
            api_base_url: api_base_url.into(),
            portal_url: portal_url.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            callback_url: callback_url.into(),
        }
    }

    /// Lê `BIRDID_BASE_URL` e `BIRDID_PORTAL_URL` (opcionais, mas juntas),
    /// `BIRDID_CLIENT_ID`, `BIRDID_CLIENT_SECRET` e `BIRDID_CALLBACK_URL`
    /// do ambiente.
    pub fn from_env() -> Result<Self, SigningError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Mesma regra, com a fonte das variáveis injetada (testável sem mexer no ambiente).
    ///
    /// Valores vazios contam como ausentes. As duas URLs andam juntas: sem
    /// nenhuma, vale produção; com só uma, é erro (evita misturar a API de
    /// homologação com o portal de produção, ou o contrário).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, SigningError> {
        let optional = |name: &str| get(name).filter(|v| !v.is_empty());
        let required = |name: &str| {
            optional(name).ok_or_else(|| SigningError::ConfigError(format!("{name} não definida")))
        };

        let (api_base_url, portal_url) =
            match (optional("BIRDID_BASE_URL"), optional("BIRDID_PORTAL_URL")) {
                (None, None) => (
                    BIRDID_DEFAULT_BASE_URL.to_string(),
                    BIRDID_DEFAULT_PORTAL_URL.to_string(),
                ),
                (Some(api), Some(portal)) => (api, portal),
                (Some(_), None) => {
                    return Err(partial_urls("BIRDID_BASE_URL", "BIRDID_PORTAL_URL"))
                }
                (None, Some(_)) => {
                    return Err(partial_urls("BIRDID_PORTAL_URL", "BIRDID_BASE_URL"))
                }
            };

        Ok(Self {
            api_base_url,
            portal_url,
            client_id: required("BIRDID_CLIENT_ID")?,
            client_secret: required("BIRDID_CLIENT_SECRET")?,
            callback_url: required("BIRDID_CALLBACK_URL")?,
        })
    }
}

fn partial_urls(set: &str, missing: &str) -> SigningError {
    SigningError::ConfigError(format!(
        "{set} definida sem {missing}: defina as duas (homologação) ou nenhuma (produção)"
    ))
}

impl fmt::Debug for BirdIdConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BirdIdConfig")
            .field("api_base_url", &self.api_base_url)
            .field("portal_url", &self.portal_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"***")
            .field("callback_url", &self.callback_url)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn required() -> HashMap<&'static str, &'static str> {
        HashMap::from([
            ("BIRDID_CLIENT_ID", "cid"),
            ("BIRDID_CLIENT_SECRET", "sec"),
            ("BIRDID_CALLBACK_URL", "https://example.test/callback"),
        ])
    }

    fn load(vars: &HashMap<&'static str, &'static str>) -> Result<BirdIdConfig, SigningError> {
        BirdIdConfig::from_lookup(|name| vars.get(name).map(|v| v.to_string()))
    }

    fn config_message(err: SigningError) -> String {
        match err {
            SigningError::ConfigError(msg) => msg,
            other => panic!("esperava ConfigError, veio {other:?}"),
        }
    }

    #[test]
    fn defaults_to_production_when_urls_are_absent() {
        let cfg = load(&required()).unwrap();
        assert_eq!(cfg.api_base_url, BIRDID_DEFAULT_BASE_URL);
        assert_eq!(cfg.portal_url, BIRDID_DEFAULT_PORTAL_URL);
        assert_eq!(cfg.api_base_url, "https://api.birdid.com.br");
        assert_eq!(cfg.portal_url, "https://portalapi.birdid.com.br");
        assert_eq!(cfg.client_id, "cid");
        assert_eq!(cfg.client_secret, "sec");
        assert_eq!(cfg.callback_url, "https://example.test/callback");
    }

    #[test]
    fn reads_both_urls_for_homologation() {
        let mut vars = required();
        vars.insert("BIRDID_BASE_URL", "https://apihom.birdid.com.br");
        vars.insert("BIRDID_PORTAL_URL", "https://portalapihom.birdid.com.br");
        let cfg = load(&vars).unwrap();
        assert_eq!(cfg.api_base_url, "https://apihom.birdid.com.br");
        assert_eq!(cfg.portal_url, "https://portalapihom.birdid.com.br");
    }

    #[test]
    fn setting_only_one_url_is_a_config_error() {
        let mut only_base = required();
        only_base.insert("BIRDID_BASE_URL", "https://apihom.birdid.com.br");
        let msg = config_message(load(&only_base).unwrap_err());
        assert!(msg.contains("BIRDID_PORTAL_URL"), "{msg}");

        let mut only_portal = required();
        only_portal.insert("BIRDID_PORTAL_URL", "https://portalapihom.birdid.com.br");
        let msg = config_message(load(&only_portal).unwrap_err());
        assert!(msg.contains("BIRDID_BASE_URL"), "{msg}");
    }

    #[test]
    fn missing_required_variable_names_it() {
        for name in [
            "BIRDID_CLIENT_ID",
            "BIRDID_CLIENT_SECRET",
            "BIRDID_CALLBACK_URL",
        ] {
            let mut vars = required();
            vars.remove(name);
            let msg = config_message(load(&vars).unwrap_err());
            assert!(msg.contains(name), "{name}: {msg}");
        }
    }

    #[test]
    fn empty_values_count_as_absent() {
        let mut vars = required();
        vars.insert("BIRDID_BASE_URL", "");
        vars.insert("BIRDID_PORTAL_URL", "");
        let cfg = load(&vars).unwrap();
        assert_eq!(cfg.api_base_url, BIRDID_DEFAULT_BASE_URL);
        assert_eq!(cfg.portal_url, BIRDID_DEFAULT_PORTAL_URL);

        // Uma URL vazia e a outra definida continua sendo configuração parcial.
        vars.insert("BIRDID_BASE_URL", "https://apihom.birdid.com.br");
        let msg = config_message(load(&vars).unwrap_err());
        assert!(msg.contains("BIRDID_PORTAL_URL"), "{msg}");

        let mut vars = required();
        vars.insert("BIRDID_CLIENT_SECRET", "");
        let msg = config_message(load(&vars).unwrap_err());
        assert!(msg.contains("BIRDID_CLIENT_SECRET"), "{msg}");
    }

    #[test]
    fn debug_does_not_print_the_secret() {
        let cfg = BirdIdConfig::new(
            BIRDID_DEFAULT_BASE_URL,
            BIRDID_DEFAULT_PORTAL_URL,
            "cid",
            "segredo-super-secreto",
            "https://example.test/callback",
        );
        let printed = format!("{cfg:?}");
        assert!(!printed.contains("segredo-super-secreto"), "{printed}");
        assert!(printed.contains("client_secret: \"***\""), "{printed}");
        assert!(printed.contains("cid"), "{printed}");
    }
}
