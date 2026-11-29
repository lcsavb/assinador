//! Despachante de assinatura — roteia para o adaptador do provedor correto.

use std::sync::Arc;

use crate::port::{DocumentSigningError, DocumentSigningPort};

#[derive(Default)]
pub struct SigningDispatcher {
    vidaas: Option<Arc<dyn DocumentSigningPort>>,
    safeweb: Option<Arc<dyn DocumentSigningPort>>,
    birdid: Option<Arc<dyn DocumentSigningPort>>,
}

impl SigningDispatcher {
    /// Despachante só com VIDaaS (atalho para `default().with_vidaas(..)`).
    pub fn new(vidaas: Arc<dyn DocumentSigningPort>) -> Self {
        Self::default().with_vidaas(vidaas)
    }

    pub fn with_vidaas(mut self, signer: Arc<dyn DocumentSigningPort>) -> Self {
        self.vidaas = Some(signer);
        self
    }

    pub fn with_safeweb(mut self, signer: Arc<dyn DocumentSigningPort>) -> Self {
        self.safeweb = Some(signer);
        self
    }

    pub fn with_birdid(mut self, signer: Arc<dyn DocumentSigningPort>) -> Self {
        self.birdid = Some(signer);
        self
    }

    /// `provider`: `"vidaas"`, `"safeweb"` ou `"birdid"`.
    pub fn get_signer(
        &self,
        provider: &str,
    ) -> Result<&Arc<dyn DocumentSigningPort>, DocumentSigningError> {
        let slot = match provider {
            "vidaas" => &self.vidaas,
            "safeweb" => &self.safeweb,
            "birdid" => &self.birdid,
            _ => {
                return Err(DocumentSigningError::ProviderError(format!(
                    "Provedor de certificado desconhecido: {provider}"
                )))
            }
        };
        slot.as_ref().ok_or_else(|| {
            DocumentSigningError::ProviderError(format!("Provedor não configurado: {provider}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::port::{SignedDocument, UnsignedDocument};
    use async_trait::async_trait;

    struct StubSigner(&'static str);

    #[async_trait]
    impl DocumentSigningPort for StubSigner {
        async fn sign_documents(
            &self,
            _access_token: &str,
            _documents: Vec<UnsignedDocument>,
        ) -> Result<Vec<SignedDocument>, DocumentSigningError> {
            Ok(vec![])
        }
        fn provider_name(&self) -> &'static str {
            self.0
        }
    }

    #[test]
    fn routes_known_providers() {
        let d = SigningDispatcher::new(Arc::new(StubSigner("VIDaaS")))
            .with_safeweb(Arc::new(StubSigner("SafeWeb")));
        assert_eq!(d.get_signer("vidaas").unwrap().provider_name(), "VIDaaS");
        assert_eq!(d.get_signer("safeweb").unwrap().provider_name(), "SafeWeb");
    }

    #[test]
    fn rejects_unknown_or_unconfigured_provider() {
        let d = SigningDispatcher::new(Arc::new(StubSigner("VIDaaS")));
        assert!(matches!(d.get_signer("bogus"), Err(DocumentSigningError::ProviderError(_))));
        assert!(matches!(d.get_signer("safeweb"), Err(DocumentSigningError::ProviderError(_))));
    }

    #[test]
    fn routes_birdid() {
        let d = SigningDispatcher::new(Arc::new(StubSigner("VIDaaS")))
            .with_safeweb(Arc::new(StubSigner("SafeWeb")))
            .with_birdid(Arc::new(StubSigner("BirdID")));
        assert_eq!(d.get_signer("birdid").unwrap().provider_name(), "BirdID");
        // Os outros continuam onde estavam.
        assert_eq!(d.get_signer("vidaas").unwrap().provider_name(), "VIDaaS");
        assert_eq!(d.get_signer("safeweb").unwrap().provider_name(), "SafeWeb");
    }

    #[test]
    fn rejects_unconfigured_birdid() {
        let d = SigningDispatcher::new(Arc::new(StubSigner("VIDaaS")));
        let Err(DocumentSigningError::ProviderError(message)) = d.get_signer("birdid") else {
            panic!("birdid sem configuração deveria falhar");
        };
        assert_eq!(message, "Provedor não configurado: birdid");
    }
}
