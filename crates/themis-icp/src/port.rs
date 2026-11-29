//! Porta de assinatura de documentos (interface da camada de aplicação).
//!
//! Abstrai a assinatura digital entre provedores (VIDaaS, SafeWeb…).

use async_trait::async_trait;
use thiserror::Error;

use crate::error::Rejection;

/// Documento a ser assinado.
#[derive(Debug, Clone)]
pub struct UnsignedDocument {
    pub id: String,
    pub alias: String,
    pub pdf_bytes: Vec<u8>,
}

/// Resultado assinado.
#[derive(Debug, Clone)]
pub struct SignedDocument {
    pub id: String,
    pub signed_pdf_bytes: Vec<u8>,
}

/// Falha ao assinar. O `Display` é a mensagem em português, sem prefixo; o
/// corpo de uma resposta do provedor fica só na `Rejection`.
#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum DocumentSigningError {
    #[error("{0}")]
    ProviderError(String),
    #[error("{0}")]
    InvalidSignedDocument(String),
    #[error("{0}")]
    NetworkError(String),
    /// Token do titular recusado (SafeWeb 401/403): expirado ou revogado.
    #[error("Não autorizado pelo provedor de assinatura")]
    AuthenticationError(Rejection),
    /// O provedor respondeu com status HTTP de erro. Mesma classe de
    /// `ProviderError` (não é falha de rede nem de autenticação); separado só
    /// para expor status e corpo, que fica fora do `Display`.
    #[error("{0}")]
    Rejected(Rejection),
    /// PDF de entrada ilegível, criptografado ou não suportado.
    #[error("{0}")]
    InvalidDocument(String),
    /// Bird ID: uso do certificado recusado por falta de créditos (ou sessão expirada).
    #[error("O Bird ID recusou o uso do certificado: créditos de assinatura vencidos ou insuficientes (ou sessão expirada)")]
    InsufficientCredits(Rejection),
}

#[async_trait]
pub trait DocumentSigningPort: Send + Sync {
    /// Assina um ou mais PDFs. Retorna os documentos assinados na mesma ordem.
    async fn sign_documents(
        &self,
        access_token: &str,
        documents: Vec<UnsignedDocument>,
    ) -> Result<Vec<SignedDocument>, DocumentSigningError>;

    /// Nome do provedor (ex.: "VIDaaS") para trilha de auditoria.
    fn provider_name(&self) -> &'static str;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_portuguese_without_prefix_or_body() {
        let rejection = || Rejection::new("pades-signature/start", 401, "CPF 12345678900");
        let cases = [
            (DocumentSigningError::ProviderError("Provedor não configurado: safeweb".into()), "Provedor não configurado: safeweb"),
            (DocumentSigningError::InvalidSignedDocument("PDF inválido".into()), "PDF inválido"),
            (DocumentSigningError::NetworkError("Erro de comunicação".into()), "Erro de comunicação"),
            (DocumentSigningError::AuthenticationError(rejection()), "Não autorizado pelo provedor de assinatura"),
            (
                DocumentSigningError::Rejected(rejection()),
                "Provedor de assinatura recusou pades-signature/start (HTTP 401)",
            ),
        ];
        for (err, shown) in cases {
            assert_eq!(err.to_string(), shown);
            assert!(!format!("{err:?}").contains("12345678900"), "{err:?}");
        }
    }

    #[test]
    fn display_of_new_variants_is_portuguese() {
        let cases = [
            (
                DocumentSigningError::InvalidDocument("PDF criptografado não pode ser assinado".into()),
                "PDF criptografado não pode ser assinado",
            ),
            (
                DocumentSigningError::InsufficientCredits(Rejection::new("signature", 401, "CPF 12345678900")),
                "O Bird ID recusou o uso do certificado: créditos de assinatura vencidos ou insuficientes (ou sessão expirada)",
            ),
        ];
        for (err, shown) in cases {
            assert_eq!(err.to_string(), shown);
            assert!(!format!("{err:?}").contains("12345678900"), "{err:?}");
        }
    }
}
