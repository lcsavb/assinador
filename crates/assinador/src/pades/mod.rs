//! PAdES (PDF Advanced Electronic Signatures) no perfil AD-RB da ICP-Brasil.

mod cert;
#[cfg_attr(not(test), allow(dead_code))] // usado a partir da Tarefa 6
mod cms;
pub mod policy;
#[cfg(test)]
pub(crate) mod test_support;

pub use cert::SignerCertificate;

/// Erros ao preparar, montar ou conferir uma assinatura PAdES.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum PadesError {
    #[error("PDF inválido ou não suportado: {0}")]
    InvalidPdf(String),
    #[error("PDF criptografado não pode ser assinado")]
    EncryptedPdf,
    #[error("Certificado inválido: {0}")]
    InvalidCertificate(String),
    #[error("Somente chaves RSA são suportadas")]
    UnsupportedKey,
    #[error("A assinatura devolvida não confere com o certificado")]
    SignatureMismatch,
    #[error("Assinatura de {len} bytes não cabe no espaço reservado ({reserved} bytes)")]
    CmsTooLarge { len: usize, reserved: usize },
    #[error("Falha ao codificar a assinatura: {0}")]
    Encoding(String),
    #[error("O PDF não contém assinatura")]
    NoSignature,
    #[error("O resumo do documento não confere com a assinatura")]
    DigestMismatch,
}
