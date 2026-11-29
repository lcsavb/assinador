//! PAdES (PDF Advanced Electronic Signatures) no perfil AD-RB da ICP-Brasil.

mod cert;
#[cfg_attr(not(test), allow(dead_code))] // usado a partir da Tarefa 6
mod cms;
#[cfg_attr(not(test), allow(dead_code))] // usado a partir da Tarefa 6
mod pdf;
pub mod policy;
#[cfg(test)]
pub(crate) mod test_support;

pub use cert::SignerCertificate;

use policy::{SignaturePolicy, PA_PADES_AD_RB_V1_3};

/// Como a assinatura se identifica no PDF (`/Filter` e `/SubFilter` do
/// dicionário de assinatura) e qual política vai nos atributos assinados.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PadesProfile {
    /// Valor de `/Filter` (o tratador de assinatura preferido).
    pub filter: &'static str,
    /// Valor de `/SubFilter` (o formato da assinatura).
    pub sub_filter: &'static str,
    /// Política de assinatura da ICP-Brasil.
    pub policy: SignaturePolicy,
}

impl PadesProfile {
    /// Perfil ICP-Brasil, igual ao da Valid: `/PBAD_PAdES` + `/PBAD.PAdES`.
    pub const ICP_BRASIL_AD_RB: Self = Self {
        filter: "PBAD_PAdES",
        sub_filter: "PBAD.PAdES",
        policy: PA_PADES_AD_RB_V1_3,
    };

    /// Alternativa ETSI: `/Adobe.PPKLite` + `/ETSI.CAdES.detached`, com a
    /// mesma política AD-RB nos atributos assinados.
    pub const ETSI_CADES_AD_RB: Self = Self {
        filter: "Adobe.PPKLite",
        sub_filter: "ETSI.CAdES.detached",
        policy: PA_PADES_AD_RB_V1_3,
    };
}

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
