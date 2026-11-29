//! PAdES (PDF Advanced Electronic Signatures) no perfil AD-RB da ICP-Brasil.
//!
//! [`sign_documents`] prepara cada PDF, pede ao [`RawHashSigner`] (quem tem a
//! chave privada) as assinaturas de todos os hashes numa chamada só, confere
//! cada assinatura com o certificado e só então a embute. [`verify_integrity`]
//! confere uma assinatura já embutida.

mod cert;
mod cms;
mod pdf;
pub mod policy;
#[cfg(test)]
pub(crate) mod test_support;
mod verify;

use std::time::SystemTime;

use async_trait::async_trait;

pub use cert::SignerCertificate;
pub use policy::SignaturePolicy;
pub use verify::{verify_integrity, SignatureReport};

use crate::port::{DocumentSigningError, SignedDocument, UnsignedDocument};
use policy::PA_PADES_AD_RB_V1_3;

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

/// Conversão na fronteira do módulo: problema no PDF de **entrada** vira
/// [`DocumentSigningError::InvalidDocument`]; qualquer outro (assinatura que
/// não confere, CMS grande demais, certificado inutilizável) é falha do
/// **resultado** e vira [`DocumentSigningError::InvalidSignedDocument`].
impl From<PadesError> for DocumentSigningError {
    fn from(err: PadesError) -> Self {
        match err {
            PadesError::InvalidPdf(_) | PadesError::EncryptedPdf => {
                DocumentSigningError::InvalidDocument(err.to_string())
            }
            other => DocumentSigningError::InvalidSignedDocument(other.to_string()),
        }
    }
}

/// Um hash a assinar, com o documento de onde veio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashRequest {
    /// `id` do [`UnsignedDocument`].
    pub id: String,
    /// `alias` do [`UnsignedDocument`] (nome mostrado pelo PSC).
    pub alias: String,
    /// SHA-256 dos atributos assinados.
    pub hash: [u8; 32],
}

/// Quem tem a chave privada (o PSC). Recebe hashes SHA-256 e devolve as
/// assinaturas.
#[async_trait]
pub trait RawHashSigner: Send + Sync {
    /// Devolve, na ordem de `requests`, assinaturas RSA PKCS#1 v1.5 (bytes).
    async fn sign_sha256(
        &self,
        requests: &[HashRequest],
    ) -> Result<Vec<Vec<u8>>, DocumentSigningError>;
}

/// Assina `documents` em PAdES no perfil `profile`, com uma única chamada a
/// `signer` para o lote inteiro.
///
/// Toda assinatura devolvida é conferida com a chave pública de `certificate`
/// antes de ser embutida; se uma falhar, o lote inteiro falha. Os resultados
/// saem na ordem de entrada, com os mesmos `id`.
pub async fn sign_documents(
    signer: &dyn RawHashSigner,
    certificate: &SignerCertificate,
    profile: &PadesProfile,
    signing_time: SystemTime,
    documents: Vec<UnsignedDocument>,
) -> Result<Vec<SignedDocument>, DocumentSigningError> {
    if documents.is_empty() {
        return Ok(Vec::new());
    }
    // Sem chave RSA nenhuma assinatura conferiria: falha antes de gastar uma
    // chamada (e créditos) no PSC.
    if !certificate.has_rsa_key() {
        return Err(PadesError::UnsupportedKey.into());
    }

    // 1. Prepara cada PDF e calcula o hash a assinar. Os `SignedAttributes`
    //    carregam emissor e número de série do certificado no `Debug`: nunca
    //    registrar em log.
    let mut pending = Vec::with_capacity(documents.len());
    let mut requests = Vec::with_capacity(documents.len());
    for document in documents {
        let prepared = pdf::prepare(&document.pdf_bytes, profile, signing_time)?;
        let attrs = cms::SignedAttributes::build(&prepared.digest(), certificate, &profile.policy)?;
        requests.push(HashRequest {
            id: document.id.clone(),
            alias: document.alias,
            hash: attrs.sha256()?,
        });
        pending.push((document.id, prepared, attrs));
    }

    // 2. Uma chamada ao PSC para o lote inteiro.
    let signatures = signer.sign_sha256(&requests).await?;
    if signatures.len() != requests.len() {
        return Err(DocumentSigningError::InvalidSignedDocument(format!(
            "O provedor devolveu {} assinatura(s) para {} documento(s)",
            signatures.len(),
            requests.len()
        )));
    }

    // 3. `assemble` confere cada assinatura antes de montar o CMS; um erro
    //    em qualquer documento interrompe o `collect` e derruba o lote.
    pending
        .into_iter()
        .zip(signatures)
        .map(|((id, prepared, attrs), signature)| {
            let cms_der = cms::assemble(attrs, &signature, certificate)?;
            Ok(SignedDocument {
                id,
                signed_pdf_bytes: prepared.embed(&cms_der)?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::test_support::{
        fixed_time, sample_pdf, sample_pdf_xref_stream, test_certificate, TestKeySigner,
        WrongSigner,
    };
    use super::*;

    fn doc(id: &str, pdf_bytes: Vec<u8>) -> UnsignedDocument {
        UnsignedDocument {
            id: id.to_owned(),
            alias: format!("{id}.pdf"),
            pdf_bytes,
        }
    }

    async fn sign(
        signer: &dyn RawHashSigner,
        documents: Vec<UnsignedDocument>,
    ) -> Result<Vec<SignedDocument>, DocumentSigningError> {
        sign_documents(
            signer,
            &test_certificate(),
            &PadesProfile::ICP_BRASIL_AD_RB,
            fixed_time(),
            documents,
        )
        .await
    }

    /// Conta as chamadas e os hashes recebidos; delega ao [`TestKeySigner`].
    #[derive(Default)]
    struct CountingSigner {
        calls: AtomicUsize,
        hashes: AtomicUsize,
    }

    #[async_trait]
    impl RawHashSigner for CountingSigner {
        async fn sign_sha256(
            &self,
            requests: &[HashRequest],
        ) -> Result<Vec<Vec<u8>>, DocumentSigningError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.hashes.fetch_add(requests.len(), Ordering::SeqCst);
            TestKeySigner.sign_sha256(requests).await
        }
    }

    /// PSC que devolve uma assinatura a menos.
    struct ShortSigner;

    #[async_trait]
    impl RawHashSigner for ShortSigner {
        async fn sign_sha256(
            &self,
            requests: &[HashRequest],
        ) -> Result<Vec<Vec<u8>>, DocumentSigningError> {
            let mut all = TestKeySigner.sign_sha256(requests).await?;
            all.pop();
            Ok(all)
        }
    }

    #[tokio::test]
    async fn signs_and_verifies_with_a_local_key() {
        for (name, pdf) in [
            ("xref clássico", sample_pdf()),
            ("xref stream", sample_pdf_xref_stream()),
        ] {
            let signed = sign(&TestKeySigner, vec![doc("a", pdf)]).await.expect(name);
            assert_eq!(signed.len(), 1, "{name}");
            assert_eq!(signed[0].id, "a", "{name}");
            let report = verify_integrity(&signed[0].signed_pdf_bytes).expect(name);
            assert_eq!(report.filter, "PBAD_PAdES", "{name}");
            assert_eq!(report.sub_filter, "PBAD.PAdES", "{name}");
            assert!(report.covers_whole_file, "{name}");
            assert_eq!(
                report.policy_oid.as_deref(),
                Some("2.16.76.1.7.1.11.1.3"),
                "{name}"
            );
            assert_eq!(
                report.policy_hash,
                Some(PA_PADES_AD_RB_V1_3.hash_sha256.to_vec()),
                "{name}"
            );
            assert_eq!(report.signed_attribute_oids.len(), 4, "{name}");
            assert_eq!(
                report.signer_certificate_der,
                test_certificate().der(),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn etsi_profile_is_written_and_verifies() {
        let signed = sign_documents(
            &TestKeySigner,
            &test_certificate(),
            &PadesProfile::ETSI_CADES_AD_RB,
            fixed_time(),
            vec![doc("a", sample_pdf())],
        )
        .await
        .unwrap();
        let report = verify_integrity(&signed[0].signed_pdf_bytes).unwrap();
        assert_eq!(report.filter, "Adobe.PPKLite");
        assert_eq!(report.sub_filter, "ETSI.CAdES.detached");
    }

    #[tokio::test]
    async fn output_is_deterministic_for_a_fixed_time() {
        let first = sign(&TestKeySigner, vec![doc("a", sample_pdf())])
            .await
            .unwrap();
        let second = sign(&TestKeySigner, vec![doc("a", sample_pdf())])
            .await
            .unwrap();
        assert_eq!(first[0].signed_pdf_bytes, second[0].signed_pdf_bytes);
    }

    #[tokio::test]
    async fn a_wrong_signature_is_never_returned() {
        let err = sign(&WrongSigner, vec![doc("a", sample_pdf())])
            .await
            .unwrap_err();
        assert!(
            matches!(err, DocumentSigningError::InvalidSignedDocument(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn batch_keeps_order_and_ids() {
        let signer = CountingSigner::default();
        let ids = ["um", "dois", "tres"];
        let docs = ids.iter().map(|id| doc(id, sample_pdf())).collect();
        let signed = sign(&signer, docs).await.unwrap();
        let got: Vec<&str> = signed.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(got, ids);
        assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(signer.hashes.load(Ordering::SeqCst), 3);
        for d in &signed {
            verify_integrity(&d.signed_pdf_bytes).expect(&d.id);
        }
    }

    #[tokio::test]
    async fn signer_returning_the_wrong_count_is_an_error() {
        let docs = vec![doc("a", sample_pdf()), doc("b", sample_pdf())];
        let err = sign(&ShortSigner, docs).await.unwrap_err();
        assert!(
            matches!(err, DocumentSigningError::InvalidSignedDocument(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn invalid_input_pdf_maps_to_invalid_document() {
        let signer = CountingSigner::default();
        let err = sign(&signer, vec![doc("a", b"x".to_vec())])
            .await
            .unwrap_err();
        assert!(
            matches!(err, DocumentSigningError::InvalidDocument(_)),
            "{err:?}"
        );
        assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn empty_batch_returns_empty_without_calling_the_signer() {
        let signer = CountingSigner::default();
        let signed = sign(&signer, Vec::new()).await.unwrap();
        assert!(signed.is_empty());
        assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn signer_errors_pass_through_unchanged() {
        struct Offline;
        #[async_trait]
        impl RawHashSigner for Offline {
            async fn sign_sha256(
                &self,
                _: &[HashRequest],
            ) -> Result<Vec<Vec<u8>>, DocumentSigningError> {
                Err(DocumentSigningError::NetworkError("fora do ar".into()))
            }
        }
        let err = sign(&Offline, vec![doc("a", sample_pdf())])
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DocumentSigningError::NetworkError(m) if m == "fora do ar"),
            "{err:?}"
        );
    }

    #[test]
    fn pades_errors_split_between_input_and_result() {
        let input = [PadesError::InvalidPdf("x".into()), PadesError::EncryptedPdf];
        for err in input {
            let shown = err.to_string();
            assert!(
                matches!(DocumentSigningError::from(err), DocumentSigningError::InvalidDocument(m) if m == shown)
            );
        }
        let result = [
            PadesError::SignatureMismatch,
            PadesError::InvalidCertificate("chave".into()),
            PadesError::UnsupportedKey,
            PadesError::CmsTooLarge {
                len: 2,
                reserved: 1,
            },
            PadesError::Encoding("x".into()),
            PadesError::NoSignature,
            PadesError::DigestMismatch,
        ];
        for err in result {
            let shown = err.to_string();
            assert!(
                matches!(DocumentSigningError::from(err), DocumentSigningError::InvalidSignedDocument(m) if m == shown)
            );
        }
    }

    #[tokio::test]
    async fn non_rsa_certificate_fails_before_calling_the_signer() {
        use const_oid::ObjectIdentifier;
        use der::Encode;

        let mut parsed = test_certificate().parsed().clone();
        // id-ecPublicKey: a chave deixa de ser RSA.
        parsed.tbs_certificate.subject_public_key_info.algorithm.oid =
            ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
        let ec = SignerCertificate::from_der(&parsed.to_der().unwrap()).unwrap();
        let signer = CountingSigner::default();
        let err = sign_documents(
            &signer,
            &ec,
            &PadesProfile::ICP_BRASIL_AD_RB,
            fixed_time(),
            vec![doc("a", sample_pdf())],
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, DocumentSigningError::InvalidSignedDocument(m)
                if *m == PadesError::UnsupportedKey.to_string()),
            "{err:?}"
        );
        assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    }
}
