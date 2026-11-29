//! Amostras PAdES para conferir em ferramentas externas (pdfsig, ITI, Adobe).
//!
//! `PADES_SAMPLES_DIR=/tmp/amostras cargo test -p themis-icp --test pades_samples`
//! grava `icp-brasil.pdf` e `etsi.pdf` nesse diretório. Sem a variável o teste
//! não faz nada.
//!
//! Este teste não enxerga o `test_support` do crate (é `#[cfg(test)]` lá
//! dentro), então tem o próprio PSC de mentira, com a chave de `tests/fixtures`.

use std::path::PathBuf;
use std::time::SystemTime;

use themis_icp::pades::sign_documents;
use themis_icp::{
    verify_integrity, DocumentSigningError, HashRequest, PadesProfile, RawHashSigner,
    SignerCertificate, UnsignedDocument,
};
use async_trait::async_trait;
use lopdf::content::{Content, Operation};
use lopdf::{dictionary, Document, Object, Stream};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::hazmat::PrehashSigner;
use rsa::signature::SignatureEncoding;
use rsa::RsaPrivateKey;
use sha2::Sha256;

const SIGNER_PEM: &str = include_str!("fixtures/test-signer.cert.pem");
const SIGNER_KEY_PK8: &[u8] = include_bytes!("fixtures/test-signer.key.pk8");

/// PSC local: assina cada hash com a chave de teste.
struct FixtureKeySigner(SigningKey<Sha256>);

#[async_trait]
impl RawHashSigner for FixtureKeySigner {
    async fn sign_sha256(
        &self,
        requests: &[HashRequest],
    ) -> Result<Vec<Vec<u8>>, DocumentSigningError> {
        requests
            .iter()
            .map(|r| {
                self.0
                    .sign_prehash(&r.hash)
                    .map(|s| s.to_vec())
                    .map_err(|e| DocumentSigningError::ProviderError(e.to_string()))
            })
            .collect()
    }
}

/// PDF de uma página com um texto curto.
fn input_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 24.into()]),
            Operation::new("Td", vec![100.into(), 600.into()]),
            Operation::new("Tj", vec![Object::string_literal("Amostra PAdES")]),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(
        dictionary! {},
        content.encode().expect("conteúdo"),
    ));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        }),
    );
    let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("salvar PDF");
    out
}

/// Com PADES_SAMPLES_DIR definido, grava icp-brasil.pdf e etsi.pdf nesse diretório.
#[tokio::test]
async fn writes_samples_for_external_tools() {
    let Some(dir) = std::env::var_os("PADES_SAMPLES_DIR").map(PathBuf::from) else {
        return;
    };
    std::fs::create_dir_all(&dir).expect("criar diretório das amostras");

    let key = RsaPrivateKey::from_pkcs8_der(SIGNER_KEY_PK8).expect("chave de teste");
    let signer = FixtureKeySigner(SigningKey::<Sha256>::new(key));
    let certificate = SignerCertificate::from_pem(SIGNER_PEM).expect("certificado de teste");

    for (file, profile) in [
        ("icp-brasil.pdf", PadesProfile::ICP_BRASIL_AD_RB),
        ("etsi.pdf", PadesProfile::ETSI_CADES_AD_RB),
    ] {
        let document = UnsignedDocument {
            id: file.to_owned(),
            alias: file.to_owned(),
            pdf_bytes: input_pdf(),
        };
        let signed = sign_documents(
            &signer,
            &certificate,
            &profile,
            SystemTime::now(),
            vec![document],
        )
        .await
        .expect(file)
        .remove(0);
        let report = verify_integrity(&signed.signed_pdf_bytes).expect(file);
        assert!(report.covers_whole_file, "{file}");
        assert_eq!(report.sub_filter, profile.sub_filter, "{file}");
        std::fs::write(dir.join(file), &signed.signed_pdf_bytes).expect("gravar amostra");
    }
}
