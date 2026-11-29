//! Utilitários de teste: a chave privada local que faz o papel do PSC.
//!
//! A chave e o certificado são os fixtures autoassinados de
//! `tests/fixtures/` (sem valor algum). Assinar com chave privada só existe
//! aqui, em código de teste: a biblioteca apenas **confere** assinaturas.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use rsa::pkcs1v15::{Pkcs1v15Sign, SigningKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::hazmat::PrehashSigner;
use rsa::signature::SignatureEncoding;
use rsa::RsaPrivateKey;
use sha2::Sha256;

use super::{HashRequest, RawHashSigner, SignerCertificate};
use crate::port::DocumentSigningError;

const SIGNER_PEM: &str = include_str!("../../tests/fixtures/test-signer.cert.pem");
const SIGNER_KEY_PK8: &[u8] = include_bytes!("../../tests/fixtures/test-signer.key.pk8");

/// Certificado do signatário de teste.
pub(crate) fn test_certificate() -> SignerCertificate {
    SignerCertificate::from_pem(SIGNER_PEM).expect("fixture test-signer.cert.pem")
}

fn private_key() -> RsaPrivateKey {
    RsaPrivateKey::from_pkcs8_der(SIGNER_KEY_PK8).expect("fixture test-signer.key.pk8")
}

/// Faz o papel do PSC: recebe o hash SHA-256 e devolve PKCS#1 v1.5.
pub(crate) fn sign_hash_with_test_key(hash: &[u8; 32]) -> Vec<u8> {
    SigningKey::<Sha256>::new(private_key())
        .sign_prehash(hash)
        .expect("assinatura PKCS#1 v1.5")
        .to_vec()
}

/// Um PSC mal configurado: PKCS#1 v1.5 sobre o hash **sem** o `DigestInfo`
/// (o prefixo DER que diz "isto é um SHA-256").
pub(crate) fn sign_bare_hash_without_digest_info(hash: &[u8; 32]) -> Vec<u8> {
    private_key()
        .sign(Pkcs1v15Sign::new_unprefixed(), hash)
        .expect("assinatura sem DigestInfo")
}

/// Instante fixo dos testes: 2026-11-29T12:00:00Z.
///
/// Uma função, não um `const`: somar `Duration` a `SystemTime` não é `const fn`.
pub(crate) fn fixed_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_795_953_600)
}

/// PSC de teste: assina cada hash com a chave local.
pub(crate) struct TestKeySigner;

#[async_trait]
impl RawHashSigner for TestKeySigner {
    async fn sign_sha256(
        &self,
        requests: &[HashRequest],
    ) -> Result<Vec<Vec<u8>>, DocumentSigningError> {
        Ok(requests
            .iter()
            .map(|r| sign_hash_with_test_key(&r.hash))
            .collect())
    }
}

/// PSC defeituoso: devolve 256 bytes de zeros para cada hash.
pub(crate) struct WrongSigner;

#[async_trait]
impl RawHashSigner for WrongSigner {
    async fn sign_sha256(
        &self,
        requests: &[HashRequest],
    ) -> Result<Vec<Vec<u8>>, DocumentSigningError> {
        Ok(requests.iter().map(|_| vec![0; 256]).collect())
    }
}

/// Monta um documento de duas páginas, cada uma com um texto curto.
fn two_page_document() -> lopdf::Document {
    use lopdf::content::{Content, Operation};
    use lopdf::{dictionary, Document, Object, Stream};

    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });
    let mut kids = Vec::new();
    for text in ["Pagina 1", "Pagina 2"] {
        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec!["F1".into(), 24.into()]),
                Operation::new("Td", vec![100.into(), 600.into()]),
                Operation::new("Tj", vec![Object::string_literal(text)]),
                Operation::new("ET", vec![]),
            ],
        };
        let content_id = doc.add_object(Stream::new(
            dictionary! {},
            content.encode().expect("conteúdo da página"),
        ));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
        });
        kids.push(page_id.into());
    }
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => kids,
            "Count" => 2,
            "Resources" => resources_id,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    doc
}

/// PDF de 2 páginas com tabela xref clássica.
pub(crate) fn sample_pdf() -> Vec<u8> {
    let mut out = Vec::new();
    two_page_document()
        .save_to(&mut out)
        .expect("salvar PDF de teste");
    out
}

/// O mesmo documento salvo com xref stream (e object streams).
pub(crate) fn sample_pdf_xref_stream() -> Vec<u8> {
    let mut out = Vec::new();
    two_page_document()
        .save_modern(&mut out)
        .expect("salvar PDF de teste (xref stream)");
    out
}

/// PDF com `/AcroForm` indireto (um campo de texto) e `/Annots` indireto na
/// página 1, contendo o widget desse campo.
pub(crate) fn sample_pdf_with_acroform() -> Vec<u8> {
    use lopdf::{dictionary, Object};

    let mut doc = two_page_document();
    let page1 = *doc.get_pages().get(&1).expect("página 1");
    let field_id = doc.add_object(dictionary! {
        "Type" => "Annot",
        "Subtype" => "Widget",
        "FT" => "Tx",
        "T" => Object::string_literal("Nome"),
        "Rect" => vec![100.into(), 100.into(), 300.into(), 120.into()],
        "P" => page1,
    });
    let annots_id = doc.add_object(Object::Array(vec![field_id.into()]));
    let fields_id = doc.add_object(Object::Array(vec![field_id.into()]));
    let acroform_id = doc.add_object(dictionary! { "Fields" => fields_id });
    doc.get_dictionary_mut(page1)
        .expect("página 1")
        .set("Annots", annots_id);
    let catalog_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .expect("Root");
    doc.get_dictionary_mut(catalog_id)
        .expect("catálogo")
        .set("AcroForm", acroform_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("salvar PDF com AcroForm");
    out
}
