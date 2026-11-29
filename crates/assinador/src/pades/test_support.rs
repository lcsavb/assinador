//! Utilitários de teste: a chave privada local que faz o papel do PSC.
//!
//! A chave e o certificado são os fixtures autoassinados de
//! `tests/fixtures/` (sem valor algum). Assinar com chave privada só existe
//! aqui, em código de teste: a biblioteca apenas **confere** assinaturas.

use rsa::pkcs1v15::{Pkcs1v15Sign, SigningKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::hazmat::PrehashSigner;
use rsa::signature::SignatureEncoding;
use rsa::RsaPrivateKey;
use sha2::Sha256;

use super::SignerCertificate;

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
