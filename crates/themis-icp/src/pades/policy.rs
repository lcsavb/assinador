//! Política de assinatura da ICP-Brasil usada nas assinaturas PAdES AD-RB.

/// Identificação de uma Política de Assinatura (PA) da ICP-Brasil, como vai no
/// atributo assinado `SignaturePolicyIdentifier` (RFC 5126 / DOC-ICP-15.03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignaturePolicy {
    /// OID da política (`sigPolicyId`).
    pub oid: &'static str,
    /// Hash SHA-256 **interno** da PA (`sigPolicyHash`): o campo `signPolicyHash`
    /// gravado no próprio arquivo `.der`, que é o SHA-256 de
    /// `signPolicyHashAlg ‖ signPolicyInfo` (DOC-ICP-15.03, Nota 2). Não é o hash
    /// do arquivo inteiro publicado na LPA.
    pub hash_sha256: [u8; 32],
    /// URI onde a PA é publicada (`sigPolicyQualifiers` / SPuri).
    pub uri: &'static str,
}

/// PA_PAdES_AD_RB_v1_3: política PAdES de Referência Básica, versão 1.3.
pub const PA_PADES_AD_RB_V1_3: SignaturePolicy = SignaturePolicy {
    oid: "2.16.76.1.7.1.11.1.3",
    hash_sha256: [
        0x23, 0xE4, 0xBE, 0x4B, 0x9B, 0x36, 0x21, 0x72, 0xE4, 0xEB, 0xB0, 0xE7, 0x2B, 0x86, 0xA1,
        0x33, 0xEC, 0xE5, 0xAA, 0xD8, 0x43, 0xD8, 0x65, 0x1C, 0x6E, 0x38, 0xA0, 0xBA, 0x3F, 0x08,
        0xFC, 0x60,
    ],
    uri: "http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der",
};

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const PA: &[u8] = include_bytes!("../../tests/fixtures/PA_PAdES_AD_RB_v1_3.der");

    #[test]
    fn constant_is_the_internal_hash_of_the_published_policy() {
        // Último campo do arquivo: OCTET STRING (04 20) + 32 bytes.
        let (body, tail) = PA.split_at(PA.len() - 34);
        assert_eq!(&tail[..2], &[0x04, 0x20]);
        assert_eq!(&tail[2..], &PA_PADES_AD_RB_V1_3.hash_sha256);
        // DOC-ICP-15.03, Nota 2: hash interno = SHA-256 de signPolicyHashAlg ‖ signPolicyInfo.
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(&body[4..])),
            PA_PADES_AD_RB_V1_3.hash_sha256
        );
    }

    #[test]
    fn constant_is_not_the_lpa_hash_of_the_whole_file() {
        assert_ne!(
            <[u8; 32]>::from(Sha256::digest(PA)),
            PA_PADES_AD_RB_V1_3.hash_sha256
        );
    }

    #[test]
    fn oid_and_uri_are_the_v1_3_values() {
        assert_eq!(PA_PADES_AD_RB_V1_3.oid, "2.16.76.1.7.1.11.1.3");
        assert_eq!(
            PA_PADES_AD_RB_V1_3.uri,
            "http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der"
        );
    }
}
