//! Atributos assinados do CMS (CAdES) no perfil PAdES AD-RB da ICP-Brasil.
//!
//! São exatamente os quatro obrigatórios da Tabela A.14 do DOC-ICP-15.03:
//! `contentType`, `messageDigest`, `signingCertificateV2` e `sigPolicyId`.
//! `signingTime` é proibido (ND) e não entra.
//!
//! Também confere a assinatura RSA devolvida pelo PSC e monta o `SignedData`
//! (RFC 5652) que vai dentro de `/Contents`.

use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use const_oid::ObjectIdentifier;
use der::asn1::{Any, Ia5String, Null, OctetString, SetOfVec};
use der::{Decode, Encode, EncodeValue, Sequence, Tagged};
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_cert::attr::Attribute;
use x509_cert::ext::pkix::name::{GeneralName, GeneralNames};
use x509_cert::serial_number::SerialNumber;

use super::policy::SignaturePolicy;
use super::{PadesError, SignerCertificate};

/// `id-contentType` (PKCS #9).
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
/// `id-messageDigest` (PKCS #9).
pub(super) const MESSAGE_DIGEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
/// `id-aa-signingCertificateV2` (RFC 5035).
const SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
/// `id-aa-ets-sigPolicyId` (RFC 5126).
pub(super) const SIG_POLICY_ID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.15");
/// `id-spq-ets-uri`: qualificador com a URI da política.
const SPURI: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.5.1");
/// `id-data` (PKCS #7): o conteúdo assinado é dado opaco (o PDF).
const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
/// `id-sha256` (NIST).
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
/// `id-signedData` (PKCS #7): o `contentType` do `ContentInfo` externo.
pub(super) const ID_SIGNED_DATA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
/// `sha256WithRSAEncryption` (PKCS #1): RSA PKCS#1 v1.5 sobre SHA-256.
const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");

/// `IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber }`
/// (RFC 5035; o campo `issuerUID` opcional não é usado).
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct IssuerSerial {
    issuer: GeneralNames,
    serial_number: SerialNumber,
}

/// `ESSCertIDv2` (RFC 5035). O `hashAlgorithm` tem DEFAULT `id-sha256`; em DER
/// um valor igual ao DEFAULT é **omitido**, por isso o campo nem existe aqui.
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct EssCertIdV2 {
    cert_hash: OctetString,
    issuer_serial: Option<IssuerSerial>,
}

/// `SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, policies OPTIONAL }`.
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
}

/// `OtherHashAlgAndValue` (RFC 5126).
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct OtherHashAlgAndValue {
    hash_algorithm: AlgorithmIdentifierOwned,
    hash_value: OctetString,
}

/// `SigPolicyQualifierInfo ::= SEQUENCE { sigPolicyQualifierId OID, sigQualifier ANY }`.
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct SigPolicyQualifierInfo {
    id: ObjectIdentifier,
    qualifier: Any,
}

/// `SignaturePolicyId` (RFC 5126 §5.8.1).
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct SignaturePolicyId {
    sig_policy_id: ObjectIdentifier,
    sig_policy_hash: OtherHashAlgAndValue,
    qualifiers: Option<Vec<SigPolicyQualifierInfo>>,
}

/// Os atributos assinados de um `SignerInfo`.
///
/// O que o PSC assina é o SHA-256 do DER destes atributos codificados como
/// `SET OF` (tag `0x31`), embora dentro do `SignerInfo` eles apareçam com a
/// tag `[0] IMPLICIT` (`0xA0`).
#[derive(Clone, Debug)]
pub(crate) struct SignedAttributes(cms::signed_data::SignedAttributes);

impl SignedAttributes {
    /// Monta os quatro atributos para o resumo `document_digest` (SHA-256 do
    /// PDF fora de `/Contents`).
    pub(crate) fn build(
        document_digest: &[u8; 32],
        cert: &SignerCertificate,
        policy: &SignaturePolicy,
    ) -> Result<Self, PadesError> {
        let attrs = vec![
            attribute(CONTENT_TYPE, &ID_DATA)?,
            attribute(MESSAGE_DIGEST, &octets(document_digest.to_vec())?)?,
            attribute(SIGNING_CERTIFICATE_V2, &signing_certificate_v2(cert)?)?,
            attribute(SIG_POLICY_ID, &signature_policy_id(policy)?)?,
        ];
        // `try_from` ordena os elementos, como o DER exige para SET OF.
        SetOfVec::try_from(attrs).map(Self).map_err(encoding)
    }

    /// DER do `SET OF Attribute` (primeiro byte `0x31`): os bytes assinados.
    pub(crate) fn der(&self) -> Result<Vec<u8>, PadesError> {
        self.0.to_der().map_err(encoding)
    }

    /// SHA-256 de [`Self::der`]: o hash que o PSC assina.
    pub(crate) fn sha256(&self) -> Result<[u8; 32], PadesError> {
        Ok(Sha256::digest(self.der()?).into())
    }
}

/// Confere que `signature` é RSA PKCS#1 v1.5 (SHA-256, com `DigestInfo`) de
/// `signed_attrs_der` pela chave pública de `cert`.
///
/// Recebe os **bytes** dos atributos (não o hash): o `VerifyingKey` calcula o
/// SHA-256 e confere o `DigestInfo` dentro da assinatura. Qualquer assinatura
/// malformada ou que não confere vira [`PadesError::SignatureMismatch`].
pub(crate) fn verify_raw_signature(
    cert: &SignerCertificate,
    signed_attrs_der: &[u8],
    signature: &[u8],
) -> Result<(), PadesError> {
    if !cert.has_rsa_key() {
        return Err(PadesError::UnsupportedKey);
    }
    let spki = cert
        .parsed()
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(encoding)?;
    let public_key = RsaPublicKey::from_public_key_der(&spki).map_err(|e| {
        PadesError::InvalidCertificate(format!("chave pública RSA malformada: {e}"))
    })?;
    let signature = Signature::try_from(signature).map_err(|_| PadesError::SignatureMismatch)?;
    VerifyingKey::<Sha256>::new(public_key)
        .verify(signed_attrs_der, &signature)
        .map_err(|_| PadesError::SignatureMismatch)
}

/// Monta o `ContentInfo` (DER) com o `SignedData` destacado (sem `eContent`):
/// um certificado (o do signatário) e um `SignerInfo` com `attrs` e `signature`.
///
/// Confere a assinatura **antes** de embutir: um CMS com assinatura errada
/// nunca sai daqui.
pub(crate) fn assemble(
    attrs: SignedAttributes,
    signature: &[u8],
    cert: &SignerCertificate,
) -> Result<Vec<u8>, PadesError> {
    verify_raw_signature(cert, &attrs.der()?, signature)?;

    let parsed = cert.parsed();
    // O `Certificate` é recodificado ao montar o CMS; ele precisa ser
    // idêntico aos bytes da AC, senão o `certHash` do signingCertificateV2
    // deixaria de bater.
    //
    // Sem teste de unidade: o decodificador do crate `der` é estrito (recusa
    // comprimento não mínimo, BER, booleano diferente de 0xFF...), então não
    // conseguimos montar um certificado que ele aceite e que recodifique
    // diferente. É uma defesa em profundidade contra uma versão futura mais
    // tolerante do `x509-cert`.
    if parsed.to_der().map_err(encoding)? != cert.der() {
        return Err(PadesError::InvalidCertificate(
            "o DER do certificado não é canônico".to_owned(),
        ));
    }
    let tbs = &parsed.tbs_certificate;

    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: tbs.issuer.clone(),
            serial_number: tbs.serial_number.clone(),
        }),
        digest_alg: sha256_algorithm(),
        signed_attrs: Some(attrs.0),
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: SHA256_WITH_RSA,
            parameters: Some(Any::from(Null)),
        },
        signature: octets(signature.to_vec())?,
        unsigned_attrs: None,
    };

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![sha256_algorithm()]).map_err(encoding)?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent: None,
        },
        certificates: Some(
            SetOfVec::try_from(vec![CertificateChoices::Certificate(parsed.clone())])
                .map(CertificateSet)
                .map_err(encoding)?,
        ),
        crls: None,
        signer_infos: SetOfVec::try_from(vec![signer_info])
            .map(SignerInfos)
            .map_err(encoding)?,
    };

    // `ContentInfo.content` é `ANY`: embrulhamos o DER do `SignedData`.
    let content = Any::from_der(&signed_data.to_der().map_err(encoding)?).map_err(encoding)?;
    ContentInfo {
        content_type: ID_SIGNED_DATA,
        content,
    }
    .to_der()
    .map_err(encoding)
}

/// SHA-256 **sem** `parameters` (como na referência da Valid).
fn sha256_algorithm() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: SHA256,
        parameters: None,
    }
}

/// Atributo com um único valor.
fn attribute(
    oid: ObjectIdentifier,
    value: &(impl Tagged + EncodeValue),
) -> Result<Attribute, PadesError> {
    let value = Any::encode_from(value).map_err(encoding)?;
    let values = SetOfVec::try_from(vec![value]).map_err(encoding)?;
    Ok(Attribute { oid, values })
}

/// `signingCertificateV2` com o hash dos bytes DER **originais** do certificado.
fn signing_certificate_v2(cert: &SignerCertificate) -> Result<SigningCertificateV2, PadesError> {
    let tbs = &cert.parsed().tbs_certificate;
    Ok(SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            cert_hash: octets(Sha256::digest(cert.der()).to_vec())?,
            issuer_serial: Some(IssuerSerial {
                issuer: vec![GeneralName::DirectoryName(tbs.issuer.clone())],
                serial_number: tbs.serial_number.clone(),
            }),
        }],
    })
}

/// `sigPolicyId` com o hash interno da PA e um único qualificador `spuri`
/// (DOC-ICP-15.03, Notas 1 e 2). O algoritmo de hash vai **sem** `parameters`
/// (Nota 3).
fn signature_policy_id(policy: &SignaturePolicy) -> Result<SignaturePolicyId, PadesError> {
    let sig_policy_id = ObjectIdentifier::new(policy.oid)
        .map_err(|e| PadesError::Encoding(format!("OID da política inválido: {e}")))?;
    let uri = Ia5String::new(policy.uri).map_err(encoding)?;
    Ok(SignaturePolicyId {
        sig_policy_id,
        sig_policy_hash: OtherHashAlgAndValue {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: SHA256,
                parameters: None,
            },
            hash_value: octets(policy.hash_sha256.to_vec())?,
        },
        qualifiers: Some(vec![SigPolicyQualifierInfo {
            id: SPURI,
            qualifier: Any::encode_from(&uri).map_err(encoding)?,
        }]),
    })
}

/// Para o verificador: OID (pontuado) e hash de um valor `sigPolicyId`.
pub(super) fn decode_policy_id(value: &Any) -> Result<(String, Vec<u8>), PadesError> {
    let id: SignaturePolicyId = value.decode_as().map_err(encoding)?;
    Ok((
        id.sig_policy_id.to_string(),
        id.sig_policy_hash.hash_value.as_bytes().to_vec(),
    ))
}

fn octets(bytes: Vec<u8>) -> Result<OctetString, PadesError> {
    OctetString::new(bytes).map_err(encoding)
}

fn encoding(e: der::Error) -> PadesError {
    PadesError::Encoding(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pades::policy::PA_PADES_AD_RB_V1_3;
    use crate::pades::test_support::{
        sign_bare_hash_without_digest_info, sign_hash_with_test_key, test_certificate,
    };
    use ::cms::cert::CertificateChoices;
    use ::cms::content_info::{CmsVersion, ContentInfo};
    use ::cms::signed_data::{SignedData, SignerIdentifier};
    use der::asn1::Null;
    use der::asn1::SetOfVec;
    use der::{Decode, Encode};
    use der::{Reader, SliceReader};
    use x509_cert::attr::Attribute;
    use x509_cert::ext::pkix::name::GeneralName;

    const SIGNER_PEM: &str = include_str!("../../tests/fixtures/test-signer.cert.pem");

    /// Bytes do atributo sigPolicyId de um PDF assinado pela Valid (spec 5.1).
    const VALID_SIG_POLICY_ID: &str = "3081870608604c0107010b0103302f300b0609608648016503040201042023e4be4b9b362172e4ebb0e72b86a133ece5aad843d8651c6e38a0ba3f08fc60304a3048060b2a864886f70d01091005011639687474703a2f2f706f6c6974696361732e69637062726173696c2e676f762e62722f50415f50416445535f41445f52425f76315f332e646572";

    const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn cert() -> SignerCertificate {
        SignerCertificate::from_pem(SIGNER_PEM).unwrap()
    }

    fn build() -> SignedAttributes {
        SignedAttributes::build(&[0xAB; 32], &cert(), &PA_PADES_AD_RB_V1_3).unwrap()
    }

    fn decoded(attrs: &SignedAttributes) -> SetOfVec<Attribute> {
        SetOfVec::<Attribute>::from_der(&attrs.der().unwrap()).unwrap()
    }

    /// O único valor do atributo `oid`.
    fn value_of(attrs: &SignedAttributes, oid: ObjectIdentifier) -> der::Any {
        let set = decoded(attrs);
        let attr = set
            .iter()
            .find(|a| a.oid == oid)
            .expect("atributo presente");
        assert_eq!(attr.values.len(), 1);
        attr.values.get(0).unwrap().clone()
    }

    #[test]
    fn sig_policy_id_is_byte_identical_to_the_valid_reference() {
        assert_eq!(
            hex(&signature_policy_id(&PA_PADES_AD_RB_V1_3)
                .unwrap()
                .to_der()
                .unwrap()),
            VALID_SIG_POLICY_ID
        );
    }

    #[test]
    fn has_exactly_the_four_mandatory_attributes() {
        let attrs = build();
        let mut oids: Vec<ObjectIdentifier> = decoded(&attrs).iter().map(|a| a.oid).collect();
        oids.sort();
        let mut expected = vec![
            CONTENT_TYPE,
            MESSAGE_DIGEST,
            SIGNING_CERTIFICATE_V2,
            SIG_POLICY_ID,
        ];
        expected.sort();
        assert_eq!(oids, expected);
        assert!(!oids.contains(&SIGNING_TIME));
    }

    #[test]
    fn content_type_is_id_data() {
        let value = value_of(&build(), CONTENT_TYPE);
        assert_eq!(value.decode_as::<ObjectIdentifier>().unwrap(), ID_DATA);
    }

    #[test]
    fn signed_bytes_start_with_the_set_tag() {
        assert_eq!(build().der().unwrap()[0], 0x31);
    }

    #[test]
    fn message_digest_carries_the_document_digest() {
        let digest: [u8; 32] = std::array::from_fn(|i| i as u8);
        let attrs = SignedAttributes::build(&digest, &cert(), &PA_PADES_AD_RB_V1_3).unwrap();
        let value = value_of(&attrs, MESSAGE_DIGEST);
        let octets = value.decode_as::<OctetString>().unwrap();
        assert_eq!(octets.as_bytes(), &digest);
    }

    #[test]
    fn signing_certificate_v2_hashes_the_original_der() {
        let cert = cert();
        let attrs = build();
        let value = value_of(&attrs, SIGNING_CERTIFICATE_V2);
        let scv2 = value.decode_as::<SigningCertificateV2>().unwrap();
        assert_eq!(scv2.certs.len(), 1);
        let id = &scv2.certs[0];
        assert_eq!(
            id.cert_hash.as_bytes(),
            Sha256::digest(cert.der()).as_slice()
        );
        let issuer_serial = id.issuer_serial.as_ref().expect("issuerSerial presente");
        let tbs = &cert.parsed().tbs_certificate;
        assert_eq!(
            issuer_serial.issuer,
            vec![GeneralName::DirectoryName(tbs.issuer.clone())]
        );
        assert_eq!(issuer_serial.serial_number, tbs.serial_number);
    }

    #[test]
    fn sha256_is_the_hash_of_der() {
        let attrs = build();
        assert_eq!(
            attrs.sha256().unwrap().as_slice(),
            Sha256::digest(attrs.der().unwrap()).as_slice()
        );
    }

    // --- Tarefa 4: conferência da assinatura e montagem do SignedData ---

    fn attrs_for(digest: &[u8; 32]) -> SignedAttributes {
        SignedAttributes::build(digest, &test_certificate(), &PA_PADES_AD_RB_V1_3).unwrap()
    }

    fn sha256_alg() -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: SHA256,
            parameters: None,
        }
    }

    #[test]
    fn accepts_a_signature_made_over_the_attribute_hash() {
        let attrs = attrs_for(&[0xAB; 32]);
        let sig = sign_hash_with_test_key(&attrs.sha256().unwrap());
        assert_eq!(sig.len(), 256);
        verify_raw_signature(&test_certificate(), &attrs.der().unwrap(), &sig).unwrap();
    }

    #[test]
    fn rejects_a_signature_over_other_bytes() {
        let attrs = attrs_for(&[0xAB; 32]);
        let other = attrs_for(&[0xCD; 32]);
        let sig = sign_hash_with_test_key(&other.sha256().unwrap());
        assert!(matches!(
            verify_raw_signature(&test_certificate(), &attrs.der().unwrap(), &sig),
            Err(PadesError::SignatureMismatch)
        ));
    }

    #[test]
    fn rejects_a_signature_of_the_bare_hash_without_digest_info() {
        let attrs = attrs_for(&[0xAB; 32]);
        let der = attrs.der().unwrap();
        let cert = test_certificate();
        // RSA válido, mas sobre o hash "cru" (sem o prefixo DigestInfo).
        let bare = sign_bare_hash_without_digest_info(&attrs.sha256().unwrap());
        assert!(matches!(
            verify_raw_signature(&cert, &der, &bare),
            Err(PadesError::SignatureMismatch)
        ));
        // 256 bytes quaisquer.
        let noise: Vec<u8> = (0..=255u8).map(|i| i.wrapping_mul(97) ^ 0x5A).collect();
        assert!(matches!(
            verify_raw_signature(&cert, &der, &noise),
            Err(PadesError::SignatureMismatch)
        ));
    }

    #[test]
    fn rejects_non_rsa_or_truncated_signatures() {
        let attrs = attrs_for(&[0xAB; 32]);
        let cert = test_certificate();
        let der = attrs.der().unwrap();
        for sig in [vec![0x42; 10], vec![], vec![0xFF; 512]] {
            assert!(matches!(
                verify_raw_signature(&cert, &der, &sig),
                Err(PadesError::SignatureMismatch)
            ));
        }
    }

    #[test]
    fn rejects_certificates_without_an_rsa_key() {
        let mut parsed = test_certificate().parsed().clone();
        // id-ecPublicKey: a chave deixa de ser RSA.
        parsed.tbs_certificate.subject_public_key_info.algorithm.oid =
            ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
        let ec = SignerCertificate::from_der(&parsed.to_der().unwrap()).unwrap();
        let attrs = attrs_for(&[0xAB; 32]);
        let sig = sign_hash_with_test_key(&attrs.sha256().unwrap());
        assert!(matches!(
            verify_raw_signature(&ec, &attrs.der().unwrap(), &sig),
            Err(PadesError::UnsupportedKey)
        ));
    }

    #[test]
    fn assembled_cms_round_trips() {
        let cert = test_certificate();
        let attrs = attrs_for(&[0xAB; 32]);
        let attrs_der = attrs.der().unwrap();
        let sig = sign_hash_with_test_key(&attrs.sha256().unwrap());

        let content_info = ContentInfo::from_der(&assemble(attrs, &sig, &cert).unwrap()).unwrap();
        assert_eq!(content_info.content_type, ID_SIGNED_DATA);
        let signed_data: SignedData = content_info.content.decode_as().unwrap();

        assert_eq!(signed_data.version, CmsVersion::V1);
        assert_eq!(signed_data.digest_algorithms.as_slice(), &[sha256_alg()]);
        assert_eq!(signed_data.encap_content_info.econtent_type, ID_DATA);
        assert!(signed_data.encap_content_info.econtent.is_none());
        assert!(signed_data.crls.is_none());

        let certs = signed_data.certificates.expect("certificates presente");
        assert_eq!(certs.0.len(), 1);
        match certs.0.get(0).unwrap() {
            CertificateChoices::Certificate(c) => assert_eq!(c.to_der().unwrap(), cert.der()),
            other => panic!("esperava um Certificate, veio {other:?}"),
        }

        assert_eq!(signed_data.signer_infos.0.len(), 1);
        let si = signed_data.signer_infos.0.get(0).unwrap();
        assert_eq!(si.version, CmsVersion::V1);
        let tbs = &cert.parsed().tbs_certificate;
        match &si.sid {
            SignerIdentifier::IssuerAndSerialNumber(ias) => {
                assert_eq!(ias.issuer, tbs.issuer);
                assert_eq!(ias.serial_number, tbs.serial_number);
            }
            other => panic!("esperava IssuerAndSerialNumber, veio {other:?}"),
        }
        assert_eq!(si.digest_alg, sha256_alg());
        let signed_attrs = si.signed_attrs.as_ref().expect("signed_attrs presente");
        assert_eq!(signed_attrs.len(), 4);
        assert_eq!(signed_attrs.to_der().unwrap(), attrs_der);
        assert_eq!(si.signature_algorithm.oid, SHA256_WITH_RSA);
        assert_eq!(
            si.signature_algorithm.parameters,
            Some(der::Any::from(Null))
        );
        assert_eq!(si.signature.as_bytes(), sig.as_slice());
        assert!(si.unsigned_attrs.is_none());

        // O que foi embutido confere de ponta a ponta.
        verify_raw_signature(
            &cert,
            &signed_attrs.to_der().unwrap(),
            si.signature.as_bytes(),
        )
        .unwrap();
    }

    #[test]
    fn assemble_refuses_a_signature_that_does_not_match() {
        let cert = test_certificate();
        let attrs = attrs_for(&[0xAB; 32]);
        assert!(matches!(
            assemble(attrs, &[0u8; 256], &cert),
            Err(PadesError::SignatureMismatch)
        ));
    }

    /// `SetOfVec` ordena ao **decodificar**, então os testes que decodificam
    /// não percebem se `der()` sair fora de ordem. Aqui andamos pelos TLVs
    /// crus: cada atributo deve vir estritamente depois do anterior (DER),
    /// e a ordem deve ser a da referência da Valid.
    #[test]
    fn signed_attributes_der_is_in_strict_der_order() {
        let der = attrs_for(&[0xAB; 32]).der().unwrap();
        let outer = der::AnyRef::from_der(&der).unwrap();
        assert_eq!(outer.tag(), der::Tag::Set);
        let mut reader = SliceReader::new(outer.value()).unwrap();
        let mut elements: Vec<&[u8]> = Vec::new();
        while !reader.is_finished() {
            elements.push(reader.tlv_bytes().unwrap());
        }
        assert_eq!(elements.len(), 4);
        for pair in elements.windows(2) {
            assert!(pair[0] < pair[1], "SET OF fora da ordem DER");
        }
        let oids: Vec<ObjectIdentifier> = elements
            .iter()
            .map(|e| Attribute::from_der(e).unwrap().oid)
            .collect();
        assert_eq!(
            oids,
            [
                CONTENT_TYPE,
                MESSAGE_DIGEST,
                SIG_POLICY_ID,
                SIGNING_CERTIFICATE_V2
            ]
        );
    }
}
