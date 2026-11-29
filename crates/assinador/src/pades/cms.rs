//! Atributos assinados do CMS (CAdES) no perfil PAdES AD-RB da ICP-Brasil.
//!
//! São exatamente os quatro obrigatórios da Tabela A.14 do DOC-ICP-15.03:
//! `contentType`, `messageDigest`, `signingCertificateV2` e `sigPolicyId`.
//! `signingTime` é proibido (ND) e não entra.

use const_oid::ObjectIdentifier;
use der::asn1::{Any, Ia5String, OctetString, SetOfVec};
use der::{Encode, EncodeValue, Sequence, Tagged};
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
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
/// `id-aa-signingCertificateV2` (RFC 5035).
const SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
/// `id-aa-ets-sigPolicyId` (RFC 5126).
const SIG_POLICY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.15");
/// `id-spq-ets-uri`: qualificador com a URI da política.
const SPURI: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.5.1");
/// `id-data` (PKCS #7): o conteúdo assinado é dado opaco (o PDF).
const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
/// `id-sha256` (NIST).
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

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
    use der::asn1::SetOfVec;
    use der::{Decode, Encode};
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
}
