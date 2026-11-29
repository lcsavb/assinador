//! Certificado do signatário (X.509), lido de PEM ou DER.

use std::fmt;
use std::time::SystemTime;

use const_oid::ObjectIdentifier;
use der::Decode;
use x509_cert::Certificate;

use super::PadesError;

/// OID `rsaEncryption` (PKCS #1): chave pública RSA.
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Certificado X.509 do signatário.
///
/// Guarda os bytes DER **originais** além da estrutura decodificada: o hash do
/// certificado (atributo `signingCertificateV2`) e o próprio certificado dentro
/// do CMS precisam ser exatamente os bytes emitidos pela AC, nunca uma
/// recodificação.
#[derive(Clone)]
pub struct SignerCertificate {
    der: Vec<u8>,
    parsed: Certificate,
}

impl SignerCertificate {
    /// Lê o **primeiro** certificado de um texto PEM (que pode trazer a cadeia
    /// inteira).
    pub fn from_pem(pem: &str) -> Result<Self, PadesError> {
        let start = pem
            .find(PEM_BEGIN)
            .ok_or_else(|| invalid("PEM sem bloco CERTIFICATE"))?;
        let end = pem[start..]
            .find(PEM_END)
            .map(|i| start + i + PEM_END.len())
            .ok_or_else(|| invalid("bloco CERTIFICATE sem fim"))?;
        let (_label, der) = der::pem::decode_vec(&pem.as_bytes()[start..end])
            .map_err(|e| invalid(&format!("PEM malformado: {e}")))?;
        Self::from_der(&der)
    }

    /// Lê um certificado em DER.
    pub fn from_der(der: &[u8]) -> Result<Self, PadesError> {
        let parsed =
            Certificate::from_der(der).map_err(|e| invalid(&format!("DER malformado: {e}")))?;
        Ok(Self {
            der: der.to_vec(),
            parsed,
        })
    }

    /// Bytes DER exatamente como recebidos.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Fim da validade (`notAfter`).
    pub fn not_after(&self) -> SystemTime {
        self.parsed
            .tbs_certificate
            .validity
            .not_after
            .to_system_time()
    }

    /// `true` se `when` está dentro de `notBefore..=notAfter` (RFC 5280 §4.1.2.5:
    /// os dois extremos fazem parte da validade).
    pub fn is_valid_at(&self, when: SystemTime) -> bool {
        let validity = &self.parsed.tbs_certificate.validity;
        validity.not_before.to_system_time() <= when && when <= validity.not_after.to_system_time()
    }

    /// `true` se a chave pública é RSA (OID 1.2.840.113549.1.1.1).
    pub fn has_rsa_key(&self) -> bool {
        self.parsed
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .oid
            == RSA_ENCRYPTION
    }

    /// Estrutura decodificada, para montar o CMS.
    #[cfg_attr(not(test), allow(dead_code))] // usado a partir da Tarefa 3/6
    pub(crate) fn parsed(&self) -> &Certificate {
        &self.parsed
    }
}

/// `Debug` manual: o titular (CN `NOME:CPF`) e o número de série ficam de fora,
/// para o CPF nunca chegar a logs.
impl fmt::Debug for SignerCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerCertificate")
            .field("der_len", &self.der.len())
            .field("not_after", &self.not_after())
            .finish_non_exhaustive()
    }
}

fn invalid(reason: &str) -> PadesError {
    PadesError::InvalidCertificate(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pades::PadesError;
    use base64::Engine;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const SIGNER_PEM: &str = include_str!("../../tests/fixtures/test-signer.cert.pem");
    const EXPIRED_PEM: &str = include_str!("../../tests/fixtures/test-expired.cert.pem");

    /// DER obtido "na mão": o base64 entre as linhas BEGIN/END do PEM.
    fn der_from_pem_text(pem: &str) -> Vec<u8> {
        let b64: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("base64 do PEM")
    }

    #[test]
    fn parses_pem_and_keeps_the_original_der() {
        let cert = SignerCertificate::from_pem(SIGNER_PEM).expect("PEM válido");
        assert_eq!(cert.der(), der_from_pem_text(SIGNER_PEM).as_slice());
    }

    #[test]
    fn reports_rsa_key_and_validity() {
        let cert = SignerCertificate::from_pem(SIGNER_PEM).unwrap();
        assert!(cert.has_rsa_key());
        assert!(cert.is_valid_at(SystemTime::now()));
        assert!(!cert.is_valid_at(UNIX_EPOCH));
        assert!(!cert.is_valid_at(cert.not_after() + Duration::from_secs(1)));
    }

    #[test]
    fn expired_fixture_is_not_valid_today() {
        let cert = SignerCertificate::from_pem(EXPIRED_PEM).unwrap();
        assert!(!cert.is_valid_at(SystemTime::now()));
        // 2022-01-01T00:00:00Z
        assert!(cert.is_valid_at(UNIX_EPOCH + Duration::from_secs(1_640_995_200)));
        assert!(cert.has_rsa_key());
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(
            SignerCertificate::from_pem("não é pem"),
            Err(PadesError::InvalidCertificate(_))
        ));
        assert!(matches!(
            SignerCertificate::from_der(b"xx"),
            Err(PadesError::InvalidCertificate(_))
        ));
    }

    #[test]
    fn parsed_matches_the_kept_der() {
        use der::Encode;
        let cert = SignerCertificate::from_pem(SIGNER_PEM).unwrap();
        assert_eq!(cert.parsed().to_der().unwrap(), cert.der());
    }

    #[test]
    fn debug_hides_the_subject_and_its_cpf() {
        let cert = SignerCertificate::from_pem(SIGNER_PEM).unwrap();
        let debug = format!("{cert:?}");
        assert!(!debug.contains("12345678909"), "{debug}");
        assert!(!debug.contains("MEDICO"), "{debug}");
    }

    #[test]
    fn takes_the_first_certificate_of_a_chain() {
        let chain = format!("{SIGNER_PEM}{EXPIRED_PEM}");
        let cert = SignerCertificate::from_pem(&chain).expect("cadeia válida");
        assert_eq!(cert.der(), der_from_pem_text(SIGNER_PEM).as_slice());
        let twice = format!("{SIGNER_PEM}{SIGNER_PEM}");
        assert!(SignerCertificate::from_pem(&twice).is_ok());
    }
}
