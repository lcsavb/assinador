//! Conferência de uma assinatura PAdES já embutida no PDF.

use ::cms::cert::CertificateChoices;
use ::cms::content_info::ContentInfo;
use ::cms::signed_data::{SignedAttributes as SignedAttributesSet, SignedData, SignerIdentifier};
use const_oid::ObjectIdentifier;
use der::asn1::{Any, OctetString};
use der::{Decode, Encode, Reader, SliceReader};
use lopdf::{Dictionary, Document, Object};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

use super::cms::{
    decode_policy_id, verify_raw_signature, ID_SIGNED_DATA, MESSAGE_DIGEST, SIG_POLICY_ID,
};
use super::{PadesError, SignerCertificate};

/// O que [`verify_integrity`] encontrou na assinatura conferida.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SignatureReport {
    /// `/Filter` do dicionário de assinatura.
    pub filter: String,
    /// `/SubFilter` do dicionário de assinatura.
    pub sub_filter: String,
    /// `/ByteRange`: os dois intervalos cobertos pelo resumo.
    pub byte_range: [usize; 4],
    /// `true` se o `/ByteRange` vai do início ao fim do arquivo (nada foi
    /// anexado depois da assinatura).
    pub covers_whole_file: bool,
    /// OIDs dos atributos assinados, em notação pontuada.
    pub signed_attribute_oids: Vec<String>,
    /// OID da política (`sigPolicyId`), se houver.
    pub policy_oid: Option<String>,
    /// Hash da política (`sigPolicyHash`), se houver.
    pub policy_hash: Option<Vec<u8>>,
    /// DER do certificado do signatário embutido no CMS.
    pub signer_certificate_der: Vec<u8>,
}

/// Confere a ÚLTIMA assinatura do PDF: ByteRange, messageDigest e assinatura RSA
/// com o certificado embutido. Não valida cadeia, revogação nem política.
pub fn verify_integrity(pdf: &[u8]) -> Result<SignatureReport, PadesError> {
    let doc = Document::load_mem(pdf).map_err(|e| invalid(format!("leitura falhou ({e})")))?;
    let sig = last_signature(&doc)?.ok_or(PadesError::NoSignature)?;

    let filter = name(sig, b"Filter")?;
    let sub_filter = name(sig, b"SubFilter")?;
    let contents = sig
        .get(b"Contents")
        .and_then(Object::as_str)
        .map_err(|_| invalid("assinatura sem /Contents"))?;
    let byte_range = byte_range(sig, pdf.len())?;
    let [a, b, c, d] = byte_range;
    // O intervalo não coberto tem de ser exatamente o `<hex>` de /Contents.
    let covers_whole_file = a == 0
        && c + d == pdf.len()
        && c - b == 2 * contents.len() + 2
        && pdf[b] == b'<'
        && pdf[c - 1] == b'>';

    // /Contents traz o CMS seguido dos zeros de preenchimento: só o TLV externo.
    let cms_der = SliceReader::new(contents)
        .and_then(|mut r| r.tlv_bytes())
        .map_err(|e| malformed(&e))?;
    let content_info = ContentInfo::from_der(cms_der).map_err(|e| malformed(&e))?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(invalid("o CMS não é SignedData"));
    }
    let signed_data: SignedData = content_info
        .content
        .decode_as()
        .map_err(|e| malformed(&e))?;
    let signer_info = match signed_data.signer_infos.0.as_slice() {
        [one] => one,
        _ => return Err(invalid("o CMS deve ter exatamente um SignerInfo")),
    };
    let attrs = signer_info
        .signed_attrs
        .as_ref()
        .ok_or_else(|| invalid("SignerInfo sem atributos assinados"))?;

    // 1. O resumo do arquivo bate com o messageDigest assinado?
    let mut hasher = Sha256::new();
    hasher.update(&pdf[a..a + b]);
    hasher.update(&pdf[c..c + d]);
    let message_digest: OctetString = single_value(attrs, MESSAGE_DIGEST)?
        .ok_or_else(|| invalid("atributo messageDigest ausente"))?
        .decode_as()
        .map_err(|e| malformed(&e))?;
    if message_digest.as_bytes() != hasher.finalize().as_slice() {
        return Err(PadesError::DigestMismatch);
    }

    // 2. A assinatura RSA sobre os atributos confere com o certificado embutido?
    let certificate = signer_certificate(&signed_data, &signer_info.sid)?;
    let certificate_der = certificate.to_der().map_err(|e| malformed(&e))?;
    let certificate = SignerCertificate::from_der(&certificate_der)?;
    let attrs_der = attrs.to_der().map_err(|e| malformed(&e))?;
    verify_raw_signature(&certificate, &attrs_der, signer_info.signature.as_bytes())?;

    let (policy_oid, policy_hash) = match single_value(attrs, SIG_POLICY_ID)? {
        Some(value) => {
            let (oid, hash) = decode_policy_id(value)?;
            (Some(oid), Some(hash))
        }
        None => (None, None),
    };

    Ok(SignatureReport {
        filter,
        sub_filter,
        byte_range,
        covers_whole_file,
        signed_attribute_oids: attrs.iter().map(|attr| attr.oid.to_string()).collect(),
        policy_oid,
        policy_hash,
        signer_certificate_der: certificate_der,
    })
}

/// Limite de aninhamento de `/Kids` (protege contra ciclos).
const MAX_FIELD_DEPTH: usize = 32;

/// Dicionário `/V` do último campo `/FT /Sig` preenchido de `/AcroForm /Fields`
/// (percorrendo `/Kids`; `/FT` é herdado do pai).
fn last_signature(doc: &Document) -> Result<Option<&Dictionary>, PadesError> {
    let catalog = doc.catalog().map_err(|_| invalid("trailer sem /Root"))?;
    let Some(acroform) = catalog.get(b"AcroForm").ok() else {
        return Ok(None);
    };
    let Ok(acroform) = resolve(doc, acroform).as_dict() else {
        return Err(invalid("/AcroForm não é um dicionário"));
    };
    let Ok(fields) = acroform.get(b"Fields") else {
        return Ok(None);
    };
    let mut found = None;
    collect_signature(doc, fields, None, 0, &mut found)?;
    Ok(found)
}

fn collect_signature<'a>(
    doc: &'a Document,
    fields: &'a Object,
    inherited_ft: Option<&'a [u8]>,
    depth: usize,
    found: &mut Option<&'a Dictionary>,
) -> Result<(), PadesError> {
    if depth > MAX_FIELD_DEPTH {
        return Err(invalid("campos de formulário aninhados demais"));
    }
    let fields = resolve(doc, fields)
        .as_array()
        .map_err(|_| invalid("/Fields não é um array"))?;
    for field in fields {
        let Ok(field) = resolve(doc, field).as_dict() else {
            continue;
        };
        let ft = field
            .get(b"FT")
            .and_then(Object::as_name)
            .ok()
            .or(inherited_ft);
        if ft == Some(b"Sig".as_slice()) {
            if let Ok(value) = field.get(b"V") {
                if let Ok(sig) = resolve(doc, value).as_dict() {
                    *found = Some(sig);
                }
            }
        }
        if let Ok(kids) = field.get(b"Kids") {
            collect_signature(doc, kids, ft, depth + 1, found)?;
        }
    }
    Ok(())
}

/// Segue uma referência (um nível); um objeto direto volta como está.
fn resolve<'a>(doc: &'a Document, obj: &'a Object) -> &'a Object {
    match obj {
        Object::Reference(id) => doc.get_object(*id).unwrap_or(obj),
        other => other,
    }
}

fn name(sig: &Dictionary, key: &[u8]) -> Result<String, PadesError> {
    sig.get(key)
        .and_then(Object::as_name)
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .map_err(|_| invalid(format!("assinatura sem /{}", String::from_utf8_lossy(key))))
}

/// `/ByteRange` com quatro inteiros não negativos, em ordem e dentro do arquivo.
fn byte_range(sig: &Dictionary, len: usize) -> Result<[usize; 4], PadesError> {
    let bad = || invalid("/ByteRange inválido");
    let values = sig
        .get(b"ByteRange")
        .and_then(Object::as_array)
        .map_err(|_| bad())?;
    let values: Vec<usize> = values
        .iter()
        .map(|v| v.as_i64().ok().and_then(|n| usize::try_from(n).ok()))
        .collect::<Option<_>>()
        .ok_or_else(bad)?;
    let [a, b, c, d] = <[usize; 4]>::try_from(values).map_err(|_| bad())?;
    let ordered = a.checked_add(b).is_some_and(|end| end < c)
        && c.checked_add(d).is_some_and(|end| end <= len);
    if !ordered || c == 0 {
        return Err(bad());
    }
    Ok([a, b, c, d])
}

/// O único valor do atributo `oid`, se presente.
fn single_value(
    attrs: &SignedAttributesSet,
    oid: ObjectIdentifier,
) -> Result<Option<&Any>, PadesError> {
    let Some(attr) = attrs.iter().find(|attr| attr.oid == oid) else {
        return Ok(None);
    };
    match attr.values.as_slice() {
        [one] => Ok(Some(one)),
        _ => Err(invalid(format!("atributo {oid} deve ter um único valor"))),
    }
}

/// O certificado de `signed_data.certificates` apontado por `sid`.
fn signer_certificate<'a>(
    signed_data: &'a SignedData,
    sid: &SignerIdentifier,
) -> Result<&'a Certificate, PadesError> {
    let SignerIdentifier::IssuerAndSerialNumber(ias) = sid else {
        return Err(invalid("SignerInfo sem emissor e número de série"));
    };
    signed_data
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .find_map(|choice| match choice {
            CertificateChoices::Certificate(cert)
                if cert.tbs_certificate.issuer == ias.issuer
                    && cert.tbs_certificate.serial_number == ias.serial_number =>
            {
                Some(cert)
            }
            _ => None,
        })
        .ok_or_else(|| invalid("certificado do signatário ausente no CMS"))
}

fn invalid(msg: impl Into<String>) -> PadesError {
    PadesError::InvalidPdf(msg.into())
}

fn malformed(e: &der::Error) -> PadesError {
    invalid(format!("assinatura CMS malformada ({e})"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pades::test_support::{fixed_time, sample_pdf, test_certificate, TestKeySigner};
    use crate::pades::{sign_documents, PadesProfile};
    use crate::port::UnsignedDocument;

    async fn signed_sample() -> Vec<u8> {
        let doc = UnsignedDocument {
            id: "a".into(),
            alias: "a.pdf".into(),
            pdf_bytes: sample_pdf(),
        };
        sign_documents(
            &TestKeySigner,
            &test_certificate(),
            &PadesProfile::ICP_BRASIL_AD_RB,
            fixed_time(),
            vec![doc],
        )
        .await
        .unwrap()
        .remove(0)
        .signed_pdf_bytes
    }

    fn find(hay: &[u8], needle: &[u8]) -> usize {
        hay.windows(needle.len())
            .position(|w| w == needle)
            .expect("trecho presente")
    }

    #[test]
    fn unsigned_pdf_has_no_signature() {
        assert!(matches!(
            verify_integrity(&sample_pdf()),
            Err(PadesError::NoSignature)
        ));
    }

    #[test]
    fn garbage_is_an_invalid_pdf() {
        assert!(matches!(
            verify_integrity(b"x"),
            Err(PadesError::InvalidPdf(_))
        ));
    }

    #[tokio::test]
    async fn tampering_any_covered_byte_breaks_verification() {
        let mut pdf = signed_sample().await;
        // O texto da página 1, no meio do conteúdo original.
        let at = find(&pdf, b"Pagina 1");
        pdf[at] = b'Q';
        assert!(matches!(
            verify_integrity(&pdf),
            Err(PadesError::DigestMismatch)
        ));
    }

    #[tokio::test]
    async fn tampering_the_signature_breaks_verification() {
        let mut pdf = signed_sample().await;
        let report = verify_integrity(&pdf).unwrap();
        // Acha a assinatura RSA (256 bytes) dentro do CMS, em hex no arquivo.
        let lt = report.byte_range[1];
        let gt = report.byte_range[2] - 1;
        let hex = std::str::from_utf8(&pdf[lt + 1..gt]).unwrap();
        let cms: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        // Tamanho do CMS sem os zeros de preenchimento: o TLV externo.
        let cms_len = SliceReader::new(&cms).unwrap().tlv_bytes().unwrap().len();
        // A assinatura é o último campo do SignerInfo (sem unsignedAttrs),
        // que é o último do CMS: os últimos 256 bytes.
        let sig_at = cms_len - 256;
        let pos = lt + 1 + 2 * (sig_at + 100);
        pdf[pos] = if pdf[pos] == b'0' { b'1' } else { b'0' };
        assert!(matches!(
            verify_integrity(&pdf),
            Err(PadesError::SignatureMismatch)
        ));
    }

    #[tokio::test]
    async fn report_lists_the_four_attributes_in_der_order() {
        let report = verify_integrity(&signed_sample().await).unwrap();
        assert_eq!(
            report.signed_attribute_oids,
            [
                "1.2.840.113549.1.9.3",
                "1.2.840.113549.1.9.4",
                "1.2.840.113549.1.9.16.2.15",
                "1.2.840.113549.1.9.16.2.47",
            ]
        );
    }

    #[tokio::test]
    async fn a_later_incremental_update_is_reported() {
        let mut pdf = signed_sample().await;
        let len = pdf.len();
        pdf.extend_from_slice(b"\n% anexo\n");
        let report = verify_integrity(&pdf).unwrap();
        assert!(!report.covers_whole_file);
        assert_eq!(report.byte_range[2] + report.byte_range[3], len);
    }
}
