//! Preparação do PDF para a assinatura: atualização incremental com o
//! dicionário de assinatura, `/ByteRange` e o espaço reservado em `/Contents`.

use std::time::SystemTime;

use lopdf::{
    dictionary, Dictionary, Document, IncrementalDocument, Object, ObjectId, StringFormat,
};
use sha2::{Digest, Sha256};

use super::{PadesError, PadesProfile};

/// Bytes reservados para o CMS dentro de `/Contents` (no arquivo, o dobro em hex).
pub(crate) const CONTENTS_RESERVED_BYTES: usize = 16_384;

/// Valor provisório de cada número do `/ByteRange`: dez dígitos, largura que
/// cabe qualquer offset real de um arquivo de até ~9,3 GB.
const BYTE_RANGE_PLACEHOLDER: i64 = 1_000_000_000;

/// Como o `lopdf` grava o `/ByteRange` provisório (sem espaço depois do nome).
const BYTE_RANGE_MARKER: &[u8] = b"/ByteRange[0 1000000000 1000000000 1000000000]";

/// PDF já com a atualização incremental gravada, pronto para receber o CMS.
///
/// É dono dos bytes (`Vec<u8>`) em vez de emprestar a entrada: o arquivo
/// cresceu (a atualização foi anexada) e `embed` ainda vai escrever nele.
pub(crate) struct PreparedPdf {
    bytes: Vec<u8>,
    byte_range: [usize; 4],
}

/// Anexa ao PDF, por atualização incremental, o dicionário de assinatura com
/// `/Contents` reservado e o campo/widget na página 1, e fixa o `/ByteRange`.
///
/// Os bytes de entrada continuam intactos como prefixo da saída.
pub(crate) fn prepare(
    pdf: &[u8],
    profile: &PadesProfile,
    signing_time: SystemTime,
) -> Result<PreparedPdf, PadesError> {
    let doc = Document::load_mem(pdf).map_err(|e| invalid(format!("leitura falhou ({e})")))?;
    // C9: com senha de usuário vazia o lopdf decifra sozinho e tira /Encrypt
    // do trailer, então `is_encrypted()` sozinho não basta.
    if doc.is_encrypted() || doc.was_encrypted() {
        return Err(PadesError::EncryptedPdf);
    }
    // Xref reconstruída pelo lopdf (offsets errados, tabela ilegível): a
    // atualização anexada sairia sem `/Prev` válido e quebraria o arquivo.
    // Recusamos qualquer recuperação, por prudência.
    if doc.xref_recovery.is_some() {
        return Err(invalid("tabela xref danificada"));
    }
    let page_id = *doc
        .get_pages()
        .get(&1)
        .ok_or_else(|| invalid("o documento não tem páginas"))?;
    let catalog_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|_| invalid("trailer sem /Root"))?;

    let mut inc = IncrementalDocument::create_from(pdf.to_vec(), doc);

    let sig_id = inc
        .new_document
        .add_object(signature_dictionary(profile, signing_time)?);
    let field_id = inc.new_document.new_object_id();

    // Página 1: o widget entra em /Annots.
    inc.opt_clone_object_to_new_document(page_id)
        .map_err(lopdf_err)?;
    let mut page = dictionary_in_new(&inc, page_id)?;
    append_to_array(&mut inc, &mut page, b"Annots", field_id.into())?;
    inc.new_document.set_object(page_id, page);

    // Catálogo: o campo entra em /AcroForm /Fields.
    inc.opt_clone_object_to_new_document(catalog_id)
        .map_err(lopdf_err)?;
    let mut catalog = dictionary_in_new(&inc, catalog_id)?;
    let existing_fields = match catalog.get(b"AcroForm").ok().cloned() {
        None => {
            catalog.set(
                "AcroForm",
                dictionary! { "Fields" => vec![field_id.into()], "SigFlags" => 3 },
            );
            0
        }
        Some(Object::Dictionary(mut acroform)) => {
            let n = append_to_array(&mut inc, &mut acroform, b"Fields", field_id.into())?;
            acroform.set("SigFlags", 3);
            catalog.set("AcroForm", acroform);
            n
        }
        Some(Object::Reference(acroform_id)) => {
            inc.opt_clone_object_to_new_document(acroform_id)
                .map_err(lopdf_err)?;
            let mut acroform = dictionary_in_new(&inc, acroform_id)?;
            let n = append_to_array(&mut inc, &mut acroform, b"Fields", field_id.into())?;
            acroform.set("SigFlags", 3);
            inc.new_document.set_object(acroform_id, acroform);
            n
        }
        Some(_) => return Err(invalid("/AcroForm não é um dicionário")),
    };
    inc.new_document.set_object(catalog_id, catalog);

    inc.new_document.set_object(
        field_id,
        dictionary! {
            "Type" => "Annot",
            "Subtype" => "Widget",
            "FT" => "Sig",
            "T" => Object::string_literal(format!("Signature{}", existing_fields + 1)),
            "V" => sig_id,
            "Rect" => vec![0.into(), 0.into(), 0.into(), 0.into()],
            "F" => 132,
            "P" => page_id,
        },
    );

    let mut bytes = Vec::with_capacity(pdf.len() + 2 * CONTENTS_RESERVED_BYTES + 4096);
    inc.save_to(&mut bytes)
        .map_err(|e| invalid(format!("gravação falhou ({e})")))?;
    if bytes.get(..pdf.len()) != Some(pdf) {
        return Err(invalid(
            "a atualização incremental alterou bytes do original",
        ));
    }

    let byte_range = fix_byte_range(&mut bytes, pdf.len())?;
    Ok(PreparedPdf { bytes, byte_range })
}

impl PreparedPdf {
    /// `[0, início de "<", fim de ">" + 1, resto]` de `/Contents`.
    ///
    /// Só os testes leem: `verify_integrity` relê o `/ByteRange` do arquivo.
    #[cfg(test)]
    pub(crate) fn byte_range(&self) -> [usize; 4] {
        self.byte_range
    }

    /// SHA-256 dos dois intervalos do `/ByteRange` (tudo menos `<...>`).
    pub(crate) fn digest(&self) -> [u8; 32] {
        let [a, b, c, d] = self.byte_range;
        let mut hasher = Sha256::new();
        hasher.update(&self.bytes[a..a + b]);
        hasher.update(&self.bytes[c..c + d]);
        hasher.finalize().into()
    }

    /// Grava o CMS em hex minúsculo no começo de `/Contents`; o resto continua `0`.
    ///
    /// Consome `self`: depois de embutir não faz sentido preparar de novo.
    pub(crate) fn embed(mut self, cms_der: &[u8]) -> Result<Vec<u8>, PadesError> {
        if cms_der.len() > CONTENTS_RESERVED_BYTES {
            return Err(PadesError::CmsTooLarge {
                len: cms_der.len(),
                reserved: CONTENTS_RESERVED_BYTES,
            });
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let start = self.byte_range[1] + 1; // logo depois de '<'
        for (i, byte) in cms_der.iter().enumerate() {
            self.bytes[start + 2 * i] = HEX[usize::from(byte >> 4)];
            self.bytes[start + 2 * i + 1] = HEX[usize::from(byte & 0x0F)];
        }
        Ok(self.bytes)
    }
}

fn invalid(msg: impl Into<String>) -> PadesError {
    PadesError::InvalidPdf(msg.into())
}

fn lopdf_err(e: lopdf::Error) -> PadesError {
    invalid(format!("estrutura inesperada ({e})"))
}

/// `/Type /Sig` com `/ByteRange` e `/Contents` provisórios.
fn signature_dictionary(
    profile: &PadesProfile,
    signing_time: SystemTime,
) -> Result<Dictionary, PadesError> {
    let t = der::DateTime::from_system_time(signing_time)
        .map_err(|_| PadesError::Encoding("data da assinatura fora do intervalo".into()))?;
    let m = format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}Z",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minutes(),
        t.seconds()
    );
    Ok(dictionary! {
        "Type" => "Sig",
        "Filter" => Object::Name(profile.filter.as_bytes().to_vec()),
        "SubFilter" => Object::Name(profile.sub_filter.as_bytes().to_vec()),
        "ByteRange" => vec![
            0.into(),
            BYTE_RANGE_PLACEHOLDER.into(),
            BYTE_RANGE_PLACEHOLDER.into(),
            BYTE_RANGE_PLACEHOLDER.into(),
        ],
        "Contents" => Object::String(vec![0; CONTENTS_RESERVED_BYTES], StringFormat::Hexadecimal),
        "M" => Object::string_literal(m),
    })
}

/// Cópia do dicionário `id` que já está no documento novo.
fn dictionary_in_new(inc: &IncrementalDocument, id: ObjectId) -> Result<Dictionary, PadesError> {
    inc.new_document
        .get_dictionary(id)
        .cloned()
        .map_err(|_| invalid(format!("o objeto {} {} não é um dicionário", id.0, id.1)))
}

/// Acrescenta `item` ao array `dict[key]` e devolve quantos itens havia antes.
/// O array pode estar ausente (é criado), direto ou ser uma referência (o
/// objeto é clonado para a atualização e alterado lá).
fn append_to_array(
    inc: &mut IncrementalDocument,
    dict: &mut Dictionary,
    key: &[u8],
    item: Object,
) -> Result<usize, PadesError> {
    let not_array = || invalid(format!("/{} não é um array", String::from_utf8_lossy(key)));
    match dict.get(key).ok().cloned() {
        None => {
            dict.set(key, vec![item]);
            Ok(0)
        }
        Some(Object::Array(mut array)) => {
            let n = array.len();
            array.push(item);
            dict.set(key, array);
            Ok(n)
        }
        Some(Object::Reference(array_id)) => {
            inc.opt_clone_object_to_new_document(array_id)
                .map_err(lopdf_err)?;
            let array = inc
                .new_document
                .get_object_mut(array_id)
                .and_then(Object::as_array_mut)
                .map_err(|_| not_array())?;
            let n = array.len();
            array.push(item);
            Ok(n)
        }
        Some(_) => Err(not_array()),
    }
}

/// Posição da única ocorrência de `needle` em `hay[from..]`, em offset absoluto.
fn find_once(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let mut hits = hay[from..]
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| from + i);
    let first = hits.next()?;
    hits.next().is_none().then_some(first)
}

/// Acha os marcadores na parte anexada, calcula o `/ByteRange` real e o
/// grava no lugar do provisório (mesma largura, completando com espaços).
fn fix_byte_range(bytes: &mut [u8], appended_from: usize) -> Result<[usize; 4], PadesError> {
    let not_found = || invalid("marcadores da assinatura não encontrados");

    let mut contents_marker = Vec::with_capacity(2 * CONTENTS_RESERVED_BYTES + 11);
    contents_marker.extend_from_slice(b"/Contents<");
    contents_marker.resize(contents_marker.len() + 2 * CONTENTS_RESERVED_BYTES, b'0');
    contents_marker.push(b'>');

    let br_at = find_once(bytes, appended_from, BYTE_RANGE_MARKER).ok_or_else(not_found)?;
    let contents_at = find_once(bytes, appended_from, &contents_marker).ok_or_else(not_found)?;

    let lt = contents_at + b"/Contents".len();
    let gt = contents_at + contents_marker.len() - 1;
    let byte_range = [0, lt, gt + 1, bytes.len() - (gt + 1)];

    // Só os números, entre '[' e ']'.
    let numbers_at = br_at + b"/ByteRange[".len();
    let slot = &mut bytes[numbers_at..br_at + BYTE_RANGE_MARKER.len() - 1];
    let text = format!(
        "{} {} {} {}",
        byte_range[0], byte_range[1], byte_range[2], byte_range[3]
    );
    if text.len() > slot.len() {
        return Err(invalid("arquivo grande demais para o /ByteRange"));
    }
    slot.fill(b' ');
    slot[..text.len()].copy_from_slice(text.as_bytes());

    Ok(byte_range)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pades::test_support::{
        sample_pdf, sample_pdf_with_acroform, sample_pdf_xref_stream,
    };
    use lopdf::{Dictionary, Document, Object};
    use std::time::{Duration, UNIX_EPOCH};

    const PROFILE: PadesProfile = PadesProfile::ICP_BRASIL_AD_RB;

    fn fixed_time() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_795_953_600)
    }

    fn samples() -> [(&'static str, Vec<u8>); 2] {
        [
            ("xref clássico", sample_pdf()),
            ("xref stream", sample_pdf_xref_stream()),
        ]
    }

    fn prepared(pdf: &[u8]) -> PreparedPdf {
        prepare(pdf, &PROFILE, fixed_time()).expect("prepare")
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn catalog(doc: &Document) -> &Dictionary {
        doc.catalog().expect("catálogo")
    }

    /// Resolve uma referência (ou devolve o próprio objeto direto).
    fn resolve<'a>(doc: &'a Document, obj: &'a Object) -> &'a Object {
        match obj {
            Object::Reference(id) => doc.get_object(*id).expect("referência"),
            other => other,
        }
    }

    fn acroform(doc: &Document) -> &Dictionary {
        let af = catalog(doc).get(b"AcroForm").expect("AcroForm");
        resolve(doc, af).as_dict().expect("AcroForm é dicionário")
    }

    fn fields(doc: &Document) -> Vec<&Dictionary> {
        let fields = acroform(doc).get(b"Fields").expect("Fields");
        resolve(doc, fields)
            .as_array()
            .expect("Fields é array")
            .iter()
            .map(|f| resolve(doc, f).as_dict().expect("campo é dicionário"))
            .collect()
    }

    fn signature_fields(doc: &Document) -> Vec<&Dictionary> {
        fields(doc)
            .into_iter()
            .filter(|f| f.get(b"FT").and_then(Object::as_name).ok() == Some(b"Sig".as_slice()))
            .collect()
    }

    /// Offset gravado depois do último `startxref` do arquivo.
    fn startxref(pdf: &[u8]) -> i64 {
        let at = pdf
            .windows(9)
            .rposition(|w| w == b"startxref")
            .expect("startxref");
        std::str::from_utf8(&pdf[at + 9..])
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }

    /// `/Prev` da última seção xref (tabela + trailer ou xref stream),
    /// lido dos bytes: o lopdf remove `/Prev` do trailer ao carregar.
    fn last_prev(pdf: &[u8]) -> i64 {
        let section = &pdf[usize::try_from(startxref(pdf)).unwrap()..];
        let at = section
            .windows(5)
            .position(|w| w == b"/Prev")
            .expect("/Prev");
        let digits: String = section[at + 5..]
            .iter()
            .skip_while(|b| b.is_ascii_whitespace())
            .take_while(|b| b.is_ascii_digit())
            .map(|&b| char::from(b))
            .collect();
        digits.parse().unwrap()
    }

    /// A saída recarrega sem reconstruir a xref e a seção anexada aponta
    /// (`/Prev`) para a xref do arquivo de entrada.
    fn assert_linked_to(input: &[u8], output: &[u8], doc: &Document) {
        assert!(
            doc.xref_recovery.is_none(),
            "xref reconstruída: {:?}",
            doc.xref_recovery
        );
        assert!(startxref(output) > i64::try_from(input.len()).unwrap());
        assert_eq!(last_prev(output), startxref(input));
    }

    fn page1_annots(doc: &Document) -> Vec<Object> {
        let page = doc.get_pages()[&1];
        let annots = doc
            .get_dictionary(page)
            .unwrap()
            .get(b"Annots")
            .expect("Annots");
        resolve(doc, annots)
            .as_array()
            .expect("Annots é array")
            .clone()
    }

    #[test]
    fn original_bytes_are_an_untouched_prefix() {
        for (name, pdf) in samples() {
            let p = prepared(&pdf);
            assert_eq!(&p.bytes[..pdf.len()], pdf.as_slice(), "{name}");
            assert!(p.bytes.len() > pdf.len(), "{name}");
        }
    }

    #[test]
    fn byte_range_covers_everything_but_contents() {
        for (name, pdf) in samples() {
            let p = prepared(&pdf);
            let br = p.byte_range();
            assert_eq!(br[0], 0, "{name}");
            assert_eq!(p.bytes[br[1]], b'<', "{name}");
            assert_eq!(p.bytes[br[2] - 1], b'>', "{name}");
            assert_eq!(br[2] + br[3], p.bytes.len(), "{name}");
            assert_eq!(br[2] - br[1], 2 * CONTENTS_RESERVED_BYTES + 2, "{name}");
            assert!(br[1] > pdf.len(), "{name}: /Contents fica na parte anexada");
        }
    }

    #[test]
    fn byte_range_written_in_the_file_matches() {
        for (name, pdf) in samples() {
            let p = prepared(&pdf);
            let appended = &p.bytes[pdf.len()..];
            let start = find(appended, b"/ByteRange[").expect("ByteRange") + b"/ByteRange[".len();
            let end = start + appended[start..].iter().position(|&b| b == b']').unwrap();
            let text = std::str::from_utf8(&appended[start..end]).unwrap();
            let values: Vec<usize> = text
                .split_whitespace()
                .map(|v| v.parse().unwrap())
                .collect();
            assert_eq!(values, p.byte_range().to_vec(), "{name}");
        }
    }

    #[test]
    fn result_is_a_loadable_pdf_with_a_signature_field() {
        for (name, pdf) in samples() {
            let embedded = prepared(&pdf).embed(&[0xAB; 100]).expect("embed");
            let doc = Document::load_mem(&embedded).expect(name);
            assert_linked_to(&pdf, &embedded, &doc);
            assert_eq!(doc.get_pages().len(), 2, "{name}");
            let af = acroform(&doc);
            assert_eq!(af.get(b"SigFlags").unwrap().as_i64().unwrap(), 3, "{name}");
            let sigs = signature_fields(&doc);
            assert_eq!(sigs.len(), 1, "{name}");
            let v = sigs[0]
                .get(b"V")
                .unwrap()
                .as_reference()
                .expect("V é referência");
            let sig = doc.get_dictionary(v).unwrap();
            assert_eq!(
                sig.get(b"Type").unwrap().as_name().unwrap(),
                b"Sig",
                "{name}"
            );
            assert_eq!(
                sig.get(b"Filter").unwrap().as_name().unwrap(),
                b"PBAD_PAdES",
                "{name}"
            );
            assert_eq!(
                sig.get(b"SubFilter").unwrap().as_name().unwrap(),
                b"PBAD.PAdES",
                "{name}"
            );
            assert_eq!(
                sigs[0].get(b"T").unwrap().as_str().unwrap(),
                b"Signature1",
                "{name}"
            );
            assert!(page1_annots(&doc).contains(&Object::Reference(fields_ref_of_signature(&doc))));
        }
    }

    /// Referência do (único) campo de assinatura em `/Fields`.
    fn fields_ref_of_signature(doc: &Document) -> lopdf::ObjectId {
        let fields = acroform(doc).get(b"Fields").unwrap();
        resolve(doc, fields)
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f.as_reference().ok())
            .find(|id| {
                doc.get_dictionary(*id)
                    .ok()
                    .and_then(|d| d.get(b"FT").ok())
                    .and_then(|ft| ft.as_name().ok())
                    == Some(b"Sig".as_slice())
            })
            .expect("campo de assinatura indireto")
    }

    #[test]
    fn etsi_profile_writes_its_filter_and_sub_filter() {
        let pdf = sample_pdf();
        let p = prepare(&pdf, &PadesProfile::ETSI_CADES_AD_RB, fixed_time()).unwrap();
        let appended = &p.bytes[pdf.len()..];
        assert!(find(appended, b"/Filter/Adobe.PPKLite").is_some());
        assert!(find(appended, b"/SubFilter/ETSI.CAdES.detached").is_some());
    }

    #[test]
    fn digest_changes_when_a_covered_byte_changes() {
        for (name, pdf) in samples() {
            let mut p = prepared(&pdf);
            let before = p.digest();
            let last = p.bytes.len() - 1;
            p.bytes[last] ^= 0xFF;
            assert_ne!(p.digest(), before, "{name}: byte final");
            p.bytes[last] ^= 0xFF;
            p.bytes[10] ^= 0xFF;
            assert_ne!(p.digest(), before, "{name}: byte inicial");
        }
    }

    #[test]
    fn digest_ignores_the_contents_placeholder() {
        for (name, pdf) in samples() {
            let mut p = prepared(&pdf);
            let before = p.digest();
            let [_, lt, gt1, _] = p.byte_range();
            for b in &mut p.bytes[lt..gt1] {
                *b = b'F';
            }
            assert_eq!(p.digest(), before, "{name}");
        }
    }

    #[test]
    fn digest_is_sha256_of_the_two_ranges() {
        use sha2::{Digest, Sha256};
        let pdf = sample_pdf();
        let p = prepared(&pdf);
        let [a, b, c, d] = p.byte_range();
        let mut h = Sha256::new();
        h.update(&p.bytes[a..a + b]);
        h.update(&p.bytes[c..c + d]);
        assert_eq!(p.digest(), <[u8; 32]>::from(h.finalize()));
    }

    #[test]
    fn embed_writes_lowercase_hex_and_keeps_the_length() {
        for (name, pdf) in samples() {
            let p = prepared(&pdf);
            let [_, lt, gt1, _] = p.byte_range();
            let len = p.bytes.len();
            let out = p.embed(&[0xAB, 0xCD, 0x01]).unwrap();
            assert_eq!(out.len(), len, "{name}");
            assert_eq!(&out[lt..lt + 8], b"<abcd010", "{name}");
            assert!(out[lt + 7..gt1 - 1].iter().all(|&b| b == b'0'), "{name}");
            assert_eq!(out[gt1 - 1], b'>', "{name}");
        }
    }

    #[test]
    fn embed_accepts_exactly_the_reserved_size() {
        let p = prepared(&sample_pdf());
        let [_, lt, gt1, _] = p.byte_range();
        let out = p.embed(&vec![0xEE; CONTENTS_RESERVED_BYTES]).unwrap();
        assert!(out[lt + 1..gt1 - 1].iter().all(|&b| b == b'e'));
    }

    #[test]
    fn embed_rejects_oversized_cms() {
        let p = prepared(&sample_pdf());
        let err = p.embed(&vec![1; CONTENTS_RESERVED_BYTES + 1]).unwrap_err();
        assert!(
            matches!(
                err,
                PadesError::CmsTooLarge { len, reserved }
                    if len == CONTENTS_RESERVED_BYTES + 1 && reserved == CONTENTS_RESERVED_BYTES
            ),
            "{err:?}"
        );
    }

    #[test]
    fn signing_time_is_written_as_utc() {
        for (name, pdf) in samples() {
            let p = prepared(&pdf);
            let appended = &p.bytes[pdf.len()..];
            assert!(
                find(appended, b"/M(D:20261129120000Z)").is_some()
                    || find(appended, b"/M (D:20261129120000Z)").is_some(),
                "{name}"
            );
        }
    }

    fn encrypt(pdf: &[u8], user_password: &str) -> Vec<u8> {
        use lopdf::{EncryptionState, EncryptionVersion, Permissions};
        let mut doc = Document::load_mem(pdf).unwrap();
        doc.trailer.set(
            "ID",
            Object::Array(vec![
                Object::string_literal(b"0123456789abcdef".to_vec()),
                Object::string_literal(b"fedcba9876543210".to_vec()),
            ]),
        );
        let state = EncryptionState::try_from(EncryptionVersion::V2 {
            document: &doc,
            owner_password: "dono",
            user_password,
            key_length: 128,
            permissions: Permissions::all(),
        })
        .unwrap();
        doc.encrypt(&state).unwrap();
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    #[test]
    fn appended_trailer_points_to_the_original_xref() {
        for (name, pdf) in samples() {
            let embedded = prepared(&pdf).embed(&[7; 32]).unwrap();
            let doc = Document::load_mem(&embedded).expect(name);
            assert_linked_to(&pdf, &embedded, &doc);
        }
    }

    #[test]
    fn rejects_a_pdf_whose_xref_must_be_rebuilt() {
        for (name, pdf) in samples() {
            let at = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
            let mut broken = pdf[..at].to_vec();
            broken.extend_from_slice(b"startxref\n999\n%%EOF\n");
            let err = prepare(&broken, &PROFILE, fixed_time()).err();
            assert!(
                matches!(&err, Some(PadesError::InvalidPdf(msg)) if msg.contains("xref")),
                "{name}: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_garbage_and_encrypted_input() {
        let err = prepare("não é pdf".as_bytes(), &PROFILE, fixed_time())
            .err()
            .unwrap();
        assert!(matches!(err, PadesError::InvalidPdf(_)), "{err:?}");

        // Senha de usuário vazia: o lopdf decifra sozinho e tira /Encrypt (C9).
        let err = prepare(&encrypt(&sample_pdf(), ""), &PROFILE, fixed_time())
            .err()
            .unwrap();
        assert!(matches!(err, PadesError::EncryptedPdf), "vazia: {err:?}");

        let err = prepare(&encrypt(&sample_pdf(), "segredo"), &PROFILE, fixed_time())
            .err()
            .unwrap();
        assert!(
            matches!(err, PadesError::EncryptedPdf),
            "com senha: {err:?}"
        );
    }

    #[test]
    fn keeps_existing_acroform_fields_and_annotations() {
        let pdf = sample_pdf_with_acroform();
        let before = Document::load_mem(&pdf).unwrap();
        let old_annots = page1_annots(&before);
        assert_eq!(old_annots.len(), 1);

        let embedded = prepared(&pdf).embed(&[1, 2, 3]).unwrap();
        let doc = Document::load_mem(&embedded).unwrap();
        assert_linked_to(&pdf, &embedded, &doc);

        let all = fields(&doc);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].get(b"T").unwrap().as_str().unwrap(), b"Nome");
        let sigs = signature_fields(&doc);
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].get(b"T").unwrap().as_str().unwrap(), b"Signature2");

        let annots = page1_annots(&doc);
        assert_eq!(annots.len(), 2);
        assert_eq!(annots[0], old_annots[0]);
        assert_eq!(annots[1], Object::Reference(fields_ref_of_signature(&doc)));
        assert_eq!(
            acroform(&doc).get(b"SigFlags").unwrap().as_i64().unwrap(),
            3
        );
    }

    #[test]
    fn signing_twice_keeps_the_first_signature_bytes() {
        for (name, pdf) in samples() {
            let first = prepared(&pdf).embed(&[0x11; 64]).unwrap();
            let second = prepared(&first).embed(&[0x22; 64]).unwrap();
            assert_eq!(&second[..first.len()], first.as_slice(), "{name}");

            let doc = Document::load_mem(&second).unwrap();
            assert_linked_to(&first, &second, &doc);
            let names: Vec<&[u8]> = signature_fields(&doc)
                .iter()
                .map(|f| f.get(b"T").unwrap().as_str().unwrap())
                .collect();
            assert_eq!(names, [b"Signature1".as_slice(), b"Signature2"], "{name}");
            assert_eq!(page1_annots(&doc).len(), 2, "{name}");
        }
    }

    #[test]
    fn direct_acroform_and_annots_are_extended_in_place() {
        // Catálogo com /AcroForm direto e página com /Annots direto.
        let mut doc = Document::load_mem(&sample_pdf_with_acroform()).unwrap();
        let catalog_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
        let af_id = doc
            .get_dictionary(catalog_id)
            .unwrap()
            .get(b"AcroForm")
            .unwrap()
            .as_reference()
            .unwrap();
        let mut af = doc.get_dictionary(af_id).unwrap().clone();
        let fields_id = af.get(b"Fields").unwrap().as_reference().unwrap();
        af.set("Fields", doc.get_object(fields_id).unwrap().clone());
        doc.get_dictionary_mut(catalog_id)
            .unwrap()
            .set("AcroForm", af);
        let page = doc.get_pages()[&1];
        let annots_id = doc
            .get_dictionary(page)
            .unwrap()
            .get(b"Annots")
            .unwrap()
            .as_reference()
            .unwrap();
        let annots = doc.get_object(annots_id).unwrap().clone();
        doc.get_dictionary_mut(page).unwrap().set("Annots", annots);
        let mut pdf = Vec::new();
        doc.save_to(&mut pdf).unwrap();

        let embedded = prepared(&pdf).embed(&[9]).unwrap();
        let doc = Document::load_mem(&embedded).unwrap();
        assert_linked_to(&pdf, &embedded, &doc);
        assert_eq!(fields(&doc).len(), 2);
        assert_eq!(page1_annots(&doc).len(), 2);
        assert_eq!(
            signature_fields(&doc)[0]
                .get(b"T")
                .unwrap()
                .as_str()
                .unwrap(),
            b"Signature2"
        );
    }
}
