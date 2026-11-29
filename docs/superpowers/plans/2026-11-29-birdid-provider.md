# Bird ID como terceiro provedor: plano de implementação

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Acrescentar o Bird ID (Soluti/VaultID) ao `assinador` (crate + `assinador-server`), montando a assinatura PAdES AD-RB ICP-Brasil localmente e usando o Bird só para assinar o hash.

**Architecture:** Um módulo `pades` genérico prepara o PDF (atualização incremental com `lopdf`), monta os atributos assinados e o CMS (RustCrypto) e delega a assinatura RSA a um `RawHashSigner`. O módulo `birdid` implementa o fluxo `oauth/start` → callback → `oauth/token` e um `RawHashSigner` sobre `/v0/oauth/signature`. O servidor ganha rotas `/v1/birdid/*` sobre um `PendingStore<A, C>` genérico; a troca do JWT acontece dentro do callback.

**Tech Stack:** Rust 1.88+, `lopdf` 0.47, `cms` 0.2.3, `der` 0.7, `x509-cert` 0.2.5, `spki` 0.7, `const-oid` 0.9, `rsa` 0.9, `sha2` 0.10, `reqwest` 0.13, `axum` 0.8, `wiremock` 0.6; Python 3 para o smoke test.

**Spec:** `docs/superpowers/specs/2026-11-29-birdid-provider-design.md` (leia antes de começar; as seções 5, 8, 10 e 11 são citadas pelas tarefas).

## Global Constraints

- **Escopo:** só `/home/lucas/code/assinador`. `/home/lucas/code/rx` é **somente leitura**.
- **Nunca** ler, copiar ou comitar segredos (`.env`, `client_secret`, tokens). Os testes usam `"cid"`/`"sec"`.
- Mensagens de erro (`Display`) em **português**. Corpo do provedor, JWT, access token e CPF **fora** de `Display`, `Debug` e logs.
- Enums públicos novos e os que ganham variante são `#[non_exhaustive]`.
- MSRV **1.88** (`rust-version` do crate e job `msrv` do CI).
- Política: OID `2.16.76.1.7.1.11.1.3`; hash SHA-256 **interno da PA** `23E4BE4B9B362172E4EBB0E72B86A133ECE5AAD843D8651C6E38A0BA3F08FC60`; URI `http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der`.
- Perfil padrão do Bird ID: `/Filter /PBAD_PAdES`, `/SubFilter /PBAD.PAdES`. `signingTime` **não** entra nos atributos assinados.
- Hash SHA-256 em hexadecimal minúsculo, OID `2.16.840.1.101.3.4.2.1`; `signature_format: "RAW"`; escopo `signature_session`.
- Validade padrão do token: **7 dias (604800 s)**, o `DEFAULT_LIFETIME_SECS` que já existe no servidor.
- **Nunca assinar com certificado vencido.** O Bird ID assina com certificado vencido sem erro (visto em produção); a seleção é nossa (Tarefa 11).
- **Fora do plano:** tag git e publicação da 0.4.0 no crates.io. O lançamento é decidido depois, pelo usuário.
- Variáveis: `BIRDID_BASE_URL`, `BIRDID_PORTAL_URL`, `BIRDID_CLIENT_ID`, `BIRDID_CLIENT_SECRET`, `BIRDID_CALLBACK_URL`.
- Padrões: API `https://api.birdid.com.br`, portal `https://portalapi.birdid.com.br`.
- Todo PDF devolvido teve a assinatura conferida localmente antes.
- Cada tarefa termina com `cargo test --workspace` e `cargo clippy --workspace --all-targets -- -D warnings` verdes.
- Trabalhar num branch `feat/birdid` (o repositório está em `master`); ele é criado na Tarefa 0.
- Rodapé de todo commit: `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`

### Ensino de Rust (o dono do projeto está aprendendo)

Cada tarefa tem uma linha **Conceitos**. Ao executá-la:

1. Explique cada conceito ao usuário no momento em que ele aparece no código, com o trecho real do projeto como exemplo.
2. Ao fim da tarefa, acrescente uma seção `## Bird ID — Task N — <título>` em `docs/rust-learning-notes.md`, no estilo e no idioma das seções existentes (inglês), e inclua o arquivo no commit da tarefa.

## Review Focus

Entradas que a spec implica e que mais provavelmente quebram na mão de quem usa:

1. **PDF que já tem AcroForm, `/Annots` indireto ou outra assinatura.** Esperado: o campo novo é acrescentado e o que existia é preservado. Teste na Tarefa 5.
2. **CPF com pontuação** (`123.456.789-09`) comparado ao `username` só com dígitos. Esperado: a troca aceita. Teste na Tarefa 10.
3. **Callback falso ou repetido:** `token` que não é JWT, `shortToken` diferente, ou JWT que o Bird recusa. Esperado: 400 ou 401, a pendência continua pendente e o callback verdadeiro ainda funciona depois. Testes nas Tarefas 10 e 13.
4. **Resposta de `/signature` fora de ordem, com `raw_signature` quebrado em linhas ou faltando um `id`.** Esperado: casamento por `id`; faltando, erro claro e nenhum PDF devolvido. Teste na Tarefa 11.
5. **Vários certificados, um deles vencido** (é o caso real da conta de teste, e o Bird assina com o vencido). Esperado: o vencido nunca é usado, em qualquer ordem da lista; sem nenhum válido, erro claro em português e nenhuma chamada a `/signature`. Testes nas Tarefas 2 e 11.

---

## PARTE 0: higiene do repositório

### Task 0: Tirar o `.pyc` do git

**Files:**
- Modify: `.gitignore`
- Delete (só do índice): `scripts/__pycache__/smoke_test.cpython-314.pyc`

- [ ] **Step 1:** `git checkout -b feat/birdid`.
- [ ] **Step 2:** Acrescentar a linha `__pycache__/` ao `.gitignore`.
- [ ] **Step 3:** `git rm --cached scripts/__pycache__/smoke_test.cpython-314.pyc`.
- [ ] **Step 4: Verificar.** `git ls-files | grep -c __pycache__` → `0`. `python3 scripts/smoke_test.py --help` (recria o cache) e `git status --short` não lista nada em `scripts/__pycache__/`.
- [ ] **Step 5: Commit** `chore: stop tracking Python bytecode`.

---

## PARTE 1: módulo `pades` (sem rede)

### Task 1: Dependências, MSRV e a política de assinatura

**Conceitos:** `const` e arrays de tamanho fixo (`[u8; 32]`), `include_bytes!`, features de crates, o que é MSRV; DER/ASN.1 como TLV (tag, tamanho, valor), usando a PA como primeiro exemplo.

**Files:**
- Modify: `crates/assinador/Cargo.toml` (dependências, `rust-version = "1.88"`, `version` fica para a Tarefa 15)
- Modify: `.github/workflows/ci.yml` (job `msrv`: `dtolnay/rust-toolchain@1.88`)
- Create: `crates/assinador/src/pades/mod.rs`, `crates/assinador/src/pades/policy.rs`
- Create: `crates/assinador/tests/fixtures/PA_PAdES_AD_RB_v1_3.der`
- Modify: `crates/assinador/src/lib.rs` (`pub mod pades;`)

**Interfaces:**
- Produces:
  ```rust
  // pades/policy.rs
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct SignaturePolicy { pub oid: &'static str, pub hash_sha256: [u8; 32], pub uri: &'static str }
  pub const PA_PADES_AD_RB_V1_3: SignaturePolicy;
  ```
  ```rust
  // pades/mod.rs
  #[derive(Debug, Clone, thiserror::Error)]
  #[non_exhaustive]
  pub enum PadesError {
      #[error("PDF inválido ou não suportado: {0}")] InvalidPdf(String),
      #[error("PDF criptografado não pode ser assinado")] EncryptedPdf,
      #[error("Certificado inválido: {0}")] InvalidCertificate(String),
      #[error("Somente chaves RSA são suportadas")] UnsupportedKey,
      #[error("A assinatura devolvida não confere com o certificado")] SignatureMismatch,
      #[error("Assinatura de {len} bytes não cabe no espaço reservado ({reserved} bytes)")] CmsTooLarge { len: usize, reserved: usize },
      #[error("Falha ao codificar a assinatura: {0}")] Encoding(String),
      #[error("O PDF não contém assinatura")] NoSignature,
      #[error("O resumo do documento não confere com a assinatura")] DigestMismatch,
  }
  ```

- [ ] **Step 1: Dependências.** Em `crates/assinador/Cargo.toml`, `[dependencies]`:

  ```toml
  lopdf = "0.47"
  cms = "0.2.3"
  der = { version = "0.7", features = ["derive", "oid", "alloc"] }
  x509-cert = { version = "0.2.5", features = ["pem"] }
  spki = "0.7"
  const-oid = "0.9"
  rsa = { version = "0.9", features = ["sha2"] }
  ```

  e `rust-version = "1.88"`. No CI, trocar `@1.86` por `@1.88`.

- [ ] **Step 2: Baixar a fixture e conferir.**

  ```bash
  curl -sS -o crates/assinador/tests/fixtures/PA_PAdES_AD_RB_v1_3.der \
    http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der
  sha256sum crates/assinador/tests/fixtures/PA_PAdES_AD_RB_v1_3.der
  ```

  Esperado (hash do arquivo, o mesmo publicado na LPA):
  `23da544aef71f7a75dc85fa6e17a83875741e4baef41ec178258a5c86ace54dd`, 4716 bytes.

- [ ] **Step 3: Teste que falha**, em `pades/policy.rs`:

  ```rust
  const PA: &[u8] = include_bytes!("../../tests/fixtures/PA_PAdES_AD_RB_v1_3.der");

  #[test]
  fn constant_is_the_internal_hash_of_the_published_policy() {
      // Último campo do arquivo: OCTET STRING (04 20) + 32 bytes.
      let (body, tail) = PA.split_at(PA.len() - 34);
      assert_eq!(&tail[..2], &[0x04, 0x20]);
      assert_eq!(&tail[2..], &PA_PADES_AD_RB_V1_3.hash_sha256);
      // DOC-ICP-15.03, Nota 2: hash interno = SHA-256 de signPolicyHashAlg ‖ signPolicyInfo.
      assert_eq!(Sha256::digest(&body[4..]).as_slice(), &PA_PADES_AD_RB_V1_3.hash_sha256);
  }

  #[test]
  fn constant_is_not_the_lpa_hash_of_the_whole_file() {
      assert_ne!(Sha256::digest(PA).as_slice(), &PA_PADES_AD_RB_V1_3.hash_sha256);
  }

  #[test]
  fn oid_and_uri_are_the_v1_3_values() {
      assert_eq!(PA_PADES_AD_RB_V1_3.oid, "2.16.76.1.7.1.11.1.3");
      assert_eq!(PA_PADES_AD_RB_V1_3.uri, "http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der");
  }
  ```

- [ ] **Step 4:** `cargo test -p assinador pades::policy` → FALHA (constante não existe).
- [ ] **Step 5:** Implementar `SignaturePolicy`, a constante (valores das Global Constraints) e `PadesError`.
- [ ] **Step 6:** `cargo test -p assinador pades::policy` → 3 testes passam. `cargo +1.88 check -p assinador` (se a toolchain estiver instalada) passa.
- [ ] **Step 7: Commit** `feat(pades): signature policy constant, dependencies and MSRV 1.88`.

### Task 2: `SignerCertificate`

**Conceitos:** PEM × DER; `TryFrom`/funções construtoras que devolvem `Result`; `SystemTime`; por que guardamos os bytes DER originais em vez de recodificar (o hash do certificado depende dos bytes exatos).

**Files:**
- Create: `crates/assinador/src/pades/cert.rs`
- Create: `crates/assinador/tests/fixtures/test-signer.key.pk8`, `test-signer.cert.pem`, `test-expired.cert.pem`, `README.md` (uma frase: chave de teste, sem valor)
- Modify: `crates/assinador/src/pades/mod.rs`

**Interfaces:**
- Consumes: `PadesError` (Tarefa 1).
- Produces:
  ```rust
  #[derive(Debug, Clone)]
  pub struct SignerCertificate { /* der: Vec<u8>, parsed: x509_cert::Certificate */ }
  impl SignerCertificate {
      pub fn from_pem(pem: &str) -> Result<Self, PadesError>;   // primeiro certificado do PEM
      pub fn from_der(der: &[u8]) -> Result<Self, PadesError>;
      pub fn der(&self) -> &[u8];
      pub fn not_after(&self) -> std::time::SystemTime;
      pub fn is_valid_at(&self, when: std::time::SystemTime) -> bool;
      pub fn has_rsa_key(&self) -> bool;                        // OID 1.2.840.113549.1.1.1
      pub(crate) fn parsed(&self) -> &x509_cert::Certificate;
  }
  ```

- [ ] **Step 1: Gerar as fixtures** (validade de 100 anos, para o teste não vencer):

  ```bash
  cd crates/assinador/tests/fixtures
  openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out test-signer.cert.pem \
    -days 36500 -subj "/C=BR/O=ICP-Brasil TESTE/CN=MEDICO DE TESTE:12345678909"
  # Mesmo titular e mesma chave, vencido em 2023 (como o certificado antigo da conta real):
  openssl req -x509 -key key.pem -out test-expired.cert.pem \
    -not_before 20200620000000Z -not_after 20230620000000Z \
    -subj "/C=BR/O=ICP-Brasil TESTE/CN=MEDICO DE TESTE:12345678909"
  openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out test-signer.key.pk8 && rm key.pem
  openssl x509 -in test-expired.cert.pem -noout -enddate   # notAfter=Jun 20 00:00:00 2023 GMT
  ```

  (`-not_before`/`-not_after` exigem OpenSSL 3.4 ou mais novo.)

- [ ] **Step 2: Testes que falham** (`pades/cert.rs`):
  - `parses_pem_and_keeps_the_original_der`: `from_pem(fixture).der()` é igual ao DER obtido decodificando o base64 do PEM.
  - `reports_rsa_key_and_validity`: `has_rsa_key()`; `is_valid_at(SystemTime::now())`; `!is_valid_at(UNIX_EPOCH)`; `!is_valid_at(not_after() + 1s)`.
  - `expired_fixture_is_not_valid_today`: `from_pem(test-expired)` → `!is_valid_at(SystemTime::now())`, `is_valid_at(UNIX_EPOCH + 1_640_995_200s)` (2022-01-01), e `has_rsa_key()`.
  - `rejects_garbage`: `from_pem("não é pem")` e `from_der(b"xx")` → `Err(PadesError::InvalidCertificate(_))`.
  - `takes_the_first_certificate_of_a_chain`: PEM com o mesmo certificado duas vezes → `Ok`.
- [ ] **Step 3:** `cargo test -p assinador pades::cert` → FALHA.
- [ ] **Step 4:** Implementar com `x509_cert::Certificate::load_pem_chain` / `from_der` e `validity.not_before/not_after.to_system_time()`.
- [ ] **Step 5:** `cargo test -p assinador pades::cert` → passa.
- [ ] **Step 6: Commit** `feat(pades): signer certificate parsing`.

### Task 3: Atributos assinados (DER)

**Conceitos:** `#[derive(der::Sequence)]`; `OPTIONAL` e `DEFAULT` em ASN.1 viram `Option<T>`; `SET OF` é ordenado no DER (`SetOfVec` ordena sozinho); OIDs como constantes; tags implícitas (`[0] IMPLICIT`) e por que o que se assina começa com `0x31`. Lifetimes: `AnyRef<'a>` empresta bytes do buffer de entrada, `Any` é dono dos seus.

**Files:**
- Create: `crates/assinador/src/pades/cms.rs`
- Modify: `crates/assinador/src/pades/mod.rs`

**Interfaces:**
- Consumes: `SignerCertificate`, `SignaturePolicy`, `PadesError`.
- Produces:
  ```rust
  pub(crate) struct SignedAttributes { /* cms::signed_data::SignedAttributes */ }
  impl SignedAttributes {
      pub(crate) fn build(document_digest: &[u8; 32], cert: &SignerCertificate, policy: &SignaturePolicy) -> Result<Self, PadesError>;
      pub(crate) fn der(&self) -> Result<Vec<u8>, PadesError>;        // SET OF, primeiro byte 0x31
      pub(crate) fn sha256(&self) -> Result<[u8; 32], PadesError>;    // o hash que o PSC assina
  }
  ```
- Estruturas internas (spec, seção 5.5):
  ```rust
  #[derive(Sequence)] struct IssuerSerial { issuer: GeneralNames, serial_number: SerialNumber }
  #[derive(Sequence)] struct EssCertIdV2 { cert_hash: OctetString, issuer_serial: Option<IssuerSerial> } // hashAlgorithm omitido = SHA-256 (DEFAULT)
  #[derive(Sequence)] struct SigningCertificateV2 { certs: Vec<EssCertIdV2> }
  #[derive(Sequence)] struct OtherHashAlgAndValue { hash_algorithm: AlgorithmIdentifierOwned, hash_value: OctetString }
  #[derive(Sequence)] struct SigPolicyQualifierInfo { id: ObjectIdentifier, qualifier: Any }
  #[derive(Sequence)] struct SignaturePolicyId { sig_policy_id: ObjectIdentifier, sig_policy_hash: OtherHashAlgAndValue, qualifiers: Option<Vec<SigPolicyQualifierInfo>> }
  ```
- OIDs: contentType `1.2.840.113549.1.9.3`; messageDigest `1.2.840.113549.1.9.4`; signingCertificateV2 `1.2.840.113549.1.9.16.2.47`; sigPolicyId `1.2.840.113549.1.9.16.2.15`; spuri `1.2.840.113549.1.9.16.5.1`; id-data `1.2.840.113549.1.7.1`; sha256 `2.16.840.1.101.3.4.2.1` (sempre **sem** `parameters`).

- [ ] **Step 1: Testes que falham:**

  ```rust
  /// Bytes do atributo sigPolicyId de um PDF assinado pela Valid (spec 5.1).
  const VALID_SIG_POLICY_ID: &str = "3081870608604c0107010b0103302f300b0609608648016503040201042023e4be4b9b362172e4ebb0e72b86a133ece5aad843d8651c6e38a0ba3f08fc60304a3048060b2a864886f70d01091005011639687474703a2f2f706f6c6974696361732e69637062726173696c2e676f762e62722f50415f50416445535f41445f52425f76315f332e646572";

  #[test]
  fn sig_policy_id_is_byte_identical_to_the_valid_reference() {
      assert_eq!(hex(&signature_policy_id(&PA_PADES_AD_RB_V1_3).unwrap().to_der().unwrap()), VALID_SIG_POLICY_ID);
  }
  ```

  - `has_exactly_the_four_mandatory_attributes`: decodificar `der()` como `SetOfVec<Attribute>`; o conjunto de OIDs é exatamente {contentType, messageDigest, signingCertificateV2, sigPolicyId}; **não** contém signingTime (`1.2.840.113549.1.9.5`).
  - `signed_bytes_start_with_the_set_tag`: `der()[0] == 0x31`.
  - `message_digest_carries_the_document_digest`: o valor do atributo é `OCTET STRING` com os 32 bytes passados.
  - `signing_certificate_v2_hashes_the_original_der`: `cert_hash == SHA-256(cert.der())`; `issuer_serial` tem um `GeneralName::DirectoryName` igual ao emissor e o mesmo número de série.
  - `sha256_is_the_hash_of_der`.
- [ ] **Step 2:** `cargo test -p assinador pades::cms` → FALHA.
- [ ] **Step 3:** Implementar. Função auxiliar privada `signature_policy_id(&SignaturePolicy) -> Result<SignaturePolicyId, PadesError>` (o qualificador é um `Ia5String` com a URI). Cada atributo é um `x509_cert::attr::Attribute { oid, values }` com um único valor.
- [ ] **Step 4:** `cargo test -p assinador pades::cms` → passa. O teste de bytes idênticos é o mais importante: se falhar, compare com `openssl asn1parse`.
- [ ] **Step 5: Commit** `feat(pades): CAdES signed attributes for AD-RB`.

### Task 4: Conferência da assinatura e montagem do `SignedData`

**Conceitos:** RSA PKCS#1 v1.5 e `DigestInfo`; traits `Verifier`/`PrehashSigner`; por que conferir antes de embutir; `Any::from_der` para embrulhar uma estrutura em outra.

**Files:**
- Modify: `crates/assinador/src/pades/cms.rs`
- Create: `crates/assinador/src/pades/test_support.rs` (`#[cfg(test)] pub(crate) mod test_support;` em `pades/mod.rs`)

**Interfaces:**
- Produces:
  ```rust
  pub(crate) fn verify_raw_signature(cert: &SignerCertificate, signed_attrs_der: &[u8], signature: &[u8]) -> Result<(), PadesError>;
  pub(crate) fn assemble(attrs: SignedAttributes, signature: &[u8], cert: &SignerCertificate) -> Result<Vec<u8>, PadesError>; // ContentInfo DER
  ```
  ```rust
  // test_support.rs
  pub(crate) fn test_certificate() -> SignerCertificate;
  /// Faz o papel do PSC: recebe o hash SHA-256 e devolve PKCS#1 v1.5.
  pub(crate) fn sign_hash_with_test_key(hash: &[u8; 32]) -> Vec<u8>;   // rsa::pkcs1v15::SigningKey::<Sha256>::sign_prehash
  ```
- `SignedData` (spec 5.1): versão 1; `digest_algorithms` = {sha256 sem parâmetros}; `econtent_type` id-data, `econtent: None`; `certificates` = só o do signatário; `crls: None`; um `SignerInfo` v1 com `IssuerAndSerialNumber`, `digest_alg` sha256 sem parâmetros, `signature_algorithm` `1.2.840.113549.1.1.11` com `NULL`, `unsigned_attrs: None`. `ContentInfo.content_type` = `1.2.840.113549.1.7.2`.

- [ ] **Step 1: Testes que falham:**
  - `accepts_a_signature_made_over_the_attribute_hash`: `sig = sign_hash_with_test_key(&attrs.sha256()?)`; `verify_raw_signature(&cert, &attrs.der()?, &sig)` → `Ok`.
  - `rejects_a_signature_over_other_bytes`: assinar o hash de outro digest → `Err(PadesError::SignatureMismatch)`.
  - `rejects_a_signature_of_the_bare_hash_without_digest_info`: assinatura "crua" incorreta (bytes aleatórios de 256 bytes) → `SignatureMismatch`.
  - `rejects_non_rsa_or_truncated_signatures`: 10 bytes → `SignatureMismatch`.
  - `assembled_cms_round_trips`: `ContentInfo::from_der(&assemble(..)?)` → `SignedData` com 1 certificado, 1 `SignerInfo`, `signed_attrs` com 4 atributos, `unsigned_attrs.is_none()`, `encap_content_info.econtent.is_none()`, algoritmos como acima.
- [ ] **Step 2:** `cargo test -p assinador pades::cms` → FALHA.
- [ ] **Step 3:** Implementar. Verificação: `rsa::RsaPublicKey::from_public_key_der(spki_der)` + `rsa::pkcs1v15::VerifyingKey::<Sha256>::new(..).verify(signed_attrs_der, &Signature::try_from(signature)?)`. Qualquer erro de formato ou de verificação vira `SignatureMismatch`; certificado sem chave RSA vira `UnsupportedKey`.
- [ ] **Step 4:** `cargo test -p assinador pades::cms` → passa.
- [ ] **Step 5: Commit** `feat(pades): verify the raw signature and assemble SignedData`.

### Task 5: Preparar o PDF (atualização incremental, `ByteRange`, `/Contents`)

**Conceitos:** estrutura de um PDF (objetos, xref, trailer, atualização incremental); fatias `&[u8]` e `windows()`; `usize` e aritmética de offsets; **lifetimes em parsing**: uma função que procura um trecho devolve offsets ou uma fatia emprestada do buffer (`fn find<'a>(hay: &'a [u8], ..) -> Option<&'a [u8]>`), e por que `PreparedPdf` é dono (`Vec<u8>`) em vez de emprestar; mover `self` em `embed(self, ..)`.

**Files:**
- Create: `crates/assinador/src/pades/pdf.rs`
- Modify: `crates/assinador/src/pades/mod.rs` (`PadesProfile`), `crates/assinador/src/pades/test_support.rs`

**Interfaces:**
- Produces:
  ```rust
  // pades/mod.rs
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct PadesProfile { pub filter: &'static str, pub sub_filter: &'static str, pub policy: SignaturePolicy }
  impl PadesProfile {
      pub const ICP_BRASIL_AD_RB: Self;  // "PBAD_PAdES", "PBAD.PAdES", PA_PADES_AD_RB_V1_3
      pub const ETSI_CADES_AD_RB: Self;  // "Adobe.PPKLite", "ETSI.CAdES.detached", PA_PADES_AD_RB_V1_3
  }
  ```
  ```rust
  // pades/pdf.rs
  pub(crate) const CONTENTS_RESERVED_BYTES: usize = 16_384;
  pub(crate) struct PreparedPdf { bytes: Vec<u8>, byte_range: [usize; 4] }
  pub(crate) fn prepare(pdf: &[u8], profile: &PadesProfile, signing_time: SystemTime) -> Result<PreparedPdf, PadesError>;
  impl PreparedPdf {
      pub(crate) fn byte_range(&self) -> [usize; 4];
      pub(crate) fn digest(&self) -> [u8; 32];                              // SHA-256 dos dois intervalos
      pub(crate) fn embed(self, cms_der: &[u8]) -> Result<Vec<u8>, PadesError>;
  }
  ```
  ```rust
  // test_support.rs
  pub(crate) fn sample_pdf() -> Vec<u8>;              // 2 páginas, xref clássico (lopdf `save_to`)
  pub(crate) fn sample_pdf_xref_stream() -> Vec<u8>;  // mesmo documento com `save_modern`
  pub(crate) fn sample_pdf_with_acroform() -> Vec<u8>; // AcroForm indireto com 1 campo de texto e /Annots indireto na página 1
  ```

**Algoritmo** (a assinatura e os testes não o determinam; spec 5.5 e 6.2):

1. `lopdf::Document::load_mem(pdf)`; erro → `InvalidPdf`. `is_encrypted()` → `EncryptedPdf`. Sem página 1 → `InvalidPdf`.
2. `IncrementalDocument::create_from(pdf.to_vec(), doc)`.
3. Objeto do dicionário de assinatura em `new_document`: `Type=Sig`, `Filter`, `SubFilter`, `ByteRange=[0 1000000000 1000000000 1000000000]`, `Contents` = `Object::String(vec![0; CONTENTS_RESERVED_BYTES], StringFormat::Hexadecimal)`, `M` = `D:AAAAMMDDHHmmSSZ` em UTC (use `der::DateTime::from_system_time` para obter ano, mês, dia, hora).
4. Objeto do campo/widget: `Type=Annot`, `Subtype=Widget`, `FT=Sig`, `T=(Signature<n>)`, `V=<ref>`, `Rect=[0 0 0 0]`, `F=132`, `P=<página 1>`. `<n>` = quantidade de campos já existentes no AcroForm + 1.
5. `opt_clone_object_to_new_document` da página 1 e do catálogo. `/Annots`: direto → acrescentar; indireto → clonar o array e acrescentar nele. `/AcroForm`: ausente → criar `<< /Fields [ref] /SigFlags 3 >>`; direto → acrescentar a `Fields` e definir `SigFlags 3`; indireto → clonar o objeto e fazer o mesmo (idem para `/Fields` indireto).
6. `save_to(&mut Vec)`. Os primeiros `pdf.len()` bytes têm de ser iguais à entrada; senão `InvalidPdf`.
7. **Só depois de `pdf.len()`**: localizar `/ByteRange[0 1000000000 1000000000 1000000000]` e `/Contents<` seguido de `2 * CONTENTS_RESERVED_BYTES` zeros e `>`. Não achar qualquer um → `InvalidPdf("marcadores da assinatura não encontrados")`.
8. `byte_range = [0, lt, gt + 1, total - (gt + 1)]`, em que `lt`/`gt` são os offsets de `<` e `>`. Sobrescrever o texto do `ByteRange` com os valores reais, completando com espaços até o mesmo comprimento.
9. `embed`: `cms_der.len() > CONTENTS_RESERVED_BYTES` → `CmsTooLarge`; senão grava o hex minúsculo a partir de `lt + 1` (o resto continua `0`).

- [ ] **Step 1: Testes que falham** (rodar cada um para `sample_pdf()` e `sample_pdf_xref_stream()` com um laço):
  - `original_bytes_are_an_untouched_prefix`: `prepared.bytes[..pdf.len()] == pdf`.
  - `byte_range_covers_everything_but_contents`: `br[0] == 0`; `bytes[br[1]] == b'<'`; `bytes[br[2] - 1] == b'>'`; `br[2] + br[3] == bytes.len()`; `br[2] - br[1] == 2 * CONTENTS_RESERVED_BYTES + 2`.
  - `byte_range_written_in_the_file_matches`: extrair os quatro inteiros com uma busca por `/ByteRange[` no trecho anexado e comparar com `byte_range()`.
  - `result_is_a_loadable_pdf_with_a_signature_field`: `Document::load_mem(&embedded)`; o catálogo tem `AcroForm` com `SigFlags == 3` e um campo cujo `/V` aponta para um dicionário com `Type=Sig`, `Filter=PBAD_PAdES`, `SubFilter=PBAD.PAdES`; o número de páginas não mudou.
  - `digest_changes_when_a_covered_byte_changes` e `digest_ignores_the_contents_placeholder` (gravar bytes diferentes em `/Contents` não muda `digest()`).
  - `embed_writes_lowercase_hex_and_keeps_the_length`.
  - `embed_rejects_oversized_cms`: `vec![1; CONTENTS_RESERVED_BYTES + 1]` → `CmsTooLarge`.
  - `signing_time_is_written_as_utc`: `UNIX_EPOCH + 1_795_953_600s` → o arquivo contém `/M(D:20261129120000Z)` (aceitar com ou sem espaço depois de `/M`).
  - `rejects_garbage_and_encrypted_input`: `b"não é pdf"` → `InvalidPdf`; PDF criptografado (gerar com `lopdf` se a API de criptografia estiver disponível; senão, marcar o teste `#[ignore]` com o motivo e cobrir pelo passo manual da Tarefa 14) → `EncryptedPdf`.
  - **Review Focus 1** `keeps_existing_acroform_fields_and_annotations`: com `sample_pdf_with_acroform()`, depois de preparar e recarregar, `Fields` tem 2 entradas (a antiga e a nova), `/Annots` da página 1 tem a anotação antiga e o widget, e o campo novo se chama `Signature2`.
  - **Review Focus 1** `signing_twice_keeps_the_first_signature_bytes`: preparar+embutir, preparar de novo sobre o resultado → o primeiro resultado é prefixo intacto do segundo e `Fields` tem 2 campos de assinatura.
- [ ] **Step 2:** `cargo test -p assinador pades::pdf` → FALHA.
- [ ] **Step 3:** Implementar conforme o algoritmo.
- [ ] **Step 4:** `cargo test -p assinador pades::pdf` → passa.
- [ ] **Step 5: Commit** `feat(pades): incremental update with ByteRange and Contents placeholder`.

### Task 6: `verify_integrity`, `RawHashSigner` e `sign_documents`

**Conceitos:** traits como contrato (`RawHashSigner`) e `&dyn Trait`; `async_trait`; `impl From<PadesError> for DocumentSigningError` e o operador `?` convertendo erros; `zip` de iteradores; injeção do relógio (`signing_time`) para testes determinísticos.

**Files:**
- Create: `crates/assinador/src/pades/verify.rs`
- Modify: `crates/assinador/src/pades/mod.rs`, `crates/assinador/src/pades/test_support.rs`, `crates/assinador/src/port.rs` (variantes novas), `crates/assinador/src/lib.rs` (reexportações)
- Create: `crates/assinador/tests/pades_samples.rs`

**Interfaces:**
- Produces:
  ```rust
  // port.rs — duas variantes novas em DocumentSigningError
  /// PDF de entrada ilegível, criptografado ou não suportado.
  #[error("{0}")] InvalidDocument(String),
  /// Bird ID: uso do certificado recusado por falta de créditos (ou sessão expirada).
  #[error("O Bird ID recusou o uso do certificado: créditos de assinatura vencidos ou insuficientes (ou sessão expirada)")]
  InsufficientCredits(Rejection),
  ```
  ```rust
  // pades/mod.rs
  pub struct HashRequest { pub id: String, pub alias: String, pub hash: [u8; 32] }
  #[async_trait]
  pub trait RawHashSigner: Send + Sync {
      /// Devolve, na ordem de `requests`, assinaturas RSA PKCS#1 v1.5 (bytes).
      async fn sign_sha256(&self, requests: &[HashRequest]) -> Result<Vec<Vec<u8>>, DocumentSigningError>;
  }
  pub async fn sign_documents(
      signer: &dyn RawHashSigner, certificate: &SignerCertificate, profile: &PadesProfile,
      signing_time: SystemTime, documents: Vec<UnsignedDocument>,
  ) -> Result<Vec<SignedDocument>, DocumentSigningError>;
  impl From<PadesError> for DocumentSigningError; // InvalidPdf/EncryptedPdf → InvalidDocument; demais → InvalidSignedDocument
  ```
  ```rust
  // pades/verify.rs
  #[derive(Debug, Clone)]
  #[non_exhaustive]
  pub struct SignatureReport {
      pub filter: String, pub sub_filter: String, pub byte_range: [usize; 4],
      pub covers_whole_file: bool,
      pub signed_attribute_oids: Vec<String>,
      pub policy_oid: Option<String>, pub policy_hash: Option<Vec<u8>>,
      pub signer_certificate_der: Vec<u8>,
  }
  /// Confere a ÚLTIMA assinatura do PDF: ByteRange, messageDigest e assinatura RSA
  /// com o certificado embutido. Não valida cadeia, revogação nem política.
  pub fn verify_integrity(pdf: &[u8]) -> Result<SignatureReport, PadesError>;
  ```
  ```rust
  // test_support.rs
  pub(crate) struct TestKeySigner;                 // impl RawHashSigner com sign_hash_with_test_key
  pub(crate) struct WrongSigner;                   // devolve 256 bytes de zeros
  pub(crate) const FIXED_TIME: SystemTime;         // UNIX_EPOCH + 1_795_953_600 s
  ```
- Reexportar em `lib.rs`: `pades::{PadesProfile, PadesError, SignerCertificate, SignaturePolicy, RawHashSigner, HashRequest, SignatureReport, verify_integrity}`.

- [ ] **Step 1: Testes que falham** (`pades/mod.rs` e `pades/verify.rs`):
  - `signs_and_verifies_with_a_local_key`: para `sample_pdf()` e `sample_pdf_xref_stream()`, `sign_documents(&TestKeySigner, &test_certificate(), &PadesProfile::ICP_BRASIL_AD_RB, FIXED_TIME, vec![doc])` → 1 documento, mesmo `id`; `verify_integrity` devolve `sub_filter == "PBAD.PAdES"`, `covers_whole_file`, `policy_oid == Some("2.16.76.1.7.1.11.1.3")`, `policy_hash == Some(PA_PADES_AD_RB_V1_3.hash_sha256.to_vec())`, 4 OIDs de atributo, `signer_certificate_der == test_certificate().der()`.
  - `output_is_deterministic_for_a_fixed_time`: duas execuções com `FIXED_TIME` dão bytes idênticos (PKCS#1 v1.5 é determinístico).
  - `tampering_any_covered_byte_breaks_verification`: trocar um byte no meio do conteúdo original → `Err(DigestMismatch)`.
  - `tampering_the_signature_breaks_verification`: trocar um byte da assinatura RSA dentro de `/Contents` → `Err(SignatureMismatch)`.
  - `unsigned_pdf_has_no_signature`: `verify_integrity(&sample_pdf())` → `Err(NoSignature)`.
  - `a_wrong_signature_is_never_returned`: com `WrongSigner` → `Err(DocumentSigningError::InvalidSignedDocument(_))`.
  - `batch_keeps_order_and_ids`: 3 documentos → 3 resultados na mesma ordem; o signatário foi chamado **uma** vez com 3 hashes (contador no dublê).
  - `signer_returning_the_wrong_count_is_an_error`: dublê que devolve 1 assinatura para 2 pedidos → `InvalidSignedDocument`.
  - `invalid_input_pdf_maps_to_invalid_document`: `pdf_bytes = b"x"` → `Err(DocumentSigningError::InvalidDocument(_))`.
  - `empty_batch_returns_empty_without_calling_the_signer`.
  - em `port.rs`, acrescentar os dois casos novos ao teste `display_is_portuguese_without_prefix_or_body`.
- [ ] **Step 2:** `cargo test -p assinador pades` → FALHA.
- [ ] **Step 3:** Implementar. `verify_integrity` usa `lopdf` para achar o último campo `/FT /Sig` com `/V`, lê `ByteRange` e `Contents` (cortando os zeros finais pelo tamanho DER declarado), recalcula o resumo, decodifica o `ContentInfo` e confere com `verify_raw_signature`.
- [ ] **Step 4: Teste de amostras para ferramentas externas** em `crates/assinador/tests/pades_samples.rs`:

  ```rust
  /// Com PADES_SAMPLES_DIR definido, grava icp-brasil.pdf e etsi.pdf nesse diretório.
  #[tokio::test]
  async fn writes_samples_for_external_tools() { /* sem a variável: retorna cedo */ }
  ```

  Esse teste de integração não enxerga `test_support`; ele define seu próprio `RawHashSigner` com a chave de `tests/fixtures` e constrói o PDF de entrada com `lopdf`. `lopdf`, `rsa` e `sha2` já são dependências normais do crate, então nada muda em `[dev-dependencies]`.
- [ ] **Step 5:** `cargo test -p assinador` → tudo passa.
- [ ] **Step 6: Commit** `feat(pades): sign_documents over a RawHashSigner and verify_integrity`.

---

## PARTE 2: módulo `birdid` (wiremock)

### Task 7: `BirdIdConfig`

**Conceitos:** `impl Into<String>` em construtores; closures capturando o ambiente; por que configuração parcial é erro.

**Files:**
- Create: `crates/assinador/src/birdid/mod.rs`, `crates/assinador/src/birdid/config.rs`
- Modify: `crates/assinador/src/lib.rs`

**Interfaces:**
- Produces:
  ```rust
  pub const BIRDID_DEFAULT_BASE_URL: &str = "https://api.birdid.com.br";
  pub const BIRDID_DEFAULT_PORTAL_URL: &str = "https://portalapi.birdid.com.br";
  #[derive(Clone)]            // Debug manual: esconde o client_secret
  #[non_exhaustive]
  pub struct BirdIdConfig { pub api_base_url: String, pub portal_url: String, pub client_id: String, pub client_secret: String, pub callback_url: String }
  impl BirdIdConfig {
      pub fn new(api_base_url: impl Into<String>, portal_url: impl Into<String>, client_id: impl Into<String>, client_secret: impl Into<String>, callback_url: impl Into<String>) -> Self;
      pub fn from_env() -> Result<Self, SigningError>;
      /// Mesma regra, com a fonte das variáveis injetada (testável sem mexer no ambiente).
      pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, SigningError>;
  }
  ```

- [ ] **Step 1: Testes que falham** (com `from_lookup` e um `HashMap`):
  - `defaults_to_production_when_urls_are_absent`.
  - `reads_both_urls_for_homologation`: `BIRDID_BASE_URL=https://apihom.birdid.com.br` + `BIRDID_PORTAL_URL=https://portalapihom.birdid.com.br`.
  - `setting_only_one_url_is_a_config_error`: só `BIRDID_BASE_URL` → `ConfigError` cuja mensagem cita `BIRDID_PORTAL_URL`; e o inverso.
  - `missing_required_variable_names_it`: para cada uma de `BIRDID_CLIENT_ID`, `BIRDID_CLIENT_SECRET`, `BIRDID_CALLBACK_URL`.
  - `empty_values_count_as_absent`.
  - `debug_does_not_print_the_secret`: `format!("{cfg:?}")` não contém o segredo (`Debug` manual, que mostra `client_secret: "***"`).
- [ ] **Step 2:** `cargo test -p assinador birdid::config` → FALHA.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** passa.
- [ ] **Step 5: Commit** `feat(birdid): configuration`.

### Task 8: `BirdIdClient`, endpoints de autorização

**Conceitos:** `#[serde(alias = "...")]` e `#[serde(default)]`; `Option<bool>` × `bool` com default; função genérica `send<T: DeserializeOwned>` (genéricos com limite de trait); `&'static str` para o nome do passo.

**Files:**
- Create: `crates/assinador/src/birdid/client.rs`
- Modify: `crates/assinador/src/error.rs` (variantes novas)

**Interfaces:**
- Produces:
  ```rust
  // error.rs — duas variantes novas em SigningError
  #[error("O certificado autenticado não pertence ao CPF informado")] HolderMismatch,
  #[error("O Bird ID recusou o uso do certificado: créditos de assinatura vencidos ou insuficientes (ou sessão expirada)")]
  InsufficientCredits(Rejection),
  ```
  ```rust
  #[derive(Clone)] pub struct BirdIdClient { /* reqwest::Client (timeout 30 s), BirdIdConfig */ }
  #[derive(Debug, Deserialize)]
  pub struct OAuthStartResponse {
      pub short_token: String, pub qr_code: String,
      #[serde(default)] pub challenge: String,
      #[serde(default)] pub can_notify: bool,
      #[serde(default)] pub notified: bool,
      #[serde(default)] pub auth_ttl: u32,
  }
  #[derive(Debug, Deserialize)] pub struct OAuthNotifyResponse { #[serde(default)] pub notified: bool }
  #[derive(Deserialize)] pub struct OAuthTokenResponse {
      pub access_token: String, pub expires_in: u32,
      /// CPF do titular. O portal envia `username`; o `/v0/oauth/token` da API envia `authorized_identification`.
      #[serde(default, alias = "authorized_identification")] pub username: String,
      #[serde(default)] pub scope: String,
  }
  impl BirdIdClient {
      pub fn new(config: BirdIdConfig) -> Self;
      pub async fn discover_user(&self, cpf: &str) -> Result<bool, SigningError>;                                   // step "user-discovery"
      pub async fn oauth_start(&self, cpf: &str, lifetime_secs: u32) -> Result<OAuthStartResponse, SigningError>;   // step "oauth/start"
      pub async fn oauth_notify(&self, cpf: &str, short_token: &str) -> Result<OAuthNotifyResponse, SigningError>;  // step "oauth/notify"
      pub async fn oauth_token(&self, jwt: &str) -> Result<OAuthTokenResponse, SigningError>;                       // step "oauth/token"
  }
  ```
- Regra de erros do `send` (igual à SafeWeb, mais créditos): falha de transporte → `SigningError::network(step, e)`; status de erro → `Rejection::logged`, depois: `is_credit_refusal(step, status, &body)` → `InsufficientCredits`; 401/403 → `Unauthorized`; demais → `Rejected`. JSON inesperado → `BadRequest(format!("Resposta inválida do Bird ID em {step}"))`, logando só categoria e tamanho.
- `fn is_credit_refusal(step: &'static str, status: StatusCode, body: &str) -> bool`: só para `step` ∈ {`"certificate-discovery"`, `"signature"`}; verdadeiro se o corpo, em minúsculas, contém `"crédito"`, `"credito"` ou `"credit"`, **ou** se o status é 401 e o corpo, sem espaços, é vazio. (Regra provisória; spec seção 10.)
- `OAuthTokenResponse` **não** deriva `Debug` (carrega o token).

- [ ] **Step 1: Testes que falham** (wiremock; `client_for(&server)` usa `BirdIdConfig::new(server.uri(), server.uri(), "cid", "sec", "https://app.example/cb")`):
  - `user_discovery_request_has_exact_body_and_s_means_found`: `POST /v0/oauth/user-discovery`, `body_json({"client_id":"cid","client_secret":"sec","user_cpf_cnpj":"CPF","val_cpf_cnpj":"12345678909"})`; resposta `{"status":"S","slots":[{"slot_alias":"12345678909","label":"HSM 12345678909"}]}` → `true`.
  - `user_discovery_n_or_y_means_not_found`: `"N"` → `false`; `"Y"` (valor da VIDaaS) → `false`.
  - `oauth_start_request_has_exact_body`: `POST /oauth/start`, `content-type: application/json`, `body_json({"client_id":"cid","client_secret":"sec","username":"12345678909","scope":"signature_session","lifetime":604800,"callback_url":"https://app.example/cb"})`; resposta **201** com o JSON observado ao vivo (`challenge:"06"`, `short_token:"68113334cb92acb46b91b8a3"`, `ws_token:null`, `notified:false`, `can_notify:false`, `qr_code:"birdid://auth-request/68113334cb92acb46b91b8a3?env=bird_stg"`, `envionment:"bird_stg"`, `auth_ttl:300`) → campos lidos.
  - `oauth_start_tolerates_missing_optional_fields`: resposta só com `short_token` e `qr_code` → `Ok`, `can_notify == false`, `auth_ttl == 0`.
  - `oauth_notify_request_has_exact_body`: `POST /oauth/notify`, `body_json({"username":"12345678909","short_token":"st"})`, 201 `{"notified":true}`.
  - `oauth_token_sends_the_jwt_as_bearer`: `GET /oauth/token`, `header("authorization","Bearer jwt.abc.def")`; resposta 200 `{"username":"12345678909","access_token":"at","expires_in":604800,"token_type":"bearer","scope":"signature_session service_2fa"}`.
  - `oauth_token_reads_the_holder_from_authorized_identification`: resposta com `authorized_identification_type:"CPF"`, `authorized_identification:"12345678909"` e sem `username` → `username == "12345678909"`.
  - `oauth_token_401_is_unauthorized_with_the_rejection`: 401 `{"error":"x 98765432100"}` → `Unauthorized(r)` com `r.step == "oauth/token"`.
  - `rejections_keep_body_out_of_messages_and_logs`: `any()` → 500 com CPF no corpo; para os quatro métodos, `Rejected` com o `step` certo; nem `to_string()`, nem `{:?}`, nem os logs (`capture_logs`) contêm o CPF.
  - `invalid_json_is_a_bad_request_without_the_body`.
  - `network_failure_is_network_error`: porta fechada (`http://127.0.0.1:1`).
  - `credit_refusal_only_applies_to_key_use_steps`: `is_credit_refusal("oauth/token", 401, "")` é `false`; `("signature", 401, "")` e `("certificate-discovery", 400, r#"{"msg":"Créditos insuficientes"}"#)` são `true`; `("signature", 401, r#"{"error":"invalid_token"}"#)` é `false`.
  - em `error.rs`, estender `displays_portuguese_messages_without_the_body` com as duas variantes novas.
- [ ] **Step 2:** `cargo test -p assinador birdid::client` → FALHA.
- [ ] **Step 3:** Implementar. URLs: `{api_base_url}/v0/oauth/user-discovery`; `{portal_url}/oauth/start|notify|token`, sem barra dupla (`trim_end_matches('/')`).
- [ ] **Step 4:** passa.
- [ ] **Step 5: Commit** `feat(birdid): low-level client for discovery and authorization`.

### Task 9: `BirdIdClient`, certificado e assinatura de hash

**Conceitos:** codificar bytes em hexadecimal com iteradores (`map` + `collect::<String>()`); `Serialize` com structs que emprestam (`&'a str`) e o que o lifetime `'a` garante; por que um tipo com token não deriva `Debug`.

**Files:**
- Modify: `crates/assinador/src/birdid/client.rs`

**Interfaces:**
- Produces:
  ```rust
  #[derive(Debug, Clone, Deserialize)] pub struct DiscoveredCertificate { pub alias: String, pub certificate: String /* PEM */ }
  pub struct HashToSign<'a> { pub id: &'a str, pub alias: &'a str, pub hash: &'a [u8; 32] }
  #[derive(Debug, Deserialize)] pub struct RawSignature { pub id: String, pub raw_signature: String /* base64 */ }
  impl BirdIdClient {
      pub async fn certificate_discovery(&self, access_token: &str) -> Result<Vec<DiscoveredCertificate>, SigningError>;                                    // step "certificate-discovery"
      pub async fn sign_hashes(&self, access_token: &str, certificate_alias: &str, hashes: &[HashToSign<'_>]) -> Result<Vec<RawSignature>, SigningError>;   // step "signature"
  }
  pub(crate) fn encode_hash(hash: &[u8; 32]) -> String; // hexadecimal minúsculo (confirmado em produção)
  ```

- [ ] **Step 1: Testes que falham:**
  - `certificate_discovery_sends_bearer_and_reads_certificates`: `GET /v0/oauth/certificate-discovery`, `header("authorization","Bearer at")`; resposta `{"status":"S","certificates":[{"alias":"MEDICO DE TESTE:12345678909-2","certificate":"-----BEGIN CERTIFICATE-----\n..."}]}` → 1 item com esse alias (formato visto em produção; não é o `slot_alias` do `user-discovery`).
  - `certificate_discovery_without_certificates_is_empty`: `{"status":"N"}` → `Ok(vec![])`.
  - `signature_request_has_exact_body`:

    ```rust
    .and(body_json(json!({
        "certificate_alias": "A:1",
        "hashes": [{
            "id": "d1", "alias": "receita",
            // SHA-256 de "abc" em hexadecimal
            "hash": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "hash_algorithm": "2.16.840.1.101.3.4.2.1",
            "signature_format": "RAW"
        }]
    })))
    ```

    com `header("authorization","Bearer at")` e `header("content-type","application/json")`; resposta **201** (status real de produção) com `{"signatures":[{"id":"d1","raw_signature":"AAEC"}],"detail":{"code":1086,"status":"SIGNED"},"status":"success"}`, sem `certificate_alias`.
  - `signature_accepts_any_2xx_and_the_documented_shape`: 200 com `{"certificate_alias":"A:1","signatures":[...]}` (formato da documentação) também é aceito.
  - `empty_401_on_key_use_is_insufficient_credits`: 401 com corpo vazio em cada um dos dois endpoints → `SigningError::InsufficientCredits(r)` com `r.status == 401` e o `step` certo. (É o comportamento observado em produção.)
  - `401_with_a_body_is_unauthorized`: 401 `{"error":"invalid_token"}` → `Unauthorized`.
  - `other_errors_are_rejected_without_leaking_the_body`: 400 `{"detail":{"code":1108,"status":"USERS_EXCEEDED_MAXIMUM_ALLOWED"}}` → `Rejected`, `Display` = `"Provedor de assinatura recusou certificate-discovery (HTTP 400)"`.
  - `encode_hash_is_lowercase_hex_of_64_chars`.
- [ ] **Step 2:** `cargo test -p assinador birdid::client` → FALHA.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** passa.
- [ ] **Step 5: Commit** `feat(birdid): certificate discovery and raw hash signature`.

### Task 10: `BirdIdSigner`, autorização

**Conceitos:** enum com dados como resultado de interpretação (`BirdIdOutcome`); `let ... else`; base64 URL-safe sem padding; `chars().filter(char::is_ascii_digit)`; por que o callback não prova nada sozinho.

**Files:**
- Create: `crates/assinador/src/birdid/signer.rs`
- Modify: `crates/assinador/src/birdid/mod.rs`, `crates/assinador/src/lib.rs`

**Interfaces:**
- Consumes: `BirdIdClient` (Tarefas 8 e 9), `AccessToken` (`crate::signer`).
- Produces:
  ```rust
  #[derive(Debug, Clone)]
  #[non_exhaustive]
  pub struct BirdIdAuthorization { pub short_token: String, pub qr_code: String, pub challenge: String, pub auth_ttl: u32, pub push_dispatched: bool }

  /// Corpo que o Bird ID envia ao `callback_url`. Sem `Debug`: carrega o JWT.
  #[derive(Clone, Deserialize)]
  pub struct BirdIdCallback { pub token: Option<String>, #[serde(alias = "shortToken")] pub short_token: Option<String> }

  #[derive(Clone, PartialEq, Eq)]
  #[non_exhaustive]
  pub enum BirdIdOutcome { Approved { short_token: String, token: String }, Invalid(&'static str) }
  impl BirdIdCallback { pub fn outcome(self) -> BirdIdOutcome; }

  pub struct BirdIdSigner { /* client: BirdIdClient */ }
  impl BirdIdSigner {
      pub fn new(cfg: BirdIdConfig) -> Self;
      pub async fn discover_user(&self, cpf: &str) -> Result<bool, SigningError>;
      pub async fn begin_authorization(&self, cpf: &str, lifetime_secs: u32) -> Result<BirdIdAuthorization, SigningError>;
      pub async fn exchange(&self, token: &str, expected_cpf: &str) -> Result<AccessToken, SigningError>;
  }
  ```
- Reexportar em `lib.rs`: `BirdIdConfig`, `BirdIdSigner`, `BirdIdAuthorization`, `BirdIdCallback`, `BirdIdOutcome`, `BIRDID_DEFAULT_BASE_URL`, `BIRDID_DEFAULT_PORTAL_URL`.
- `outcome()` (spec seção 11), nesta ordem: `short_token` ausente/vazio → `Invalid("missing short_token")`; `token` ausente/vazio → `Invalid("missing token")`; `token.len() > 4096` → `Invalid("token too long")`; o token não tem 3 partes separadas por `.` ou o payload não é base64url de um JSON → `Invalid("malformed token")`; payload sem `shortToken` igual ao `short_token` → `Invalid("short_token mismatch")`; senão `Approved`. A assinatura do JWT **não** é verificada.
- `begin_authorization`: `oauth_start`; `push_dispatched = notified`; se `!notified && can_notify`, chama `oauth_notify` e usa o `notified` dele; erro no `notify` → `push_dispatched = false` e `tracing::warn!` (sem CPF), **sem** propagar o erro.
- `exchange`: `oauth_token(token)`; compara só os dígitos de `username` e de `expected_cpf`; diferentes, ou `username` vazio → `Err(SigningError::HolderMismatch)`.

- [ ] **Step 1: Testes que falham.** Auxiliar de teste `fake_jwt(short_token: &str) -> String` que monta `header.payload.assinatura` com payload `{"shortToken":..., "jti":"j", "iat":1, "exp":2}`.
  - `callback_outcomes`: cada um dos ramos acima, incluindo `{"token": jwt, "shortToken": "st"}` (alias) → `Approved`.
  - `begin_authorization_returns_qr_and_no_push_without_permission`: start com `can_notify:false` → `push_dispatched == false`; **nenhuma** chamada a `/oauth/notify` (`expect(0)`).
  - `begin_authorization_notifies_when_allowed`: `can_notify:true, notified:false` + notify `{"notified":true}` → `push_dispatched == true`; `/oauth/notify` recebeu o `short_token` do start (`expect(1)`).
  - `begin_authorization_skips_notify_when_start_already_notified`: `notified:true` → `expect(0)` no notify.
  - `notify_failure_does_not_fail_the_authorization`: notify 500 → `Ok`, `push_dispatched == false`.
  - `exchange_returns_the_token_when_the_username_matches`.
  - **Review Focus 2** `exchange_accepts_a_formatted_cpf`: `expected_cpf = "123.456.789-09"`, `username = "12345678909"` → `Ok`.
  - `exchange_rejects_another_holder`: `username = "98765432100"` → `Err(HolderMismatch)`; a mensagem não contém nenhum dos CPFs.
  - `exchange_rejects_an_empty_username`.
  - `exchange_propagates_a_forged_token_as_unauthorized`: 401 → `Unauthorized`.
  - `discover_user_delegates`.
- [ ] **Step 2:** `cargo test -p assinador birdid::signer` → FALHA.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** passa.
- [ ] **Step 5: Commit** `feat(birdid): QR/push authorization, callback interpretation and exchange`.

### Task 11: `BirdIdSigner` como `DocumentSigningPort` + dispatcher

**Conceitos:** struct interna que empresta (`BirdIdHashSigner<'a> { client: &'a BirdIdClient, token: &'a str, alias: &'a str }`) e o que o lifetime `'a` impede; `impl wiremock::Respond` para um mock que calcula a resposta; `Iterator::max_by_key`; conversão de erros na fronteira.

**Files:**
- Modify: `crates/assinador/src/birdid/signer.rs`, `crates/assinador/src/dispatcher.rs`, `crates/assinador/src/lib.rs` (doc do crate)

**Interfaces:**
- Consumes: `pades::sign_documents`, `RawHashSigner`, `HashRequest`, `SignerCertificate`, `PadesProfile::ICP_BRASIL_AD_RB`; `BirdIdClient::{certificate_discovery, sign_hashes}`.
- Produces:
  ```rust
  #[async_trait] impl DocumentSigningPort for BirdIdSigner { /* provider_name() -> "BirdID" */ }
  impl SigningDispatcher { pub fn with_birdid(self, signer: Arc<dyn DocumentSigningPort>) -> Self; } // get_signer("birdid")
  /// Escolhe entre os certificados devolvidos: válido em `now`, chave RSA, maior notAfter.
  /// Crítico: no fluxo QR vêm todos os certificados da conta e o Bird assina até com os vencidos.
  fn select_certificate(found: &[DiscoveredCertificate], now: SystemTime) -> Result<(String, SignerCertificate), DocumentSigningError>;
  fn to_doc_err(err: SigningError) -> DocumentSigningError;
  ```
- `to_doc_err`: `Unauthorized` → `AuthenticationError`; `InsufficientCredits` → `InsufficientCredits`; `NetworkError` → `NetworkError(msg)`; `Rejected` → `Rejected`; demais → `ProviderError(msg)`.
- O `RawHashSigner` interno casa as assinaturas por `id` (não por posição), remove espaços e quebras de linha do base64 e devolve na ordem dos pedidos. `id` ausente → `ProviderError("O Bird ID não devolveu a assinatura do documento '{id}'")`; base64 inválido → `InvalidSignedDocument`.
- `sign_documents` com lista vazia devolve `Ok(vec![])` **sem** chamar o Bird.
- PEM ilegível em `certificate-discovery` é ignorado na seleção (com `warn` que cita só o `alias`).

- [ ] **Step 1: Dublê do Bird.** Em `#[cfg(test)]`, um `SigningBird` que implementa `wiremock::Respond`: lê o JSON da requisição, decodifica cada `hash` de hexadecimal, assina com `sign_hash_with_test_key` e devolve `{"certificate_alias":..,"signatures":[{"id":..,"raw_signature": base64}]}`. Opções: `reversed` (devolve em ordem inversa), `wrapped` (insere `\r\n` no base64), `drop_last`.
- [ ] **Step 2: Testes que falham:**
  - `signs_a_pdf_end_to_end_against_a_mock_bird`: discovery devolve o PEM de teste com alias `"TESTE:1"`; `sign_documents("at", vec![doc])` → `verify_integrity` passa, `sub_filter == "PBAD.PAdES"`; o corpo recebido em `/signature` tem `certificate_alias == "TESTE:1"`, `signature_format == "RAW"`, hash com 64 caracteres hexadecimais; ambos os endpoints receberam `Bearer at`.
  - `batch_uses_one_signature_call`: 3 documentos → `expect(1)` em `/signature` e em `/certificate-discovery`.
  - **Review Focus 4** `matches_signatures_by_id_even_out_of_order`: `reversed` com 2 documentos → cada PDF verifica.
  - **Review Focus 4** `accepts_base64_with_line_breaks`: `wrapped`.
  - **Review Focus 4** `missing_signature_is_an_error_and_returns_nothing`: `drop_last` → `Err(ProviderError(msg))` com o `id` na mensagem.
  - `signature_that_does_not_verify_is_never_returned`: `/signature` devolve 256 bytes de zeros em base64 → `Err(InvalidSignedDocument(_))`.
  - **Seleção do certificado (requisito crítico; Review Focus 5).** Fixtures: `test-expired.cert.pem` com alias `"MEDICO DE TESTE:12345678909"` e `test-signer.cert.pem` com alias `"MEDICO DE TESTE:12345678909-2"`, espelhando a conta real. Todos com `SystemTime::now()`, salvo indicação:
    - `select_never_picks_the_expired_certificate`: `[vencido, válido]` **e** `[válido, vencido]` → alias `"…-2"` e DER do válido nos dois casos.
    - `select_with_only_expired_certificates_is_a_clear_error`: `[vencido]` → `Err(ProviderError(m))` com `m == "Nenhum certificado válido encontrado no Bird ID"`.
    - `select_with_no_certificates_is_the_same_error`: `[]` → mesma mensagem.
    - `select_ignores_unreadable_pem`: `[PEM ilegível, válido]` → o válido.
    - `select_prefers_the_latest_not_after`: com `now` em 2022-01-01 (quando os dois valiam) → vence o de `notAfter` maior, isto é, o `…-2`.
    - `select_rejects_a_not_yet_valid_certificate`: `now = UNIX_EPOCH` → erro.
  - `never_signs_with_the_expired_certificate` (ponta a ponta, wiremock): discovery devolve `[vencido, válido]`; o corpo recebido em `/signature` tem `certificate_alias == "MEDICO DE TESTE:12345678909-2"`; `verify_integrity(..).signer_certificate_der` é o DER do válido. Repetir com a lista invertida.
  - `only_expired_certificates_calls_no_signature`: discovery devolve `[vencido]` → `Err(ProviderError("Nenhum certificado válido encontrado no Bird ID"))` e `expect(0)` em `/signature`. (O `SigningBird` assinaria de bom grado, como o Bird real.)
  - `empty_401_maps_to_insufficient_credits`: discovery 401 vazio → `Err(DocumentSigningError::InsufficientCredits(r))`; `Display` é a frase de créditos em português.
  - `expired_token_maps_to_authentication_error`: discovery 401 `{"error":"invalid_token"}` → `AuthenticationError`.
  - `rejections_keep_body_out_of_messages_and_logs`: `/signature` 500 com CPF no corpo → `Rejected` com `step == "signature"`; sem CPF em `Display`, `Debug` e logs.
  - `unreadable_input_pdf_is_invalid_document_and_calls_no_signature`: `pdf_bytes = b"x"` → `InvalidDocument`; `expect(0)` em `/signature`.
  - `empty_batch_calls_nothing`.
  - em `dispatcher.rs`: `routes_known_providers` ganha `birdid`; `rejects_unknown_or_unconfigured_provider` cobre `"birdid"` sem configuração.
- [ ] **Step 3:** `cargo test -p assinador` → FALHA nos novos.
- [ ] **Step 4:** Implementar. Atualizar o comentário de `get_signer` e o doc de topo do `lib.rs` ("VIDaaS, SafeWeb e Bird ID").
- [ ] **Step 5:** `cargo test -p assinador` e `cargo clippy -p assinador --all-targets -- -D warnings` → verdes.
- [ ] **Step 6: Commit** `feat(birdid): PAdES signing through DocumentSigningPort and dispatcher route`.

---

## PARTE 3: `assinador-server`

### Task 12: `PendingStore<A, C>` genérico

**Conceitos:** genéricos em structs e `impl<A, C>`; parâmetro de tipo com padrão (`C = ()`) e o tipo unitário `()`; variante de enum com tupla (`Approved(A)`); `#[derive(Clone)]` em tipo genérico exige `A: Clone` e por que um `Clone` manual sobre `Arc` não exige; limites só onde são usados (`C: Clone` apenas em `pending_context`); refatorar com os testes existentes como rede.

**Files:**
- Modify: `crates/assinador-server/src/pending.rs`, `crates/assinador-server/src/safeweb_handlers.rs`, `crates/assinador-server/src/app.rs`

**Interfaces:**
- Produces:
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum PendingStatus<A> { Pending, Approved(A), Denied { reason: String } }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum PendingKind { Pending, Approved, Denied }

  /// `A`: dado aprovado. `C`: contexto guardado no `insert` (ex.: o CPF).
  pub struct PendingStore<A, C = ()> { /* Arc<Mutex<HashMap<String, Entry<A, C>>>>, capacity */ }
  impl<A, C> Clone for PendingStore<A, C>;      // manual: clona o Arc
  impl<A, C> Default for PendingStore<A, C>;
  impl<A, C> PendingStore<A, C> {
      pub fn with_capacity(capacity: usize) -> Self;
      pub fn insert(&self, state: String, context: C) -> Result<(), StoreFull>;
      pub fn remove(&self, state: &str);
      /// Grava o resultado. `false` se desconhecido ou já resolvido (o primeiro vence).
      pub fn resolve(&self, state: &str, status: PendingStatus<A>) -> bool;
      /// Consulta sem consumir. `None` se desconhecido ou expirado.
      pub fn kind(&self, state: &str) -> Option<PendingKind>;
      /// Como hoje: `Pending` não é consumido; resultado final é removido ao ser lido.
      pub fn take(&self, state: &str) -> Option<PendingStatus<A>>;
  }
  impl<A, C: Clone> PendingStore<A, C> {
      /// Contexto de uma pendência que ainda não tem resultado. `None` nos demais casos.
      pub fn pending_context(&self, state: &str) -> Option<C>;
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct CaApproval { pub identifier_ca: String, pub expiration_date: Option<String>, pub serial_number: Option<String> }
  ```
- `AppState.safeweb_pending: PendingStore<CaApproval>` (contexto `()`); a SafeWeb chama `insert(key, ())`.

- [ ] **Step 1:** Adaptar os quatro testes de `pending.rs` para `PendingStore<CaApproval>` e acrescentar, com `PendingStore<String, String>`:
  - `context_is_available_only_while_pending`: desconhecido → `None`; `insert("s", "cpf")` → `Some("cpf")`; depois de `resolve` → `None`.
  - `kind_does_not_consume`: aprovado → `kind` devolve `Approved` duas vezes seguidas; `take` devolve o valor; `kind` → `None`.
  - `kind_of_unknown_is_none`.

  `cargo test -p assinador-server pending` → FALHA de compilação.
- [ ] **Step 2:** Implementar o genérico e ajustar `safeweb_handlers.rs`. O JSON das rotas SafeWeb **não muda**.
- [ ] **Step 3:** `cargo test -p assinador-server` → tudo passa, incluindo `tests/safeweb_flow.rs` **sem alterações** nesse arquivo.
- [ ] **Step 4: Commit** `refactor(server): generic PendingStore with per-entry context`.

### Task 13: Rotas `/v1/birdid/*` (troca dentro do callback), `/v1/sign` e configuração

**Conceitos:** estado opcional (`Option<Arc<T>>`) e o padrão construtor (`with_birdid`); rotas públicas × protegidas por middleware; handler `async` que faz uma chamada externa e decide o status HTTP por `match` no erro; por que soltar o `Mutex` antes de um `.await` (o `PendingStore` nunca segura o lock entre chamadas); teste de integração que sobe o servidor numa porta livre.

**Files:**
- Create: `crates/assinador-server/src/birdid_handlers.rs`, `crates/assinador-server/tests/birdid_flow.rs`
- Modify: `crates/assinador-server/src/app.rs`, `handlers.rs`, `error.rs`, `lib.rs`, `main.rs`, `pending.rs`, `Cargo.toml` (`[dev-dependencies]`: `rsa = { version = "0.9", features = ["sha2"] }`, `sha2.workspace = true`, `lopdf = "0.47"`)

**Interfaces:**
- Consumes: `BirdIdSigner::{begin_authorization, exchange}`, `BirdIdCallback`, `BirdIdOutcome`, `PendingStore<A, C>` (Tarefa 12), `DEFAULT_LIFETIME_SECS` (604800).
- Produces:
  ```rust
  // pending.rs
  #[derive(Clone, PartialEq, Eq)] pub struct BirdIdApproval { pub access_token: String, pub expires_in: u32 }  // sem Debug
  // app.rs
  pub struct AppState { /* ... */ pub birdid: Option<Arc<BirdIdSigner>>, pub birdid_pending: PendingStore<BirdIdApproval, String> } // contexto = CPF
  impl AppState { pub fn with_birdid(self, signer: BirdIdSigner) -> Self; }   // AppState::new(vidaas, safeweb) não muda
  ```
- Rotas e JSON (spec seção 9.1):

  | Rota | Entrada | Saída |
  |---|---|---|
  | `POST /v1/birdid/auth/start` | `{cpf, lifetime?}` | `{state, qr_code, challenge, auth_ttl, push_dispatched}` |
  | `POST /v1/birdid/callback` (pública) | `{token, short_token}` | ver abaixo |
  | `GET /v1/birdid/auth/poll?state=` | — | `{status}` + `reason` só quando `denied` |
  | `POST /v1/birdid/auth/exchange` | `{state}` | `{access_token, expires_in}` |
- `start`: `begin_authorization(cpf, lifetime.unwrap_or(DEFAULT_LIFETIME_SECS))`; depois `birdid_pending.insert(short_token, cpf)`; `StoreFull` → 429 `too_many_pending` (generalizar o texto de `ApiError::too_many_pending` para "Muitas autorizações em andamento; tente novamente em instantes").
- `callback`, nesta ordem (nunca loga corpo, JWT nem access token):
  1. `outcome()`: `Invalid(why)` → 400 `{"error": why}`.
  2. `pending_context(short_token)`: `None` → 404 `{"error":"unknown state"}`, **sem** chamar o Bird.
  3. `signer.exchange(&token, &cpf).await`:
     - `Ok(t)` → `resolve(.., Approved(BirdIdApproval { access_token: t.value, expires_in: t.expires_in }))` → 200 `{"status":"ok"}`.
     - `Err(SigningError::HolderMismatch)` → `resolve(.., Denied { reason: "holder_mismatch".into() })` → 200 `{"status":"ok"}`.
     - `Err(SigningError::NetworkError)` ou `Rejected` com status ≥ 500 → pendência intacta → 502 `{"error":"provider unavailable"}`.
     - demais erros (`Unauthorized`, `Rejected` 4xx, `BadRequest`, …) → pendência intacta → 401 `{"error":"token rejected"}`.
- `poll`: `kind(state)`: `Pending` → `pending`; `Approved` → `approved` (não consome); `Denied` → `take` e devolve `denied` + `reason`; `None` → `expired`.
- `exchange`: `take(state)`: `Approved(a)` → 200 com o token (consumido); `Pending` → 409 `authorization_pending` ("A autorização ainda não foi aprovada no app Bird ID"); `Denied` → 403 `holder_mismatch` (mensagem de `SigningError::HolderMismatch`); `None` → 404 `authorization_expired` ("Autorização expirada ou já utilizada; inicie novamente").
- `ApiError`: construtores novos para 409 e 404 acima. `from_signing`: `HolderMismatch` → 403 `holder_mismatch`, `InsufficientCredits` → 402 `insufficient_credits`. `from_document`: `InvalidDocument` → 422 `invalid_document`, `InsufficientCredits` → 402 `insufficient_credits`.
- `/v1/sign`: `"birdid"` no `match`; a mensagem de provedor desconhecido passa a citar os três.
- `main.rs`: `load("Bird ID", &["BIRDID_CLIENT_ID","BIRDID_CLIENT_SECRET","BIRDID_CALLBACK_URL","BIRDID_BASE_URL","BIRDID_PORTAL_URL"], BirdIdConfig::from_env)`; o erro de "nenhum provedor configurado" e o log `provedores configurados` passam a incluir o Bird ID.

- [ ] **Step 1: Teste de integração que falha**, `tests/birdid_flow.rs`. Auxiliares locais: `spawn(state)`, `birdid_only(base_url)`, `fake_jwt(short_token)`, `sample_pdf()` (com `lopdf`), `SigningBird` (como na Tarefa 11, lendo `../assinador/tests/fixtures/test-signer.key.pk8` via `env!("CARGO_MANIFEST_DIR")`), `mount_start(&server, "st-1")` e `mount_token(&server, username)`.
  - `start_callback_poll_exchange_sign_round_trip`: mocks de `/oauth/start` (201, `short_token:"st-1"`, `can_notify:false`, `auth_ttl:300`), `/oauth/token` (exige `Bearer <jwt>`; `username:"12345678909"`, `expires_in:604800`; `expect(1)`), `/v0/oauth/certificate-discovery` (PEM de teste) e `/v0/oauth/signature` (`SigningBird`, 201). Passos: start `{cpf:"123.456.789-09"}` → `state == "st-1"`, `qr_code` começa com `birdid://`, `push_dispatched == false`, `auth_ttl == 300`; o corpo enviado a `/oauth/start` tem `lifetime == 604800`; poll → `pending`; exchange → 409 `authorization_pending`; callback `{token: fake_jwt("st-1"), short_token: "st-1"}` → 200; poll → `approved`, **sem** nenhum campo de token; poll de novo → ainda `approved`; exchange `{state:"st-1"}` → `access_token` e `expires_in == 604800`; exchange de novo → 404 `authorization_expired`; poll → `expired`; sign `{provider:"birdid", ...}` → `assinador::verify_integrity` do PDF devolvido passa.
  - **Review Focus 3** `forged_callbacks_do_not_burn_the_pending_authorization`: `/oauth/token` responde 401 para o `Bearer` do JWT falso e 200 para o verdadeiro (dois mocks com `header` diferentes). Callback com `fake_jwt("outro")` → 400 e **nenhuma** chamada a `/oauth/token`; `token:"abc"` → 400; JWT bem formado mas recusado pelo Bird → 401; poll → ainda `pending`; callback verdadeiro → 200; poll → `approved`.
  - `provider_outage_during_the_callback_is_502_and_keeps_the_pending`: `/oauth/token` 503 → 502; poll → `pending`.
  - `callback_for_unknown_state_is_404_and_calls_nothing`: `expect(0)` em `/oauth/token`.
  - `second_callback_after_approval_is_404`: e o token entregue pelo exchange é o do primeiro.
  - `another_holder_is_denied`: `/oauth/token` devolve `username:"98765432100"` → callback 200; poll → `denied` com `reason == "holder_mismatch"`; poll de novo → `expired`. Variante: sem o poll intermediário, exchange → 403 `holder_mismatch`, `detail` sem CPF.
  - `callback_is_public_but_other_routes_require_the_api_token`: com `api_token = Some("k")`, callback sem cabeçalho → não é barrado pelo token de API (404 para estado desconhecido); start/poll/exchange sem cabeçalho → 401 `unauthorized`.
  - `sign_without_credits_is_402`: discovery 401 vazio → 402 `insufficient_credits`.
  - `sign_with_unreadable_pdf_is_422_invalid_document`.
  - `routes_answer_provider_not_configured_without_birdid`: `AppState::new(None, None)` → start 400 `provider_not_configured`.
  - `start_propagates_a_provider_rejection_and_registers_nothing`: `/oauth/start` 500 → 400; um callback para qualquer `short_token` → 404.
  - `tokens_never_reach_error_details`: nenhum corpo de erro das rotas contém o JWT ou o access token.
- [ ] **Step 2:** `cargo test -p assinador-server --test birdid_flow` → FALHA.
- [ ] **Step 3:** Implementar handlers, rotas, estado, erros e `main.rs`.
- [ ] **Step 4:** `cargo test --workspace` e `cargo clippy --workspace --all-targets -- -D warnings` → verdes. `tests/safeweb_flow.rs`, `auth_flow.rs`, `sign_flow.rs` e `health.rs` continuam passando sem alterações.
- [ ] **Step 5: Commit** `feat(server): Bird ID routes with in-callback exchange, sign provider and configuration`.

---

## PARTE 4: verificação ponta a ponta e entrega

### Task 14: Smoke test ao vivo e checagem com ferramentas externas

**Conceitos:** não há Rust novo; registrar em `rust-learning-notes.md` o que o teste ao vivo ensinou (como na "Task 14" da VIDaaS).

**Files:**
- Modify: `scripts/smoke_test.py`
- Create: `scripts/check_pades.sh`, `scripts/extract_cms.py`
- Modify: `.github/workflows/ci.yml` (passo opcional no job `test`)

**Interfaces:**
- `scripts/smoke_test.py <CPF> [--provider vidaas|birdid] [--base URL] [--out signed.pdf] [--timeout N] [--token TOKEN]`. Padrão `vidaas`, com o comportamento atual intacto. `--token` envia `Authorization: Bearer` (para `ASSINADOR_API_TOKEN`).
- Fluxo `birdid`: `POST /v1/birdid/auth/start` → imprimir `challenge`, o link `qr_code` e o QR no terminal → `GET /v1/birdid/auth/poll` a cada 3 s até `approved`, `denied`, `expired` ou `min(--timeout, auth_ttl)` → `POST /v1/birdid/auth/exchange` com `{state}` → `POST /v1/sign` com `provider: "birdid"` → gravar `--out` → imprimir "Valide em https://validar.iti.gov.br".
- QR no terminal: `import qrcode` dentro de `try`; com a biblioteca, `qrcode.QRCode(border=1)` + `print_ascii(invert=True)`; sem ela, imprimir o link e a dica `pip install qrcode` ou `qrencode -t ANSIUTF8 '<link>'`.
- Erros: mostrar `error` e `detail` do servidor. Para 402 `insufficient_credits`, acrescentar a linha "O titular precisa ter créditos de assinatura no Bird ID".
- `scripts/extract_cms.py <pdf> <sig.der> <content.bin>`: extrai a última assinatura (hex de `/Contents`, cortado pelo tamanho DER) e o conteúdo coberto pelo `ByteRange`.
- `scripts/check_pades.sh <dir>`: para `etsi.pdf`: `qpdf --check` e `pdfsig`, exigindo as linhas `Signature is Valid` e `Total document signed`; para `icp-brasil.pdf`: `qpdf --check`, `extract_cms.py` e `openssl cms -verify -binary -inform DER -in sig.der -content content.bin -noverify -out /dev/null`, exigindo `Verification successful`. Sai com erro se faltar `qpdf`, `pdfsig` ou `openssl`.

- [ ] **Step 1:** Escrever `extract_cms.py` e `check_pades.sh`.
- [ ] **Step 2:** Rodar:

  ```bash
  PADES_SAMPLES_DIR=target/pades-samples cargo test -p assinador --test pades_samples
  scripts/check_pades.sh target/pades-samples
  ```

  Esperado: `etsi.pdf: Signature is Valid / Total document signed` e `icp-brasil.pdf: CMS Verification successful`. (O `pdfsig` mostra `Signature Type: unknown` para o perfil ICP-Brasil; é o mesmo que ele mostra para os PDFs da Valid.)
- [ ] **Step 3:** CI, no job `test`, depois do `cargo test`:

  ```yaml
  - run: sudo apt-get update && sudo apt-get install -y poppler-utils qpdf
  - run: PADES_SAMPLES_DIR=target/pades-samples cargo test -p assinador --test pades_samples
  - run: scripts/check_pades.sh target/pades-samples
  ```

- [ ] **Step 4:** Estender `smoke_test.py`. Verificar sem rede: `python3 scripts/smoke_test.py --help` lista `--provider`; `python3 -m py_compile scripts/smoke_test.py` passa.
- [ ] **Step 5: Teste ao vivo em homologação** (manual, com o usuário; as credenciais ficam no ambiente dele, nunca em arquivo versionado):

  ```bash
  ngrok http 8080            # anote https://<host>
  BIRDID_BASE_URL=https://apihom.birdid.com.br BIRDID_PORTAL_URL=https://portalapihom.birdid.com.br \
  BIRDID_CLIENT_ID=... BIRDID_CLIENT_SECRET=... \
  BIRDID_CALLBACK_URL=https://<host>/v1/birdid/callback \
  cargo run -p assinador-server
  python3 scripts/smoke_test.py <CPF> --provider birdid --out signed-birdid.pdf
  ```

  O `callback_url` não precisa estar nas `redirect_uris` (observado em produção; spec 9.4). O titular precisa ter créditos de assinatura no Bird ID. Já confirmado ao vivo, fora deste código: o token do fluxo QR assina, o hash vai em hexadecimal e a assinatura é PKCS#1 v1.5 completa. O que este passo verifica é o **nosso** caminho:
  1. O callback chega pelo ngrok e a troca acontece dentro dele (o poll passa a `approved`).
  2. A escolha do certificado. A conta de teste tem dois, um vencido em 2023: conferir com `openssl cms -cmsout -print` que o certificado embutido é o `…-2`, válido até 2028.
  3. `scripts/extract_cms.py` + `openssl cms -cmsout -print` e comparar com a tabela 5.1 da spec.
  4. 422 "A assinatura devolvida não confere" não é esperado; se acontecer, o defeito é nosso (atributos assinados ou hash errado).
- [ ] **Step 6: Validação final em produção** (manual): repetir o Step 5 sem `BIRDID_BASE_URL`/`BIRDID_PORTAL_URL`, com um certificado Bird ID real, e enviar `signed-birdid.pdf` a https://validar.iti.gov.br. Critério: assinatura reconhecida como PAdES AD-RB, política `PA_PAdES_AD_RB_v1_3`, aprovada. Certificados de homologação provavelmente não encadeiam na raiz ICP-Brasil; por isso este passo é em produção. Se o ITI reprovar por causa do `SubFilter`, trocar o perfil do Bird ID para `PadesProfile::ETSI_CADES_AD_RB`, repetir e registrar na spec (risco R4).
- [ ] **Step 7:** Anotar o resultado (data, ambiente, o que o ITI mostrou) na spec, seção 14, e em `docs/rust-learning-notes.md`.
- [ ] **Step 8: Commit** `test: live Bird ID smoke test and external PAdES checks`.

### Task 15: Documentação, CHANGELOG e versão 0.4.0

**Files:**
- Modify: `README.md`, `crates/assinador/README.md`, `CHANGELOG.md`, `crates/assinador/Cargo.toml`, `crates/assinador-server/Cargo.toml`, `Cargo.lock`

- [ ] **Step 1: `README.md`.** Nova seção "Assinando com Bird ID", no formato da seção da SafeWeb: aviso do callback público, tabela dos passos (spec 9.1), notas (QR code e `challenge`; `push_dispatched`; o `exchange` recebe só `{state}` e entrega o token uma vez; 409 `authorization_pending`; 404 `authorization_expired`; 403 `holder_mismatch`; 402 `insufficient_credits`; a assinatura é montada localmente e conferida; o `SubFilter` é `PBAD.PAdES`, igual ao da Valid, e leitores genéricos não o validam), exemplo em Python e as cinco linhas `BIRDID_*` na tabela de variáveis. Atualizar a linha do `ASSINADOR_API_TOKEN` para citar `/v1/birdid/callback`.
- [ ] **Step 2: `crates/assinador/README.md`.** Exemplo de uso de `BirdIdSigner` como biblioteca e um parágrafo sobre `pades` + `RawHashSigner` para outros PSCs. Seção "Migração de 0.3 para 0.4": MSRV 1.88; variantes novas em `SigningError` e `DocumentSigningError` (quem tem braço `_` não muda nada); `SigningDispatcher::with_birdid`.
- [ ] **Step 3: `CHANGELOG.md`.** Entrada `## 0.4.0` com: provedor Bird ID (biblioteca e servidor); módulo `pades` público; variantes `HolderMismatch`, `InsufficientCredits`, `InvalidDocument`; erros HTTP novos (403, 402, 422 `invalid_document`); `rust-version = "1.88"`; dependências novas; `description`/`keywords` do crate citando Bird ID.
- [ ] **Step 4:** `version = "0.4.0"` nos dois `Cargo.toml`; `description` do crate: "Assinatura digital de PDFs via VIDaaS, SafeWeb e Bird ID (ICP-Brasil).". As `keywords` ficam como estão (crates.io aceita no máximo cinco, e as cinco atuais já estão em uso).
- [ ] **Step 5: Verificação final.**

  ```bash
  cargo test --workspace
  cargo clippy --workspace --all-targets -- -D warnings
  cargo package -p assinador
  cargo doc -p assinador --no-deps
  cargo build --release -p assinador-server --target x86_64-unknown-linux-musl   # se o target estiver instalado
  ```

  Esperado: tudo verde; `cargo package` inclui `tests/fixtures/` e compila o pacote isolado.
- [ ] **Step 6: Commit** `docs: Bird ID in README and CHANGELOG, release 0.4.0`. **Não** criar tag nem publicar: isso é decisão do usuário.

---

## Self-Review

- **Cobertura da spec:** §5 → Tarefas 1, 3, 4, 5; §6 (crates, MSRV) → Tarefa 1; §7.1 → Tarefas 2 a 6; §7.2 e §8 → Tarefas 7 a 11; §9 → Tarefas 12 e 13; §10 → Tarefas 6, 8, 9, 11, 13; §11 → Tarefas 10 e 13; §12 → itens 1 e 2 em todas as tarefas de código, 3 a 5 na Tarefa 14; §13 (versão) → Tarefa 15. Os próximos passos do RX não têm tarefa, por decisão de escopo.
- **Tipos:** `SignedAttributes::{build, der, sha256}`, `PreparedPdf::{byte_range, digest, embed}`, `RawHashSigner::sign_sha256`, `BirdIdClient::{oauth_start, oauth_notify, oauth_token, certificate_discovery, sign_hashes}` e `PendingStore<A, C>::{insert, pending_context, resolve, kind, take}` têm os mesmos nomes onde são produzidos e onde são consumidos.
- **Review Focus:** os cinco itens têm teste marcado nas Tarefas 5, 10, 11 e 13.
- **Decisões aprovadas refletidas:** `PBAD.PAdES` padrão (Tarefas 5 e 11); MSRV 1.88 (Tarefa 1); troca dentro do callback (Tarefas 12 e 13); validade de 7 dias (Tarefa 13); `.pyc` fora do git (Tarefa 0); seleção do certificado como requisito crítico (Tarefas 2 e 11); tag e publicação fora do plano (Global Constraints e Tarefa 15).
- **Pendência externa que não bloqueia o código:** a validação no ITI, isolada nos passos manuais da Tarefa 14.
