# Assinador: Bird ID (Soluti/VaultID) como terceiro provedor

**Data:** 2026-11-29
**Status:** design aprovado pelo usuário em 2026-11-29; implementado **só na
biblioteca** (o servidor ficou de fora, ver seção 9) e validado no ITI em
produção em 2026-11-29 (seção 14)
**Versão alvo do crate:** 0.4.0
**Plano de implementação:** `docs/superpowers/plans/2026-11-29-birdid-provider.md`

## 1. Intenção e porquê

Médicos que têm certificado em nuvem **Bird ID** (Soluti) hoje não conseguem
assinar receitas no RX: o `assinador` só fala com VIDaaS (Valid) e SafeWeb.
Este trabalho acrescenta o Bird ID como terceiro provedor, com o mesmo
resultado que a Valid entrega hoje: um PDF com assinatura **PAdES AD-RB
ICP-Brasil**, invisível, sem página extra, que valida no verificador do ITI.

A diferença técnica que define o projeto: a API pública do Bird ID **só assina
hashes** (`POST /v0/oauth/signature`, formatos `RAW` ou `CMS`). Ela não recebe
o PDF e não devolve o PDF assinado, como fazem VIDaaS e SafeWeb. Portanto o
`assinador` passa a montar a assinatura PAdES dentro do PDF e usa o Bird ID só
como "a chave privada remota".

## 2. Objetivos, não-objetivos e antiobjetivos

### Objetivos

1. `BirdIdSigner` na biblioteca, com autorização (QR code, push quando
   disponível) e assinatura atrás do `DocumentSigningPort` existente.
2. Um módulo `pades` genérico, sem nada de Bird ID, que qualquer PSC que só
   assine hash possa reaproveitar.
3. Rotas `/v1/birdid/*` no `assinador-server`, `provider: "birdid"` em
   `/v1/sign` e rota `"birdid"` no `SigningDispatcher`.
4. Assinatura equivalente à da Valid (seção 5.1) e aceita em
   https://validar.iti.gov.br.
5. Tudo testável sem a Soluti: wiremock para o HTTP, chave RSA local fazendo o
   papel do Bird, e um teste ao vivo dirigido por `scripts/smoke_test.py`.

### Não-objetivos

- Integração no RX. Fica como próximos passos (seção 13), sem tarefas no plano.
- Carimbo do tempo, LTV/DSS, perfis AD-RT/RC/RA.
- Assinatura visível (carimbo na página).
- Validar a cadeia ICP-Brasil ou consultar LCR/OCSP. A documentação do Bird
  avisa que a API não confere validade; conferimos só as datas do certificado.
- Chaves ECDSA/EdDSA. A política permite, mas só RSA PKCS#1 v1.5 entra agora.
- Persistir tokens. Quem chama guarda o access token, como hoje.
- PDFs criptografados.

### Antiobjetivos (coisas que não devem acontecer)

- O `assinador` **não gera nem altera conteúdo** do PDF. Só acrescenta uma
  atualização incremental no fim do arquivo. Os bytes originais ficam intactos.
- **Nunca** devolver um PDF cuja assinatura não foi conferida localmente com a
  chave pública do certificado.
- **Nunca** tratar o callback como prova de autenticação. O médico só está
  autenticado depois da troca no Bird e da conferência do CPF.
- **Nunca** assinar com certificado vencido. O Bird ID **assina com
  certificado vencido sem reclamar** (observado em produção), então a escolha
  do certificado é responsabilidade nossa.
- Corpo de resposta do provedor, JWT, access token e CPF **fora** de `Display`,
  `Debug` e logs (regra da 0.3).
- Sem dependência de BirdID Pro/CESS e sem segredo no repositório.

## 3. Decisões já tomadas com o usuário

| # | Decisão |
|---|---|
| 1 | PAdES montado localmente + assinatura `RAW` do Bird sobre o SHA-256 dos `SignedAttributes`. |
| 2 | Critério de sucesso: mesmo tipo de assinatura da Valid (PAdES AD-RB, invisível) e validação no verificador do ITI. |
| 3 | Autorização pelo fluxo `oauth/start` → callback → `oauth/token`. O QR code é o caminho principal; o push é um extra automático quando a aplicação tem permissão. |
| 4 | Certificado e alias vêm de `certificate-discovery`. |
| 5 | `user-discovery` do Bird responde `"S"`/`"N"`; a interpretação é do provedor. |
| 6 | Ambientes e nomes das variáveis `BIRDID_*` (seção 9). |
| 7 | O plano cobre só o `assinador` (crate + servidor). |
| 8 | `SubFilter` padrão `PBAD.PAdES` (seção 5.4): é o critério "igual à Valid". |
| 9 | MSRV 1.88 na 0.4.0. |
| 10 | A troca do JWT acontece **dentro do callback** (seção 9). |
| 11 | Validade padrão do token: 7 dias (604800 s, máximo para pessoa física). |
| 12 | Tag e publicação da 0.4.0 no crates.io ficam fora do plano; o lançamento é depois. |

## 4. Restrições

- **Workspace:** `reqwest` 0.13 com rustls, `sha2` 0.10, `wiremock` 0.6,
  mensagens em português, enums de erro `#[non_exhaustive]`.
- **MSRV:** hoje 1.86 (job `msrv` do CI). Este trabalho sobe para **1.88**
  (seção 6.3).
- **Build musl e Docker** (jobs do CI) têm de continuar passando: só
  dependências Rust puras.
- **Homologação:** certificados de homologação provavelmente não encadeiam na
  raiz ICP-Brasil de produção. A validação final no ITI é feita em produção,
  com um certificado Bird ID real.
- **Estado em memória:** o servidor continua com uma instância só.
- **Restrição de negócio, créditos do Bird ID:** o uso da chave no Bird ID é
  cobrado em créditos (por sessão ou por assinatura). No login pelo navegador,
  a página do Bird mostrou "Seus créditos estão vencidos ou você não tem
  créditos suficientes para esta transação". Sem créditos, a API recusa o uso
  do certificado com 401. Confirmado em produção: depois que **o titular**
  comprou créditos, `certificate-discovery` e `signature` passaram a responder.
  Hoje, portanto, quem paga é o médico. Se a plataforma pode pagar via Wings é
  a pergunta P1. O `assinador` não resolve isso; só precisa dar uma mensagem
  clara (seção 10).

## 5. O que é uma assinatura PAdES AD-RB ICP-Brasil

Esta é a parte mais arriscada. Os fatos abaixo foram conferidos em três fontes
independentes: a norma, os artefatos publicados pelo ITI e um PDF realmente
assinado pela Valid.

### 5.1 Referência: o que a Valid gera hoje

`signed.pdf`, na raiz do repositório (saída do smoke test de 2026-06-21,
ignorada pelo git), foi inspecionado com `openssl cms -cmsout -print`:

| Item | Valor observado |
|---|---|
| Dicionário de assinatura | `/Type /Sig /Filter /PBAD_PAdES /SubFilter /PBAD.PAdES /M (D:AAAAMMDDHHmmSS+HH'mm') /Contents <...> /ByteRange [...]` |
| Espaço em `/Contents` | 18.944 bytes reservados; CMS real de 2.896 bytes |
| Campo | `/FT /Sig`, widget com `/Rect [0 0 0 0]`, `/F 132`, `/AcroForm << /Fields [...] /SigFlags 3 >>` no catálogo |
| Atualização | incremental, com tabela xref clássica e `/Prev` |
| CMS | `SignedData` v1, `eContent` ausente, **um** certificado (só o do signatário), sem `crls` |
| Algoritmos | `digestAlgorithm` sha256 **sem** `parameters`; `signatureAlgorithm` sha256WithRSAEncryption com `NULL` |
| Atributos assinados | exatamente quatro: `contentType`, `messageDigest`, `sigPolicyId`, `signingCertificateV2` |
| `sigPolicyId` | OID `2.16.76.1.7.1.11.1.3`, hash SHA-256 `23E4BE4B…3F08FC60`, qualificador `spuri` com `http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der` |
| `signingCertificateV2` | `certHash` SHA-256 (algoritmo omitido, é o DEFAULT) + `issuerSerial` (directoryName + número de série) |
| `signingTime` | **ausente** |
| Atributos não assinados | ausentes |

### 5.2 A norma: DOC-ICP-15.03 v9.0

Fonte: *Requisitos das Políticas de Assinatura Digital na ICP-Brasil*,
DOC-ICP-15.03 **versão 9.0** (IN ITI nº 33, de 12/06/2025), PDF compilado em
https://www.gov.br/iti/pt-br/assuntos/legislacao/documentos-principais/IN2021_03_DOCICP15.03_compilada.pdf

- **Tabela A.14** (atributos assinados do signatário em PAdES), perfil AD-RB:
  `id-contentType` **O**, `id-messageDigest` **O**,
  `id-aa-signingCertificateV2` **O** (a versão 1 é ND),
  `id-aa-ets-sigPolicyId` **O**, **`id-signingTime` ND**. A Tabela A.1 define
  ND como "Não deve (proibido)". Logo, **`signingTime` não entra**. A data vai
  na entrada `/M` do dicionário, que a Tabela A.18 marca como P (opcional).
- **Tabela A.18** (dicionário de assinatura): `Type` = `Sig` (O), `Filter` =
  **`PBAD_PAdES`** (O), `SubFilter` = **`PBAD.PAdES`** (O), `Contents` (O),
  `ByteRange` (O), `Cert` ND.
- **Nota 11:** em PAdES ICP-Brasil o único atributo não assinado permitido é o
  carimbo do tempo. No AD-RB não há nenhum.
- **Nota 1:** `sigPolicyQualifiers`, quando usado, leva um único `spuri` com a
  URL da política em linguagem de máquina.
- **Nota 2:** "O hash da política de assinatura no atributo
  id-aa-ets-sigPolicyId da assinatura deve ser o **hash interno que está na
  própria PA** e não o hash da PA que se encontra publicada na LPA."
- **Nota 3:** recomenda `parameters` ausente nos `AlgorithmIdentifier` de hash
  (`digestAlgorithms`, `digestAlgorithm`, `sigPolicyHash.hashAlgorithm`).

### 5.3 De onde vem o `sigPolicyHash`

Artefatos baixados e conferidos em 2026-11-29:

- **LPA:** http://politicas.icpbrasil.gov.br/LPA_PAdES.der (assinatura em
  `LPA_PAdES.p7s`). Lista `PA_PAdES_AD_RB` v1.0, v1.1, v1.2 e v1.3. A v1.2 está
  **revogada** desde 2025-07-23. A **v1.3** (OID `2.16.76.1.7.1.11.1.3`) vale
  de 2025-07-23 a 2037-10-22. Próxima atualização da LPA: 2027-01-01.
- **PA:** http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der (4.716
  bytes). É um `SignaturePolicy ::= SEQUENCE { signPolicyHashAlg,
  signPolicyInfo, signPolicyHash }`.

Há dois hashes diferentes, e é fácil trocar um pelo outro porque os dois
começam com `23`:

| Hash | Valor (SHA-256) | Como se calcula |
|---|---|---|
| **Interno da PA** (`signPolicyHash`, último campo do arquivo) | `23E4BE4B9B362172E4EBB0E72B86A133ECE5AAD843D8651C6E38A0BA3F08FC60` | SHA-256 de `signPolicyHashAlg ‖ signPolicyInfo` (bytes 4 a 4681 do arquivo) |
| Publicado na LPA | `23DA544AEF71F7A75DC85FA6E17A83875741E4BAEF41EC178258A5C86ACE54DD` | SHA-256 do arquivo `.der` inteiro |

**Usa-se o interno** (`23E4BE4B…`): é o que a Nota 2 manda e o que a Valid
grava. Os dois valores foram recalculados localmente com `openssl` e
`sha256sum`. O valor fica como constante no código, e um teste offline o
recalcula a partir de uma cópia da PA guardada como fixture.

A própria PA também declara: atributos assinados obrigatórios (os quatro
acima), referência de certificado `signerOnly`, a extensão `2.16.76.1.8.1` com
`Type=Sig`, `Filter=PBAD_PAdES`, `SubFilter=PBAD.PAdES`, e os algoritmos
aceitos, entre eles `sha256WithRSAEncryption` com chave mínima de 2048 bits.

### 5.4 `SubFilter`: `PBAD.PAdES`, não `ETSI.CAdES.detached`

O pedido original sugeria `ETSI.CAdES.detached`. A evidência aponta para
outro valor: a norma (Tabela A.18), a política (extensão `2.16.76.1.8.1`) e a
Valid usam **`/Filter /PBAD_PAdES` + `/SubFilter /PBAD.PAdES`**. Como o
critério de sucesso é "mesmo tipo de assinatura da Valid", **o padrão do Bird
ID será `PBAD.PAdES`**.

Consequência conhecida: leitores genéricos não reconhecem esse `SubFilter`. O
`pdfsig` (poppler) mostra a assinatura da Valid como `Signature Type: unknown`
e "has not yet been verified". O Adobe Reader se comporta de modo parecido.
Isso já é verdade hoje para os PDFs da Valid.

O módulo `pades` trata `Filter`/`SubFilter` como parâmetro (`PadesProfile`),
com dois perfis prontos: `ICP_BRASIL_AD_RB` (padrão) e `ETSI_CADES_AD_RB`
(`Adobe.PPKLite` + `ETSI.CAdES.detached`, mesmos atributos). O segundo serve
aos testes com `pdfsig` e é a alternativa de uma linha caso o ITI rejeite o
primeiro.

### 5.5 Estrutura exata que vamos gerar

**No PDF** (atualização incremental; nada antes do fim original muda):

1. Objeto novo, dicionário de assinatura: `/Type /Sig`, `/Filter`, `/SubFilter`,
   `/ByteRange [0 a b c]`, `/Contents <hex com 16.384 bytes reservados>`,
   `/M (D:AAAAMMDDHHmmSSZ)`.
2. Objeto novo, campo + widget: `/Type /Annot /Subtype /Widget /FT /Sig
   /T (Signature1) /V <ref> /Rect [0 0 0 0] /F 132 /P <página 1>`.
3. Página 1 regravada com o widget em `/Annots`.
4. Catálogo regravado com `/AcroForm << /Fields [...] /SigFlags 3 >>`
   (ou o AcroForm existente acrescido do campo).
5. Nova seção xref do mesmo tipo do arquivo original (tabela ou stream), com
   `/Prev`.

`ByteRange = [0, início de "<", fim de ">" + 1, resto]`. O resumo do documento
é o SHA-256 de tudo, exceto o trecho `<...>` de `/Contents`.

**No CMS** (`ContentInfo` → `SignedData`): igual à tabela da seção 5.1. A
assinatura cobre o DER dos atributos assinados codificados como `SET OF`
(tag `0x31`), embora dentro do `SignerInfo` eles apareçam com a tag `[0]`
implícita (`0xA0`).

## 6. Abordagens consideradas

### 6.1 Como assinar

| Abordagem | Resultado | Motivo |
|---|---|---|
| **PAdES local + `RAW`** | **escolhida** | Controle total dos atributos (inclui `sigPolicyId`), usa só a API pública já contratada. |
| BirdID Pro / CESS | descartada | Produto licenciado à parte; resolveria tudo, mas tem custo e outra contratação. |
| Modo `CMS` do Bird | descartada | O CMS devolvido não traz `sigPolicyId`, então não é AD-RB. Como o atributo é assinado, não dá para acrescentá-lo depois. |

O custo da abordagem escolhida é manter código de PDF e de ASN.1 no crate.
Um protótipo descartável (fora do repositório) confirmou que a combinação de
crates abaixo produz um PDF que o `pdfsig` declara "Signature is Valid /
Total document signed", que `qpdf --check` aceita e cujo CMS passa em
`openssl cms -verify`, tanto com xref clássico quanto com xref stream.

### 6.2 Manipulação do PDF

| Opção | Avaliação |
|---|---|
| **`lopdf` 0.47 (leitura + `IncrementalDocument`) e ajuste manual de `ByteRange`/`Contents`** | **escolhida**. Lê xref clássico, xref stream e object streams. Grava a atualização incremental no mesmo tipo de xref do original. É a versão que o RX já usa (2026-11-04, 33 M de downloads). |
| Escrita incremental 100% manual | Descartada: exigiria um parser próprio de xref/trailer; frágil com xref stream. O RX gera PDFs com typst e os regrava com lopdf (xref clássico), mas não dá para garantir isso para outros consumidores. |
| Crate `pdf` 0.10 | Descartada: foco em leitura, sem escrita incremental pronta. |

O ajuste manual é pequeno: o `lopdf` grava um `ByteRange` com números de
largura fixa e um `/Contents` zerado; depois localizamos os dois **só na parte
anexada** e sobrescrevemos sem mudar o tamanho do arquivo.

### 6.3 Montagem do CMS

Versões em crates.io em 2026-11-29:

| Crate | Estável | Observação |
|---|---|---|
| `cms` | 0.2.3 (2024-01) | A 0.3.0 ainda é `rc.2` (MSRV 1.87). |
| `der` | 0.7.10 / 0.8.3 | `cms` 0.2 usa a linha 0.7. |
| `x509-cert` | 0.2.5 / 0.3.1 | `cms` 0.2 usa a linha 0.2. |
| `spki` | 0.7.3 / 0.8.1 | idem. |
| `rsa` | 0.9.10 / 0.10.0 (2026-11-08) | A 0.9 usa `sha2` 0.10 e `signature` 2. |
| `sha2` | 0.10 (workspace) / 0.11.2 | |

**Escolha: a geração estável anterior do RustCrypto, inteira e coerente:**
`cms` 0.2.3, `der` 0.7 (feature `derive`), `x509-cert` 0.2.5 (feature `pem`),
`spki` 0.7, `const-oid` 0.9, `rsa` 0.9 (feature `sha2`), mais o `sha2` 0.10
que o workspace já tem.

Motivos:

- É a única combinação em que **todos** os crates têm versão estável. Misturar
  com `cms` 0.3-rc poria um pré-lançamento num crate publicado.
- Compartilha `sha2` 0.10 com o resto do workspace.
- `cms` dá os tipos `SignedData`, `SignerInfo` e `ContentInfo`. Os dois
  atributos que ele não tem (`SigningCertificateV2` e `SignaturePolicyId`)
  viram quatro structs pequenas com `#[derive(der::Sequence)]`.
- `rsa` é usado em produção **só para verificar** a assinatura devolvida. O
  aviso RUSTSEC-2023-0071 (ataque Marvin) trata de operações com chave privada,
  que aqui só acontecem nos testes.

Alternativas descartadas: `cryptographic-message-syntax` 0.28 (traz um
ecossistema próprio de X.509 e está parado desde 2025-08); usar
`aws-lc-rs`/`ring` para verificar (não existiria com a feature `native-tls`, e
a verificação com `rsa` é uma linha).

**Dívida registrada:** migrar para a geração nova (`cms` 0.3, `der` 0.8,
`rsa` 0.10, `sha2` 0.11) quando o `cms` 0.3 estabilizar. Todo o uso fica
confinado a `pades/`, então a migração é local.

**MSRV:** `lopdf` 0.47 declara `rust-version = 1.88`, e `cargo +1.86 check`
falha com ele. Opções: prender um `lopdf` antigo (0.42, MSRV 1.85), o que
duplicaria o `lopdf` dentro do RX, ou subir o MSRV. **Escolha: MSRV 1.88**
(`Cargo.toml` e job `msrv` do CI). O RX já exige 1.88 por usar `lopdf` 0.47.

TLS: nenhuma das dependências novas toca em `reqwest`/rustls. O build musl
continua só com Rust puro.

## 7. Arquitetura

```
crates/assinador/src/
├── pades/                 # genérico: nada de Bird ID aqui
│   ├── mod.rs             # PadesProfile, RawHashSigner, sign_documents(), PadesError
│   ├── policy.rs          # SignaturePolicy + PA_PADES_AD_RB_V1_3
│   ├── cert.rs            # SignerCertificate (PEM → DER, validade, chave RSA)
│   ├── cms.rs             # atributos assinados, conferência RSA, SignedData
│   ├── pdf.rs             # atualização incremental, ByteRange, embed
│   └── verify.rs          # verify_integrity(): confere um PDF assinado
├── birdid/
│   ├── mod.rs
│   ├── config.rs          # BirdIdConfig (API + portal + callback)
│   ├── client.rs          # HTTP de baixo nível, um método por endpoint
│   └── signer.rs          # BirdIdSigner: autorização + DocumentSigningPort
├── dispatcher.rs          # + rota "birdid"
├── error.rs               # + SigningError::HolderMismatch
├── port.rs                # + DocumentSigningError::InvalidDocument
└── lib.rs                 # reexporta os tipos novos

crates/assinador-server/src/
├── pending.rs             # PendingStore<A> genérico (SafeWeb e Bird ID)
├── birdid_handlers.rs     # start, callback, poll, exchange
├── app.rs                 # AppState.birdid, rotas /v1/birdid/*
├── handlers.rs            # provider "birdid" em /v1/sign
├── error.rs               # holder_mismatch, invalid_document
└── main.rs                # lê BIRDID_*
```

### 7.1 Módulo `pades` (API pública)

```rust
pub struct PadesProfile {
    pub filter: &'static str,
    pub sub_filter: &'static str,
    pub policy: SignaturePolicy,
}
impl PadesProfile {
    pub const ICP_BRASIL_AD_RB: Self;   // PBAD_PAdES / PBAD.PAdES + PA v1.3
    pub const ETSI_CADES_AD_RB: Self;   // Adobe.PPKLite / ETSI.CAdES.detached + PA v1.3
}

/// Quem tem a chave privada. Recebe hashes SHA-256 e devolve, na mesma ordem,
/// assinaturas RSA PKCS#1 v1.5 (bytes crus).
#[async_trait]
pub trait RawHashSigner: Send + Sync {
    async fn sign_sha256(&self, requests: &[HashRequest]) -> Result<Vec<Vec<u8>>, DocumentSigningError>;
}
pub struct HashRequest { pub id: String, pub alias: String, pub hash: [u8; 32] }

pub async fn sign_documents(
    signer: &dyn RawHashSigner,
    certificate: &SignerCertificate,
    profile: &PadesProfile,
    signing_time: SystemTime,
    documents: Vec<UnsignedDocument>,
) -> Result<Vec<SignedDocument>, DocumentSigningError>;

pub fn verify_integrity(pdf: &[u8]) -> Result<SignatureReport, PadesError>;
```

`sign_documents` faz, para cada documento: `pdf::prepare` → resumo do
`ByteRange` → `cms::signed_attributes` → SHA-256 do DER. Depois chama o
`RawHashSigner` **uma vez** com todos os hashes. Para cada assinatura
devolvida: confere com a chave pública do certificado, monta o `SignedData` e
grava em `/Contents`. Se a conferência falhar, o lote inteiro falha.

`verify_integrity` é o oráculo dos testes e também serve de checagem para quem
consome o crate. Confere `ByteRange`, `messageDigest` e a assinatura RSA com o
certificado embutido. **Não** valida cadeia, revogação nem política.

Outro PSC que só assine hash implementa `RawHashSigner` e reaproveita o resto.

### 7.2 Módulo `birdid`

```rust
pub struct BirdIdConfig { pub api_base_url, pub portal_url, pub client_id, pub client_secret, pub callback_url }

pub struct BirdIdAuthorization {
    pub short_token: String,   // identifica o fluxo; volta no callback
    pub qr_code: String,       // birdid://auth-request/<short_token>?env=...
    pub challenge: String,     // 2 dígitos mostrados ao médico
    pub auth_ttl: u32,         // segundos (300 observado)
    pub push_dispatched: bool,
}

pub struct BirdIdCallback { pub token: Option<String>, pub short_token: Option<String> }
#[non_exhaustive]
pub enum BirdIdOutcome { Approved { short_token: String, token: String }, Invalid(&'static str) }

impl BirdIdSigner {
    pub fn new(cfg: BirdIdConfig) -> Self;
    pub async fn discover_user(&self, cpf: &str) -> Result<bool, SigningError>;            // status == "S"
    pub async fn begin_authorization(&self, cpf: &str, lifetime_secs: u32) -> Result<BirdIdAuthorization, SigningError>;
    pub async fn exchange(&self, token: &str, expected_cpf: &str) -> Result<AccessToken, SigningError>;
}
impl DocumentSigningPort for BirdIdSigner { /* provider_name() == "BirdID" */ }
```

`sign_documents` do Bird: `certificate-discovery` → escolhe o certificado →
`pades::sign_documents` com um `RawHashSigner` interno que chama
`/v0/oauth/signature`.

**Escolha do certificado (requisito crítico).** No fluxo QR,
`certificate-discovery` devolve **todos** os certificados da conta. No teste
em produção vieram dois: `NOME:CPF` (AC SOLUTI Multipla, cadeia Raiz v2,
**vencido em 2023-06-20**) e `NOME:CPF-2` (AC SOLUTI Multipla v5, válido até
2028-06-19). **O Bird assinou com os dois (HTTP 201), inclusive com o
vencido.** Um PDF assinado com o vencido teria assinatura criptograficamente
correta e seria reprovado no ITI.

Regra: só entram os certificados válidos na data atual (`notBefore ≤ agora ≤
notAfter`) e com chave RSA; entre eles, vence o de `notAfter` mais distante. O
alias enviado em `certificate_alias` é o do certificado escolhido. Sem nenhum
válido: `ProviderError("Nenhum certificado válido encontrado no Bird ID")`,
sem chamar `/signature`. (No login pelo navegador, a mesma busca devolve só o
certificado que o titular escolheu; no QR, não há essa escolha.)

## 8. Fluxo completo

Bases: `{api}` = `https://api.birdid.com.br` (homologação `apihom`);
`{portal}` = `https://portalapi.birdid.com.br` (homologação `portalapihom`).

```
cliente            assinador-server                 Bird ID                app Bird ID
  │ POST /v1/birdid/auth/start {cpf}                   │                        │
  │──────────────▶│ POST {portal}/oauth/start ────────▶│                        │
  │               │◀─ 201 {short_token, qr_code, challenge, can_notify, notified, auth_ttl}
  │               │ guarda a pendência (short_token → CPF)                      │
  │               │ (se can_notify e !notified) POST {portal}/oauth/notify ────▶│ push
  │◀ {state, qr_code, challenge, auth_ttl, push_dispatched}                     │
  │  mostra o QR  ·····················································▶│ escaneia / aprova
  │               │◀─ POST /v1/birdid/callback {token: JWT, short_token} ───────│
  │               │ GET {portal}/oauth/token (Bearer JWT) ─▶│
  │               │◀─ {access_token, expires_in, username}  │
  │               │ confere username == CPF da pendência; guarda o access token │
  │ GET /v1/birdid/auth/poll?state=…                   │
  │◀ {status:"approved"}                               │
  │ POST /v1/birdid/auth/exchange {state}              │
  │◀ {access_token, expires_in}   (entregue uma vez)   │
  │ POST /v1/sign {provider:"birdid", access_token, documents}
  │──────────────▶│ GET {api}/v0/oauth/certificate-discovery ─▶│
  │               │ escolhe o certificado válido, prepara PDFs, calcula hashes
  │               │ POST {api}/v0/oauth/signature (RAW) ──────▶│
  │               │ confere, monta CMS, grava no PDF   │
  │◀ {signed:[{id, pdf_base64}]}                       │
```

### 8.1 Endpoints do Bird ID

| Passo | Requisição | Resposta usada |
|---|---|---|
| descoberta | `POST {api}/v0/oauth/user-discovery` `{client_id, client_secret, user_cpf_cnpj:"CPF", val_cpf_cnpj}` | `status == "S"` |
| início | `POST {portal}/oauth/start` `{client_id, client_secret, username, scope:"signature_session", lifetime, callback_url}` | 201 `{challenge, short_token, qr_code, can_notify, notified, auth_ttl, ws_token}` |
| push | `POST {portal}/oauth/notify` `{username, short_token}` | 201 `{notified}` |
| callback | Bird → `POST {callback_url}` `{token, short_token}` | — |
| troca | `GET {portal}/oauth/token` com `Authorization: Bearer <JWT>` | 200 `{access_token, expires_in, token_type, scope, username}` |
| certificado | `GET {api}/v0/oauth/certificate-discovery` com Bearer | 200 `{status:"S", certificates:[{alias, certificate (PEM)}]}` |
| assinatura | `POST {api}/v0/oauth/signature` com Bearer: `{certificate_alias, hashes:[{id, alias, hash, hash_algorithm:"2.16.840.1.101.3.4.2.1", signature_format:"RAW"}]}` | **201** `{signatures:[{id, raw_signature (base64)}], detail:{code:1086,status:"SIGNED"}, status:"success"}` |

Fatos observados ao vivo em 2026-11-29 (produção, CPF real):

- `oauth/start` responde 201 em homologação e produção, com
  **`can_notify: false`** e `ws_token: null`. `qr_code` =
  `birdid://auth-request/<short_token>?env=bird` (`bird_stg` em homologação),
  `challenge` de 2 dígitos, `auth_ttl: 300`.
- O callback foi chamado numa URL (ngrok) que **não estava** nas
  `redirect_uris` da aplicação. Logo, o `callback_url` do `start` não precisa
  de cadastro prévio.
- O JWT do callback é HS256 com payload `{shortToken, jti, iat, exp}`.
  `shortToken` **é igual** ao `short_token` externo e ao do `start`. (O exemplo
  da documentação, em que diferem, está errado.)
- `oauth/token` → 200 `{username, access_token, expires_in: 600,
  token_type: "bearer", scope: "signature_session service_2fa"}`. O 600 veio
  do `lifetime: 600` pedido no teste; **não é limite do Bird**. O padrão do
  assinador é 7 dias (604800 s).
- `user-discovery` → `{"status":"S","slots":[{"slot_alias":"<CPF>","label":"HSM <CPF>"}]}`.
- Sem créditos do titular, esse access token recebia **401 com corpo vazio**
  em `certificate-discovery` e em `signature`, e o login pelo navegador
  mostrava o erro de créditos vencidos ou insuficientes.
- **Com créditos** (token obtido pelo fluxo authorization code, em
  `POST {api}/v0/oauth/token` com corpo JSON), o uso da chave funcionou:
  - `certificate-discovery` → 200 com um certificado, alias no formato
    `NOME:CPF-2`. **O alias não é o `slot_alias` do `user-discovery`**; tem de
    vir sempre de `certificate-discovery`.
  - `signature` → **HTTP 201**, não 200, e a resposta **não traz**
    `certificate_alias`, ao contrário da documentação. Aceitamos qualquer 2xx e
    não dependemos desse campo.
  - A `raw_signature` é PKCS#1 v1.5 completa (com `DigestInfo`) sobre o hash
    enviado em hexadecimal: `openssl dgst -sha256 -verify` respondeu
    "Verified OK". Chave RSA 2048, emissor "AC SOLUTI Multipla v5" (cadeia
    ICP-Brasil v5), e-CPF A3.
  - A resposta desse `oauth/token` traz `authorized_identification_type:"CPF"`
    e `authorized_identification:"<CPF>"`, e não `username`.
- **Confirmado:** o access token do **fluxo QR** (portal) assina normalmente.
  Nesse fluxo, `certificate-discovery` devolveu **dois** certificados da conta,
  um deles vencido, e o Bird assinou com ambos (ver seção 7.2).

Regras do fluxo:

- O campo `environment` vem escrito `envionment` no exemplo da documentação;
  aceitamos os dois nomes e não dependemos dele.
- Push: se `notified` já veio `true`, está feito. Senão, se `can_notify` for
  `true`, chamamos `notify`. Falha no `notify` não derruba o `start` (o QR
  continua valendo): vira `push_dispatched: false` e um `warn`.
- O hash vai em **hexadecimal minúsculo** (confirmado em produção). Atenção:
  a VIDaaS usa base64 no campo equivalente.
- Na troca, o CPF do titular é lido de `username` ou, se ausente, de
  `authorized_identification` (os dois nomes já foram vistos, um em cada
  endpoint de token).
- `raw_signature` vem em base64; aceitamos com ou sem quebras de linha.

## 9. Servidor (`assinador-server`)

> **Fora do escopo entregue (decisão do usuário, 2026-11-29).** Esta seção
> inteira (rotas, `PendingStore`, variáveis `BIRDID_*` no servidor, caminho do
> callback) **não foi implementada**: o `assinador-server` não mudou na 0.4.0.
> O Bird ID é entregue só na biblioteca. Receber o callback, guardar o CPF de
> quem iniciou junto do `short_token`, chamar `BirdIdSigner::exchange` e
> guardar o access token são responsabilidades do integrador (o RX; ver
> seção 13). O texto abaixo fica como referência para uma versão futura do
> servidor. Se voltar, o store do Bird ID seria próprio (`birdid_pending.rs`),
> sem tornar genérico o `PendingStore` da SafeWeb (regra de não mudar
> VIDaaS/SafeWeb).

### 9.1 Rotas

| Rota | Proteção | Corpo → resposta |
|---|---|---|
| `POST /v1/birdid/auth/start` | token de API | `{cpf, lifetime?}` → `{state, qr_code, challenge, auth_ttl, push_dispatched}` |
| `POST /v1/birdid/callback` | **pública** | `{token, short_token}` → 200, 400, 401, 404 ou 502 (abaixo) |
| `GET /v1/birdid/auth/poll?state=` | token de API | `{status: "pending" \| "approved" \| "denied" \| "expired", reason?}` |
| `POST /v1/birdid/auth/exchange` | token de API | `{state}` → `{access_token, expires_in}` |
| `POST /v1/sign` | token de API | `provider: "birdid"` |

`state` é o `short_token` do Bird. O `lifetime` padrão é o
`DEFAULT_LIFETIME_SECS` já existente (7 dias, 604800 s).

**A troca acontece dentro do callback.** Ao receber `{token, short_token}`, o
servidor:

1. Interpreta o corpo (`BirdIdCallback::outcome`). Inválido → **400**.
2. Busca a pendência e o CPF guardado no `start`. Desconhecida, expirada ou já
   resolvida → **404**. Nenhuma chamada ao Bird é feita.
3. Chama `BirdIdSigner::exchange(token, cpf)`, isto é, `GET {portal}/oauth/token`
   seguido da conferência do `username`.
   - Sucesso → guarda `Approved { access_token, expires_in }` → **200**.
   - `HolderMismatch` (outra pessoa escaneou o QR) → guarda
     `Denied { reason: "holder_mismatch" }` → **200**. É um resultado final.
   - JWT recusado pelo Bird (401/403/4xx) → a pendência **continua pendente** →
     **401** `{"error":"token rejected"}`.
   - Falha de rede ou 5xx do Bird → continua pendente → **502**, para o Bird
     poder reenviar, se reenviar (pergunta P4).

**Poll:** só informa o estado, sem segredo: `pending`, `approved`, `denied`
(com `reason`; consumido ao ser lido) ou `expired`. `approved` **não** é
consumido pelo poll.

**Exchange:** entrega o token guardado, **uma vez**, e apaga a pendência.
Pendente → 409 `authorization_pending`; recusada → 403 `holder_mismatch`;
desconhecida, expirada ou já entregue → 404 `authorization_expired`.

**Por que manter a rota `exchange`**, em vez de devolver o token no poll:

- O cliente usa o mesmo laço nos três provedores:
  `start → poll → exchange → sign`.
- O token trafega uma única vez, no corpo da resposta de um `POST`
  deliberado, e não na resposta de um `GET` repetido a cada 3 segundos.
- Poll idempotente: perder a resposta de um poll não perde o token.

Diferenças em relação à SafeWeb, impostas pelo protocolo ou por esta decisão:

- A chave da pendência é gerada pelo Bird. Por isso ela só é registrada
  **depois** que o `start` responde. Não há corrida real: o callback depende de
  um humano escanear o QR.
- Não existe callback de recusa do titular. Sem aprovação, a pendência expira.
- O `exchange` recebe só `{state}`. Não há senha de certificado nem
  identificador durável: quando o token vencer, é preciso outro QR.

### 9.2 `PendingStore<A, C>`

Hoje `PendingStatus::Approved` tem campos da SafeWeb e a pendência não guarda
nada além do estado. Passa a ser genérico em dois tipos:

- `A`: o dado aprovado. SafeWeb: `CaApproval`. Bird ID:
  `BirdIdApproval { access_token, expires_in }` (sem `Debug`).
- `C`: o contexto guardado no `insert` e lido enquanto a pendência está
  pendente. SafeWeb: `()` (é o padrão do parâmetro). Bird ID: o CPF.

`PendingStatus<A> { Pending, Approved(A), Denied { reason } }`. Operações:
`insert(state, context)`, `pending_context(state)`, `resolve`, `kind(state)`
(consulta sem consumir), `take` (consome resultado final) e `remove`.
Comportamento preservado: TTL de 10 minutos, limite de 10.000 pendências,
primeiro resultado vence. O JSON das rotas da SafeWeb não muda.

Consequência nova: um access token aprovado fica **em memória** até ser
retirado pelo `exchange` ou até o TTL de 10 minutos. Ele nunca é logado, não
tem `Debug` e some num restart.

### 9.3 Configuração por ambiente

| Variável | Obrigatória | Padrão |
|---|---|---|
| `BIRDID_CLIENT_ID` | para Bird ID | — |
| `BIRDID_CLIENT_SECRET` | para Bird ID | — |
| `BIRDID_CALLBACK_URL` | para Bird ID | — |
| `BIRDID_BASE_URL` | não | `https://api.birdid.com.br` |
| `BIRDID_PORTAL_URL` | não | `https://portalapi.birdid.com.br` |

`BIRDID_BASE_URL` e `BIRDID_PORTAL_URL` devem ser definidas **juntas ou
nenhuma**: definir só uma misturaria homologação com produção, e isso vira
`ConfigError`. Como nos outros provedores, configuração ausente desliga o Bird
ID e configuração parcial impede o servidor de subir.

### 9.4 Caminho do callback

O Bird tem cadastrado o caminho do RX (`.../api/v1/birdid/callback`); o
servidor expõe `/v1/birdid/callback`. **Decisão:** o servidor mantém só a rota
canônica `/v1/birdid/callback`, e no teste ao vivo `BIRDID_CALLBACK_URL` aponta
para `https://<ngrok>/v1/birdid/callback`. Como o teste em produção mostrou que
o `callback_url` do `start` não precisa estar nas `redirect_uris`, **nenhuma
alteração de cadastro é necessária**.

Plano B, se a Soluti passar a exigir cadastro: acrescentar a URL do assinador
com `PUT {api}/v0/oauth/client_maintenance`, repetindo no array `redirect_uris`
as URLs já cadastradas (a rota substitui a lista). Um alias
`/api/v1/birdid/callback` no servidor foi descartado: poria um caminho do RX
dentro de um serviço genérico e não resolveria o host diferente.

## 10. Tratamento de erros

Segue o padrão da 0.3: status HTTP de erro vira `Rejection { step, status,
body }`, com o corpo fora de `Display`, `Debug` e logs.

| Situação | Biblioteca | HTTP do servidor |
|---|---|---|
| Rede/timeout | `SigningError::NetworkError` / `DocumentSigningError::NetworkError` | 502 `network_error` |
| 401/403 em `oauth/token` (JWT expirado ou falso) | `SigningError::Unauthorized` | callback responde 401; a pendência continua |
| 401/403 em `certificate-discovery` ou `signature`, com corpo | `DocumentSigningError::AuthenticationError` | 401 `unauthorized` |
| Créditos vencidos ou insuficientes (ver abaixo) | **`DocumentSigningError::InsufficientCredits`** (novo) | 402 `insufficient_credits` |
| Outro status de erro | `Rejected(Rejection)` | 400 |
| `username` ≠ CPF esperado | **`SigningError::HolderMismatch`** (novo) | callback responde 200 e grava `denied`; poll `denied`; exchange 403 `holder_mismatch` |
| `exchange` antes da aprovação | — | 409 `authorization_pending` |
| `exchange` de pendência desconhecida, expirada ou já entregue | — | 404 `authorization_expired` |
| JSON inesperado | `SigningError::BadRequest("Resposta inválida do Bird ID em {step}")` | 400 `bad_request` |
| Nenhum certificado válido (todos vencidos, ou nenhum) | `DocumentSigningError::ProviderError("Nenhum certificado válido encontrado no Bird ID")` | 400 `provider_error` |
| PDF de entrada ilegível, criptografado ou sem páginas | **`DocumentSigningError::InvalidDocument`** (novo) | 422 `invalid_document` |
| Assinatura devolvida não confere, CMS maior que o espaço, quantidade errada | `DocumentSigningError::InvalidSignedDocument` | 422 `invalid_signed_document` |
| Limite de pendências | — | 429 `too_many_pending` |

`step` da `Rejection`: `"oauth/start"`, `"oauth/notify"`, `"oauth/token"`,
`"user-discovery"`, `"certificate-discovery"`, `"signature"`.

As variantes novas (`HolderMismatch` e `InsufficientCredits` em
`SigningError`; `InvalidDocument` e `InsufficientCredits` em
`DocumentSigningError`) entram em enums `#[non_exhaustive]`, então não quebram
quem já tem braço `_`. Mensagens:
`HolderMismatch` = "O certificado autenticado não pertence ao CPF informado";
`InvalidDocument(msg)` = a própria mensagem, em português;
`InsufficientCredits` = "O Bird ID recusou o uso do certificado: créditos de
assinatura vencidos ou insuficientes (ou sessão expirada)".

**Como reconhecemos a falta de créditos.** A API não documenta o sinal. O que
se observou, e que sumiu quando o titular comprou créditos, foi 401 com corpo
**vazio** nos dois endpoints que usam a chave.
Regra provisória, numa função só (`is_credit_refusal`, como o
`is_wrong_password_message` da SafeWeb), aplicada apenas aos passos
`certificate-discovery` e `signature`:

- corpo que menciona "crédito"/"credit" (sem diferenciar maiúsculas), com
  qualquer status de erro; ou
- status 401 com corpo vazio.

Um token realmente expirado pode cair no segundo caso; por isso a mensagem
cita as duas causas. A regra será ajustada quando a Soluti disser qual é o
sinal exato (P1). A `Rejection` continua disponível para quem quiser registrar
o status e o corpo.

`PadesError` é interno ao módulo `pades` (thiserror, português) e é convertido
para `DocumentSigningError` na fronteira: erros do PDF de entrada viram
`InvalidDocument`; erros do resultado viram `InvalidSignedDocument`.

## 11. Segurança do callback

O callback é público e o Bird não publica chave para validar o JWT (HS256 com
segredo dele). Com a troca dentro do callback, a validação real acontece
**antes** de qualquer mudança de estado.

1. **Correlação:** só agimos para `short_token` que este servidor recebeu de
   um `start` e que ainda está pendente. Fora disso → 404, sem chamada externa.
2. **Coerência do JWT:** decodificamos o payload **sem validar a assinatura**
   e exigimos `shortToken == short_token`. Descarta lixo antes de gastar uma
   chamada ao Bird. Não é uma defesa criptográfica.
3. **A troca é a validação:** só o Bird aceita o JWT em `oauth/token`. Um JWT
   falso recebe 401 e **a pendência continua pendente**. Um callback falso não
   consegue mais "queimar" a autorização; o callback verdadeiro, quando chegar,
   é aceito normalmente.
4. **CPF:** o `username` devolvido (só dígitos) tem de ser igual ao CPF guardado
   no `start`. Isso cobre o caso em que outra pessoa escaneia o QR. O CPF vem
   da pendência, não do cliente nem do callback.
5. **O token não sai antes da hora:** o access token fica no servidor e só é
   entregue pelo `exchange`, que exige o token de API. O poll não carrega
   segredo.
6. **Limites:** `token` com mais de 4.096 caracteres é recusado; corpo, JWT e
   access token nunca são logados, só tamanhos e o resultado.

O que a mudança resolveu em relação ao desenho anterior (callback só
guardava o JWT): o callback falso deixava de ser inofensivo, porque ocupava a
pendência; e o JWT, que vale poucos minutos, dependia de o cliente fazer poll
e exchange a tempo.

Riscos que restam, aceitos:

- **Chamadas de saída provocadas por terceiros.** Quem conhecer um
  `short_token` pendente e montar um JWT com o mesmo `shortToken` faz o
  servidor chamar `oauth/token` a cada callback. O alcance é limitado: precisa
  de um `short_token` pendente (só o veem o backend, o Bird e a tela do próprio
  médico), dentro da janela de 10 minutos. Quem expõe o servidor à internet
  deve pôr limite de requisições por IP na rota, como o RX já faz no callback
  da SafeWeb.
- **Latência no callback.** A resposta ao Bird espera a chamada a
  `oauth/token` (timeout do cliente HTTP: 30 s). Não sabemos o timeout do Bird
  nem se ele reenvia (P4). Se ele desistir antes, nossa troca ainda termina e o
  resultado fica gravado.
- **Dois callbacks válidos simultâneos** fazem duas trocas; a segunda gravação
  é descartada (primeiro resultado vence).
- **`holder_mismatch` é final.** Se outra pessoa escanear o QR, a autorização é
  encerrada e o médico pede outro QR.

No **RX**, o identificador entregue ao navegador deve ser um *handle* próprio,
como já é feito na SafeWeb. O QR contém o `short_token` e precisa ser exibido,
então ele não é secreto para o médico; a proteção efetiva são os itens 3 e 4.
O callback do RX passa a ser assíncrono (faz a troca), diferente do da SafeWeb,
que só grava.

## 12. Estratégia de testes (ponta a ponta, sem front-end)

1. **Unitários e de integração com wiremock** (CI): corpo e cabeçalhos exatos
   de cada endpoint do Bird, mapeamento de erros, vazamento de corpo/CPF em
   mensagens e logs, fluxo HTTP completo do servidor
   (`start → callback → poll → exchange → sign`).
2. **Montagem PAdES com chave local** (CI): um par RSA de teste e um
   certificado autoassinado, guardados como fixtures, fazem o papel do Bird.
   No teste de servidor, o wiremock responde a `/v0/oauth/signature` assinando
   de verdade o hash recebido. Conferências: `ByteRange` cobre o arquivo todo
   menos `/Contents`; os bytes originais são prefixo intacto; `messageDigest`
   bate; a assinatura RSA confere; os quatro atributos estão presentes e
   `signingTime` não; adulterar um byte quebra a verificação; PDFs com xref
   clássico e com xref stream.
3. **Ferramentas externas** (passo opcional, script `scripts/check_pades.sh`):
   `qpdf --check` e `pdfsig` sobre amostras do perfil `ETSI_CADES_AD_RB`
   (espera-se "Signature is Valid" e "Total document signed"), e
   `openssl cms -verify -noverify` sobre o CMS extraído das amostras do perfil
   ICP-Brasil, que o `pdfsig` não entende. pyHanko é uma alternativa
   equivalente para quem o tiver instalado; não foi testado aqui.
4. **Ao vivo:** `assinador-server` local com as `BIRDID_*` reais, ngrok
   expondo `/v1/birdid/callback`, e `scripts/smoke_test.py --provider birdid`,
   que imprime o QR no terminal (ou o link `birdid://`), espera a aprovação,
   troca o token, assina e grava o PDF. *(Como o servidor ficou fora do
   escopo, o teste ao vivo foi feito pela biblioteca: exemplo
   `crates/assinador/examples/birdid_live.rs`, com um listener HTTP mínimo
   para o callback, e `scripts/check_pades.sh` para as conferências externas.)*
5. **Validação final:** enviar o PDF assinado **em produção, com um
   certificado Bird ID real**, a https://validar.iti.gov.br. Homologação serve
   para testar o protocolo, não a cadeia.

Além disso, comparar o `openssl cms -cmsout -print` do PDF do Bird com o da
Valid (seção 5.1): mesma lista de atributos, mesmo OID e mesmo hash de política.

## 13. Versão e próximos passos no RX

**Versão 0.4.0**, com entrada no `CHANGELOG.md`: novo provedor, módulo `pades`,
três variantes novas de erro, MSRV 1.88, ~~`PendingStore` genérico no servidor (não é
API pública do crate)~~, dependências novas. **A tag e a publicação no crates.io
ficam fora do plano**: o lançamento é decidido depois, pelo usuário.

*Como entregue:* a 0.4.0 é só da biblioteca. O servidor ficou de fora por
decisão do usuário (seção 9), então não há `PendingStore` novo nem rotas
`/v1/birdid/*`; o `assinador-server` continua em 0.3.0. O `CHANGELOG.md`
registra ainda o `aes` fixado em 0.9.2 no `Cargo.lock` (MSRV 1.88) e o aviso
RUSTSEC-2023-0071 do `rsa` (só usamos chaves públicas). O callback, as
pendências e a troca ficam no integrador, conforme os próximos passos abaixo.

**Próximos passos no RX** (fora deste plano; nada no RX foi alterado):

- `assinador = "0.4"`.
- `src/interface/birdid_callback.rs` com `POST /api/v1/birdid/callback`, nos
  moldes de `safeweb_callback.rs` (limite de corpo, rate limit por IP antes do
  parse, 200 para `short_token` desconhecido), mas **fazendo a troca dentro do
  callback** com `BirdIdSigner::exchange(token, cpf_do_medico)`.
- Porta e adaptador de autorização do Bird ID, ao lado de
  `safeweb_authorization.rs`, e leitura das `BIRDID_*`. `connection_err` em
  `certificate_connection.rs` ganha o braço `HolderMismatch`.
- Armazenamento de pendências que guarde o CPF do médico junto do
  `short_token`, para a troca conferir contra o CPF do cadastro, e que receba
  o access token já pronto (para cifrar e persistir, como nos outros
  provedores).
- Modal de conexão com o QR code, o `challenge` e o link `birdid://` no celular.
- Token com validade de 7 dias, como nos outros provedores. Vencido, o médico
  escaneia outro QR (não há identificador durável como o `identifierCA`).
- Registrar o provedor `"birdid"` no `SigningDispatcher` do RX.

## 14. Riscos e lacunas

| # | Risco | Como detectamos / o que fazer |
|---|---|---|
| R1 | ~~O token do fluxo QR poderia não servir para usar a chave.~~ **Resolvido:** o 401 era falta de créditos do titular; com créditos, o token do portal assina normalmente. | O erro de créditos tem mensagem própria (seção 10). |
| R2 | ~~O formato `RAW` pode não aplicar `DigestInfo`.~~ **Resolvido:** é PKCS#1 v1.5 completo (verificado com `openssl`). | A conferência local continua obrigatória. |
| R3 | ~~Codificação do campo `hash`.~~ **Resolvido:** hexadecimal. | — |
| R4 | ~~O verificador do ITI pode exigir algo além do que a Valid grava, ou tratar `PBAD.PAdES` diferente do esperado.~~ **Resolvido em 2026-11-29:** o ITI aprovou a assinatura com `/SubFilter /PBAD.PAdES` (ver "Resultado ao vivo" abaixo). | O perfil `ETSI_CADES_AD_RB` continua disponível, mas não é necessário. |
| **R5** | **O Bird assina com certificado vencido.** No fluxo QR vêm todos os certificados da conta (dois no teste, um vencido desde 2023), e `/signature` respondeu 201 para os dois. | Seleção obrigatória do certificado válido (seção 7.2), com teste dedicado usando uma fixture vencida. É o risco de maior impacto que depende só do nosso código. **Mitigado e confirmado ao vivo em 2026-11-29:** a seleção escolheu o certificado válido e descartou o vencido. |
| R6 | Falta de créditos e token expirado parecem dar o mesmo sinal (401 com corpo vazio). | Mensagem que cita as duas causas; regra numa função só; pergunta P1. |
| R7 | Certificados de homologação fora da cadeia ICP-Brasil. | Validação final só em produção. |
| R8 | Dependências da geração anterior do RustCrypto. | Uso confinado a `pades/`; migração registrada. |
| R9 | PDFs incomuns (AcroForm indireto, `/Annots` indireto, assinaturas prévias). | Tratados e testados; o que não for suportado vira `InvalidDocument`, nunca um PDF corrompido. |
| R10 | Política v1.3 revogada antes de 2037. | Constante única em `pades/policy.rs`; trocar exige nova versão do crate. |
| R11 | Callback falso provoca chamadas de saída ao Bird; latência da troca dentro do callback. | Aceito, com limites (seção 11). Um callback falso **não** queima mais a pendência. |

### Resultado ao vivo (2026-11-29, produção)

Teste com o certificado Bird ID real do usuário (e-CPF A3, em nuvem), pela
biblioteca (exemplo `birdid_live`), sem o servidor:

1. QR code escaneado no app Bird ID → callback recebido via ngrok →
   `exchange` com validade de 7 dias (`expires_in` = 604800 s).
2. `certificate-discovery` devolveu os dois certificados da conta; a seleção
   escolheu o válido e descartou o vencido (R5).
3. Assinatura em 3,0 s; `verify_integrity` OK.
4. Conferência externa: `qpdf --check` OK; `openssl cms -verify` "Verification
   successful". Estrutura igual à da Valid (seção 5.1): SignedData v1, SHA-256,
   `eContent` ausente, quatro atributos assinados (`contentType`,
   `messageDigest`, `sigPolicyId`, `signingCertificateV2`), `sha256WithRSA`.
5. **validar.iti.gov.br: "Assinatura aprovada", "Assinatura Eletrônica
   Qualificada"** (MP 2.200-2/01, Lei 14.063/20).

Consequências: o critério de sucesso (seção 3, decisão 2: mesmo tipo de
assinatura da Valid e aprovação no verificador do ITI) foi atingido; o risco
principal do projeto, de o ITI recusar a assinatura montada localmente, e o R4
(`PBAD.PAdES`) estão **resolvidos**. O perfil padrão do Bird ID continua
`ICP_BRASIL_AD_RB`. O PDF assinado não é versionado (contém dados do titular).

### Perguntas que só a Soluti responde

- **P1.** Cobrança: o uso do certificado pela API consome créditos por sessão
  ou por assinatura? Hoje quem pagou foi o titular. **A plataforma pode pagar
  pelos médicos (via Wings)?** Qual é o sinal exato na API (status, código)
  para distinguir falta de créditos de token expirado? Hoje os dois parecem
  ser 401 com corpo vazio. E o que significa `USERS_EXCEEDED_MAXIMUM_ALLOWED`
  (código 1108) para a aplicação "RX"?
- **P2.** Créditos: o consumo é por sessão (token) ou por hash assinado? Isso
  define se vale assinar em lote.
- **P3.** Por que `/v0/oauth/signature` aceita um certificado vencido? Há como
  a API recusar ou sinalizar isso?
- **P4.** O Bird reenvia o callback se respondermos com erro ou demorarmos?
  Qual o timeout? Há callback de recusa?
- **P5.** Liberação da permissão de push (`can_notify`) para a aplicação.
- **P6.** Existe forma de validar a assinatura do JWT do callback?
