# Changelog

## 0.4.0

Versão da **biblioteca** (`assinador`). O servidor HTTP (`assinador-server`)
não muda nesta versão: não tem rotas nem variáveis do Bird ID.

### Provedores

- **Bird ID** (Soluti) suportado na biblioteca (`BirdIdSigner`), ao lado da
  VIDaaS e da SafeWeb. Autorização por QR code (ou push), callback recebido
  pela aplicação integradora, troca do JWT pelo access token com conferência
  do CPF do titular e assinatura PAdES AD-RB montada localmente. Detalhes no
  [README](README.md#assinando-com-bird-id-biblioteca).
- O Bird ID assina com certificado vencido sem dar erro; a biblioteca escolhe
  sozinha o certificado válido da conta e nunca usa um vencido.
- Validado em produção em 2026-11-29: o PDF assinado foi aprovado pelo
  verificador do ITI ([validar.iti.gov.br](https://validar.iti.gov.br)) como
  "Assinatura Eletrônica Qualificada" (MP 2.200-2/01, Lei 14.063/20).

### Biblioteca (`assinador`)

- Novo módulo público **`pades`**: `sign_documents` assina PDFs em PAdES AD-RB
  (política ICP-Brasil `PA_PAdES_AD_RB_v1_3`) a partir de um `RawHashSigner`
  (quem tem a chave e só assina hashes SHA-256); `verify_integrity` confere uma
  assinatura embutida. Perfis `PadesProfile::ICP_BRASIL_AD_RB` (`/PBAD.PAdES`,
  igual ao da Valid; padrão do Bird ID) e `PadesProfile::ETSI_CADES_AD_RB`.
  Toda assinatura devolvida pelo provedor é conferida com o certificado antes
  de ser embutida.
- Novos tipos na raiz: `BirdIdConfig`, `BirdIdSigner`, `BirdIdAuthorization`,
  `BirdIdCallback`, `BirdIdOutcome`, `BIRDID_DEFAULT_BASE_URL`,
  `BIRDID_DEFAULT_PORTAL_URL`, `PadesProfile`, `PadesError`, `RawHashSigner`,
  `HashRequest`, `SignerCertificate`, `SignaturePolicy`, `SignatureReport` e
  `verify_integrity`.
- `SigningDispatcher::with_birdid` e o provedor `"birdid"` em `get_signer`.
- Variantes novas de erro (os dois enums já eram `#[non_exhaustive]`):
  - `SigningError::HolderMismatch`: o CPF autenticado na troca não é o do
    titular esperado (outra pessoa escaneou o QR code);
  - `SigningError::InsufficientCredits(Rejection)` e
    `DocumentSigningError::InsufficientCredits(Rejection)`: o Bird ID recusou
    o uso do certificado por falta de créditos (ou sessão expirada);
  - `DocumentSigningError::InvalidDocument(String)`: PDF de entrada ilegível,
    criptografado ou não suportado.
- `rust-version = "1.88"` (antes 1.86).
- `description` do crate cita o Bird ID.
- Exemplo ao vivo `examples/birdid_live.rs` e conferência externa das amostras
  PAdES com `scripts/check_pades.sh` (qpdf, pdfsig, openssl), também no CI.

### Dependências

- Novas: `lopdf` 0.47, `cms` 0.2, `der` 0.7, `x509-cert` 0.2, `spki` 0.7,
  `const-oid` 0.9 e `rsa` 0.9.
- `Cargo.lock` fixa `aes` em **0.9.2**: as versões 0.9.3 e 0.9.4 (via `lopdf`)
  exigem Rust 1.89. Quem compila com exatamente 1.88 deve fixar também
  (`cargo update -p aes --precise 0.9.2`) ou usar
  `resolver.incompatible-rust-versions = "fallback"`.
- `rsa` 0.9 tem o aviso [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071)
  (canal lateral de tempo, ataque "Marvin", em operações com a **chave
  privada**). A biblioteca só usa chaves **públicas** (conferir a assinatura
  devolvida pelo provedor); a chave privada fica no PSC.

Passo a passo de migração em
[`crates/assinador/README.md`](crates/assinador/README.md#migração-de-03-para-04).

## 0.3.0

Versão com mudanças incompatíveis na biblioteca e no servidor HTTP.

### Provedores

- **SafeWeb** suportada ao lado da VIDaaS, na biblioteca (`SafeWebSigner`) e no
  servidor (`/v1/safeweb/*`, `provider: "safeweb"` em `/v1/sign`). Cadastro e
  fluxo no [README](README.md#cadastro-da-aplicação-na-safeweb).

### Servidor HTTP (`assinador-server`)

- Novo erro **401 `wrong_password`** no `POST /v1/safeweb/auth/exchange` quando a
  senha do certificado está errada. Antes vinha como 401 `unauthorized`, igual a
  credenciais da aplicação recusadas. Agora dá para distinguir as duas coisas.
- O `detail` dos erros **não traz mais o corpo da resposta do provedor**, que
  podia conter dados do titular. Agora traz o passo e o status HTTP, em
  português (ex.: `"Provedor de assinatura recusou client_token (HTTP 503)"`).
  Quem fazia parsing do `detail` deve usar o campo `error`.
- Falha 5xx da VIDaaS no `client_token` agora responde **400 `bad_request`**,
  não mais 401 `unauthorized`.
- O token VIDaaS de `/v1/auth/start` pede validade explícita de 7 dias (antes,
  o mesmo valor ficava fixo na biblioteca).

### Biblioteca (`assinador`)

- `VidaasSigner::begin_authorization(cpf, lifetime_secs)` e
  `VidaasClient::create_push_authorization(cpf, verifier, lifetime_secs)` pedem
  a validade do token.
- Status HTTP de erro do provedor vira `Rejected(Rejection)` (antes
  `BadRequest(String)` com o corpo). O corpo fica fora do `Display`, do `Debug`
  e dos logs.
- `Unauthorized(Rejection)`, novo `WrongPassword(Rejection)` e
  `DocumentSigningError::AuthenticationError(Rejection)`.
- `SigningError`, `DocumentSigningError`, `Approval`, `CaOutcome`, `Rejection`,
  `VidaasConfig` e `SafeWebConfig` são `#[non_exhaustive]`: `match` precisa de
  braço `_` e as configs são construídas com `new(..)`.
- Todas as mensagens (`Display`) em português.
- `reqwest` 0.13 sem features padrão. O TLS vem da feature `rustls` (padrão) ou
  `native-tls` e usa as CAs do sistema (antes, raízes webpki embutidas).
- Novas constantes `VIDAAS_DEFAULT_BASE_URL` e `SAFEWEB_DEFAULT_BASE_URL`.
- `rust-version = "1.86"`.

Passo a passo de migração em
[`crates/assinador/README.md`](crates/assinador/README.md#migração-de-02-para-03).
