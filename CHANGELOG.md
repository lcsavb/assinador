# Changelog

## 0.5.0 — Themis

O projeto passou a se chamar **Themis**. Só nomes mudaram: VIDaaS, SafeWeb e
Bird ID funcionam igual (rotas, JSON, textos de erro da API e assinaturas
são os mesmos da 0.4.1).

- Biblioteca: crate **`themis-icp`** 0.5.0 (caminho Rust `themis_icp`), no
  lugar do `assinador` (que fica no crates.io na 0.4.0, sem versões novas).
  Para migrar sem mexer no código:
  `assinador = { package = "themis-icp", version = "0.5" }`; ou troque os
  `use assinador::...` por `use themis_icp::...`.
- Servidor: pacote e binário **`themis-icp-server`** 0.5.0 (antes
  `assinador-server`). O tarball do release passa a ser
  `themis-icp-server-<tag>-x86_64-linux-musl.tar.gz`.
- Imagem Docker: **`ghcr.io/lcsavb/themis`** (`:v0.5.0`, `:latest`). A
  `ghcr.io/lcsavb/assinador` não recebe tags novas.
- Variáveis de ambiente: **`THEMIS_API_TOKEN`** e **`THEMIS_BIND`**. Os nomes
  antigos `ASSINADOR_API_TOKEN` e `ASSINADOR_BIND` continuam valendo como
  alternativa (o novo tem prioridade) e geram um aviso de descontinuação no
  log ao subir. A checagem do Bird ID aceita qualquer um dos dois nomes do
  token. As demais (`VIDAAS_*`, `SAFEWEB_*`, `BIRDID_*`) não mudam.
- Logs: o alvo do `tracing` da biblioteca passa de `assinador` para
  `themis_icp` (ajuste filtros como `RUST_LOG`).
- Repositório: [github.com/lcsavb/themis](https://github.com/lcsavb/themis).

## assinador-server 0.4.1

Versão só do **servidor HTTP** (`assinador-server`), que passa a ter o Bird
ID. Sai na tag `v0.4.1` (imagem `ghcr.io/lcsavb/assinador:v0.4.1`, e
`:latest` dessa versão em diante). A imagem `ghcr.io/lcsavb/assinador:v0.4.0`
**não** tem Bird ID. A biblioteca `assinador` continua na 0.4.0 (já publicada; o
servidor usa o `BirdIdSigner` dela sem mudanças). VIDaaS e SafeWeb não mudam:
rotas, JSON e textos de erro são os mesmos.

### Rotas novas

- `POST /v1/birdid/auth/start` `{cpf, lifetime?}` →
  `{state, qr_code, challenge, auth_ttl, push_dispatched}` (`state` é o
  `short_token` do Bird ID; `lifetime` padrão de 7 dias).
- `POST /v1/birdid/callback` (**pública**, sem `ASSINADOR_API_TOKEN`): recebe
  `{token, short_token}` do Bird ID e **troca o JWT ali mesmo**, conferindo o
  CPF guardado no `start`. `short_token` desconhecido → 404 sem nenhuma
  chamada ao Bird ID; corpo incoerente → 400; JWT recusado pelo Bird ID
  (401/403/outro 4xx) → 401 com a autorização ainda pendente; falha de rede,
  5xx, 429 ou resposta de token ilegível → 502, também mantendo a pendência;
  titular diferente → 200 e a autorização vira `denied`
  (`holder_mismatch`). O primeiro resultado vence. O corpo é lido como JSON
  **qualquer que seja o `Content-Type`** (corpo ilegível → 400
  `{"error":"invalid body"}`), limitado a 16 KiB (acima → 413). A troca do JWT
  roda numa tarefa própria: se quem chamou desconectar no meio, a aprovação
  não se perde.
- `GET /v1/birdid/auth/poll?state=` → `pending | approved | denied | expired`
  (nunca traz o token; `denied` vem com `reason`).
- `POST /v1/birdid/auth/exchange` `{state}` → `{access_token, expires_in}`,
  entregue **uma vez**.
- `/v1/sign` aceita `provider: "birdid"`.

### Armazenamento

- Pendências do Bird ID em armazenamento **próprio** (`birdid_pending.rs`):
  `short_token` → CPF e resultado, TTL de 10 minutos e limite de 10.000
  entradas (os mesmos da SafeWeb). O armazenamento da SafeWeb não mudou.
- O access token aprovado fica em memória até o `exchange` ou o fim do TTL;
  nunca é logado (nem JWT, CPF ou `short_token`).

### Configuração

- Variáveis `BIRDID_CLIENT_ID`, `BIRDID_CLIENT_SECRET`,
  `BIRDID_CALLBACK_URL` e, opcionais e sempre juntas, `BIRDID_BASE_URL` e
  `BIRDID_PORTAL_URL`. Ausentes, o Bird ID fica desligado (rotas respondem
  400 `provider_not_configured`); configuração parcial impede o servidor de
  subir, como na SafeWeb.
- **Bird ID exige `ASSINADOR_API_TOKEN`**: configurado o Bird ID sem ele, o
  servidor não sobe. O `state` do Bird ID é o `short_token`, que aparece no QR
  code; sem o token de API, quem visse o QR poderia chamar o `exchange` e levar
  o access token. Configurações só com VIDaaS e/ou SafeWeb não mudam.

### Erros novos (só nas rotas do Bird ID)

- 402 `insufficient_credits`, 403 `holder_mismatch`, 404
  `authorization_expired`, 409 `authorization_pending`, 422
  `invalid_document` e 429 `too_many_pending`.

### Outros

- `scripts/smoke_test.py --provider birdid` roda o fluxo ao vivo e desenha o
  QR code no terminal.
- README: seção "Assinando com Bird ID" cobre o servidor e há um guia passo a
  passo de [cadastro da aplicação no Bird ID](README.md#cadastro-da-aplicação-no-bird-id),
  com os links da documentação oficial e as diferenças observadas ao vivo.

## 0.4.0

Versão da **biblioteca** (`assinador`). O servidor HTTP (`assinador-server`)
não mudou nesta versão; o Bird ID chegou a ele no `assinador-server` 0.4.1
(acima; a imagem `v0.4.0` não tem Bird ID).

### Provedores

- **Bird ID** (Soluti) suportado na biblioteca (`BirdIdSigner`), ao lado da
  VIDaaS e da SafeWeb. Autorização por QR code (ou push), callback recebido
  pela aplicação integradora, troca do JWT pelo access token com conferência
  do CPF do titular e assinatura PAdES AD-RB montada localmente. Detalhes no
  [README](README.md#pela-biblioteca).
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
[`crates/themis-icp/README.md`](crates/themis-icp/README.md#migração-de-03-para-04).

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
[`crates/themis-icp/README.md`](crates/themis-icp/README.md#migração-de-02-para-03).
