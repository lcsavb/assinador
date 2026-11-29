# Bird ID no `assinador-server` — plano de implementação

**Spec:** `docs/superpowers/specs/2026-11-29-birdid-provider-design.md` (§9 Servidor, §10 Erros, §11 Segurança do callback). **Backlog de origem:** `docs/backlog/2026-11-29-birdid-no-servidor-docker.md`.

Contexto: a biblioteca `assinador` 0.4.0 (Bird ID + PAdES) está publicada e validada no ITI. Este plano retoma as tarefas 12–13 do plano original (`docs/superpowers/plans/2026-11-29-birdid-provider.md`), que tinham sido retiradas, para que o servidor HTTP (imagem Docker) também aceite Bird ID. Branch `feat/birdid-server`.

## Global Constraints

- **VIDaaS e SafeWeb não mudam de comportamento.** `pending.rs` e `safeweb_handlers.rs` ficam byte a byte iguais; em `app.rs`, `handlers.rs`, `error.rs`, `main.rs`, `lib.rs` só mudanças aditivas. Os testes existentes (`tests/auth_flow.rs`, `sign_flow.rs`, `safeweb_flow.rs`, `health.rs` e `#[test]`s existentes) passam **sem edição**; o JSON/textos das rotas e erros de VIDaaS/SafeWeb (inclusive o `detail` do 429 da SafeWeb) não mudam.
- A biblioteca `crates/assinador` não muda (só se for estritamente necessário; justificar).
- Bird ID tem **armazenamento de pendências próprio** em `crates/assinador-server/src/birdid_pending.rs` (tipos com nomes próprios, `#[non_exhaustive]` nos enums públicos), reaproveitando de `pending.rs` só por import (`StoreFull`, TTL, limite) — não refatorar o da SafeWeb.
- **Troca do JWT dentro do callback** (spec §11): correlação por `short_token` pendente (desconhecido → resposta sem chamada externa); `outcome()` inválido → 400 sem mexer na pendência; `exchange(token, cpf_da_pendência)`; `Unauthorized` → 401 e a pendência continua pendente; `HolderMismatch` → pendência recusada; primeiro resultado vence; token > 4096 recusado pela biblioteca.
- Nunca logar JWT, access token, CPF, `short_token` (nem prefixo) nem corpo de provedor. Mensagens em português.
- Variáveis: `BIRDID_BASE_URL`, `BIRDID_PORTAL_URL`, `BIRDID_CLIENT_ID`, `BIRDID_CLIENT_SECRET`, `BIRDID_CALLBACK_URL` (`BirdIdConfig::from_env`); config parcial impede o servidor de subir (como SafeWeb); ausente = Bird ID desligado.
- Validade padrão do token: `DEFAULT_LIFETIME_SECS` (604800) já existente.
- Rotas Bird ID atrás do mesmo `ASSINADOR_API_TOKEN` das demais, exceto o callback público.
- Cada tarefa termina com `cargo test --workspace` e `cargo clippy --workspace --all-targets -- -D warnings` verdes. `TMPDIR=$PWD/target/tmp` se o /tmp estiver cheio.
- Commits com rodapé `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Sem tag, sem publicação.

### Task 1: `PendingStore<A, C>` genérico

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

### Task 2: Rotas `/v1/birdid/*` (troca dentro do callback), `/v1/sign` e configuração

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


> **Override das Tasks 1–2 acima (prevalece sobre o texto copiado do plano antigo):** a Task 1 NÃO refatora `pending.rs` nem toca `safeweb_handlers.rs`; ela cria `birdid_pending.rs` com a mesma semântica (insert com contexto, resolve, kind, take, pending_context) e tipos de nomes próprios (ex.: `BirdIdPendingStore`, `BirdIdPendingStatus`, `PendingKind`), com `BirdIdApproval` nesse arquivo; `pub mod birdid_pending;` no `lib.rs` do servidor. A Task 2 NÃO modifica `pending.rs`; o `too_many_pending()` da SafeWeb fica idêntico (crie um construtor novo para o Bird ID). Mensagens de "provedor desconhecido"/"nenhum provedor configurado": acrescentar Bird ID sem reescrever o texto existente. A biblioteca já tem `BirdIdAuthorization`, `BirdIdCallback::outcome`, `BirdIdOutcome` (`#[non_exhaustive]`, braço `_`), `BirdIdSigner::{begin_authorization, exchange}` e `impl DocumentSigningPort for BirdIdSigner`; `SigningDispatcher::with_birdid` já existe.

### Task 3: Smoke test do servidor com Bird ID

**Files:** Modify `scripts/smoke_test.py`.

- `scripts/smoke_test.py <CPF> [--provider vidaas|birdid] [--base URL] [--out signed.pdf] [--timeout N] [--token TOKEN]`. Padrão `vidaas`, com o comportamento atual intacto (nenhuma mudança no fluxo VIDaaS). `--token` envia `Authorization: Bearer` (para `ASSINADOR_API_TOKEN`).
- Fluxo `birdid`: `POST /v1/birdid/auth/start` → imprimir `challenge`, o link `qr_code` e o QR no terminal (`qrcode` Python se instalado, `print_ascii(invert=True)`; senão `qrencode -t UTF8 -m 1` se existir; senão só o link) → `GET /v1/birdid/auth/poll` a cada 3 s até `approved`/`denied`/`expired` ou `min(--timeout, auth_ttl)` → `POST /v1/birdid/auth/exchange` → `POST /v1/sign` com `provider: "birdid"` → gravar `--out` → "Valide em https://validar.iti.gov.br".
- Erros: mostrar `error`/`detail` do servidor; 402 `insufficient_credits` → acrescentar "O titular precisa ter créditos de assinatura no Bird ID".
- Verificar sem rede: `python3 scripts/smoke_test.py --help` lista `--provider`; `python3 -m py_compile scripts/smoke_test.py`.
- Commit `test: smoke test drives the Bird ID server flow`.

### Task 4: Documentação, cadastro no Bird ID e CHANGELOG

**Files:** `README.md`, `CHANGELOG.md`, `docs/backlog/2026-11-29-birdid-no-servidor-docker.md` (marcar como feito), spec §9 (nota de que o servidor foi implementado), `crates/assinador-server/Cargo.toml` (version 0.4.0, sem tag/publicação).

- README: a seção "Assinando com Bird ID" passa a cobrir também o servidor (rotas `/v1/birdid/auth/start|poll|exchange`, `/v1/birdid/callback`, `/v1/sign` com `provider: "birdid"`, tabela de erros HTTP 402/403/409/404/422/429, variáveis `BIRDID_*` na tabela de variáveis de ambiente do servidor, exemplo `docker run` com Bird ID, smoke test). Manter a parte de biblioteca. Atualizar o aviso do topo (Bird ID agora também no servidor).
- **Nova seção no fim, junto das outras de cadastro: "Cadastro da aplicação no Bird ID"**, com os fatos verificados ao vivo em 2026-11-29:
  - Hosts: produção `https://api.birdid.com.br` (portal do QR/push `https://portalapi.birdid.com.br`); homologação `https://apihom.birdid.com.br` (`https://portalapihom.birdid.com.br`).
  - Cadastro é **aberto** (sem autenticação): `POST {api}/v0/oauth/application` com JSON `{"name","comments","redirect_uris":["push://","https://<seu-host>/v1/birdid/callback"],"email"}` → `200 {"status":"success","client_id","client_secret"}`. Faça uma vez em cada ambiente; guarde o `client_secret` (não é mostrado de novo). Exemplo com `curl`.
  - Alterar o cadastro (ex.: trocar a URL de callback): token de aplicação `POST {api}/v0/oauth/client_token` (form `grant_type=client_credentials`, `client_id`, `client_secret`) → `PUT {api}/v0/oauth/client_maintenance` com `Authorization: Bearer <token>` e JSON `{"client_id","name","comments","email","redirect_uris":[...todas as que devem ficar...]}` → `APPLICATION_UPDATED`.
  - Observado: o Bird ID chamou a `callback_url` passada no `oauth/start` mesmo sem ela estar nas `redirect_uris`; mesmo assim, cadastre a URL pública real.
  - Autorização por **QR code** funciona sem nenhuma liberação; **push** exige permissão pedida ao comercial da Soluti (`can_notify` no `oauth/start` diz se está liberado).
  - **Créditos:** cada titular precisa de créditos de assinatura no Bird ID (sem eles: "créditos vencidos ou insuficientes" na tela / 401 na API → 402 `insufficient_credits` no servidor). Quem paga (titular ou plataforma via Wings) é acordo com a Soluti.
  - Auto-cadastro por JWS exige certificado SSL ICP-Brasil (não serve Let's Encrypt) — não é necessário, o cadastro aberto basta.
  - Validação final só em produção (certificados de homologação não encadeiam na raiz ICP-Brasil).
  - Nunca colocar client_id/secret reais na documentação.
- CHANGELOG: entrada `[0.4.0]` do servidor (ou seção "assinador-server 0.4.0") descrevendo as rotas Bird ID, armazenamento próprio, variáveis e erros; sem afirmar `PendingStore` genérico compartilhado.
- Commit `docs: Bird ID in the server, app registration guide, CHANGELOG`.
