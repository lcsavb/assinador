# Handoff: integrar o Bird ID no RX

Você está no repositório do RX (`/home/lucas/code/rx`, actix + Leptos). Objetivo: o médico poder conectar o certificado em nuvem **Bird ID** (Soluti) e assinar receitas com ele, como já faz com **VIDaaS** e **SafeWeb (SafeID)**.

## Restrição número 1
**Não altere nenhum fluxo do VIDaaS nem da SafeWeb.** Em arquivos existentes, só acréscimos (um provedor novo num `match`, uma rota nova, uma variante nova). Os testes existentes de VIDaaS/SafeWeb devem passar sem edição. Se algo parecer exigir mudar o comportamento deles, pare e pergunte ao usuário.

## Contexto
- O RX consome o crate `assinador` como biblioteca (`assinador = { version = "0.3.0", optional = true }`), com adaptadores em `src/infra/adapters/safeweb_authorization.rs` e `certificate_connection.rs`, e o callback público da SafeWeb em `src/interface/safeweb_callback.rs` (`POST /api/v1/safeweb/callback`). Use esses arquivos como molde.
- O Bird ID está sendo implementado **agora, em paralelo**, no `assinador` (`/home/lucas/code/assinador`, branch `feat/birdid`, versão 0.4.0 ainda não publicada). Leia lá, sem modificar nada:
  - `docs/superpowers/specs/2026-11-29-birdid-provider-design.md`: seções 7.2 (API pública do módulo `birdid`), 8 (fluxo), 10 (erros), 11 (segurança do callback) e **13 (próximos passos no RX: é a sua lista de trabalho)**.
  - `docs/superpowers/plans/2026-11-29-birdid-provider.md`: só para saber em que ordem as peças ficam prontas. A API que o RX usa (`BirdIdSigner`, `BirdIdConfig`, `BirdIdAuthorization`, `BirdIdCallback`, erros novos) fica pronta nas tarefas 7–11.
- **Enquanto a biblioteca não estiver pronta**, escreva contra a API da seção 7.2 da spec, isolada atrás de uma porta (trait) do RX, como já é feito com a SafeWeb. Quando o usuário avisar que a tarefa 11 terminou, troque a dependência para `assinador = { path = "../assinador", optional = true }` (branch `feat/birdid`) e ligue o adaptador real. A versão publicada (`"0.4"`) vem depois.

## O que já foi decidido e provado (não reabra)
- **Autorização por QR code**, não push. A aplicação não tem permissão de push (`can_notify: false`), mas o QR funciona. `POST {portal}/oauth/start` devolve `qr_code` (`birdid://auth-request/<short_token>?env=bird`), `challenge` (2 dígitos) e `auth_ttl: 300`. O médico escaneia com o app Bird ID (no celular, o link `birdid://` abre o app). Se um dia o push for liberado, a biblioteca notifica sozinha (`push_dispatched`).
- **Callback:** o Bird faz `POST` na `callback_url` com `{ "token": "<JWT HS256 curto>", "short_token": "…" }`. **A troca acontece dentro do callback**: chame `BirdIdSigner::exchange(token, cpf_do_medico)`, que faz `GET {portal}/oauth/token` e confere se o `username` devolvido é o CPF esperado (senão, `HolderMismatch`). O CPF vem da pendência guardada no início, nunca do callback.
- **Token:** `signature_session`, validade de **7 dias** (604800 s, o máximo para pessoa física). Guarde cifrado como os outros provedores (`TOKEN_ENC_KEY`, AES-256-GCM). Vencido ou revogado, o médico lê outro QR. Não existe identificador durável como o `identifierCA` da SafeWeb.
- **Assinatura:** o RX chama o `SigningDispatcher` com o provedor `"birdid"`, como nos outros. A biblioteca busca o certificado válido, monta o PAdES AD-RB e devolve o PDF assinado.
- **Créditos:** o Bird ID cobra créditos do titular. Sem créditos, a assinatura falha com `DocumentSigningError::InsufficientCredits`. Mostre ao médico uma mensagem clara: créditos vencidos ou insuficientes no Bird ID, com orientação para recarregar no app ou site do Bird ID.

## Configuração (já existe no `.env` do RX; não leia nem imprima os valores)
`BIRDID_BASE_URL`, `BIRDID_PORTAL_URL`, `BIRDID_CLIENT_ID`, `BIRDID_CLIENT_SECRET`, `BIRDID_CALLBACK_URL`. Hoje estão em homologação, com o callback no ngrok (`https://exorable-alysa-starlessly.ngrok-free.dev/api/v1/birdid/callback`); produção está comentada (callback `https://rx.med.br/api/v1/birdid/callback`). Bird ID desligado = variáveis ausentes, como na SafeWeb. Acrescente o bloco comentado ao `.env.example`. O túnel ngrok hoje aponta para a porta 3000; confirme com o usuário em que porta o RX de desenvolvimento roda.

## Lista de trabalho (seção 13 da spec, detalhada)
1. Porta + adaptador de autorização do Bird ID, ao lado de `safeweb_authorization.rs`; leitura das `BIRDID_*` no bootstrap.
2. Armazenamento de pendências: `short_token → (médico, CPF)`, com TTL de 5 a 10 min; recebe o access token já pronto vindo do callback. O navegador recebe um *handle* próprio, não o `short_token`.
3. `src/interface/birdid_callback.rs`: `POST /api/v1/birdid/callback` nos moldes do `safeweb_callback.rs` (limite de corpo, rate limit por IP antes do parse, 200 para `short_token` desconhecido, nunca logar JWT, token nem CPF), mas **assíncrono**, porque faz a troca.
4. Modal de conexão (Leptos): escolha "Bird ID", QR code + desafio + contagem de 5 min, link `birdid://` no celular, consulta do estado até aprovar, estados de erro (expirou, CPF diferente, créditos). O `cert_connect_modal.rs` atual é o ponto de partida.
5. Persistência do token cifrado + validade, e o provedor `"birdid"` no dispatcher e no `connection_err` (braço `HolderMismatch`).
6. Mensagens de erro em português para `InsufficientCredits`, `HolderMismatch` e "Nenhum certificado válido encontrado no Bird ID".

## Como trabalhar
- Comece lendo os arquivos citados e escreva um plano no RX com a skill `superpowers:writing-plans` (ou o fluxo de planejamento que o projeto usa). Apresente ao usuário antes de implementar.
- O usuário está aprendendo Rust: explique os conceitos novos quando aparecerem.
- Nunca leia, copie ou comite segredos (`.env`, client_secret, tokens). Commits só quando o usuário pedir, numa branch própria (ex.: `feat/birdid`), nunca na principal.
- Teste ao vivo: depois que a biblioteca estiver ligada, o usuário tem um certificado Bird ID real (com créditos) para testar o QR de ponta a ponta. A validação final do PDF é no https://validar.iti.gov.br, em produção.

## Atualização (2026-11-29): a biblioteca está pronta
- As tarefas 7–11 do `assinador` terminaram e foram revisadas na branch `feat/birdid`. Troque para `assinador = { path = "../assinador", optional = true }` e ligue o adaptador real. API pública: `BirdIdConfig::from_env()`, `BirdIdSigner::{new, begin_authorization(cpf, 604800), exchange(token, expected_cpf)}`, `BirdIdCallback { token, short_token }` + `.outcome()` → `BirdIdOutcome::{Approved{short_token, token}, Invalid(_)}` (enum `#[non_exhaustive]`: tenha um braço `_`), `impl DocumentSigningPort for BirdIdSigner` (provider `"birdid"` no `SigningDispatcher::with_birdid`). Erros novos: `SigningError::{HolderMismatch, InsufficientCredits}`, `DocumentSigningError::{InvalidDocument, InsufficientCredits}`.
- **O `assinador-server` NÃO ganhou rotas do Bird ID** (decisão do usuário: só biblioteca). Então estas responsabilidades são do RX, no callback e nas pendências:
  1. Só aja para `short_token` que o RX recebeu de um `begin_authorization` e que ainda está pendente. Desconhecido → responda 200 sem chamar o Bird.
  2. `outcome()` = `Invalid` → 400, sem mexer na pendência.
  3. `Approved` → `exchange(token, cpf_da_pendência)`. O CPF vem da pendência, nunca do callback. `Unauthorized` (JWT falso ou expirado) → 401, e **a pendência continua pendente** (o callback verdadeiro ainda pode chegar). `HolderMismatch` → encerra a pendência como recusada (outra pessoa escaneou).
  4. Primeiro resultado vence; callbacks repetidos são ignorados.
  5. Não logue JWT, access token, CPF nem `BirdIdAuthorization` com `{:?}` (o `short_token` é a chave de correlação).
