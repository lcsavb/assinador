# Backlog: Bird ID no `assinador-server` (Docker)

Status: **feito** · aberto em 2026-11-29 · concluído em 2026-11-29

> Implementado no `assinador-server` 0.4.0 (branch `feat/birdid-server`),
> seguindo o plano `docs/superpowers/plans/2026-11-29-birdid-server.md`.
> Rotas, erros e variáveis no [README](../../README.md#pelo-servidor-http) e
> no [CHANGELOG](../../CHANGELOG.md#assinador-server-040). O texto abaixo
> fica como registro do que foi pedido.

## Contexto

A 0.4.0 entrega o Bird ID **só na biblioteca** (`BirdIdSigner`). Por decisão do
usuário durante a implementação, as tarefas 12 e 13 do plano
`docs/superpowers/plans/2026-11-29-birdid-provider.md` foram retiradas: o
`assinador-server` (a imagem Docker) continua só com VIDaaS e SafeWeb. Quem usa
o crate direto (o RX) já assina com Bird ID, validado no ITI em 2026-11-29.

## O que falta para o servidor

O desenho já existe na spec `docs/superpowers/specs/2026-11-29-birdid-provider-design.md`
(§9 Servidor, §10 Erros, §11 Segurança do callback):

1. **Configuração:** ler `BIRDID_BASE_URL`, `BIRDID_PORTAL_URL`,
   `BIRDID_CLIENT_ID`, `BIRDID_CLIENT_SECRET`, `BIRDID_CALLBACK_URL` no
   `main.rs` (`BirdIdConfig::from_env`; base e portal juntos ou nenhum;
   configuração parcial impede o servidor de subir, como na SafeWeb).
2. **Armazenamento de pendências próprio do Bird ID** (não refatorar o da
   SafeWeb): `short_token → CPF`, TTL de 10 min, limite de entradas, primeiro
   resultado vence.
3. **Rotas** (mesmo laço `start → poll → exchange` da SafeWeb):
   - `POST /v1/birdid/auth/start {cpf}` → `{state, qr_code, challenge, auth_ttl, push_dispatched}`
   - `POST /v1/birdid/callback` (pública): valida coerência
     (`BirdIdCallback::outcome`), **troca o JWT dentro do callback**
     (`exchange(token, cpf_da_pendência)`), JWT recusado → 401 sem mexer na
     pendência; `HolderMismatch` → pendência recusada; `short_token`
     desconhecido → sem chamada externa.
   - `GET /v1/birdid/auth/poll?state=` → `pending | approved | denied | expired` (sem token)
   - `POST /v1/birdid/auth/exchange {state}` → token entregue uma vez.
   - `/v1/sign` com `provider: "birdid"`.
4. **Erros HTTP** (spec §10): 402 `insufficient_credits`, 403
   `holder_mismatch`, 409 `authorization_pending`, 404
   `authorization_expired`, 422 `invalid_document`, 429 `too_many_pending`.
   Sem alterar os textos/JSON das rotas de VIDaaS e SafeWeb.
5. **Testes:** `tests/birdid_flow.rs` com wiremock (`start → callback → poll →
   exchange → sign`), incluindo callback falso/repetido. Os testes atuais de
   VIDaaS/SafeWeb devem passar sem edição.
6. **Smoke test:** `scripts/smoke_test.py --provider birdid` mostrando o QR.
7. **Docs:** README (rotas, variáveis, tabela de erros) e CHANGELOG.

Recomendação de segurança: limite de requisições por IP na rota do callback
(spec §11).
