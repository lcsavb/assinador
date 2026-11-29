# Backlog: melhorias do Bird ID / PAdES depois da 0.4.0

Status: **a fazer** · aberto em 2026-11-29

Origem: revisões por tarefa e revisão final da branch `feat/birdid`. Nada aqui
afeta o caso real (receitas do RX assinadas pelo Bird ID, validadas no ITI). São
casos raros, testes mais completos, ferramentas de desenvolvimento e acabamento.
Os caminhos são relativos a `crates/assinador/` quando não indicado.

Regras que continuam valendo: não mudar o comportamento de VIDaaS/SafeWeb;
testes existentes não são editados (acrescentar novos); nada de CPF, tokens ou
corpo de provedor em `Display`/`Debug`/logs.

## Fase 1 — Robustez com PDFs incomuns (0.4.x)

| Item | Onde | Problema | Correção |
|---|---|---|---|
| 1.1 | `src/pades/pdf.rs` (nome `Signature<n>`) | `n` = nº de campos + 1; colide se já existe um campo `/T` com esse nome (ex.: `Signature2` criado à mão) | Coletar os `/T` de topo e incrementar `n` até ficar livre. Teste com campo `Signature2` preexistente |
| 1.2 | `src/pades/pdf.rs` (`append_to_array`) | Se `/Annots` da página e `/Fields` são o **mesmo** array indireto, o widget entra duas vezes | Não acrescentar se o item já estiver no array |
| 1.3 | `src/pades/pdf.rs` | `/AcroForm` apontando para objeto inexistente → `InvalidPdf` | Tratar referência pendente como ausente (ISO 32000: null) e criar um AcroForm novo |
| 1.4 | `src/pades/pdf.rs` / README | PDF certificado (`/Perms /DocMDP`, P=1) é assinado sem aviso, o que quebra a certificação | Recusar com `InvalidDocument` ou, no mínimo, documentar em "Limitações" |
| 1.0 | `src/pades/verify.rs` (`collect_signature`, ~l.152) | **Prioridade.** `verify_integrity` ainda pode ter caminhada exponencial quando o objeto compartilhado é o **array** `/Kids` (indireto) com dicionários de campo inline: o `visited` só cobre elementos `Reference` | No topo de `collect_signature`: `if let Object::Reference(id) = fields { if !visited.insert(*id) { return Ok(()); } }` + teste com A_1..A_31, cada A_k = `[<</Kids A_{k-1} R>> ×3]`. Só afeta quem chama `verify_integrity` com PDF malicioso, não a assinatura |
| 1.5 | `src/pades/pdf.rs` (decisão de produto) | Qualquer xref reconstruída (inclusive `OffsetCorrected`) é recusada | Reavaliar se algum PDF real for recusado; aceitar `OffsetCorrected` só com teste de `/Prev` |

## Fase 2 — Mensagens de erro mais precisas (0.4.x)

| Item | Onde | Problema | Correção |
|---|---|---|---|
| 2.1 | `src/birdid/config.rs` (`from_env`) | Variável não-UTF-8 aparece como "não definida" | Mapear `VarError::NotUnicode` para mensagem própria |
| 2.2 | `src/birdid/signer.rs` (`jwt_claims`) | Só o payload do JWT é validado; token com header/assinatura inválidos vira `NetworkError` (no `bearer_auth`) em vez de `Unauthorized` | Exigir as três partes não vazias, charset `[A-Za-z0-9_-]` (com `=` final tolerado), antes de `Approved` |
| 2.3 | `src/birdid/signer.rs` | Chave RSA do certificado ilegível → `InvalidSignedDocument` | Usar `ProviderError` (é problema do certificado, antes de assinar) |
| 2.4 | `src/birdid/signer.rs` (casamento por `id`) | `id` duplicado no lote → mensagem enganosa ("não devolveu a assinatura"); `id` inesperado/repetido na resposta é ignorado/sobrescrito | Recusar `id` duplicado na entrada com mensagem clara; recusar resposta com `id` repetido |
| 2.5 | `src/birdid/client.rs` (`sign_hashes`) | Lista vazia ainda faz o POST (cobrável) | Retornar `Ok(vec![])` cedo |

## Fase 3 — Testes mais completos (qualquer momento)

| Item | Onde | O que acrescentar |
|---|---|---|
| 3.1 | `src/pades/pdf.rs` testes | Teste de xref danificada casando `"xref danificada"`, não só `"xref"` |
| 3.2 | `src/pades/cert.rs` testes | `is_valid_at(not_after())` é válido (limite inclusivo); bloco `BEGIN` sem `END` |
| 3.3 | `src/pades/cms.rs` | Teste (ou comentário explicando por que não há) da guarda de DER canônico em `assemble` |
| 3.4 | `src/birdid/client.rs` testes | JWT no laço de vazamento; asserções simétricas entre `certificate-discovery` e `signature` |
| 3.5 | `src/birdid/signer.rs` testes | Assinatura **maior** que o módulo → `InvalidSignedDocument` ponta a ponta |
| 3.6 | `tests/pades_samples.rs` | Resolver `PADES_SAMPLES_DIR` relativo à raiz do workspace (hoje precisa de caminho absoluto) |

## Fase 4 — Acabamento de código (qualquer momento)

- `src/birdid/signer.rs`: tamanho máximo do token medido em bytes; documentar ou contar caracteres.
- `src/birdid/signer.rs` + `client.rs`: aviso duplicado no log quando o `notify` falha.
- `src/birdid/signer.rs` (`BirdIdCallback`): `#[serde(alias = "shortToken")]` falha com "duplicate field" se vierem as duas grafias; usar dois `Option` e preferir `short_token`.
- `src/birdid/client.rs`: `"credito"` redundante na lista (já casa com `"credit"`); linha em branco antes de `certificate_discovery`; doc de `RawSignature.id`.

## Fase 5 — Ferramentas de desenvolvimento (`examples/birdid_live.rs`, `scripts/`)

- Listener do exemplo: tratar `Transfer-Encoding: chunked` e `Expect: 100-continue` (ou responder 411/400 com diagnóstico claro).
- Atender conexões em paralelo (`tokio::spawn` + canal) ou baixar o `READ_TIMEOUT` para ~3 s.
- Escapar o texto da requisição antes de imprimir no terminal (`{:?}`).
- Tratar argumento com um traço só (`-p`) como opção desconhecida, não como CPF.
- `scripts/extract_cms.py`: `from __future__ import annotations` (Python 3.8) e erro claro quando `/Contents` está truncado.
- Docs: trocar o caminho de exemplo `/v1/birdid/callback` por um neutro (`/callback`), para não parecer rota do servidor.

## Fase 6 — Estrutura do crate (0.5, não quebra ninguém)

- **Feature opcional `birdid`/`pades`** (ligada por padrão) e `lopdf` com `default-features = false`: quem usa só VIDaaS deixa de compilar `rayon`, `chrono` e a pilha PAdES.
- Avaliar migrar para `cms` 0.3 quando sair do RC (dívida registrada na spec).
- Reexportar `pades::sign_documents` na raiz, ao lado de `RawHashSigner`/`HashRequest`, se fizer sentido para outros PSCs.
- Aceito, sem ação: a chave privada **de teste** vai no pacote publicado (os testes precisam dela; documentada como sem valor).

## Relacionado

- Bird ID no servidor (Docker): `docs/backlog/2026-11-29-birdid-no-servidor-docker.md`.
- Perguntas à Soluti (créditos, push, reenvio do callback, validação do JWT): spec §14.
