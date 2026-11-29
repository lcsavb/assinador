# assinador

Assinatura digital de PDFs via **VIDaaS**, **SafeWeb** ou **Bird ID**
(ICP-Brasil).

- `crates/assinador` — biblioteca Rust (`VidaasSigner`, `SafeWebSigner`,
  `BirdIdSigner`).
- `crates/assinador-server` — microserviço HTTP que expõe a assinatura para
  **qualquer linguagem** (você fala HTTP/JSON, não Rust).

Como a assinatura exige aprovação do usuário no app do celular (VIDaaS ou
SafeID), o fluxo tem 4 passos: **iniciar → aprovar no celular → obter token →
assinar**. O servidor sobe com os provedores cujas variáveis de ambiente
estiverem definidas (um ou os dois). O passo a passo abaixo é o da VIDaaS; o
da SafeWeb está em [Assinando com SafeWeb](#assinando-com-safeweb) e o cadastro
em [Cadastro da aplicação na SafeWeb](#cadastro-da-aplicação-na-safeweb).

> 🆕 **0.4.0** traz o **Bird ID** (Soluti), por enquanto **só na biblioteca**:
> o servidor HTTP (imagem Docker) continua com VIDaaS e SafeWeb. Veja
> [Assinando com Bird ID](#assinando-com-bird-id-biblioteca). As assinaturas
> geradas foram aprovadas no validador do ITI (Assinatura Eletrônica
> Qualificada). Bird ID no servidor está no backlog:
> [`docs/backlog/2026-11-29-birdid-no-servidor-docker.md`](docs/backlog/2026-11-29-birdid-no-servidor-docker.md).
>
> **0.3.0** muda o contrato da API (biblioteca e HTTP). Veja o
> [CHANGELOG](CHANGELOG.md) antes de atualizar.

---

## Como assinar um PDF (passo a passo)

### 1. Cadastre sua aplicação (uma vez)

Você precisa de um `client_id` e `client_secret` da VIDaaS. Cadastre a aplicação
(detalhes em [Cadastro da aplicação](#cadastro-da-aplicação-no-valid-psc)):

```bash
curl -X POST https://hml-certificado.vidaas.com.br/v0/oauth/application \
  -H 'Content-Type: application/json' -H 'Accept: application/json' \
  -d '{"name":"assinador","comments":"teste","redirect_uris":["push://"],"email":"voce@exemplo.com"}'
# => { "client_id": "...", "client_secret": "..." }
```

### 2. Suba o servidor

Escolha **uma** das opções (todas sobem em `http://localhost:8080`):

**a) Docker (recomendado — não precisa de Rust):**

```bash
docker run --rm -p 8080:8080 \
  -e VIDAAS_CLIENT_ID=...  -e VIDAAS_CLIENT_SECRET=... \
  -e VIDAAS_BASE_URL=https://hml-certificado.vidaas.com.br \
  ghcr.io/lcsavb/assinador:latest
```

**b) Binário pronto (Linux x86_64, estático):** baixe o `.tar.gz` em
[Releases](https://github.com/lcsavb/assinador/releases), e rode:

```bash
tar xzf assinador-server-*-x86_64-linux-musl.tar.gz
VIDAAS_CLIENT_ID=... VIDAAS_CLIENT_SECRET=... ./assinador-server
```

**c) Compilando do código (precisa do Rust):**

```bash
export VIDAAS_CLIENT_ID=...        # do passo 1
export VIDAAS_CLIENT_SECRET=...    # do passo 1
# homologação (opcional; sem isso, usa produção):
export VIDAAS_BASE_URL=https://hml-certificado.vidaas.com.br
cargo run -p assinador-server
```

### 3. Rode o script Python para assinar

> ⚠️ **O CPF precisa estar obrigatoriamente vinculado a um certificado VIDaaS
> (Certificado em Nuvem) ativo.** Sem um certificado VIDaaS associado àquele CPF,
> o push não chega e a assinatura não funciona.

Salve como `assinar.py`, ajuste `CPF` e `PDF`, e rode `python3 assinar.py`.
Quando ele disparar o push, **aprove no app VIDaaS do seu celular**.

```python
import base64, time, requests

BASE = "http://localhost:8080"   # endereço do assinador-server
CPF  = "12345678900"             # CPF habilitado na VIDaaS (só dígitos)
PDF  = "contrato.pdf"            # PDF que você quer assinar

# 1. inicia: dispara o push no celular
r = requests.post(f"{BASE}/v1/auth/start", json={"cpf": CPF}).json()
code, verifier = r["code"], r["verifier"]
print("Aprove a assinatura no app VIDaaS do seu celular...")

# 2. consulta até o usuário aprovar
while True:
    r = requests.get(f"{BASE}/v1/auth/poll", params={"code": code}).json()
    if r["status"] == "approved":
        authorization_token = r["authorization_token"]
        break
    time.sleep(3)

# 3. troca pelo token de acesso (vale ~7 dias; pode guardar e reusar)
r = requests.post(f"{BASE}/v1/auth/exchange",
                  json={"authorization_token": authorization_token,
                        "verifier": verifier}).json()
access_token = r["access_token"]

# 4. assina o PDF (vai e volta em base64)
pdf_b64 = base64.b64encode(open(PDF, "rb").read()).decode()
r = requests.post(f"{BASE}/v1/sign", json={
    "access_token": access_token,
    "documents": [{"id": "doc-1", "alias": "contrato", "pdf_base64": pdf_b64}],
}).json()

assinado = base64.b64decode(r["signed"][0]["pdf_base64"])
open("assinado.pdf", "wb").write(assinado)
print(f"Pronto! PDF assinado salvo em assinado.pdf ({len(assinado)} bytes)")
```

> 💡 Já existe uma versão pronta em [`scripts/smoke_test.py`](scripts/smoke_test.py)
> que **gera um PDF de teste** automaticamente (não precisa ter um PDF à mão):
> `python3 scripts/smoke_test.py <CPF>`.

Pontos importantes:

- O **token do passo 3 vale ~7 dias**. Numa aplicação real, guarde-o e pule
  direto para o passo 4 nas próximas assinaturas até expirar.
- Dá para assinar **vários PDFs de uma vez**: mande mais objetos em `documents`;
  voltam casados pelo `id`.
- Precisa de metadados no PDF (ex.: campos ICP-Brasil)? Injete-os **antes** de
  enviar — o assinador assina exatamente os bytes que você manda.

---

## Como funciona (a API HTTP)

| Passo | Requisição | Resposta |
|---|---|---|
| 1 | `POST /v1/auth/start` `{cpf}` | `{code, verifier}` |
| 2 | `GET /v1/auth/poll?code=...` | `{status:"pending"}` ou `{status:"approved", authorization_token}` |
| 3 | `POST /v1/auth/exchange` `{authorization_token, verifier}` | `{access_token, expires_in}` |
| 4 | `POST /v1/sign` `{access_token, documents:[{id, alias, pdf_base64}]}` | `{signed:[{id, pdf_base64}]}` |

> ⚠️ No passo 3, troque o **`authorization_token`** que veio do *poll* (passo 2) —
> não o `code` do passo 1 (esse só serve para consultar a aprovação).

Um provedor com configuração **parcial** (ex.: `SAFEWEB_CLIENT_ID` sem
`SAFEWEB_CALLBACK_URL`) impede o servidor de subir, em vez de desligá-lo em
silêncio. Com `ASSINADOR_API_TOKEN` definido, envie
`Authorization: Bearer <token>` em todas as chamadas.

`/v1/sign` aceita `provider` (`"vidaas"`, padrão, ou `"safeweb"`). Um provedor
sem variáveis configuradas responde 400 `provider_not_configured`.

Erros voltam como `{ "error": "<código>", "detail": "<mensagem em português>" }`.
O `detail` **nunca** repete o corpo da resposta do provedor (pode conter dados
do titular); traz só o passo e o status, ex.:
`"Provedor de assinatura recusou client_token (HTTP 503)"`.

| Status | `error` | Quando |
|---|---|---|
| 400 | `bad_request` | entrada inválida, ou o provedor respondeu com outro status de erro (inclusive 5xx) no fluxo de autorização |
| 400 | `provider_error` | o provedor respondeu com status de erro na assinatura (`/v1/sign`) |
| 400 | `provider_not_configured` | provedor pedido sem variáveis de ambiente |
| 401 | `unauthorized` | credenciais da aplicação ou token do titular recusados |
| 401 | `wrong_password` | senha do certificado SafeWeb incorreta (só no `exchange` da SafeWeb) |
| 422 | `validation_error` | entrada recusada pela validação (ex.: nenhum documento) |
| 422 | `invalid_signed_document` | o PDF devolvido pelo provedor é inválido |
| 429 | `too_many_pending` | limite de autorizações SafeWeb simultâneas |
| 502 | `network_error` | provedor inacessível (falha de rede) |

Há também `GET /health`.

---

## Assinando com SafeWeb

Usa o fluxo de **Certificado de Atributo** da SafeWeb PSC: o titular aprova no
app **SafeID** e a SafeWeb **chama de volta** o assinador (não há poll do lado
dela). O assinador guarda o resultado em memória por 10 minutos e você consulta
por poll, como na VIDaaS.

> ⚠️ O `SAFEWEB_CALLBACK_URL` precisa ser **público** (a SafeWeb chama de fora)
> e **pré-cadastrado** na aplicação em https://admin-safeid.safeweb.com.br.
> Aponte-o para `https://<seu-assinador>/v1/safeweb/callback`. Rodando em
> `localhost`, use um túnel (ngrok, cloudflared).
>
> Como o estado fica em memória, rode **uma instância só**; um restart descarta
> autorizações pendentes (é só disparar outro push).

| Passo | Requisição | Resposta |
|---|---|---|
| 1 | `POST /v1/safeweb/auth/start` `{cpf}` | `{state, push_dispatched}` |
| — | *(SafeWeb → `POST /v1/safeweb/callback`)* | |
| 2 | `GET /v1/safeweb/auth/poll?state=...` | `{status:"pending"}`, `{status:"approved", identifier_ca, expiration_date, serial_number}`, `{status:"denied", reason}` ou `{status:"expired"}` |
| 3 | `POST /v1/safeweb/auth/exchange` `{cpf, identifier_ca, cert_password, lifetime?}` | `{access_token, expires_in}` |
| 4 | `POST /v1/sign` `{provider:"safeweb", access_token, documents:[...]}` | `{signed:[{id, pdf_base64}]}` |

- `push_dispatched: false` significa que a SafeWeb aceitou o pedido mas não
  enviou push — em geral o CPF não tem dispositivo SafeID cadastrado.
- `cert_password` é a senha do certificado em nuvem; o assinador não a guarda.
- No passo 3 (`exchange`), 401 `wrong_password` significa senha do certificado
  incorreta (ou segundo fator, quando exigido): peça a senha de novo. Já 401
  `unauthorized` indica credenciais da aplicação recusadas, não erro de senha.
- `lifetime` é a validade do token em segundos (padrão e máximo para pessoa
  física: 7 dias). O `identifier_ca` vale até `expiration_date` (por padrão, a
  validade do certificado): guarde-o e repita só o passo 3 quando o token
  expirar, sem novo push.
- A assinatura é PAdES AD-RB sem carimbo visível, um documento por vez.
- O resultado do callback é entregue **uma vez** no poll; depois o `state`
  responde `expired`. Um segundo callback para o mesmo `state` é ignorado.
- Há um limite de autorizações simultâneas; acima dele, o *start* responde
  429 `too_many_pending`.

```python
r = requests.post(f"{BASE}/v1/safeweb/auth/start", json={"cpf": CPF}).json()
state = r["state"]
print("Aprove no app SafeID do seu celular...")
while (r := requests.get(f"{BASE}/v1/safeweb/auth/poll", params={"state": state}).json())["status"] == "pending":
    time.sleep(3)
assert r["status"] == "approved", r
token = requests.post(f"{BASE}/v1/safeweb/auth/exchange", json={
    "cpf": CPF, "identifier_ca": r["identifier_ca"], "cert_password": SENHA_CERT,
}).json()["access_token"]
r = requests.post(f"{BASE}/v1/sign", json={
    "provider": "safeweb", "access_token": token,
    "documents": [{"id": "doc-1", "alias": "contrato", "pdf_base64": pdf_b64}],
}).json()
```

---

## Assinando com Bird ID (biblioteca)

O Bird ID (Soluti) está disponível **só na biblioteca Rust** (`BirdIdSigner`).
O `assinador-server` não tem rotas nem variáveis do Bird ID: quem integra
recebe o callback, guarda as pendências e o token na própria aplicação.

O titular autoriza escaneando um **QR code** no app Bird ID (ou por push,
quando o Bird ID libera para a aplicação); o Bird ID então faz `POST` no
`callback_url` da aplicação com um JWT, e a biblioteca troca esse JWT pelo
access token. Não há poll do lado do Bird ID.

> ⚠️ O `BIRDID_CALLBACK_URL` precisa ser **público** (o Bird ID chama de
> fora). Rodando em `localhost`, use um túnel (ngrok, cloudflared). O titular
> precisa de **créditos de assinatura** no Bird ID.

| Passo | Chamada | Resultado |
|---|---|---|
| 1 | `BirdIdSigner::begin_authorization(cpf, lifetime_secs)` | `BirdIdAuthorization {short_token, qr_code, challenge, auth_ttl, push_dispatched}` |
| — | *(Bird ID → `POST` no `BIRDID_CALLBACK_URL` `{token, short_token}`)* | |
| 2 | `BirdIdCallback::outcome()` (no handler do callback) | `Approved {short_token, token}` ou `Invalid(motivo)` |
| 3 | `BirdIdSigner::exchange(token, cpf_de_quem_iniciou)` | `AccessToken {value, expires_in}` |
| 4 | `sign_documents(access_token, documentos)` (`DocumentSigningPort`) | PDFs assinados, na ordem de entrada |

- Mostre o `qr_code` (link `birdid://...`) como QR code, junto do `challenge`:
  o titular confere esse número no app. `push_dispatched: false` não é erro;
  o QR code continua valendo.
- Guarde o CPF de quem iniciou junto do `short_token`. No `exchange`, passe
  esse CPF, **nunca** um valor vindo do callback: se o titular autenticado for
  outro (alguém escaneou o QR errado), o `exchange` falha com
  `HolderMismatch`.
- O access token vale o que foi pedido em `lifetime_secs` (7 dias =
  604800 s). Vencido, o titular escaneia outro QR.
- O Bird ID **aceita assinar com certificado vencido**: a biblioteca escolhe
  sozinha o certificado válido da conta e nunca usa um vencido.
- A assinatura é PAdES AD-RB montada **localmente** (o Bird ID só assina o
  hash) e conferida com o certificado antes de o PDF ser devolvido. Vários
  PDFs usam uma chamada só ao Bird ID.
- Falta de créditos (ou sessão expirada, que dá o mesmo sinal) vira
  `InsufficientCredits`. PDF de entrada criptografado ou ilegível vira
  `InvalidDocument`.
- O `/SubFilter` é `PBAD.PAdES`, igual ao da Valid. Leitores genéricos
  (`pdfsig`, alguns visualizadores) não o reconhecem; o verificador do ITI
  ([validar.iti.gov.br](https://validar.iti.gov.br)) aprovou a assinatura como
  "Assinatura Eletrônica Qualificada" em teste de produção.

Exemplo em Rust em
[`crates/assinador/README.md`](crates/assinador/README.md#bird-id). Para
testar ao vivo sem escrever código, o exemplo `birdid_live` sobe um listener
mínimo para o callback:

```bash
ngrok http 8089      # noutro terminal; anote o host público
export BIRDID_CLIENT_ID=... BIRDID_CLIENT_SECRET=...
export BIRDID_CALLBACK_URL=https://<host>/v1/birdid/callback
cargo run -p assinador --example birdid_live -- <CPF> --out signed-birdid.pdf
```

Ele mostra o QR code e o desafio, espera o callback, troca o token, assina um
PDF de teste (ou `--pdf in.pdf`), confere a assinatura e grava o arquivo. Para
homologação, defina também `BIRDID_BASE_URL` e `BIRDID_PORTAL_URL` (as duas
juntas). As conferências externas das amostras PAdES (qpdf, pdfsig,
`openssl cms -verify`) estão em [`scripts/check_pades.sh`](scripts/check_pades.sh).

| Variável (biblioteca) | Obrigatória | Default |
|---|---|---|
| `BIRDID_CLIENT_ID` | sim | — |
| `BIRDID_CLIENT_SECRET` | sim | — |
| `BIRDID_CALLBACK_URL` | sim | — |
| `BIRDID_BASE_URL` | não (junto com a de baixo) | `https://api.birdid.com.br` |
| `BIRDID_PORTAL_URL` | não (junto com a de cima) | `https://portalapi.birdid.com.br` |

> ⚠️ `client_id`/`client_secret` são credenciais: **nunca** comite no repositório.

---

## Cadastro da aplicação no Valid PSC

Obrigatório **uma única vez** por ambiente, para obter `client_id`/`client_secret`.

| Ambiente | URI base |
|---|---|
| Produção | `https://certificado.vidaas.com.br` |
| Homologação | `https://hml-certificado.vidaas.com.br` |

`POST <URI-base>/v0/oauth/application` (corpo `application/json`):

- `name` — nome/descrição da aplicação
- `comments` — observações de uso
- `redirect_uris` — URIs de redirecionamento; para o fluxo push use `push://`
- `email` — e-mail de suporte

Exemplo (homologação):

```bash
curl -X POST https://hml-certificado.vidaas.com.br/v0/oauth/application \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json' \
  -d '{
    "name": "assinador",
    "comments": "Microserviço de assinatura de PDFs via VIDaaS",
    "redirect_uris": ["push://"],
    "email": "voce@exemplo.com"
  }'
```

Resposta:

```json
{ "status": "success", "client_id": "4c9fb552-...", "client_secret": "Ny2n3hq67gQEFvH7" }
```

> ⚠️ `client_id`/`client_secret` são credenciais: **nunca** comite no repositório.
> Use variáveis de ambiente ou um `.env` local (já ignorado pelo git).

📚 Documentação oficial do Valid PSC:
[Manual de Integração com VIDaaS — Certificado em Nuvem](https://valid-sa.atlassian.net/wiki/spaces/PDD/pages/958365697/Manual+de+Integra+o+com+VIDaaS+-+Certificado+em+Nuvem).

---

## Cadastro da aplicação na SafeWeb

Obrigatório **uma vez**, para obter `SAFEWEB_CLIENT_ID`/`SAFEWEB_CLIENT_SECRET`
e cadastrar a URL de callback. Na SafeWeb o produto se chama **API SafeID**
([página do produto](https://safeweb.com.br/produtos/safeidintegracao)).

1. **Tenha um certificado em nuvem SafeID.** Segundo a SafeWeb, "para utilizar
   a API SafeID, é necessário possuir um Certificado Digital em nuvem SafeID"
   (à venda em [safeweb.com.br](https://safeweb.com.br)). Quem vai assinar
   precisa do app **SafeID** no celular, com esse certificado.
2. **Crie o usuário no painel administrativo**: o cadastro é gratuito, em
   [admin-safeid.safeweb.com.br/cadastro](https://admin-safeid.safeweb.com.br/cadastro)
   ("Teste grátis"). Depois, entre em
   [admin-safeid.safeweb.com.br/login](https://admin-safeid.safeweb.com.br/login).
3. **Cadastre a aplicação** no painel, que gera o `client_id` e o
   `client_secret`. No mesmo cadastro, informe a URL de callback
   `https://<seu-assinador>/v1/safeweb/callback`: é o valor de
   `SAFEWEB_CALLBACK_URL` e precisa ser idêntico ao cadastrado.
4. Suba o servidor com as três variáveis:

   ```bash
   docker run --rm -p 8080:8080 \
     -e SAFEWEB_CLIENT_ID=... -e SAFEWEB_CLIENT_SECRET=... \
     -e SAFEWEB_CALLBACK_URL=https://<seu-assinador>/v1/safeweb/callback \
     ghcr.io/lcsavb/assinador:latest
   ```

Sem `SAFEWEB_BASE_URL`, o assinador usa a API de produção da SafeWeb PSC
(`SAFEWEB_DEFAULT_BASE_URL`). A SafeWeb não documenta publicamente um ambiente
de homologação; se receber um, aponte `SAFEWEB_BASE_URL` para ele.

📚 Links da SafeWeb:
[documentação da API PSC](https://pscsafeweb.safewebpss.com.br/Docs/) ·
[demonstração](https://pscsafeweb.safewebpss.com.br/demonstracao/) ·
suporte técnico 24/7 pelos canais em [safeweb.com.br](https://safeweb.com.br).

> ⚠️ `client_id`/`client_secret` são credenciais: **nunca** comite no repositório.

---

## Variáveis de ambiente

| Variável | Obrigatória | Default | Uso |
|---|---|---|---|
| `VIDAAS_CLIENT_ID` | para VIDaaS | — | credencial do cliente VIDaaS |
| `VIDAAS_CLIENT_SECRET` | para VIDaaS | — | segredo do cliente VIDaaS |
| `VIDAAS_BASE_URL` | não | `https://certificado.vidaas.com.br` | endpoint VIDaaS (use o de homologação para testar) |
| `SAFEWEB_CLIENT_ID` | para SafeWeb | — | credencial da aplicação SafeWeb |
| `SAFEWEB_CLIENT_SECRET` | para SafeWeb | — | segredo da aplicação SafeWeb |
| `SAFEWEB_CALLBACK_URL` | para SafeWeb | — | URL pública de `/v1/safeweb/callback`, cadastrada na SafeWeb |
| `SAFEWEB_BASE_URL` | não | API OAuth de produção da SafeWeb PSC | endpoint SafeWeb |
| `ASSINADOR_API_TOKEN` | não | — | se definido, exigido como `Authorization: Bearer <token>` em todas as rotas, menos `/health` e `/v1/safeweb/callback` |
| `ASSINADOR_BIND` | não | `0.0.0.0:8080` | endereço de escuta do servidor |

---

## Desenvolvimento

```bash
cargo test     # suíte completa (lib + integração HTTP, sem rede real)
cargo clippy   # lint
```

A biblioteca Rust pode ser usada diretamente — veja
[`crates/assinador/README.md`](crates/assinador/README.md).
