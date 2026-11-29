# Themis

Assinatura digital ICP-Brasil (PAdES) de PDFs via **VIDaaS**, **SafeWeb** e
**Bird ID** — antes chamado `assinador`.

**Por que Themis?** Na mitologia grega, Têmis (Θέμις) é a titânide da lei, da
ordem e dos acordos justos, guardiã dos juramentos que davam validade aos
pactos, representada com a balança. Uma assinatura ICP-Brasil faz esse papel
hoje: dá validade jurídica ao documento, prova quem assinou e garante que ele
não foi alterado.

- `crates/themis-icp` — biblioteca Rust (`VidaasSigner`, `SafeWebSigner`,
  `BirdIdSigner`).
- `crates/themis-icp-server` — microserviço HTTP que expõe a assinatura para
  **qualquer linguagem** (você fala HTTP/JSON, não Rust). Roda com Docker,
  binário pronto ou `cargo`.

Como a assinatura exige aprovação do usuário no app do celular (VIDaaS,
SafeID ou Bird ID), o fluxo tem 4 passos: **iniciar → aprovar no celular →
obter token → assinar**. O servidor sobe com os provedores cujas variáveis de
ambiente estiverem definidas (um, dois ou os três).

O caminho é sempre o mesmo: **primeiro** cadastre sua aplicação no provedor
(uma vez, [seção 1](#1-cadastre-sua-aplicação-em-cada-provedor)), **depois**
assine seguindo o [passo a passo](#2-assine-um-documento-passo-a-passo).

> 🆕 **0.5.0**: o projeto passou a se chamar **Themis**. A biblioteca agora é
> o crate `themis-icp`, o servidor é o binário `themis-icp-server` e a imagem
> é `ghcr.io/lcsavb/themis`. Nada muda no funcionamento. Veja
> [Migração de `assinador` para `themis-icp`](#migração-de-assinador-para-themis-icp).
>
> **Bird ID** (Soluti): na biblioteca e no servidor HTTP, com autorização por
> QR code. Na imagem `ghcr.io/lcsavb/themis`, desde a primeira tag (`v0.5.0`;
> também `:latest`). As imagens antigas `ghcr.io/lcsavb/assinador` continuam
> disponíveis para as versões anteriores (Bird ID a partir da `v0.4.1`; a
> `v0.4.0` não tem). Veja [Assinando com Bird ID](#assinando-com-bird-id) e o
> [cadastro da aplicação](#cadastro-da-aplicação-no-bird-id). As assinaturas
> geradas foram aprovadas no validador do ITI (Assinatura Eletrônica
> Qualificada).
>
> **0.3.0** muda o contrato da API (biblioteca e HTTP). Veja o
> [CHANGELOG](CHANGELOG.md) antes de atualizar.

## Sumário

1. [Cadastre sua aplicação em cada provedor](#1-cadastre-sua-aplicação-em-cada-provedor)
   - [VIDaaS (Valid PSC)](#cadastro-da-aplicação-no-valid-psc)
   - [SafeWeb](#cadastro-da-aplicação-na-safeweb)
   - [Bird ID (Soluti)](#cadastro-da-aplicação-no-bird-id)
2. [Assine um documento, passo a passo](#2-assine-um-documento-passo-a-passo)
   - [Passos comuns a todos os provedores](#passos-comuns-a-todos-os-provedores)
   - [Assinando com VIDaaS](#assinando-com-vidaas)
   - [Assinando com SafeWeb](#assinando-com-safeweb)
   - [Assinando com Bird ID](#assinando-com-bird-id)
   - [Pela biblioteca (Rust)](#pela-biblioteca)
3. [Referência](#3-referência)
   - [Como funciona (a API HTTP)](#como-funciona-a-api-http)
   - [Variáveis de ambiente](#variáveis-de-ambiente)
   - [Desenvolvimento](#desenvolvimento)
   - [Migração de `assinador` para `themis-icp`](#migração-de-assinador-para-themis-icp)

---

## 1. Cadastre sua aplicação em cada provedor

Cada provedor exige um cadastro da aplicação (**uma vez**, por ambiente) que
dá o `client_id` e o `client_secret`. Cadastre só os provedores que for usar.

| Provedor | O titular assina no app | Cadastro | Callback público? |
|---|---|---|---|
| VIDaaS (Valid PSC) | VIDaaS | `POST /v0/oauth/application` (via `curl`) | não (push) |
| SafeWeb | SafeID | painel [admin-safeid.safeweb.com.br](https://admin-safeid.safeweb.com.br) | sim (`/v1/safeweb/callback`) |
| Bird ID (Soluti) | Bird ID | `POST /v0/oauth/application` (via `curl`) | sim (`/v1/birdid/callback`) |

> ⚠️ Em todos: `client_id`/`client_secret` são credenciais: **nunca** comite
> no repositório. Use variáveis de ambiente ou um `.env` local (já ignorado
> pelo git).

### Cadastro da aplicação no Valid PSC

**VIDaaS.** Obrigatório **uma única vez** por ambiente, para obter
`client_id`/`client_secret`.

**O que você precisa**

- Para cadastrar: só a chamada HTTP abaixo, com um e-mail de suporte.
- Para assinar: **o CPF precisa estar obrigatoriamente vinculado a um
  certificado VIDaaS (Certificado em Nuvem) ativo**, e o titular precisa do
  app VIDaaS no celular. Sem um certificado VIDaaS associado àquele CPF, o push
  não chega e a assinatura não funciona.

**Ambientes**

| Ambiente | URI base |
|---|---|
| Produção | `https://certificado.vidaas.com.br` |
| Homologação | `https://hml-certificado.vidaas.com.br` |

**Passos**

1. Escolha o ambiente (homologação para testar, produção para valer); são
   cadastros separados, um por URI base.
2. Faça `POST <URI-base>/v0/oauth/application` (corpo `application/json`):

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
       "name": "themis",
       "comments": "Microserviço de assinatura de PDFs via VIDaaS",
       "redirect_uris": ["push://"],
       "email": "voce@exemplo.com"
     }'
   ```

3. Guarde o que volta.

**O que você recebe**

```json
{ "status": "success", "client_id": "<client_id>", "client_secret": "<client_secret>" }
```

**Variáveis de ambiente**

```bash
export VIDAAS_CLIENT_ID=<client_id>
export VIDAAS_CLIENT_SECRET=<client_secret>
# homologação (opcional; sem isso, usa produção):
export VIDAAS_BASE_URL=https://hml-certificado.vidaas.com.br
```

**Callback / redirect:** nenhum callback público. O fluxo é push
(`redirect_uris: ["push://"]`) e o Themis consulta a aprovação por poll.

**Cuidados**

- Na troca pelo token (`exchange`), use o **`authorization_token`** que vem do
  poll, não o `code` do início (veja
  [Como funciona](#rotas-da-vidaas)).

📚 Documentação oficial do Valid PSC:
[Manual de Integração com VIDaaS — Certificado em Nuvem](https://valid-sa.atlassian.net/wiki/spaces/PDD/pages/958365697/Manual+de+Integra+o+com+VIDaaS+-+Certificado+em+Nuvem).

### Cadastro da aplicação na SafeWeb

Obrigatório **uma vez**, para obter `SAFEWEB_CLIENT_ID`/`SAFEWEB_CLIENT_SECRET`
e cadastrar a URL de callback. Na SafeWeb o produto se chama **API SafeID**
([página do produto](https://safeweb.com.br/produtos/safeidintegracao)).

**O que você precisa**

- **Um certificado em nuvem SafeID.** Segundo a SafeWeb, "para utilizar a API
  SafeID, é necessário possuir um Certificado Digital em nuvem SafeID" (à
  venda em [safeweb.com.br](https://safeweb.com.br)). Quem vai assinar precisa
  do app **SafeID** no celular, com esse certificado, e da senha do
  certificado.
- Uma URL **pública** para o callback (em `localhost`, um túnel: ngrok,
  cloudflared).

**Passos**

1. **Tenha o certificado em nuvem SafeID** (acima).
2. **Crie o usuário no painel administrativo**: o cadastro é gratuito, em
   [admin-safeid.safeweb.com.br/cadastro](https://admin-safeid.safeweb.com.br/cadastro)
   ("Teste grátis"). Depois, entre em
   [admin-safeid.safeweb.com.br/login](https://admin-safeid.safeweb.com.br/login).
3. **Cadastre a aplicação** no painel, que gera o `client_id` e o
   `client_secret`. No mesmo cadastro, informe a URL de callback
   `https://<seu-themis>/v1/safeweb/callback`: é o valor de
   `SAFEWEB_CALLBACK_URL` e precisa ser idêntico ao cadastrado.
4. Configure as três variáveis abaixo e suba o servidor (comando em
   [Assinando com SafeWeb](#assinando-com-safeweb)).

**Homologação × produção:** sem `SAFEWEB_BASE_URL`, o Themis usa a API de
produção da SafeWeb PSC (`SAFEWEB_DEFAULT_BASE_URL`). A SafeWeb não documenta
publicamente um ambiente de homologação; se receber um, aponte
`SAFEWEB_BASE_URL` para ele.

**O que você recebe:** `client_id` e `client_secret`, gerados pelo painel.

**Variáveis de ambiente**

```bash
export SAFEWEB_CLIENT_ID=<client_id>
export SAFEWEB_CLIENT_SECRET=<client_secret>
export SAFEWEB_CALLBACK_URL=https://<seu-themis>/v1/safeweb/callback
# opcional: export SAFEWEB_BASE_URL=<outro ambiente>
```

**Callback:** `SAFEWEB_CALLBACK_URL` precisa ser **público** (a SafeWeb chama
de fora) e **pré-cadastrado** na aplicação em
https://admin-safeid.safeweb.com.br, apontando para
`https://<seu-themis>/v1/safeweb/callback`.

**Cuidados**

- Configuração **parcial** (ex.: `SAFEWEB_CLIENT_ID` sem
  `SAFEWEB_CALLBACK_URL`) impede o servidor de subir.
- O estado das autorizações fica em memória: rode **uma instância só**.

📚 Links da SafeWeb:
[documentação da API PSC](https://pscsafeweb.safewebpss.com.br/Docs/) ·
[demonstração](https://pscsafeweb.safewebpss.com.br/demonstracao/) ·
suporte técnico 24/7 pelos canais em [safeweb.com.br](https://safeweb.com.br).

### Cadastro da aplicação no Bird ID

Obrigatório **uma vez por ambiente**, para obter `BIRDID_CLIENT_ID`/
`BIRDID_CLIENT_SECRET`. O cadastro é **aberto** (não exige autenticação nem
contrato prévio). Os passos abaixo seguem a
[documentação oficial](#documentação-oficial-do-bird-id); onde o comportamento
real diverge dela, vale o que observamos em testes ao vivo em 2026-11-29
(veja [Diferenças em relação à documentação](#diferenças-em-relação-à-documentação)).

**O que você precisa**

- Para cadastrar: nada além das chamadas abaixo (cadastro aberto).
- Para assinar: o titular precisa do app Bird ID e de **créditos de
  assinatura** no Bird ID (veja o [passo 5](#passo-5-créditos-e-push)).
- Uma URL **pública** para o callback (em `localhost`, um túnel: ngrok,
  cloudflared).
- No servidor HTTP, um `THEMIS_API_TOKEN` (obrigatório com Bird ID).

| Ambiente | API (`BIRDID_BASE_URL`) | Portal do QR/push (`BIRDID_PORTAL_URL`) |
|---|---|---|
| Produção | `https://api.birdid.com.br` | `https://portalapi.birdid.com.br` |
| Homologação | `https://apihom.birdid.com.br` | `https://portalapihom.birdid.com.br` |

#### Passo 1. Cadastre a aplicação em homologação e em produção

São cadastros **separados**: faça um em cada ambiente que for usar, trocando a
URL da API. `POST <API>/v0/oauth/application` (corpo `application/json`):

```bash
curl -X POST https://api.birdid.com.br/v0/oauth/application \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json' \
  -d '{
    "name": "themis",
    "comments": "Microserviço de assinatura de PDFs via Bird ID",
    "redirect_uris": ["push://", "https://<seu-host>/v1/birdid/callback"],
    "email": "voce@exemplo.com"
  }'
```

Resposta (o que você recebe):

```json
{ "status": "success", "client_id": "<client_id>", "client_secret": "<client_secret>" }
```

Em homologação, troque a URL por `https://apihom.birdid.com.br/v0/oauth/application`.

#### Passo 2. Guarde o `client_secret` na hora

O `client_secret` **não é mostrado de novo**. Guarde-o num cofre de segredos
(ou no `.env` fora do repositório) junto com o `client_id`, um par por
ambiente.

> ⚠️ `client_id`/`client_secret` são credenciais: **nunca** comite no repositório.

#### Passo 3. Configure as variáveis `BIRDID_*`

```bash
export BIRDID_CLIENT_ID=<client_id>
export BIRDID_CLIENT_SECRET=<client_secret>
export BIRDID_CALLBACK_URL=https://<seu-host>/v1/birdid/callback
export THEMIS_API_TOKEN=<um-segredo-longo>   # obrigatório com Bird ID
# só em homologação (as duas juntas):
export BIRDID_BASE_URL=https://apihom.birdid.com.br
export BIRDID_PORTAL_URL=https://portalapihom.birdid.com.br
```

O `BIRDID_CALLBACK_URL` precisa ser público (em `localhost`, use um túnel) e
deve ser uma das `redirect_uris` cadastradas. Sem `THEMIS_API_TOKEN` o
servidor não sobe (veja [Pelo servidor HTTP](#pelo-servidor-http)). Só uma de
`BIRDID_BASE_URL`/`BIRDID_PORTAL_URL` também impede o servidor de subir.

#### Passo 4. Altere a URL de callback quando precisar

Mudou o host ou o túnel? Atualize o cadastro. Primeiro, um token da aplicação
(OAuth2 client credentials):

```bash
curl -X POST https://api.birdid.com.br/v0/oauth/client_token \
  -d grant_type=client_credentials \
  -d client_id=<client_id> \
  -d client_secret=<client_secret>
# => { "access_token": "<token>", ... }
```

Depois, `PUT <API>/v0/oauth/client_maintenance` com o cadastro completo. O
array `redirect_uris` **substitui** a lista: repita todas as URIs que devem
continuar valendo.

```bash
curl -X PUT https://api.birdid.com.br/v0/oauth/client_maintenance \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -d '{
    "client_id": "<client_id>",
    "name": "themis",
    "comments": "Microserviço de assinatura de PDFs via Bird ID",
    "email": "voce@exemplo.com",
    "redirect_uris": ["push://", "https://<seu-host>/v1/birdid/callback"]
  }'
# => APPLICATION_UPDATED
```

Atualize também o `BIRDID_CALLBACK_URL` e reinicie o servidor.

#### Passo 5. Créditos e push

- **QR code** funciona logo após o cadastro, sem nenhuma liberação.
- **Push** no app exige permissão pedida ao comercial da Soluti. O campo
  `can_notify` da resposta do `oauth/start` diz se está liberado; no
  Themis, isso aparece como `push_dispatched`.
- **Créditos:** cada titular precisa de créditos de assinatura no Bird ID.
  Sem eles, o app mostra "créditos vencidos ou insuficientes" e o Themis
  devolve 402 `insufficient_credits`. Quem paga (o titular ou a plataforma,
  via Wings) é acordo com a Soluti
  ([integração com sistemas](https://soluti.com.br/integracoes-sistemas/),
  [fale conosco](https://soluti.com.br/fale-conosco/)).
- O **auto-cadastro por JWS** que a Soluti documenta exige certificado SSL
  ICP-Brasil (Let's Encrypt não serve). Não é necessário: o cadastro aberto
  do passo 1 basta.
- A validação final só vale em **produção**: os certificados de homologação
  não encadeiam na raiz ICP-Brasil, então o
  [verificador do ITI](https://validar.iti.gov.br) não os aceita.

#### Diferenças em relação à documentação

Observado em testes ao vivo em 2026-11-29; nestes pontos, o Themis segue o
comportamento real:

- `POST /v0/oauth/signature` respondeu **201** mesmo **sem**
  `certificate_alias` (a documentação o trata como parte da requisição).
- O Bird ID chamou a `callback_url` enviada no `oauth/start` mesmo **fora**
  das `redirect_uris` cadastradas. Mesmo assim, cadastre a URL pública real do
  seu `/v1/birdid/callback`: não conte com essa tolerância.
- Falta de créditos aparece como **401 com corpo vazio** (não como um código
  de erro próprio); o Themis traduz para 402 `insufficient_credits`.

#### Documentação oficial do Bird ID

- [API pública Bird ID (índice)](https://docs.vaultid.com.br/workspace/cloud/api)
- [Cadastro de aplicação](https://docs.vaultid.com.br/workspace/cloud/api/manutencao/cadastro-de-aplicacao)
- [Alteração de aplicação](https://docs.vaultid.com.br/workspace/cloud/api/manutencao/alteracao-de-aplicacao)
- [Auto-cadastro de aplicação](https://docs.vaultid.com.br/workspace/cloud/api/manutencao/auto-cadastro-de-aplicacao)
  (JWS, exige SSL ICP-Brasil; não é necessário)
- [Token de aplicação (OAuth2 client credentials)](https://docs.vaultid.com.br/workspace/cloud/api/autenticacao-de-aplicacao/oauth2-client-credentials)
- [Autenticação de usuários e escopos](https://docs.vaultid.com.br/workspace/cloud/api/autenticacao-de-usuarios)
- [QR code e push](https://docs.vaultid.com.br/workspace/cloud/api/autenticacao-de-usuarios/qr-code-e-push)
  (`/oauth/start`, callback, `/oauth/token`)
- [Assinatura digital](https://docs.vaultid.com.br/workspace/cloud/api/uso-de-certificado/assinatura-digital)
  (`/v0/oauth/signature`)
- [Localização de usuário](https://docs.vaultid.com.br/workspace/cloud/api/auxilio/localizacao-de-titular)
  (`user-discovery`)
- [Recuperação de certificado](https://docs.vaultid.com.br/workspace/cloud/api/auxilio/recuperacao-de-certificado)
  (`certificate-discovery`)
- [Códigos de retorno](https://docs.vaultid.com.br/workspace/codigos-de-retorno)
- [Soluti: integração com sistemas](https://soluti.com.br/integracoes-sistemas/)
  (comercial: push, créditos/Wings; o site pode bloquear acesso automatizado,
  abra no navegador)
- [Soluti: fale conosco / suporte](https://soluti.com.br/fale-conosco/)
- [Validador do ITI](https://validar.iti.gov.br)

---

## 2. Assine um documento, passo a passo

### Passos comuns a todos os provedores

1. **Tenha a aplicação cadastrada** no provedor e as credenciais em mãos
   ([seção 1](#1-cadastre-sua-aplicação-em-cada-provedor)).
2. **Suba o servidor** com as variáveis do provedor. Escolha **uma** das
   opções (todas sobem em `http://localhost:8080`; o exemplo usa as da
   VIDaaS, troque pelas do seu provedor):

   **a) Docker (recomendado — não precisa de Rust):**

   ```bash
   docker run --rm -p 8080:8080 \
     -e VIDAAS_CLIENT_ID=...  -e VIDAAS_CLIENT_SECRET=... \
     -e VIDAAS_BASE_URL=https://hml-certificado.vidaas.com.br \
     ghcr.io/lcsavb/themis:latest
   ```

   **b) Binário pronto (Linux x86_64, estático):** baixe o `.tar.gz` em
   [Releases](https://github.com/lcsavb/themis/releases), e rode:

   ```bash
   tar xzf themis-icp-server-*-x86_64-linux-musl.tar.gz
   VIDAAS_CLIENT_ID=... VIDAAS_CLIENT_SECRET=... ./themis-icp-server
   ```

   **c) Compilando do código (precisa do Rust):**

   ```bash
   export VIDAAS_CLIENT_ID=...        # do cadastro
   export VIDAAS_CLIENT_SECRET=...    # do cadastro
   # homologação (opcional; sem isso, usa produção):
   export VIDAAS_BASE_URL=https://hml-certificado.vidaas.com.br
   cargo run -p themis-icp-server
   ```

   **`THEMIS_API_TOKEN`:** com Bird ID é **obrigatório** (o servidor não
   sobe sem ele); com VIDaaS e SafeWeb é opcional. Se definido, envie
   `Authorization: Bearer <token>` em todas as chamadas (menos `/health` e as
   rotas de callback). Um provedor com configuração **parcial** impede o
   servidor de subir.
3. **Inicie** a autorização (`POST .../auth/start` com o CPF do titular).
4. **O titular aprova no celular**: push no app VIDaaS, push no app SafeID ou
   QR code no app Bird ID.
5. **Consulte** a aprovação por poll (`GET .../auth/poll`) até `approved`
   (ou `denied`/`expired`).
6. **Troque** pelo access token (`POST .../auth/exchange`).
7. **Assine** (`POST /v1/sign`, com `provider` (`vidaas` é o padrão)): o PDF vai e volta em base64.
8. **Valide** o PDF assinado em https://validar.iti.gov.br.

As rotas exatas de cada provedor estão em
[Como funciona (a API HTTP)](#como-funciona-a-api-http).

### Assinando com VIDaaS

O titular aprova por **push** no app VIDaaS; o Themis consulta a aprovação
por poll.

1. Suba o servidor com `VIDAAS_CLIENT_ID`/`VIDAAS_CLIENT_SECRET` (e
   `VIDAAS_BASE_URL` em homologação), como no passo 2 acima.

2. Confira o certificado do titular:

   > ⚠️ **O CPF precisa estar obrigatoriamente vinculado a um certificado VIDaaS
   > (Certificado em Nuvem) ativo.** Sem um certificado VIDaaS associado àquele CPF,
   > o push não chega e a assinatura não funciona.

3. Rode o script Python. Salve como `assinar.py`, ajuste `CPF` e `PDF`, e rode
   `python3 assinar.py`. Quando ele disparar o push, **aprove no app VIDaaS do
   seu celular**.

   ```python
   import base64, time, requests

   BASE = "http://localhost:8080"   # endereço do themis-icp-server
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

   Se o servidor tiver `THEMIS_API_TOKEN`, envie
   `Authorization: Bearer <token>` em todas as chamadas (no script, passe
   `headers={"Authorization": f"Bearer {API_TOKEN}"}` em cada `requests.*`;
   no `smoke_test.py`, use `--token <THEMIS_API_TOKEN>`).

4. Valide o `assinado.pdf` em https://validar.iti.gov.br.

Pontos importantes:

- O token do `exchange` (passo 3 do script) **vale ~7 dias**. Numa aplicação
  real, guarde-o e pule direto para a assinatura (`/v1/sign`) nas próximas
  assinaturas até expirar.
- Dá para assinar **vários PDFs de uma vez**: mande mais objetos em `documents`;
  voltam casados pelo `id`.
- Precisa de metadados no PDF (ex.: campos ICP-Brasil)? Injete-os **antes** de
  enviar — o Themis assina exatamente os bytes que você manda.

### Assinando com SafeWeb

Usa o fluxo de **Certificado de Atributo** da SafeWeb PSC: o titular aprova no
app **SafeID** e a SafeWeb **chama de volta** o Themis (não há poll do lado
dela). O Themis guarda o resultado em memória por 10 minutos e você consulta
por poll, como na VIDaaS.

> ⚠️ O `SAFEWEB_CALLBACK_URL` precisa ser **público** (a SafeWeb chama de fora)
> e **pré-cadastrado** na aplicação em https://admin-safeid.safeweb.com.br.
> Aponte-o para `https://<seu-themis>/v1/safeweb/callback`. Rodando em
> `localhost`, use um túnel (ngrok, cloudflared).
>
> Como o estado fica em memória, rode **uma instância só**; um restart descarta
> autorizações pendentes (é só disparar outro push).

1. Suba o servidor com as três variáveis:

   ```bash
   docker run --rm -p 8080:8080 \
     -e SAFEWEB_CLIENT_ID=... -e SAFEWEB_CLIENT_SECRET=... \
     -e SAFEWEB_CALLBACK_URL=https://<seu-themis>/v1/safeweb/callback \
     ghcr.io/lcsavb/themis:latest
   ```

2. Inicie, espere a aprovação no app SafeID, troque o `identifier_ca` (com a
   senha do certificado) pelo token e assine. Partindo do script da VIDaaS
   (mesmos `BASE`, `CPF` e `pdf_b64`; `SENHA_CERT` é a senha do certificado
   em nuvem):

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

3. Valide o PDF assinado em https://validar.iti.gov.br.

Pontos importantes (rotas em [Rotas da SafeWeb](#rotas-da-safeweb)):

- `push_dispatched: false` significa que a SafeWeb aceitou o pedido mas não
  enviou push — em geral o CPF não tem dispositivo SafeID cadastrado.
- `cert_password` é a senha do certificado em nuvem; o Themis não a guarda.
- No passo 3 (`exchange`), 401 `wrong_password` significa senha do certificado
  incorreta (ou segundo fator, quando exigido): peça a senha de novo. Já 401
  `unauthorized` indica credenciais da aplicação recusadas, não erro de senha.
- `lifetime` é a validade do token em segundos (padrão e máximo para pessoa
  física: 7 dias). O `identifier_ca` vale até `expiration_date` (por padrão, a
  validade do certificado): guarde-o e repita só o `exchange` quando o token
  expirar, sem novo push.
- A assinatura é PAdES AD-RB sem carimbo visível, um documento por vez.
- O resultado do callback é entregue **uma vez** no poll; depois o `state`
  responde `expired`. Um segundo callback para o mesmo `state` é ignorado.
- Há um limite de autorizações simultâneas; acima dele, o *start* responde
  429 `too_many_pending`.

### Assinando com Bird ID

O Bird ID (Soluti) funciona de dois jeitos: pelo **servidor HTTP** (rotas
`/v1/birdid/...`; na imagem `ghcr.io/lcsavb/themis`, desde a `v0.5.0`) ou direto pela
**biblioteca Rust** (`BirdIdSigner`, veja [Pela biblioteca](#pela-biblioteca)).
O cadastro da aplicação, que dá o `client_id`/`client_secret`, está em
[Cadastro da aplicação no Bird ID](#cadastro-da-aplicação-no-bird-id).

O titular autoriza escaneando um **QR code** no app Bird ID (ou por push,
quando o Bird ID libera para a aplicação); o Bird ID então faz `POST` no
`callback_url` com um JWT, que é trocado pelo access token. Não há poll do
lado do Bird ID.

> ⚠️ O `BIRDID_CALLBACK_URL` precisa ser **público** (o Bird ID chama de
> fora). Rodando em `localhost`, use um túnel (ngrok, cloudflared). O titular
> precisa de **créditos de assinatura** no Bird ID.

#### Pelo servidor HTTP

O servidor recebe o callback do Bird ID em `/v1/birdid/callback`, troca o JWT
**ali mesmo** (conferindo que quem escaneou é o titular do CPF que iniciou) e
guarda o access token em memória até você retirá-lo. O laço do cliente é o
mesmo dos outros provedores: `start → poll → exchange → sign`. Rotas, erros e
respostas do callback em [Rotas do Bird ID](#rotas-do-bird-id).

1. Suba o servidor só com Bird ID (produção), **com** `THEMIS_API_TOKEN`:

   ```bash
   docker run --rm -p 8080:8080 \
     -e BIRDID_CLIENT_ID=<client_id> -e BIRDID_CLIENT_SECRET=<client_secret> \
     -e BIRDID_CALLBACK_URL=https://<seu-host>/v1/birdid/callback \
     -e THEMIS_API_TOKEN=<um-segredo-longo> \
     ghcr.io/lcsavb/themis:v0.5.0
   ```

   Para homologação, acrescente `-e BIRDID_BASE_URL=https://apihom.birdid.com.br
   -e BIRDID_PORTAL_URL=https://portalapihom.birdid.com.br` (as duas juntas).

2. Inicie, mostre o QR code, espere a aprovação, retire o token e assine.
   Partindo do script da VIDaaS (mesmos `BASE`, `CPF` e `pdf_b64`;
   `API_TOKEN` é o `THEMIS_API_TOKEN`):

   ```python
   s = requests.Session()
   s.headers["Authorization"] = f"Bearer {API_TOKEN}"  # o THEMIS_API_TOKEN
   r = s.post(f"{BASE}/v1/birdid/auth/start", json={"cpf": CPF}).json()
   state = r["state"]
   print("Escaneie no app Bird ID:", r["qr_code"], "desafio:", r["challenge"])
   while (r := s.get(f"{BASE}/v1/birdid/auth/poll", params={"state": state}).json())["status"] == "pending":
       time.sleep(3)
   assert r["status"] == "approved", r
   token = s.post(f"{BASE}/v1/birdid/auth/exchange", json={"state": state}).json()["access_token"]
   r = s.post(f"{BASE}/v1/sign", json={
       "provider": "birdid", "access_token": token,
       "documents": [{"id": "doc-1", "alias": "contrato", "pdf_base64": pdf_b64}],
   }).json()
   ```

   Teste ao vivo pronto (gera um PDF de teste e desenha o QR no terminal, se o
   pacote Python `qrcode` ou o programa `qrencode` estiver instalado):

   ```bash
   python3 scripts/smoke_test.py <CPF> --provider birdid --token <THEMIS_API_TOKEN>
   ```

3. Valide o PDF assinado em https://validar.iti.gov.br (só em **produção**: os
   certificados de homologação não encadeiam na raiz ICP-Brasil).

Pontos importantes:

- Mostre o `qr_code` (link `birdid://...`) como QR code, junto do `challenge`:
  o titular confere esse número no app. `auth_ttl` é a validade do QR, em
  segundos. `push_dispatched: false` não é erro; o QR code continua valendo.
- `lifetime` é a validade pedida para o access token, em segundos (padrão
  7 dias = 604800). Vencido o token, o titular escaneia outro QR (não há
  identificador durável como o `identifier_ca` da SafeWeb).
- O poll **nunca** traz o token: `approved` só diz que ele está pronto, e não
  é consumido pelo poll. O token sai **uma vez**, no `exchange`; depois o
  `state` responde `expired`.
- `denied` com `reason: "holder_mismatch"` significa que outra pessoa
  escaneou o QR. A recusa é entregue uma vez no poll e apagada. Não existe
  callback de recusa do titular: sem aprovação, a autorização expira.
- Autorizações ficam em memória por **10 minutos**; rode **uma instância só**
  (um restart descarta as pendentes e os tokens ainda não retirados).
- Com Bird ID, o **`THEMIS_API_TOKEN` é obrigatório**: o servidor recusa
  subir sem ele. O `state` é o `short_token`, que aparece no QR code; sem o
  token de API, qualquer pessoa que visse o QR poderia chamar o `exchange` e
  levar o access token. (VIDaaS e SafeWeb continuam sem essa exigência.)
- Só a rota `/v1/birdid/callback` é pública; as demais exigem o
  `THEMIS_API_TOKEN`. Recomenda-se limitar requisições por IP nessa rota no
  proxy reverso.

<a id="pela-biblioteca"></a>

### Pela biblioteca (Rust)

Quem prefere Rust pode usar o crate `themis-icp` direto, sem o servidor HTTP:

```toml
[dependencies]
themis-icp = "0.5"
```

O exemplo da `VidaasSigner`, o resumo do fluxo da `SafeWebSigner` e o exemplo
completo da `BirdIdSigner` estão em
[`crates/themis-icp/README.md`](crates/themis-icp/README.md).
As credenciais são as mesmas da [seção 1](#1-cadastre-sua-aplicação-em-cada-provedor).

#### Bird ID na biblioteca

Quem usa o crate direto recebe o callback, guarda as pendências e o token na
própria aplicação.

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
[`crates/themis-icp/README.md`](crates/themis-icp/README.md#bird-id). Para
testar ao vivo sem escrever código, o exemplo `birdid_live` sobe um listener
mínimo para o callback:

```bash
ngrok http 8089      # noutro terminal; anote o host público
export BIRDID_CLIENT_ID=... BIRDID_CLIENT_SECRET=...
export BIRDID_CALLBACK_URL=https://<host>/v1/birdid/callback
cargo run -p themis-icp --example birdid_live -- <CPF> --out signed-birdid.pdf
```

Ele mostra o QR code e o desafio, espera o callback, troca o token, assina um
PDF de teste (ou `--pdf in.pdf`), confere a assinatura e grava o arquivo. Para
homologação, defina também `BIRDID_BASE_URL` e `BIRDID_PORTAL_URL` (as duas
juntas). As conferências externas das amostras PAdES (qpdf, pdfsig,
`openssl cms -verify`) estão em [`scripts/check_pades.sh`](scripts/check_pades.sh).
Valide o arquivo gravado em https://validar.iti.gov.br (só em produção).

| Variável (`BirdIdConfig::from_env`; as mesmas no servidor) | Obrigatória | Default |
|---|---|---|
| `BIRDID_CLIENT_ID` | sim | — |
| `BIRDID_CLIENT_SECRET` | sim | — |
| `BIRDID_CALLBACK_URL` | sim | — |
| `BIRDID_BASE_URL` | não (junto com a de baixo) | `https://api.birdid.com.br` |
| `BIRDID_PORTAL_URL` | não (junto com a de cima) | `https://portalapi.birdid.com.br` |

> ⚠️ `client_id`/`client_secret` são credenciais: **nunca** comite no repositório.

---

## 3. Referência

Rotas, erros, variáveis de ambiente e desenvolvimento.

### Como funciona (a API HTTP)

Um provedor com configuração **parcial** (ex.: `SAFEWEB_CLIENT_ID` sem
`SAFEWEB_CALLBACK_URL`, ou só uma de `BIRDID_BASE_URL`/`BIRDID_PORTAL_URL`) impede o servidor de subir, em vez de desligá-lo em
silêncio. Com `THEMIS_API_TOKEN` definido, envie
`Authorization: Bearer <token>` em todas as chamadas (menos `/health` e os
callbacks).

`/v1/sign` aceita `provider` (`"vidaas"`, padrão, `"safeweb"` ou `"birdid"`). Um provedor
sem variáveis configuradas responde 400 `provider_not_configured`.

Há também `GET /health`.

#### Rotas da VIDaaS

| Passo | Requisição | Resposta |
|---|---|---|
| 1 | `POST /v1/auth/start` `{cpf}` | `{code, verifier}` |
| 2 | `GET /v1/auth/poll?code=...` | `{status:"pending"}` ou `{status:"approved", authorization_token}` |
| 3 | `POST /v1/auth/exchange` `{authorization_token, verifier}` | `{access_token, expires_in}` |
| 4 | `POST /v1/sign` `{access_token, documents:[{id, alias, pdf_base64}]}` | `{signed:[{id, pdf_base64}]}` |

> ⚠️ No passo 3, troque o **`authorization_token`** que veio do *poll* (passo 2) —
> não o `code` do passo 1 (esse só serve para consultar a aprovação).

#### Rotas da SafeWeb

| Passo | Requisição | Resposta |
|---|---|---|
| 1 | `POST /v1/safeweb/auth/start` `{cpf}` | `{state, push_dispatched}` |
| — | *(SafeWeb → `POST /v1/safeweb/callback`)* | |
| 2 | `GET /v1/safeweb/auth/poll?state=...` | `{status:"pending"}`, `{status:"approved", identifier_ca, expiration_date, serial_number}`, `{status:"denied", reason}` ou `{status:"expired"}` |
| 3 | `POST /v1/safeweb/auth/exchange` `{cpf, identifier_ca, cert_password, lifetime?}` | `{access_token, expires_in}` |
| 4 | `POST /v1/sign` `{provider:"safeweb", access_token, documents:[...]}` | `{signed:[{id, pdf_base64}]}` |

#### Rotas do Bird ID

| Passo | Requisição | Resposta |
|---|---|---|
| 1 | `POST /v1/birdid/auth/start` `{cpf, lifetime?}` | `{state, qr_code, challenge, auth_ttl, push_dispatched}` |
| — | *(titular escaneia o QR; Bird ID → `POST /v1/birdid/callback` `{token, short_token}`)* | |
| 2 | `GET /v1/birdid/auth/poll?state=...` | `{status:"pending"}`, `{status:"approved"}`, `{status:"denied", reason}` ou `{status:"expired"}` |
| 3 | `POST /v1/birdid/auth/exchange` `{state}` | `{access_token, expires_in}` |
| 4 | `POST /v1/sign` `{provider:"birdid", access_token, documents:[...]}` | `{signed:[{id, pdf_base64}]}` |

Erros específicos do Bird ID (formato `{error, detail}`, como nas demais rotas):

| Status | `error` | Quando |
|---|---|---|
| 402 | `insufficient_credits` | o Bird ID recusou por falta de créditos do titular (ou sessão expirada, que dá o mesmo sinal) |
| 403 | `holder_mismatch` | `exchange` de uma autorização recusada: quem escaneou o QR não é o titular do CPF |
| 404 | `authorization_expired` | `exchange` de autorização desconhecida, expirada ou já entregue |
| 409 | `authorization_pending` | `exchange` antes de o titular escanear o QR |
| 422 | `invalid_document` | PDF de entrada criptografado ou ilegível (`/v1/sign`) |
| 429 | `too_many_pending` | limite de autorizações simultâneas no `start` |

Respostas do callback (para quem depura o túnel; o Bird ID é quem as recebe):

| Status | Corpo | Quando |
|---|---|---|
| 200 | `{"status":"ok"}` | JWT trocado (aprovada) ou titular diferente (recusada com `holder_mismatch`) |
| 400 | `{"error":"invalid body"}` | corpo que não é JSON válido no formato `{token, short_token}`. O `Content-Type` não é conferido: o corpo é lido como JSON qualquer que seja ele |
| 400 | `{"error":"<motivo>"}` | corpo incoerente: falta `token` ou `short_token`, JWT malformado ou com mais de 4096 bytes, ou `short_token` do JWT diferente do enviado |
| 401 | `{"error":"token rejected"}` | o Bird ID recusou o JWT (401, 403 ou outro 4xx); a autorização continua pendente |
| 404 | `{"error":"unknown state"}` | `short_token` desconhecido, expirado ou já resolvido (antes da troca não há chamada ao Bird ID) |
| 502 | `{"error":"provider unavailable"}` | falha de rede, 5xx ou 429 do Bird ID, ou resposta de token ilegível; a autorização continua pendente |
| 500 | `{"error":"internal error"}` | falha interna inesperada ao trocar o JWT (a tarefa de troca abortou) |
| 413 | texto puro | corpo maior que 16 KiB (o callback real tem poucos KiB) |
| outros | `{"error":"provider_not_configured", ...}` (400) | Bird ID desligado neste servidor |

#### Erros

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
| 402 | `insufficient_credits` | Bird ID: titular sem créditos de assinatura |
| 403 | `holder_mismatch` | Bird ID: quem escaneou o QR não é o titular do CPF |
| 404 | `authorization_expired` | Bird ID: `exchange` de autorização desconhecida, expirada ou já entregue |
| 409 | `authorization_pending` | Bird ID: `exchange` antes da aprovação |
| 422 | `validation_error` | entrada recusada pela validação (ex.: nenhum documento) |
| 422 | `invalid_signed_document` | o PDF devolvido pelo provedor é inválido |
| 422 | `invalid_document` | Bird ID: PDF de entrada criptografado ou ilegível |
| 429 | `too_many_pending` | limite de autorizações SafeWeb ou Bird ID simultâneas |
| 502 | `network_error` | provedor inacessível (falha de rede) |

### Variáveis de ambiente

| Variável | Obrigatória | Default | Uso |
|---|---|---|---|
| `VIDAAS_CLIENT_ID` | para VIDaaS | — | credencial do cliente VIDaaS |
| `VIDAAS_CLIENT_SECRET` | para VIDaaS | — | segredo do cliente VIDaaS |
| `VIDAAS_BASE_URL` | não | `https://certificado.vidaas.com.br` | endpoint VIDaaS (use o de homologação para testar) |
| `SAFEWEB_CLIENT_ID` | para SafeWeb | — | credencial da aplicação SafeWeb |
| `SAFEWEB_CLIENT_SECRET` | para SafeWeb | — | segredo da aplicação SafeWeb |
| `SAFEWEB_CALLBACK_URL` | para SafeWeb | — | URL pública de `/v1/safeweb/callback`, cadastrada na SafeWeb |
| `SAFEWEB_BASE_URL` | não | API OAuth de produção da SafeWeb PSC | endpoint SafeWeb |
| `BIRDID_CLIENT_ID` | para Bird ID | — | credencial da aplicação Bird ID |
| `BIRDID_CLIENT_SECRET` | para Bird ID | — | segredo da aplicação Bird ID |
| `BIRDID_CALLBACK_URL` | para Bird ID | — | URL pública de `/v1/birdid/callback` |
| `BIRDID_BASE_URL` | não (junto com `BIRDID_PORTAL_URL`) | `https://api.birdid.com.br` | API do Bird ID (homologação: `https://apihom.birdid.com.br`) |
| `BIRDID_PORTAL_URL` | não (junto com `BIRDID_BASE_URL`) | `https://portalapi.birdid.com.br` | portal do QR/push (homologação: `https://portalapihom.birdid.com.br`) |
| `THEMIS_API_TOKEN` | para Bird ID (nos demais, opcional) | — | com Bird ID configurado, o servidor não sobe sem ele; se definido, exigido como `Authorization: Bearer <token>` em todas as rotas, menos `/health`, `/v1/safeweb/callback` e `/v1/birdid/callback`. O nome antigo `ASSINADOR_API_TOKEN` ainda é aceito (com aviso de descontinuação no log) |
| `THEMIS_BIND` | não | `0.0.0.0:8080` | endereço de escuta do servidor. O nome antigo `ASSINADOR_BIND` ainda é aceito (com aviso) |

### Desenvolvimento

```bash
cargo test     # suíte completa (lib + integração HTTP, sem rede real)
cargo clippy   # lint
```

A biblioteca Rust pode ser usada diretamente — veja
[`crates/themis-icp/README.md`](crates/themis-icp/README.md).

### Migração de `assinador` para `themis-icp`

A 0.5.0 só troca nomes; VIDaaS, SafeWeb e Bird ID funcionam igual.

| Antes (0.4) | Agora (0.5) |
|---|---|
| crate `assinador` | crate `themis-icp` (`use themis_icp::...`) |
| binário `assinador-server` | binário `themis-icp-server` |
| imagem `ghcr.io/lcsavb/assinador` (continua disponível para as versões antigas) | imagem `ghcr.io/lcsavb/themis` (ex.: `:v0.5.0`) |
| `ASSINADOR_API_TOKEN` | `THEMIS_API_TOKEN` (o antigo ainda funciona, com aviso) |
| `ASSINADOR_BIND` | `THEMIS_BIND` (o antigo ainda funciona, com aviso) |

Na biblioteca, há dois caminhos:

- trocar a dependência para `themis-icp = "0.5"` e os `use assinador::...`
  por `use themis_icp::...`; ou
- manter o código e só renomear a dependência no `Cargo.toml`:

  ```toml
  assinador = { package = "themis-icp", version = "0.5" }
  ```

O crate `assinador` 0.4.0 continua no crates.io, mas não recebe versões
novas. Filtros de log por alvo mudam de `assinador` para `themis_icp`
(ex.: `RUST_LOG=themis_icp=debug`).
