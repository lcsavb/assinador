# Changelog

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
