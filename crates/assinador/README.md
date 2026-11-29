# assinador (lib)

Biblioteca Rust para assinatura digital de PDFs via VIDaaS ou SafeWeb
(ICP-Brasil). O exemplo abaixo é o da VIDaaS; a `SafeWebSigner` segue o fluxo
de Certificado de Atributo (`begin_authorization` → callback → `exchange`) e
assina pela mesma `DocumentSigningPort`.

A `VidaasSigner` orquestra o fluxo completo: `begin_authorization` (dispara o
push) → `poll` (aguarda a aprovação no celular) → `exchange` (obtém o access
token) → `sign_documents` (assina os PDFs). A biblioteca **não** injeta metadados
no PDF nem armazena o token — isso é responsabilidade do chamador.

```rust
use assinador::{
    VidaasConfig, VidaasSigner, Approval, DocumentSigningPort, UnsignedDocument,
};

async fn assinar(pdf_bytes: Vec<u8>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let signer = VidaasSigner::new(VidaasConfig::from_env()?);

    // 1. dispara o push no celular do usuário, pedindo um token de 7 dias
    let auth = signer.begin_authorization("12345678900", 604800).await?;

    // 2. consulta até aprovar; a aprovação carrega o authorization_token
    let authorization_token = loop {
        if let Approval::Approved { authorization_token } = signer.poll(&auth.code).await? {
            break authorization_token;
        }
        // aguarde (ex.: tokio::time::sleep) e tente de novo
    };

    // 3. troca o authorization_token (do poll) + verifier pelo access token
    //    (guarde-o; vale ~7 dias). NÃO use auth.code aqui.
    let token = signer.exchange(&authorization_token, &auth.verifier).await?;

    // 4. assina um ou mais PDFs
    let mut signed = signer
        .sign_documents(
            &token.value,
            vec![UnsignedDocument {
                id: "doc-1".into(),
                alias: "contrato".into(),
                pdf_bytes,
            }],
        )
        .await?;

    Ok(signed.remove(0).signed_pdf_bytes)
}
```

## Configuração

`VidaasConfig::from_env()` lê `VIDAAS_CLIENT_ID`, `VIDAAS_CLIENT_SECRET` e
(opcional) `VIDAAS_BASE_URL`. Ou construa com `VidaasConfig::new(base_url,
client_id, client_secret)` (`SafeWebConfig::new` leva também a `callback_url`).
As URLs de produção são `VIDAAS_DEFAULT_BASE_URL` e `SAFEWEB_DEFAULT_BASE_URL`.

Como obter as credenciais:
[VIDaaS](https://github.com/lcsavb/assinador#cadastro-da-aplicação-no-valid-psc) ·
[SafeWeb](https://github.com/lcsavb/assinador#cadastro-da-aplicação-na-safeweb)
(cadastro em [admin-safeid.safeweb.com.br](https://admin-safeid.safeweb.com.br/cadastro);
requer um certificado em nuvem SafeID). Mudanças de cada versão no
[CHANGELOG](https://github.com/lcsavb/assinador/blob/master/CHANGELOG.md).

## TLS

A feature padrão `rustls` usa rustls (aws-lc-rs) e valida os certificados
contra o armazenamento de CAs do sistema operacional (`rustls-platform-verifier`):
o host ou a imagem precisa ter as CAs instaladas. A alternativa é a feature
`native-tls` (`default-features = false, features = ["native-tls"]`).

## Multi-provedor

A trait `DocumentSigningPort` abstrai a assinatura; `VidaasSigner` e
`SafeWebSigner` a implementam. `SigningDispatcher` roteia por nome de provedor
(`"vidaas"` ou `"safeweb"`).

## Erros

Uma resposta HTTP de erro do provedor chega como uma `Rejection` com `step`,
`status` e `body`, dentro de uma destas variantes:

- `SigningError::WrongPassword`: SafeWeb `pwd_authorize` recusou a senha do
  certificado (ou o segundo fator concatenado a ela); o titular pode tentar de novo.
- `SigningError::Unauthorized`: credenciais do cliente recusadas (VIDaaS
  `client_token` com 400, 401 ou 403) ou token do titular recusado (SafeWeb
  401/403). Na assinatura, `DocumentSigningError::AuthenticationError`.
- `SigningError::Rejected` (`DocumentSigningError::Rejected` na assinatura):
  qualquer outro status de erro, inclusive 5xx.

O corpo pode trazer dados do titular: fica fora do `Display` e do `Debug`, e a
biblioteca não o registra em log (registra passo, status e tamanho, em `warn`).
Se quiser registrá-lo, mascare antes. Os `Display` são mensagens em português.

## Migração de 0.2 para 0.3

- `VidaasSigner::begin_authorization(cpf, lifetime_secs)` e
  `VidaasClient::create_push_authorization(cpf, verifier, lifetime_secs)` pedem a
  validade do token (antes fixa em 604800 s).
- Status HTTP de erro vira `Rejected(Rejection)` em vez de `BadRequest(String)`
  com o corpo; o corpo não sai mais em mensagens nem em logs.
- `Unauthorized` e `DocumentSigningError::AuthenticationError` carregam a
  `Rejection`. Novo `SigningError::WrongPassword(Rejection)` separa a senha
  errada da SafeWeb de um 401/403 genérico. Falha 5xx no `client_token` da
  VIDaaS agora é `Rejected`, não `Unauthorized`.
- `SigningError`, `DocumentSigningError`, `Approval` e `CaOutcome` são
  `#[non_exhaustive]`: use um braço `_` no `match`. `Rejection`, `VidaasConfig`
  e `SafeWebConfig` também: construa com `new(..)`.
- `DocumentSigningError` mostra só a mensagem em português, sem prefixo em inglês.
- Falhas do provedor são registradas em `warn` (a SafeWeb usava `error`), sem o corpo.
- `reqwest` 0.13 sem as features padrão; o TLS vem da feature `rustls` (padrão)
  ou `native-tls`, com as CAs do sistema (antes, raízes webpki embutidas).
- Novas constantes na raiz: `VIDAAS_DEFAULT_BASE_URL`, `SAFEWEB_DEFAULT_BASE_URL`.
