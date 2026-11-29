# themis-icp (lib)

Biblioteca do **Themis**: assinatura digital ICP-Brasil (PAdES) de PDFs via
VIDaaS, SafeWeb e Bird ID — antes publicada como `assinador` (veja
[Migração de `assinador` para `themis-icp`](#migração-de-assinador-para-themis-icp)).
O nome vem de Têmis (Θέμις), a titânide grega da lei e dos acordos justos,
guardiã dos juramentos que davam validade aos pactos. Código e documentação
completa em
[github.com/lcsavb/themis](https://github.com/lcsavb/themis).

```toml
[dependencies]
themis-icp = "0.5"
```

Biblioteca Rust para assinatura digital de PDFs via VIDaaS, SafeWeb ou Bird ID
(ICP-Brasil). O exemplo abaixo é o da VIDaaS; a `SafeWebSigner` segue o fluxo
de Certificado de Atributo (`begin_authorization` → callback → `exchange`) e
assina pela mesma `DocumentSigningPort`. O Bird ID tem exemplo próprio em
[Bird ID](#bird-id).

A `VidaasSigner` orquestra o fluxo completo: `begin_authorization` (dispara o
push) → `poll` (aguarda a aprovação no celular) → `exchange` (obtém o access
token) → `sign_documents` (assina os PDFs). A biblioteca **não** injeta metadados
no PDF nem armazena o token — isso é responsabilidade do chamador.

```rust
use themis_icp::{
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

## Bird ID

A `BirdIdSigner` autoriza por **QR code** (e push, quando o Bird ID libera para
a aplicação): `begin_authorization` → o titular escaneia o QR no app Bird ID →
o Bird ID faz `POST` no `callback_url` → `exchange` → `sign_documents`. Não há
poll: **receber o callback é responsabilidade de quem integra** (uma rota HTTP
pública na sua aplicação), assim como guardar o CPF de quem iniciou cada
autorização e o access token.

```rust
use themis_icp::{
    AccessToken, BirdIdCallback, BirdIdConfig, BirdIdOutcome, BirdIdSigner,
    DocumentSigningPort, SigningError, UnsignedDocument,
};

// BIRDID_CLIENT_ID, BIRDID_CLIENT_SECRET, BIRDID_CALLBACK_URL e, para
// homologação, BIRDID_BASE_URL + BIRDID_PORTAL_URL (as duas juntas).
let signer = BirdIdSigner::new(BirdIdConfig::from_env()?);

// 1. abre a autorização, pedindo um token de 7 dias
let auth = signer.begin_authorization("12345678900", 604800).await?;
// mostre auth.qr_code como QR code e auth.challenge (o titular confere o
// número no app); guarde a pendência auth.short_token → CPF de quem iniciou.
pendentes.insert(auth.short_token.clone(), "12345678900".to_owned());

// 2. handler do callback (POST no BIRDID_CALLBACK_URL). Devolve o status HTTP.
//    `Pendentes` é o seu armazenamento short_token → CPF (TTL de 5 a 10 min);
//    `get` devolve uma cópia do CPF.
async fn birdid_callback(signer: &BirdIdSigner, pendentes: &Pendentes, body: &[u8]) -> u16 {
    let Ok(callback) = serde_json::from_slice::<BirdIdCallback>(body) else {
        return 400;
    };
    let (short_token, token) = match callback.outcome() {
        BirdIdOutcome::Approved { short_token, token } => (short_token, token),
        // corpo incoerente: 400, sem mexer em nenhuma pendência
        _ => return 400,
    };
    // CPF guardado no passo 1 para este short_token, nunca do callback.
    // Só consulta (`get`): a pendência ainda não é removida.
    let Some(cpf) = pendentes.get(&short_token) else {
        return 200; // desconhecido ou já resolvido: não chama o Bird ID
    };
    // `exchange` prova o JWT e confere que o titular é esse CPF.
    // Erros vão para o log (o `Display` não traz JWT, token nem CPF) e
    // nunca são ecoados na resposta.
    match signer.exchange(&token, &cpf).await {
        Ok(access) => {
            // access.value vale access.expires_in segundos; guarde-o.
            pendentes.remove(&short_token);
            guardar_token(access);
            200
        }
        Err(SigningError::HolderMismatch) => {
            // outra pessoa escaneou: encerra a pendência como recusada
            pendentes.remove(&short_token);
            200
        }
        Err(err @ SigningError::Unauthorized(_)) => {
            // JWT falso ou expirado: a pendência CONTINUA pendente, porque o
            // callback verdadeiro ainda pode chegar
            tracing::warn!(error = %err, "birdid exchange rejeitado");
            401
        }
        Err(err) => {
            // rede, provedor: mantém a pendência
            tracing::warn!(error = %err, "birdid exchange falhou");
            502
        }
    }
}

// 3. assina: escolhe o certificado válido da conta, pede ao Bird ID as
//    assinaturas dos hashes numa chamada só, monta o PAdES localmente e
//    confere cada assinatura antes de devolver o PDF.
async fn assinar(
    signer: &BirdIdSigner,
    access: &AccessToken,
    pdf_bytes: Vec<u8>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut signed = signer
        .sign_documents(
            &access.value,
            vec![UnsignedDocument { id: "doc-1".into(), alias: "receita".into(), pdf_bytes }],
        )
        .await?;
    Ok(signed.remove(0).signed_pdf_bytes)
}
```

Pontos importantes:

- Remova a pendência só quando o `exchange` terminar com `Ok` ou
  `HolderMismatch`. Removê-la antes deixaria um callback forjado (JWT falso,
  `short_token` copiado do QR) queimar a autorização verdadeira. O primeiro
  resultado vence; callbacks repetidos caem no `200` de "desconhecido".
- `BirdIdOutcome::Approved` só diz que o corpo é coerente (o `shortToken` do
  JWT bate com o `short_token`); a assinatura do JWT não é verificável. Quem
  prova o JWT é o `exchange`.
- `push_dispatched: false` não é erro: o QR code continua valendo.
- O Bird ID **aceita assinar com certificado vencido**; a `BirdIdSigner`
  descarta os vencidos e os não RSA antes de pedir a assinatura. Sem nenhum
  válido, a assinatura falha com `ProviderError`.
- `InsufficientCredits` = o Bird ID recusou o uso do certificado por falta de
  créditos de assinatura do titular (ou sessão expirada: os dois dão o mesmo
  sinal).
- A assinatura sai com `/SubFilter /PBAD.PAdES`, igual à da Valid, e foi
  aprovada pelo verificador do ITI. Leitores genéricos (ex.: `pdfsig`) não
  reconhecem esse `SubFilter` e mostram "tipo desconhecido"; confira com
  [validar.iti.gov.br](https://validar.iti.gov.br) ou com `openssl cms -verify`.

Teste ao vivo, sem servidor: `cargo run -p themis-icp --example birdid_live --
<CPF>` sobe um listener mínimo para o callback (exponha com `ngrok http 8089`),
assina um PDF de teste e grava `signed-birdid.pdf`. Detalhes no cabeçalho de
[`examples/birdid_live.rs`](examples/birdid_live.rs).

## Outros PSCs: `pades` + `RawHashSigner`

O módulo `pades` não depende do Bird ID. Um PSC que só assina hashes (RSA
PKCS#1 v1.5 sobre SHA-256) entra implementando `RawHashSigner`; a biblioteca
prepara o PDF, monta os atributos assinados com a política AD-RB da ICP-Brasil,
confere cada assinatura com a chave pública do certificado e embute o CMS:

```rust
use themis_icp::pades::{self, HashRequest, PadesProfile, RawHashSigner, SignerCertificate};
use themis_icp::DocumentSigningError;

struct MeuPsc { /* cliente HTTP, token */ }

#[async_trait::async_trait]
impl RawHashSigner for MeuPsc {
    async fn sign_sha256(&self, reqs: &[HashRequest]) -> Result<Vec<Vec<u8>>, DocumentSigningError> {
        // uma assinatura por HashRequest, na mesma ordem (req.hash é o SHA-256)
        todo!()
    }
}

let cert = SignerCertificate::from_pem(&pem_do_psc)?;
let signed = pades::sign_documents(
    &MeuPsc { /* ... */ }, &cert, &PadesProfile::ICP_BRASIL_AD_RB,
    std::time::SystemTime::now(), documentos,
).await?;
let relatorio = themis_icp::verify_integrity(&signed[0].signed_pdf_bytes)?;
```

`PadesProfile::ETSI_CADES_AD_RB` grava `/ETSI.CAdES.detached` com a mesma
política, para leitores que não conhecem `PBAD.PAdES`.

## Configuração

`VidaasConfig::from_env()` lê `VIDAAS_CLIENT_ID`, `VIDAAS_CLIENT_SECRET` e
(opcional) `VIDAAS_BASE_URL`. Ou construa com `VidaasConfig::new(base_url,
client_id, client_secret)` (`SafeWebConfig::new` leva também a `callback_url`).
As URLs de produção são `VIDAAS_DEFAULT_BASE_URL` e `SAFEWEB_DEFAULT_BASE_URL`.
`BirdIdConfig::from_env()` lê as cinco `BIRDID_*` (veja [Bird ID](#bird-id)) ou
`BirdIdConfig::new(api_base_url, portal_url, client_id, client_secret,
callback_url)`; produção: `BIRDID_DEFAULT_BASE_URL` e
`BIRDID_DEFAULT_PORTAL_URL`.

Como obter as credenciais:
[VIDaaS](https://github.com/lcsavb/themis#cadastro-da-aplicação-no-valid-psc) ·
[SafeWeb](https://github.com/lcsavb/themis#cadastro-da-aplicação-na-safeweb)
(cadastro em [admin-safeid.safeweb.com.br](https://admin-safeid.safeweb.com.br/cadastro);
requer um certificado em nuvem SafeID) ·
[Bird ID](https://github.com/lcsavb/themis#cadastro-da-aplicação-no-bird-id)
(cadastro aberto pela API). Mudanças de cada versão no
[CHANGELOG](https://github.com/lcsavb/themis/blob/master/CHANGELOG.md).

## TLS

A feature padrão `rustls` usa rustls (aws-lc-rs) e valida os certificados
contra o armazenamento de CAs do sistema operacional (`rustls-platform-verifier`):
o host ou a imagem precisa ter as CAs instaladas. A alternativa é a feature
`native-tls` (`default-features = false, features = ["native-tls"]`).

## Multi-provedor

A trait `DocumentSigningPort` abstrai a assinatura; `VidaasSigner`,
`SafeWebSigner` e `BirdIdSigner` a implementam. `SigningDispatcher` roteia por
nome de provedor (`"vidaas"`, `"safeweb"` ou `"birdid"`, este registrado com
`with_birdid`).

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
- `SigningError::InsufficientCredits` (`DocumentSigningError::InsufficientCredits`
  na assinatura): Bird ID recusou o uso do certificado por falta de créditos
  (ou sessão expirada).

Sem `Rejection`: `SigningError::HolderMismatch` (Bird ID: o CPF autenticado na
troca não é o esperado) e `DocumentSigningError::InvalidDocument` (PDF de
entrada ilegível, criptografado ou não suportado pelo módulo `pades`).

O corpo pode trazer dados do titular: fica fora do `Display` e do `Debug`, e a
biblioteca não o registra em log (registra passo, status e tamanho, em `warn`).
Se quiser registrá-lo, mascare antes. Os `Display` são mensagens em português.

## Migração de `assinador` para `themis-icp`

Da 0.4 (`assinador`) para a 0.5 (`themis-icp`) só o nome mudou; a API e o
comportamento são os mesmos. O crate
`assinador` continua no crates.io na 0.4.0, mas as versões novas saem como
`themis-icp`. Duas formas de migrar:

- Trocar o caminho de importação: `themis-icp = "0.5"` no `Cargo.toml` e
  `use themis_icp::...` no lugar de `use assinador::...`.
- Manter o código como está, renomeando a dependência no `Cargo.toml`:

  ```toml
  assinador = { package = "themis-icp", version = "0.5" }
  ```

  O pacote baixado é o `themis-icp`, mas no código ele continua se chamando
  `assinador`.

O alvo dos logs (`tracing`) passa a ser `themis_icp` (antes `assinador`):
ajuste filtros como `RUST_LOG=assinador=debug` para `RUST_LOG=themis_icp=debug`.

## Migração de 0.3 para 0.4

Nada muda para quem usa só VIDaaS e SafeWeb, exceto o MSRV.

- MSRV **1.88** (`rust-version`). Com exatamente 1.88, fixe `aes` em 0.9.2
  (`cargo update -p aes --precise 0.9.2`): as versões 0.9.3+ (puxadas pelo
  `lopdf`) pedem 1.89. Alternativa: `incompatible-rust-versions = "fallback"`
  na seção `[resolver]` do `.cargo/config.toml`.
- Variantes novas: `SigningError::{HolderMismatch, InsufficientCredits}` e
  `DocumentSigningError::{InsufficientCredits, InvalidDocument}`. Os dois enums
  já eram `#[non_exhaustive]`: quem tem braço `_` no `match` não muda nada.
- `SigningDispatcher::with_birdid` registra o Bird ID; sem ele,
  `get_signer("birdid")` responde "Provedor não configurado".
- Novo módulo público `pades` (veja acima). Dependências novas: `lopdf`, `cms`,
  `der`, `x509-cert`, `spki`, `const-oid`, `rsa`.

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
