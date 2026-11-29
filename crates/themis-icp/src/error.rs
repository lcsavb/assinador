//! Erro próprio dos clientes de assinatura ICP-Brasil (portado do rx).

use std::fmt;

use thiserror::Error;

#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum SigningError {
    #[error("Erro de configuração da assinatura: {0}")]
    ConfigError(String),
    #[error("Erro de comunicação com o provedor de assinatura")]
    NetworkError,
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    ValidationError(String),
    /// Credencial recusada: as do cliente (VIDaaS `client_token` com 400, 401
    /// ou 403) ou o token do titular (SafeWeb 401/403). A `Rejection` traz o
    /// corpo para quem quiser registrá-lo mascarado.
    #[error("Não autorizado pelo provedor de assinatura")]
    Unauthorized(Rejection),
    /// SafeWeb `pwd_authorize`: senha do certificado, ou segundo fator
    /// concatenado a ela, incorreta. O titular pode tentar de novo.
    #[error("Senha do certificado incorreta")]
    WrongPassword(Rejection),
    /// O provedor respondeu com um status HTTP de erro.
    #[error("{0}")]
    Rejected(Rejection),
    /// Bird ID: o CPF devolvido na troca do token não é o do titular esperado
    /// (outra pessoa escaneou o QR code).
    #[error("O certificado autenticado não pertence ao CPF informado")]
    HolderMismatch,
    /// Bird ID recusou o uso da chave (`certificate-discovery` ou `signature`)
    /// com o sinal provisório de falta de créditos; um token expirado pode dar
    /// o mesmo sinal, daí a mensagem citar as duas causas.
    #[error("O Bird ID recusou o uso do certificado: créditos de assinatura vencidos ou insuficientes (ou sessão expirada)")]
    InsufficientCredits(Rejection),
}

/// Resposta HTTP de erro do provedor de assinatura.
///
/// O corpo pode trazer dados do titular (CPF, nome) e por isso fica fora do
/// `Display` e do `Debug`: quem quiser registrá-lo lê `body` e o mascara.
#[derive(Clone, Error)]
#[error("Provedor de assinatura recusou {step} (HTTP {status})")]
#[non_exhaustive]
pub struct Rejection {
    /// Passo da API que falhou (ex.: `"token"`, `"pades-signature/start"`).
    pub step: &'static str,
    pub status: u16,
    pub body: String,
}

impl fmt::Debug for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rejection")
            .field("step", &self.step)
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Rejection {
    /// Monta uma recusa; útil nos testes de quem consome o crate.
    pub fn new(step: &'static str, status: u16, body: impl Into<String>) -> Self {
        Self { step, status, body: body.into() }
    }

    /// Status HTTP de erro. O log leva só passo, status e tamanho do corpo.
    pub(crate) fn logged(step: &'static str, status: reqwest::StatusCode, body: String) -> Self {
        tracing::warn!(step, status = status.as_u16(), body_len = body.len(), "signing provider rejected request");
        Self::new(step, status.as_u16(), body)
    }
}

impl SigningError {
    /// Falha de transporte. A URL sai do erro do `reqwest` porque a de
    /// `authorize` traz `login_hint=<CPF>` e o `client_id`.
    pub(crate) fn network(step: &'static str, err: reqwest::Error) -> Self {
        tracing::warn!(step, error = %err.without_url(), "signing provider request failed");
        Self::NetworkError
    }

    pub(crate) fn rejected(step: &'static str, status: reqwest::StatusCode, body: String) -> Self {
        Self::Rejected(Rejection::logged(step, status, body))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::io::Write;
    use std::sync::Once;

    use tracing_subscriber::filter::Targets;
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    thread_local! {
        /// Buffer da captura em andamento nesta thread (`None` = descarta).
        static CAPTURE: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }

    /// Escreve no buffer da thread atual, se houver captura em andamento.
    struct ThreadBuf;
    impl Write for ThreadBuf {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            CAPTURE.with(|c| {
                if let Some(buf) = c.borrow_mut().as_mut() {
                    buf.extend_from_slice(data);
                }
            });
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Grava os logs emitidos (nesta thread) enquanto `f` roda.
    ///
    /// Um subscriber **global**, instalado uma vez: com `set_default` por teste,
    /// os testes em paralelo recalculam o cache de interest e o nível máximo
    /// globais do `tracing` e, às vezes, um evento capturado se perdia.
    pub(crate) async fn capture_logs<F: std::future::Future>(f: F) -> (F::Output, String) {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            // Só os logs deste crate: os de hyper/reqwest dependem do filtro de
            // quem consome.
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(|| ThreadBuf)
                .finish()
                .with(Targets::new().with_target("themis_icp", tracing::Level::TRACE));
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
        CAPTURE.with(|c| *c.borrow_mut() = Some(Vec::new()));
        let out = f.await;
        let logs = CAPTURE.with(|c| c.borrow_mut().take()).unwrap_or_default();
        (out, String::from_utf8(logs).unwrap())
    }

    #[test]
    fn displays_portuguese_messages_without_the_body() {
        let rejection = || Rejection::new("pwd_authorize", 401, "CPF 12345678900");
        assert_eq!(
            SigningError::Unauthorized(rejection()).to_string(),
            "Não autorizado pelo provedor de assinatura"
        );
        assert_eq!(SigningError::WrongPassword(rejection()).to_string(), "Senha do certificado incorreta");
        assert!(!format!("{:?}", SigningError::WrongPassword(rejection())).contains("12345678900"));
        assert_eq!(
            SigningError::BadRequest("hash inválido".into()).to_string(),
            "hash inválido"
        );
    }

    #[test]
    fn displays_birdid_messages_without_the_body() {
        assert_eq!(
            SigningError::HolderMismatch.to_string(),
            "O certificado autenticado não pertence ao CPF informado"
        );
        let err = SigningError::InsufficientCredits(Rejection::new("signature", 401, "CPF 12345678900"));
        assert_eq!(
            err.to_string(),
            "O Bird ID recusou o uso do certificado: créditos de assinatura vencidos ou insuficientes (ou sessão expirada)"
        );
        assert!(!format!("{err:?}").contains("12345678900"), "{err:?}");
    }

    #[test]
    fn rejection_hides_body_from_display_and_debug() {
        let err = SigningError::Rejected(Rejection::new("token", 400, "CPF 12345678900"));
        assert_eq!(err.to_string(), "Provedor de assinatura recusou token (HTTP 400)");
        assert!(!format!("{err:?}").contains("12345678900"), "{err:?}");
    }

    #[tokio::test]
    async fn network_error_never_carries_the_url() {
        // Porta fechada: a conexão falha e o erro do reqwest traz a URL inteira.
        let url = "http://127.0.0.1:1/v0/oauth/authorize?client_id=cid-secreto&login_hint=12345678900";
        // Sem proxy: um HTTP_PROXY no ambiente responderia no lugar da porta.
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let reqwest_err = client.get(url).send().await.unwrap_err();
        let (err, logs) = capture_logs(async { SigningError::network("authorize", reqwest_err) }).await;
        assert!(logs.contains("authorize"), "{logs}");
        for text in [err.to_string(), format!("{err:?}"), logs] {
            assert!(!text.contains("12345678900") && !text.contains("cid-secreto"), "{text}");
        }
    }
}
