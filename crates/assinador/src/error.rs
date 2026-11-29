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
    #[error("Não autorizado pelo provedor de assinatura")]
    Unauthorized,
    /// O provedor respondeu com um status HTTP de erro.
    #[error("{0}")]
    Rejected(Rejection),
}

/// Resposta HTTP de erro do provedor de assinatura.
///
/// O corpo pode trazer dados do titular (CPF, nome) e por isso fica fora do
/// `Display` e do `Debug`: quem quiser registrá-lo lê `body` e o mascara.
#[derive(Clone, Error)]
#[error("Provedor de assinatura recusou {step} (HTTP {status})")]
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

impl SigningError {
    /// Falha de transporte. A URL sai do erro do `reqwest` porque a de
    /// `authorize` traz `login_hint=<CPF>` e o `client_id`.
    pub(crate) fn network(step: &'static str, err: reqwest::Error) -> Self {
        tracing::warn!(step, error = %err.without_url(), "signing provider request failed");
        Self::NetworkError
    }

    /// Status HTTP de erro. O log leva só passo, status e tamanho do corpo.
    pub(crate) fn rejected(step: &'static str, status: reqwest::StatusCode, body: String) -> Self {
        tracing::warn!(step, status = status.as_u16(), body_len = body.len(), "signing provider rejected request");
        Self::Rejected(Rejection { step, status: status.as_u16(), body })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::filter::Targets;
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    /// Grava os logs emitidos (nesta thread) enquanto `f` roda.
    pub(crate) async fn capture_logs<F: std::future::Future>(f: F) -> (F::Output, String) {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let writer = buf.clone();
        // Só os logs deste crate: os de hyper/reqwest dependem do filtro de
        // quem consome.
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish()
            .with(Targets::new().with_target("assinador", tracing::Level::TRACE));
        let _guard = tracing::subscriber::set_default(subscriber);
        let out = f.await;
        let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        (out, logs)
    }

    #[test]
    fn displays_portuguese_messages() {
        assert_eq!(
            SigningError::Unauthorized.to_string(),
            "Não autorizado pelo provedor de assinatura"
        );
        assert_eq!(
            SigningError::BadRequest("hash inválido".into()).to_string(),
            "hash inválido"
        );
    }

    #[test]
    fn rejection_hides_body_from_display_and_debug() {
        let err = SigningError::Rejected(Rejection { step: "token", status: 400, body: "CPF 12345678900".into() });
        assert_eq!(err.to_string(), "Provedor de assinatura recusou token (HTTP 400)");
        assert!(!format!("{err:?}").contains("12345678900"), "{err:?}");
    }

    #[tokio::test]
    async fn network_error_never_carries_the_url() {
        // Porta fechada: a conexão falha e o erro do reqwest traz a URL inteira.
        let url = "http://127.0.0.1:1/v0/oauth/authorize?client_id=cid-secreto&login_hint=12345678900";
        let reqwest_err = reqwest::get(url).await.unwrap_err();
        let (err, logs) = capture_logs(async { SigningError::network("authorize", reqwest_err) }).await;
        assert!(logs.contains("authorize"), "{logs}");
        for text in [err.to_string(), format!("{err:?}"), logs] {
            assert!(!text.contains("12345678900") && !text.contains("cid-secreto"), "{text}");
        }
    }
}
