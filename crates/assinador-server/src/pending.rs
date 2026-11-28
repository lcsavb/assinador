//! Autorizações SafeWeb em andamento, em memória.
//!
//! A SafeWeb entrega o resultado do push num callback HTTP, não num poll.
//! Guardamos cada `state` emitido por `/v1/safeweb/auth/start` por alguns
//! minutos, o callback preenche o resultado e o cliente o consome via poll.
//! Só aceitamos callbacks de `state` que este servidor emitiu.
//!
//! Por ser em memória, rode uma única instância (ou sessão fixa) e saiba que
//! um restart descarta autorizações pendentes — basta disparar outro push.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Tempo máximo entre o push e o consumo do resultado.
pub const PENDING_TTL: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingStatus {
    Pending,
    Approved { identifier_ca: String, expiration_date: Option<String> },
    Denied { reason: String },
}

#[derive(Clone, Default)]
pub struct PendingStore {
    inner: Arc<Mutex<HashMap<String, (Instant, PendingStatus)>>>,
}

impl PendingStore {
    fn with_map<R>(&self, f: impl FnOnce(&mut HashMap<String, (Instant, PendingStatus)>) -> R) -> R {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (created, _)| created.elapsed() < PENDING_TTL);
        f(&mut map)
    }

    /// Registra um `state` recém-emitido.
    pub fn insert(&self, state: String) {
        self.with_map(|m| m.insert(state, (Instant::now(), PendingStatus::Pending)));
    }

    /// Grava o resultado do callback. `false` se o `state` não é conhecido.
    pub fn resolve(&self, state: &str, status: PendingStatus) -> bool {
        self.with_map(|m| match m.get_mut(state) {
            Some((_, slot)) => {
                *slot = status;
                true
            }
            None => false,
        })
    }

    /// Consulta o `state`. Um resultado final (aprovado/negado) é removido ao
    /// ser lido, para não ser reutilizado. `None` se desconhecido ou expirado.
    pub fn take(&self, state: &str) -> Option<PendingStatus> {
        self.with_map(|m| match m.get(state)?.1 {
            PendingStatus::Pending => Some(PendingStatus::Pending),
            _ => m.remove(state).map(|(_, s)| s),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_pending_resolved_consumed() {
        let store = PendingStore::default();
        store.insert("s".into());
        assert_eq!(store.take("s"), Some(PendingStatus::Pending));
        let approved = PendingStatus::Approved { identifier_ca: "ica".into(), expiration_date: None };
        assert!(store.resolve("s", approved.clone()));
        assert_eq!(store.take("s"), Some(approved));
        assert_eq!(store.take("s"), None, "final result is consumed once");
    }

    #[test]
    fn rejects_unknown_state() {
        let store = PendingStore::default();
        assert!(!store.resolve("forged", PendingStatus::Denied { reason: "x".into() }));
        assert_eq!(store.take("forged"), None);
    }
}
