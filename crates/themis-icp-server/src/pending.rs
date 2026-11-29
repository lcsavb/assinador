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

/// Limite de autorizações simultâneas (protege a memória contra abuso).
pub const MAX_PENDING: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingStatus {
    Pending,
    Approved {
        identifier_ca: String,
        expiration_date: Option<String>,
        serial_number: Option<String>,
    },
    Denied { reason: String },
}

/// O armazenamento atingiu `MAX_PENDING`.
#[derive(Debug, PartialEq, Eq)]
pub struct StoreFull;

type Map = HashMap<String, (Instant, PendingStatus)>;

#[derive(Clone)]
pub struct PendingStore {
    inner: Arc<Mutex<Map>>,
    capacity: usize,
}

impl Default for PendingStore {
    fn default() -> Self {
        Self::with_capacity(MAX_PENDING)
    }
}

impl PendingStore {
    pub fn with_capacity(capacity: usize) -> Self {
        Self { inner: Arc::default(), capacity }
    }

    fn with_map<R>(&self, f: impl FnOnce(&mut Map) -> R) -> R {
        // Nenhuma operação deixa o mapa inconsistente, então um lock
        // envenenado pode ser reaproveitado.
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (created, _)| created.elapsed() < PENDING_TTL);
        f(&mut map)
    }

    /// Registra um `state` recém-emitido.
    pub fn insert(&self, state: String) -> Result<(), StoreFull> {
        self.with_map(|m| {
            if m.len() >= self.capacity {
                return Err(StoreFull);
            }
            m.insert(state, (Instant::now(), PendingStatus::Pending));
            Ok(())
        })
    }

    /// Descarta um `state` (ex.: o push falhou).
    pub fn remove(&self, state: &str) {
        self.with_map(|m| m.remove(state));
    }

    /// Grava o resultado do callback. `false` se o `state` não é conhecido ou
    /// já tem resultado final (um segundo callback não sobrescreve o primeiro).
    pub fn resolve(&self, state: &str, status: PendingStatus) -> bool {
        self.with_map(|m| match m.get_mut(state) {
            Some((_, slot @ PendingStatus::Pending)) => {
                *slot = status;
                true
            }
            _ => false,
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

    fn approved(ica: &str) -> PendingStatus {
        PendingStatus::Approved { identifier_ca: ica.into(), expiration_date: None, serial_number: None }
    }

    #[test]
    fn lifecycle_pending_resolved_consumed() {
        let store = PendingStore::default();
        store.insert("s".into()).unwrap();
        assert_eq!(store.take("s"), Some(PendingStatus::Pending));
        assert!(store.resolve("s", approved("ica")));
        assert_eq!(store.take("s"), Some(approved("ica")));
        assert_eq!(store.take("s"), None, "final result is consumed once");
    }

    #[test]
    fn rejects_unknown_state() {
        let store = PendingStore::default();
        assert!(!store.resolve("forged", PendingStatus::Denied { reason: "x".into() }));
        assert_eq!(store.take("forged"), None);
    }

    #[test]
    fn second_callback_does_not_overwrite() {
        let store = PendingStore::default();
        store.insert("s".into()).unwrap();
        assert!(store.resolve("s", approved("first")));
        assert!(!store.resolve("s", PendingStatus::Denied { reason: "late".into() }));
        assert_eq!(store.take("s"), Some(approved("first")));
    }

    #[test]
    fn refuses_inserts_beyond_capacity() {
        let store = PendingStore::with_capacity(1);
        store.insert("a".into()).unwrap();
        assert_eq!(store.insert("b".into()), Err(StoreFull));
        store.remove("a");
        store.insert("b".into()).unwrap();
    }
}
