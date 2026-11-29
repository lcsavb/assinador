//! Autorizações Bird ID em andamento, em memória.
//!
//! Cada `short_token` emitido por `begin_authorization` fica guardado junto
//! com o CPF do titular (o contexto). O callback do Bird ID usa esse CPF na
//! troca do JWT e grava o resultado; o cliente o consome depois.
//!
//! Mesma semântica do armazenamento da SafeWeb (`crate::pending`): TTL de
//! `PENDING_TTL`, limite de `MAX_PENDING`, primeiro resultado vence e um
//! resultado final é removido ao ser lido. É um armazenamento próprio para não
//! alterar o da SafeWeb; só `StoreFull` e as constantes são reaproveitados.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub use crate::pending::StoreFull;
use crate::pending::{MAX_PENDING, PENDING_TTL};

/// Token de acesso obtido na troca do JWT do callback.
///
/// Sem `Debug` de propósito: o `access_token` é um segredo e não pode
/// aparecer em logs por acidente (`{:?}`).
#[derive(Clone, PartialEq, Eq)]
pub struct BirdIdApproval {
    pub access_token: String,
    /// Validade do token, em segundos.
    pub expires_in: u32,
}

/// Resultado de uma autorização Bird ID. Sem `Debug` (contém o token).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BirdIdPendingStatus {
    Pending,
    Approved(BirdIdApproval),
    Denied { reason: String },
}

/// Só a "forma" do status, sem dados — consultável sem expor o token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BirdIdPendingKind {
    Pending,
    Approved,
    Denied,
}

impl BirdIdPendingStatus {
    pub fn kind(&self) -> BirdIdPendingKind {
        match self {
            Self::Pending => BirdIdPendingKind::Pending,
            Self::Approved(_) => BirdIdPendingKind::Approved,
            Self::Denied { .. } => BirdIdPendingKind::Denied,
        }
    }
}

struct Entry {
    created: Instant,
    /// CPF do titular, usado na troca do JWT enquanto a pendência está aberta.
    cpf: String,
    status: BirdIdPendingStatus,
}

type Map = HashMap<String, Entry>;

#[derive(Clone)]
pub struct BirdIdPendingStore {
    inner: Arc<Mutex<Map>>,
    capacity: usize,
}

impl Default for BirdIdPendingStore {
    fn default() -> Self {
        Self::with_capacity(MAX_PENDING)
    }
}

impl BirdIdPendingStore {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::default(),
            capacity,
        }
    }

    fn with_map<R>(&self, f: impl FnOnce(&mut Map) -> R) -> R {
        // Nenhuma operação deixa o mapa inconsistente, então um lock
        // envenenado pode ser reaproveitado.
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, e| e.created.elapsed() < PENDING_TTL);
        f(&mut map)
    }

    /// Registra um `short_token` recém-emitido e o CPF do titular.
    ///
    /// Se o `short_token` já existir, a entrada é substituída (volta a
    /// `Pending`, com o novo CPF e um novo prazo). Na prática não acontece:
    /// o `short_token` é gerado pelo Bird ID a cada `start`.
    pub fn insert(&self, short_token: String, cpf: String) -> Result<(), StoreFull> {
        self.with_map(|m| {
            if m.len() >= self.capacity {
                return Err(StoreFull);
            }
            let entry = Entry {
                created: Instant::now(),
                cpf,
                status: BirdIdPendingStatus::Pending,
            };
            m.insert(short_token, entry);
            Ok(())
        })
    }

    /// Descarta um `short_token`.
    pub fn remove(&self, short_token: &str) {
        self.with_map(|m| m.remove(short_token));
    }

    /// CPF de uma pendência que ainda não tem resultado. `None` se o token é
    /// desconhecido, expirou ou já foi resolvido.
    pub fn pending_context(&self, short_token: &str) -> Option<String> {
        self.with_map(|m| match m.get(short_token)? {
            Entry {
                status: BirdIdPendingStatus::Pending,
                cpf,
                ..
            } => Some(cpf.clone()),
            _ => None,
        })
    }

    /// Grava o resultado. `false` se o token é desconhecido, se já tem
    /// resultado final (o primeiro resultado vence) ou se `status` é
    /// `Pending` (não é um resultado; a pendência e o CPF ficam intactos).
    pub fn resolve(&self, short_token: &str, status: BirdIdPendingStatus) -> bool {
        if status.kind() == BirdIdPendingKind::Pending {
            return false;
        }
        self.with_map(|m| match m.get_mut(short_token) {
            Some(Entry {
                status: slot @ BirdIdPendingStatus::Pending,
                cpf,
                ..
            }) => {
                *slot = status;
                // O CPF só serve para a troca; não o guardamos além dela
                // (`take` deixa uma `String` vazia e devolve o buffer ao
                // alocador; os bytes não são zerados, isso exigiria `zeroize`).
                drop(std::mem::take(cpf));
                true
            }
            _ => false,
        })
    }

    /// Consulta sem consumir. `None` se desconhecido ou expirado.
    pub fn kind(&self, short_token: &str) -> Option<BirdIdPendingKind> {
        self.with_map(|m| m.get(short_token).map(|e| e.status.kind()))
    }

    /// Consulta o token. `Pending` não é consumido; um resultado final
    /// (aprovado/negado) é removido ao ser lido, para não ser reutilizado.
    pub fn take(&self, short_token: &str) -> Option<BirdIdPendingStatus> {
        self.with_map(|m| match m.get(short_token)?.status {
            BirdIdPendingStatus::Pending => Some(BirdIdPendingStatus::Pending),
            _ => m.remove(short_token).map(|e| e.status),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approved(token: &str) -> BirdIdPendingStatus {
        BirdIdPendingStatus::Approved(BirdIdApproval {
            access_token: token.into(),
            expires_in: 3600,
        })
    }

    fn denied(reason: &str) -> BirdIdPendingStatus {
        BirdIdPendingStatus::Denied {
            reason: reason.into(),
        }
    }

    #[test]
    fn lifecycle_pending_resolved_consumed() {
        let store = BirdIdPendingStore::default();
        store.insert("s".into(), "cpf".into()).unwrap();
        assert!(store.take("s") == Some(BirdIdPendingStatus::Pending));
        assert!(store.resolve("s", approved("tok")));
        assert!(store.take("s") == Some(approved("tok")));
        assert!(store.take("s").is_none(), "final result is consumed once");
    }

    #[test]
    fn rejects_unknown_state() {
        let store = BirdIdPendingStore::default();
        assert!(!store.resolve("forged", denied("x")));
        assert!(store.take("forged").is_none());
        assert!(store.pending_context("forged").is_none());
    }

    #[test]
    fn second_result_does_not_overwrite() {
        let store = BirdIdPendingStore::default();
        store.insert("s".into(), "cpf".into()).unwrap();
        assert!(store.resolve("s", approved("first")));
        assert!(!store.resolve("s", denied("late")));
        assert!(store.take("s") == Some(approved("first")));
    }

    #[test]
    fn refuses_inserts_beyond_capacity() {
        let store = BirdIdPendingStore::with_capacity(1);
        store.insert("a".into(), "cpf".into()).unwrap();
        assert_eq!(store.insert("b".into(), "cpf".into()), Err(StoreFull));
        store.remove("a");
        store.insert("b".into(), "cpf".into()).unwrap();
    }

    #[test]
    fn context_is_available_only_while_pending() {
        let store = BirdIdPendingStore::default();
        assert_eq!(store.pending_context("s"), None);
        store.insert("s".into(), "12345678909".into()).unwrap();
        assert_eq!(store.pending_context("s").as_deref(), Some("12345678909"));
        assert!(store.resolve("s", denied("holder_mismatch")));
        assert_eq!(store.pending_context("s"), None);
    }

    #[test]
    fn kind_does_not_consume() {
        let store = BirdIdPendingStore::default();
        store.insert("s".into(), "cpf".into()).unwrap();
        assert_eq!(store.kind("s"), Some(BirdIdPendingKind::Pending));
        assert!(store.resolve("s", approved("tok")));
        assert_eq!(store.kind("s"), Some(BirdIdPendingKind::Approved));
        assert_eq!(store.kind("s"), Some(BirdIdPendingKind::Approved));
        assert!(store.take("s") == Some(approved("tok")));
        assert_eq!(store.kind("s"), None);
    }

    #[test]
    fn kind_of_denied_and_unknown() {
        let store = BirdIdPendingStore::default();
        assert_eq!(store.kind("nope"), None);
        store.insert("s".into(), "cpf".into()).unwrap();
        assert!(store.resolve("s", denied("holder_mismatch")));
        assert_eq!(store.kind("s"), Some(BirdIdPendingKind::Denied));
    }

    #[test]
    fn resolving_to_pending_is_refused_and_keeps_the_cpf() {
        let store = BirdIdPendingStore::default();
        store.insert("s".into(), "12345678909".into()).unwrap();
        assert!(!store.resolve("s", BirdIdPendingStatus::Pending));
        assert_eq!(store.pending_context("s").as_deref(), Some("12345678909"));
        assert!(store.resolve("s", approved("tok")));
    }

    #[test]
    fn pending_is_not_consumed_by_take() {
        let store = BirdIdPendingStore::default();
        store.insert("s".into(), "cpf".into()).unwrap();
        assert!(store.take("s") == Some(BirdIdPendingStatus::Pending));
        assert!(store.take("s") == Some(BirdIdPendingStatus::Pending));
        assert_eq!(store.pending_context("s").as_deref(), Some("cpf"));
    }
}
