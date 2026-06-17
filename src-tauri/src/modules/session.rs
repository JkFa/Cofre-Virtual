//! Sessão do cofre aberto e auto-travamento por inatividade.
//!
//! O estado sensível (chave derivada + body em claro) vive AQUI, no backend,
//! protegido por um Mutex, e NUNCA é exposto ao frontend. O timer de
//! inatividade é AUTORITATIVO no backend: o frontend apenas reporta atividade
//! chamando `touch()`. Assim, pausar/quebrar o JS do frontend não impede o
//! travamento — quem decide e zera a chave é o Rust.

use crate::modules::container::{Header, VaultBody};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Estado de um cofre destravado.
pub struct OpenVault {
    pub path: String,
    pub header: Header,
    pub key: Zeroizing<[u8; 32]>,
    pub body: VaultBody,
    pub last_activity: Instant,
    pub idle_timeout: Duration,
}

impl OpenVault {
    pub fn new(
        path: String,
        header: Header,
        key: Zeroizing<[u8; 32]>,
        body: VaultBody,
        idle_secs: u64,
    ) -> Self {
        Self {
            path,
            header,
            key,
            body,
            last_activity: Instant::now(),
            idle_timeout: Duration::from_secs(idle_secs),
        }
    }

    /// Registra atividade do usuário, reiniciando a contagem de inatividade.
    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    /// Segundos restantes até o auto-travamento (0 se já expirou).
    pub fn seconds_remaining(&self) -> u64 {
        let elapsed = self.last_activity.elapsed();
        if elapsed >= self.idle_timeout {
            0
        } else {
            (self.idle_timeout - elapsed).as_secs()
        }
    }

    pub fn is_expired(&self) -> bool {
        self.last_activity.elapsed() >= self.idle_timeout
    }
}

// Observação sobre zeroização:
// `key` é Zeroizing<[u8;32]> -> zera ao dropar. Ao travar, basta substituir o
// Option<OpenVault> por None (drop) que a chave é limpa da memória. Os bytes
// dos arquivos no `body` também são liberados; para máxima higiene poderíamos
// envolver cada `FileEntry.data` em Zeroizing, ao custo de mais cópias.
