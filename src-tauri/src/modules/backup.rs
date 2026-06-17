//! Backup do cofre.
//!
//! IMPORTANTE: o backup é uma cópia do arquivo `.vault` que JÁ está
//! criptografado — nunca há dados em texto claro envolvidos. Após copiar,
//! verificamos a integridade comparando o hash SHA-256 de origem e destino.

use crate::modules::container::VaultError;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn sha256_file(path: &Path) -> Result<Vec<u8>, VaultError> {
    let data = std::fs::read(path).map_err(|e| VaultError::Io(e.to_string()))?;
    let mut h = Sha256::new();
    h.update(&data);
    Ok(h.finalize().to_vec())
}

/// Copia `src` para `dest`, depois confere que os hashes batem.
pub fn backup_to(src: &str, dest: &str) -> Result<(), VaultError> {
    std::fs::copy(src, dest).map_err(|e| VaultError::Io(e.to_string()))?;
    let a = sha256_file(Path::new(src))?;
    let b = sha256_file(Path::new(dest))?;
    if a != b {
        return Err(VaultError::Io("backup corrompido (hash divergente)".into()));
    }
    Ok(())
}

/// Cria um backup automático ao lado do cofre, com timestamp, antes de uma
/// operação destrutiva. Retorna o caminho do backup criado.
pub fn auto_backup(vault_path: &str) -> Result<String, VaultError> {
    if !Path::new(vault_path).exists() {
        // Cofre ainda não persistido: nada a preservar.
        return Ok(String::new());
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dest = format!("{vault_path}.{ts}.bak");
    backup_to(vault_path, &dest)?;
    Ok(dest)
}
