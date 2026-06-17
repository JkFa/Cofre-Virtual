//! Núcleo criptográfico do cofre.
//!
//! DECISÕES DE SEGURANÇA (resumo):
//! - KDF: Argon2id (resistente a GPU/ASIC e a ataques de canal lateral).
//! - Cifra: ChaCha20-Poly1305 (AEAD — confidencialidade + autenticidade).
//! - Combinação senha+keyfile: feita ANTES do Argon2id via HKDF, de modo que
//!   sem o keyfile o material de entrada do KDF fica incompleto e a chave
//!   correta nunca é derivada (verdadeiro 2FA "sabe + tem").
//! - Segredos (senha, material de keyfile, chave) são limpos da memória com
//!   `zeroize` assim que saem de escopo.
//! - Toda aleatoriedade vem de `OsRng` (CSPRNG do sistema operacional).

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// Tamanhos fixos (em bytes) usados no formato do container.
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12; // ChaCha20-Poly1305 usa nonce de 96 bits.
pub const KEY_LEN: usize = 32; // Chave de 256 bits.

/// Parâmetros do Argon2id. Persistidos nos metadados para que o cofre possa
/// ser aberto mesmo que os padrões mudem em versões futuras.
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct KdfParams {
    pub m_cost: u32, // memória em KiB
    pub t_cost: u32, // iterações
    pub p_cost: u32, // paralelismo
}

impl Default for KdfParams {
    fn default() -> Self {
        // ~64 MiB, 3 passes, 1 lane: equilíbrio razoável para desktop em 2025.
        Self {
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

/// Erros criptográficos. Mensagens propositalmente genéricas para não vazar
/// informação sobre *por que* a abertura falhou (senha errada vs. adulteração).
#[derive(Debug)]
pub enum CryptoError {
    Kdf,
    Decrypt,
    Encrypt,
    Rng,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Kdf => write!(f, "falha ao derivar a chave"),
            CryptoError::Decrypt => write!(f, "senha/keyfile incorretos ou dados corrompidos"),
            CryptoError::Encrypt => write!(f, "falha ao criptografar"),
            CryptoError::Rng => write!(f, "falha ao gerar dados aleatórios"),
        }
    }
}
impl std::error::Error for CryptoError {}

/// Gera `n` bytes aleatórios de um CSPRNG.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, CryptoError> {
    let mut buf = vec![0u8; n];
    // OsRng (rand 0.8) lê do CSPRNG do SO; fill_bytes entra em pânico apenas em
    // falha catastrófica do SO. Usamos try_fill_bytes para tratar como erro.
    OsRng
        .try_fill_bytes(&mut buf)
        .map_err(|_| CryptoError::Rng)?;
    Ok(buf)
}

/// Deriva um valor estável de 32 bytes a partir do CONTEÚDO de um keyfile.
/// Usar hash (e não o arquivo bruto) dá um comprimento fixo e não revela o
/// conteúdo do keyfile. O buffer de entrada é zerado pelo chamador.
pub fn keyfile_digest(contents: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(contents);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Combina senha + (opcional) digest do keyfile em um único "segredo de
/// entrada" para o Argon2id, usando HKDF-SHA256.
///
/// Sem o keyfile correto, o IKM muda e a chave derivada será diferente —
/// logo a tag AEAD não validará. É isto que torna o keyfile um segundo fator
/// obrigatório de verdade.
fn combine_secret(password: &[u8], keyfile: Option<&[u8; 32]>) -> Zeroizing<Vec<u8>> {
    // IKM = senha || keyfile_digest (quando presente).
    let mut ikm = Zeroizing::new(Vec::with_capacity(password.len() + 32));
    ikm.extend_from_slice(password);
    if let Some(kf) = keyfile {
        ikm.extend_from_slice(kf);
    }

    // HKDF-extract/expand para 32 bytes, com info de domínio.
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut okm = Zeroizing::new(vec![0u8; 32]);
    // expand não falha para 32 bytes; em caso impossível, retornamos zeros que
    // serão rejeitados adiante pela falha de descriptografia.
    let _ = hk.expand(b"cofre-virtual/v1/secret", &mut okm);
    okm
}

/// Deriva a chave AEAD de 32 bytes a partir de senha (+keyfile), salt e
/// parâmetros do Argon2id.
pub fn derive_key(
    password: &[u8],
    keyfile: Option<&[u8; 32]>,
    salt: &[u8],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let secret = combine_secret(password, keyfile);

    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| CryptoError::Kdf)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(&secret, salt, key.as_mut())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(key)
}

/// Criptografa `plaintext` com a chave dada. Gera um nonce aleatório novo a
/// cada chamada (NUNCA reutilizado) e o retorna junto do ciphertext.
/// `aad` (dados associados autenticados) liga o ciphertext aos metadados.
pub fn encrypt(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; NONCE_LEN]), CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|_| CryptoError::Rng)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ct = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Encrypt)?;
    Ok((ct, nonce_bytes))
}

/// Descriptografa e verifica a tag AEAD. Falha (Decrypt) se a chave estiver
/// errada (senha/keyfile incorretos) OU se os dados/aad tiverem sido
/// adulterados — sem distinguir os casos.
pub fn decrypt(
    key: &[u8; KEY_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    let pt = cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

/// Gera um novo keyfile aleatório (32 bytes) — material forte de alta entropia.
/// O chamador grava em disco; o conteúdo bruto deve ser zerado após uso.
pub fn generate_keyfile() -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    Ok(Zeroizing::new(random_bytes(32)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_password_only() {
        let salt = random_bytes(SALT_LEN).unwrap();
        let p = KdfParams::default();
        let key = derive_key(b"senha-correta", None, &salt, &p).unwrap();
        let aad = b"metadados";
        let (ct, nonce) = encrypt(&key, b"segredo", aad).unwrap();
        let pt = decrypt(&key, &nonce, &ct, aad).unwrap();
        assert_eq!(&pt[..], b"segredo");
    }

    #[test]
    fn wrong_password_fails() {
        let salt = random_bytes(SALT_LEN).unwrap();
        let p = KdfParams::default();
        let key = derive_key(b"senha-correta", None, &salt, &p).unwrap();
        let (ct, nonce) = encrypt(&key, b"segredo", b"aad").unwrap();
        let bad = derive_key(b"senha-errada", None, &salt, &p).unwrap();
        assert!(decrypt(&bad, &nonce, &ct, b"aad").is_err());
    }

    #[test]
    fn keyfile_is_required_second_factor() {
        let salt = random_bytes(SALT_LEN).unwrap();
        let p = KdfParams::default();
        let kf = keyfile_digest(b"conteudo-do-keyfile");
        let key = derive_key(b"senha", Some(&kf), &salt, &p).unwrap();
        let (ct, nonce) = encrypt(&key, b"segredo", b"aad").unwrap();
        // Senha certa, SEM keyfile -> deve falhar.
        let only_pw = derive_key(b"senha", None, &salt, &p).unwrap();
        assert!(decrypt(&only_pw, &nonce, &ct, b"aad").is_err());
    }
}
