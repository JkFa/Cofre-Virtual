//! Formato e manipulação do container `.vault`.
//!
//! LAYOUT DO ARQUIVO `.vault` (tudo em little-endian):
//!   [0..4)   MAGIC = b"CVLT"
//!   [4]      versão do formato (u8) = 1
//!   [5..7)   reservado (u16 = 0)
//!   [7..11)  tamanho do cabeçalho de metadados em claro (u32)
//!   [11..]   cabeçalho de metadados em CLARO (JSON): salt, params do KDF,
//!            nonce do payload, flag de keyfile exigido, versão.
//!   depois   payload CRIPTOGRAFADO (ChaCha20-Poly1305): contém o JSON do
//!            "miolo" do cofre — o índice de arquivos e os bytes de cada um.
//!
//! O cabeçalho em claro NÃO contém segredos; serve apenas para derivar a chave
//! e validar a tag. Ele é usado como AAD, ligando o ciphertext aos metadados
//! (impede troca de salt/params por um atacante sem invalidar a tag).

use crate::modules::crypto::{self, CryptoError, KdfParams, NONCE_LEN, SALT_LEN};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"CVLT";
const FORMAT_VERSION: u8 = 1;

#[derive(Debug)]
pub enum VaultError {
    Io(String),
    Format,
    Crypto(CryptoError),
    NotFound,
    Serde,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::Io(e) => write!(f, "erro de E/S: {e}"),
            VaultError::Format => write!(f, "arquivo de cofre inválido ou corrompido"),
            VaultError::Crypto(e) => write!(f, "{e}"),
            VaultError::NotFound => write!(f, "arquivo não encontrado no cofre"),
            VaultError::Serde => write!(f, "falha ao processar dados do cofre"),
        }
    }
}
impl std::error::Error for VaultError {}
impl From<CryptoError> for VaultError {
    fn from(e: CryptoError) -> Self {
        VaultError::Crypto(e)
    }
}

/// Cabeçalho em CLARO (não-secreto). Persistido como JSON antes do payload.
#[derive(Serialize, Deserialize, Clone)]
pub struct Header {
    pub version: u8,
    pub salt: Vec<u8>,
    pub kdf: KdfParams,
    pub nonce: Vec<u8>,
    pub keyfile_required: bool,
}

/// Uma entrada de arquivo guardada no cofre.
#[derive(Serialize, Deserialize, Clone)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    pub added_at: u64, // epoch segundos
    #[serde(with = "b64")]
    pub data: Vec<u8>, // bytes do arquivo (já dentro da região criptografada)
}

/// Miolo do cofre (fica inteiramente dentro do payload criptografado).
#[derive(Serialize, Deserialize, Default)]
pub struct VaultBody {
    pub files: Vec<FileEntry>,
}

impl VaultBody {
    pub fn list_meta(&self) -> Vec<FileMeta> {
        self.files
            .iter()
            .map(|f| FileMeta {
                name: f.name.clone(),
                size: f.size,
                added_at: f.added_at,
            })
            .collect()
    }
}

/// Metadados de um arquivo expostos ao frontend (SEM os bytes).
#[derive(Serialize, Clone)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
    pub added_at: u64,
}

/// Serializa o Header em JSON.
fn header_json(h: &Header) -> Result<Vec<u8>, VaultError> {
    serde_json::to_vec(h).map_err(|_| VaultError::Serde)
}

/// Monta os bytes completos do arquivo .vault dado o header e o payload cifrado.
fn assemble(header_bytes: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(11 + header_bytes.len() + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&0u16.to_le_bytes()); // reservado
    out.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(ciphertext);
    out
}

/// Lê os bytes de um .vault e separa header (claro) + ciphertext.
fn split(bytes: &[u8]) -> Result<(Header, Vec<u8>, Vec<u8>), VaultError> {
    if bytes.len() < 11 || &bytes[0..4] != MAGIC || bytes[4] != FORMAT_VERSION {
        return Err(VaultError::Format);
    }
    let hlen = u32::from_le_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]) as usize;
    let header_start: usize = 11;
    let header_end = header_start.checked_add(hlen).ok_or(VaultError::Format)?;
    if bytes.len() < header_end {
        return Err(VaultError::Format);
    }
    let header_bytes = bytes[header_start..header_end].to_vec();
    let header: Header =
        serde_json::from_slice(&header_bytes).map_err(|_| VaultError::Format)?;
    let ciphertext = bytes[header_end..].to_vec();
    Ok((header, header_bytes, ciphertext))
}

/// Cria um novo cofre vazio (em memória) e devolve os bytes do arquivo .vault.
/// `keyfile_digest` deve ser Some quando o cofre exige keyfile.
pub fn create_vault(
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
) -> Result<Vec<u8>, VaultError> {
    let salt = crypto::random_bytes(SALT_LEN)?;
    let kdf = KdfParams::default();
    let key = crypto::derive_key(password, keyfile_digest, &salt, &kdf)?;

    let body = VaultBody::default();
    let body_json = serde_json::to_vec(&body).map_err(|_| VaultError::Serde)?;

    // Header preliminar (nonce preenchido após encrypt) para servir de AAD.
    let mut header = Header {
        version: FORMAT_VERSION,
        salt,
        kdf,
        nonce: vec![0u8; NONCE_LEN],
        keyfile_required: keyfile_digest.is_some(),
    };
    // AAD = header SEM o nonce final (usamos um header com nonce zerado de forma
    // determinística). Para simplicidade e robustez, usamos como AAD o JSON do
    // header com nonce zerado; ao abrir reconstruímos igual.
    let aad = header_json(&header)?;
    let (ct, nonce) = crypto::encrypt(&*key, &body_json, &aad)?;
    header.nonce = nonce.to_vec();

    let header_bytes = header_json(&header)?;
    Ok(assemble(&header_bytes, &ct))
}

/// Abre um cofre: deriva a chave, valida a tag e devolve (Header, VaultBody).
/// Falha de forma indistinta para senha errada / keyfile errado / adulteração.
pub fn open_vault(
    bytes: &[u8],
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
) -> Result<(Header, VaultBody, Zeroizing<[u8; 32]>), VaultError> {
    let (header, _hbytes, ciphertext) = split(bytes)?;
    let key = crypto::derive_key(password, keyfile_digest, &header.salt, &header.kdf)?;

    // Reconstrói o AAD: header com nonce zerado (idêntico ao usado no encrypt).
    let mut aad_header = header.clone();
    aad_header.nonce = vec![0u8; NONCE_LEN];
    let aad = header_json(&aad_header)?;

    let mut nonce = [0u8; NONCE_LEN];
    if header.nonce.len() != NONCE_LEN {
        return Err(VaultError::Format);
    }
    nonce.copy_from_slice(&header.nonce);

    let pt = crypto::decrypt(&*key, &nonce, &ciphertext, &aad)?;
    let body: VaultBody = serde_json::from_slice(&pt).map_err(|_| VaultError::Serde)?;
    Ok((header, body, key))
}

/// Re-sela um cofre já aberto (mesma chave/salt/params) com um body atualizado,
/// gerando um nonce NOVO. Usado após adicionar/remover arquivos.
pub fn seal_vault(
    header: &Header,
    key: &[u8; 32],
    body: &VaultBody,
) -> Result<Vec<u8>, VaultError> {
    let body_json = serde_json::to_vec(body).map_err(|_| VaultError::Serde)?;

    let mut aad_header = header.clone();
    aad_header.nonce = vec![0u8; NONCE_LEN];
    let aad = header_json(&aad_header)?;

    let (ct, nonce) = crypto::encrypt(key, &body_json, &aad)?;
    let mut new_header = header.clone();
    new_header.nonce = nonce.to_vec();
    let header_bytes = header_json(&new_header)?;
    Ok(assemble(&header_bytes, &ct))
}

/// Re-deriva a chave com nova senha/keyfile (novo salt) e re-cifra o body.
/// Usado em "trocar senha" e "gerenciar keyfile".
pub fn rekey_vault(
    body: &VaultBody,
    new_password: &[u8],
    new_keyfile_digest: Option<&[u8; 32]>,
) -> Result<Vec<u8>, VaultError> {
    let salt = crypto::random_bytes(SALT_LEN)?;
    let kdf = KdfParams::default();
    let key = crypto::derive_key(new_password, new_keyfile_digest, &salt, &kdf)?;

    let mut header = Header {
        version: FORMAT_VERSION,
        salt,
        kdf,
        nonce: vec![0u8; NONCE_LEN],
        keyfile_required: new_keyfile_digest.is_some(),
    };
    let body_json = serde_json::to_vec(body).map_err(|_| VaultError::Serde)?;
    let aad = header_json(&header)?;
    let (ct, nonce) = crypto::encrypt(&*key, &body_json, &aad)?;
    header.nonce = nonce.to_vec();
    let header_bytes = header_json(&header)?;
    Ok(assemble(&header_bytes, &ct))
}

/// Lê apenas o cabeçalho claro de um .vault (para saber se exige keyfile antes
/// de pedir a senha, por exemplo).
pub fn peek_header(bytes: &[u8]) -> Result<Header, VaultError> {
    let (header, _h, _c) = split(bytes)?;
    Ok(header)
}

/// Helper de (de)serialização base64 para campos `Vec<u8>` grandes em JSON.
mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::crypto::keyfile_digest;

    #[test]
    fn create_open_roundtrip() {
        let bytes = create_vault(b"senha123", None).unwrap();
        let (_h, body, _k) = open_vault(&bytes, b"senha123", None).unwrap();
        assert_eq!(body.files.len(), 0);
        assert!(open_vault(&bytes, b"errada", None).is_err());
    }

    #[test]
    fn add_file_and_reseal() {
        let bytes = create_vault(b"pw", None).unwrap();
        let (h, mut body, k) = open_vault(&bytes, b"pw", None).unwrap();
        body.files.push(FileEntry {
            name: "a.txt".into(),
            size: 3,
            added_at: 0,
            data: b"abc".to_vec(),
        });
        let sealed = seal_vault(&h, &k, &body).unwrap();
        let (_h2, body2, _k2) = open_vault(&sealed, b"pw", None).unwrap();
        assert_eq!(body2.files[0].data, b"abc");
    }

    #[test]
    fn keyfile_required() {
        let kf = keyfile_digest(b"meu-keyfile");
        let bytes = create_vault(b"pw", Some(&kf)).unwrap();
        assert!(open_vault(&bytes, b"pw", None).is_err());
        assert!(open_vault(&bytes, b"pw", Some(&kf)).is_ok());
    }
}
