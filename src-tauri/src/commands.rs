//! Comandos Tauri (ponte frontend -> backend).
//!
//! Regras de segurança aplicadas aqui:
//! - A senha e o conteúdo do keyfile chegam como String/bytes, são usados e
//!   imediatamente zerados (Zeroizing).
//! - O frontend nunca recebe a chave, a senha, nem os bytes de um arquivo,
//!   exceto no momento de extrair (e aí o backend escreve direto no disco).
//! - Mensagens de erro de abertura são genéricas.

use crate::modules::backup;
use crate::modules::container::{self, FileEntry, FileMeta, VaultBody};
use crate::modules::crypto;
use crate::modules::session::OpenVault;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{Emitter, Manager, State};
use zeroize::Zeroizing;

/// Estado global do app: no máximo um cofre aberto por vez.
#[derive(Default)]
pub struct AppState {
    pub open: Mutex<Option<OpenVault>>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Lê o conteúdo de um keyfile do disco e devolve seu digest (32 bytes).
/// O conteúdo bruto é zerado após o hash.
fn read_keyfile_digest(path: &Option<String>) -> Result<Option<[u8; 32]>, String> {
    match path {
        None => Ok(None),
        Some(p) if p.is_empty() => Ok(None),
        Some(p) => {
            // `data` é Zeroizing: o conteúdo bruto do keyfile é limpo da memória
            // automaticamente ao sair deste escopo.
            let data =
                Zeroizing::new(std::fs::read(p).map_err(|e| format!("keyfile: {e}"))?);
            let digest = crypto::keyfile_digest(&data);
            Ok(Some(digest))
        }
    }
}

/// Cria um novo cofre e grava em disco. Não o deixa aberto automaticamente.
#[tauri::command]
pub fn create_vault(
    path: String,
    password: String,
    keyfile_path: Option<String>,
) -> Result<(), String> {
    let pw = Zeroizing::new(password.into_bytes());
    let kf = read_keyfile_digest(&keyfile_path)?;
    let bytes = container::create_vault(&pw, kf.as_ref()).map_err(|e| e.to_string())?;
    std::fs::write(&path, &bytes).map_err(|e| format!("ao gravar: {e}"))?;
    Ok(())
}

/// Gera um keyfile aleatório novo e o grava no caminho indicado.
#[tauri::command]
pub fn generate_keyfile(path: String) -> Result<(), String> {
    let kf = crypto::generate_keyfile().map_err(|e| e.to_string())?;
    std::fs::write(&path, &kf[..]).map_err(|e| format!("ao gravar keyfile: {e}"))?;
    Ok(())
}

/// Indica se um cofre exige keyfile (lendo só o cabeçalho claro).
#[tauri::command]
pub fn vault_requires_keyfile(path: String) -> Result<bool, String> {
    let bytes = std::fs::read(&path).map_err(|e| format!("ao ler: {e}"))?;
    let h = container::peek_header(&bytes).map_err(|e| e.to_string())?;
    Ok(h.keyfile_required)
}

/// Abre (destrava) um cofre e passa a mantê-lo na sessão do backend.
#[tauri::command]
pub fn open_vault(
    state: State<AppState>,
    path: String,
    password: String,
    keyfile_path: Option<String>,
    idle_secs: u64,
) -> Result<Vec<FileMeta>, String> {
    let pw = Zeroizing::new(password.into_bytes());
    let kf = read_keyfile_digest(&keyfile_path)?;

    let bytes = std::fs::read(&path).map_err(|e| format!("ao ler: {e}"))?;
    let (header, body, key) =
        container::open_vault(&bytes, &pw, kf.as_ref()).map_err(|e| e.to_string())?;

    let meta = body.list_meta();
    let timeout = if idle_secs == 0 { 300 } else { idle_secs };
    let ov = OpenVault::new(path, header, key, body, timeout);

    let mut guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    *guard = Some(ov);
    Ok(meta)
}

/// Trava o cofre: dropa a sessão (zera a chave) e persiste nada extra.
#[tauri::command]
pub fn lock_vault(state: State<AppState>) -> Result<(), String> {
    let mut guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    *guard = None; // drop -> Zeroizing zera a chave
    Ok(())
}

/// Reporta atividade do usuário (reinicia o timer de inatividade).
#[tauri::command]
pub fn report_activity(state: State<AppState>) -> Result<(), String> {
    let mut guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    if let Some(ov) = guard.as_mut() {
        ov.touch();
    }
    Ok(())
}

/// Status para a UI: aberto? quantos segundos faltam para travar?
#[derive(serde::Serialize)]
pub struct VaultStatus {
    pub open: bool,
    pub seconds_remaining: u64,
}

#[tauri::command]
pub fn vault_status(state: State<AppState>) -> Result<VaultStatus, String> {
    let guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    match guard.as_ref() {
        Some(ov) => Ok(VaultStatus {
            open: true,
            seconds_remaining: ov.seconds_remaining(),
        }),
        None => Ok(VaultStatus {
            open: false,
            seconds_remaining: 0,
        }),
    }
}

/// Lista os arquivos do cofre aberto (apenas metadados).
#[tauri::command]
pub fn list_files(state: State<AppState>) -> Result<Vec<FileMeta>, String> {
    let guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    let ov = guard.as_ref().ok_or("cofre travado")?;
    Ok(ov.body.list_meta())
}

/// Persiste o body atual no disco (re-selando com nonce novo).
fn persist(ov: &OpenVault) -> Result<(), String> {
    let bytes =
        container::seal_vault(&ov.header, &*ov.key, &ov.body).map_err(|e| e.to_string())?;
    std::fs::write(&ov.path, &bytes).map_err(|e| format!("ao gravar: {e}"))?;
    Ok(())
}

/// Adiciona um arquivo do disco ao cofre.
#[tauri::command]
pub fn add_file(state: State<AppState>, source_path: String) -> Result<Vec<FileMeta>, String> {
    let mut guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    let ov = guard.as_mut().ok_or("cofre travado")?;

    let data = std::fs::read(&source_path).map_err(|e| format!("ao ler arquivo: {e}"))?;
    let name = std::path::Path::new(&source_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("arquivo")
        .to_string();

    if ov.body.files.iter().any(|f| f.name == name) {
        return Err(format!("já existe um arquivo chamado '{name}' no cofre"));
    }

    ov.body.files.push(FileEntry {
        name,
        size: data.len() as u64,
        added_at: now_secs(),
        data,
    });
    persist(ov)?;
    ov.touch();
    Ok(ov.body.list_meta())
}

/// Extrai um arquivo do cofre para um caminho no disco.
#[tauri::command]
pub fn extract_file(
    state: State<AppState>,
    name: String,
    dest_path: String,
) -> Result<(), String> {
    let mut guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    let ov = guard.as_mut().ok_or("cofre travado")?;
    let entry = ov
        .body
        .files
        .iter()
        .find(|f| f.name == name)
        .ok_or("arquivo não encontrado")?;
    std::fs::write(&dest_path, &entry.data).map_err(|e| format!("ao gravar: {e}"))?;
    ov.touch();
    Ok(())
}

/// Remove um arquivo do cofre (com backup automático antes).
#[tauri::command]
pub fn remove_file(state: State<AppState>, name: String) -> Result<Vec<FileMeta>, String> {
    let mut guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    let ov = guard.as_mut().ok_or("cofre travado")?;
    let _ = backup::auto_backup(&ov.path).map_err(|e| e.to_string())?;
    let before = ov.body.files.len();
    ov.body.files.retain(|f| f.name != name);
    if ov.body.files.len() == before {
        return Err("arquivo não encontrado".into());
    }
    persist(ov)?;
    ov.touch();
    Ok(ov.body.list_meta())
}

/// Exporta um backup manual do cofre para o destino indicado.
#[tauri::command]
pub fn export_backup(state: State<AppState>, dest_path: String) -> Result<(), String> {
    let guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    let ov = guard.as_ref().ok_or("cofre travado")?;
    backup::backup_to(&ov.path, &dest_path).map_err(|e| e.to_string())
}

/// Troca a senha e/ou o keyfile do cofre (re-deriva e re-cifra). Faz backup
/// automático antes. `new_keyfile_path` None remove a exigência de keyfile.
#[tauri::command]
pub fn change_credentials(
    state: State<AppState>,
    new_password: String,
    new_keyfile_path: Option<String>,
) -> Result<(), String> {
    let mut guard = state.open.lock().map_err(|_| "estado travado".to_string())?;
    let ov = guard.as_mut().ok_or("cofre travado")?;

    let _ = backup::auto_backup(&ov.path).map_err(|e| e.to_string())?;

    let pw = Zeroizing::new(new_password.into_bytes());
    let kf = read_keyfile_digest(&new_keyfile_path)?;
    let bytes = container::rekey_vault(&ov.body, &pw, kf.as_ref()).map_err(|e| e.to_string())?;
    std::fs::write(&ov.path, &bytes).map_err(|e| format!("ao gravar: {e}"))?;

    // Reabre em memória para atualizar header/chave da sessão atual.
    let (header, body, key) =
        container::open_vault(&bytes, &pw, kf.as_ref()).map_err(|e| e.to_string())?;
    ov.header = header;
    ov.body = body;
    ov.key = key;
    ov.touch();
    Ok(())
}

/// Loop de fundo: trava o cofre se o tempo de inatividade expirou. Chamado
/// periodicamente pela task do main. Emite evento "vault-locked" para a UI.
pub fn enforce_idle_lock(app: &tauri::AppHandle) {
    let state = app.state::<AppState>();
    let mut guard = match state.open.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    let expired = guard.as_ref().map(|o| o.is_expired()).unwrap_or(false);
    if expired {
        *guard = None; // zera a chave
        let _ = app.emit("vault-locked", ());
    }
}
