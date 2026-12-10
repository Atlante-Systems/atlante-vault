use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

const VAULT_FILE_NAME: &str = "vault.enc";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24; // XChaCha20-Poly1305
const KEY_LEN: usize = 32;

// Argon2id parameters: moderate-hard for desktop, safe default.
const ARGON2_M_COST: u32 = 65_536; // 64 MiB
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VaultEntry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub category_id: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Category {
    pub id: String,
    pub name: String,
    pub color: String,
    pub icon: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VaultMeta {
    pub created_at: String,
    pub updated_at: String,
    pub version: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VaultData {
    pub categories: Vec<Category>,
    pub entries: Vec<VaultEntry>,
    pub meta: VaultMeta,
}

#[derive(Debug, Serialize, Deserialize)]
struct KdfParams {
    alg: String,
    salt: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct CipherParams {
    alg: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    kdf: KdfParams,
    cipher: CipherParams,
}

struct VaultSession {
    key: Option<Zeroizing<[u8; KEY_LEN]>>,
    data: Option<VaultData>,
}

impl Default for VaultSession {
    fn default() -> Self {
        Self {
            key: None,
            data: None,
        }
    }
}

#[derive(Default)]
struct AppState {
    session: Mutex<VaultSession>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultStatus {
    exists: bool,
    unlocked: bool,
    path: String,
}

#[derive(Debug, thiserror::Error)]
enum VaultError {
    #[error("Vault already exists")]
    AlreadyExists,
    #[error("Vault not found")]
    NotFound,
    #[error("Vault is locked")]
    Locked,
    #[error("Incorrect master password")]
    InvalidPassword,
    #[error("Master password must be at least 8 characters")]
    WeakPassword,
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("Data error: {0}")]
    Data(String),
}

impl Serialize for VaultError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

type VResult<T> = Result<T, VaultError>;

fn vault_path(app: &AppHandle) -> VResult<PathBuf> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| VaultError::Storage(format!("Could not resolve app data dir: {e}")))?;
    fs::create_dir_all(&dir)
        .map_err(|e| VaultError::Storage(format!("Could not create app data dir: {e}")))?;
    Ok(dir.join(VAULT_FILE_NAME))
}

fn derive_key(password: &str, salt: &[u8], m_cost: u32, t_cost: u32, p_cost: u32) -> VResult<Zeroizing<[u8; KEY_LEN]>> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|e| VaultError::Crypto(format!("Invalid KDF params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Key derivation failed: {e}")))?;
    Ok(key)
}

fn encrypt_vault(data: &VaultData, password: &str) -> VResult<VaultFile> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(password, &salt, ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST)?;
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key.as_ref()));
    let nonce = XNonce::from_slice(&nonce_bytes);

    let plaintext = serde_json::to_vec(data)
        .map_err(|e| VaultError::Data(format!("Serialization failed: {e}")))?;

    // Bind the envelope header as AAD so metadata can't be swapped silently.
    let aad = b"atlante-vault-v1";
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto("Encryption failed".to_string()))?;

    Ok(VaultFile {
        version: 1,
        kdf: KdfParams {
            alg: "argon2id".to_string(),
            salt: B64.encode(salt),
            m_cost: ARGON2_M_COST,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        },
        cipher: CipherParams {
            alg: "xchacha20-poly1305".to_string(),
            nonce: B64.encode(nonce_bytes),
            ciphertext: B64.encode(ciphertext),
        },
    })
}

fn decrypt_vault(file: &VaultFile, password: &str) -> VResult<VaultData> {
    if file.kdf.alg != "argon2id" || file.cipher.alg != "xchacha20-poly1305" {
        return Err(VaultError::Data("Unsupported vault format".to_string()));
    }
    let salt = B64
        .decode(&file.kdf.salt)
        .map_err(|e| VaultError::Data(format!("Invalid salt: {e}")))?;
    let nonce_bytes = B64
        .decode(&file.cipher.nonce)
        .map_err(|e| VaultError::Data(format!("Invalid nonce: {e}")))?;
    let ciphertext = B64
        .decode(&file.cipher.ciphertext)
        .map_err(|e| VaultError::Data(format!("Invalid ciphertext: {e}")))?;

    if nonce_bytes.len() != NONCE_LEN {
        return Err(VaultError::Data("Invalid nonce length".to_string()));
    }

    let key = derive_key(password, &salt, file.kdf.m_cost, file.kdf.t_cost, file.kdf.p_cost)?;
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key.as_ref()));
    let nonce = XNonce::from_slice(&nonce_bytes);
    let aad = b"atlante-vault-v1";

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::InvalidPassword)?;

    let data: VaultData = serde_json::from_slice(&plaintext)
        .map_err(|e| VaultError::Data(format!("Vault data corrupted: {e}")))?;
    Ok(data)
}

fn read_vault_file(path: &PathBuf) -> VResult<VaultFile> {
    let content = fs::read_to_string(path)
        .map_err(|e| VaultError::Storage(format!("Could not read vault: {e}")))?;
    let file: VaultFile = serde_json::from_str(&content)
        .map_err(|e| VaultError::Data(format!("Vault file is invalid: {e}")))?;
    Ok(file)
}

fn write_vault_file(path: &PathBuf, file: &VaultFile) -> VResult<()> {
    let content = serde_json::to_string_pretty(file)
        .map_err(|e| VaultError::Data(format!("Serialization failed: {e}")))?;
    // Write atomically-ish: write temp then rename.
    let tmp = path.with_extension("enc.tmp");
    fs::write(&tmp, content)
        .map_err(|e| VaultError::Storage(format!("Could not write vault: {e}")))?;
    fs::rename(&tmp, path)
        .map_err(|e| VaultError::Storage(format!("Could not finalize vault write: {e}")))?;
    Ok(())
}

fn now_iso() -> String {
    // Simple UTC timestamp without pulling in chrono.
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Format as ISO-like UTC manually.
    // Days since epoch calculation.
    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;
    let (year, month, day) = days_to_ymd(days as i64);
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}Z")
}

fn days_to_ymd(mut days: i64) -> (i64, i64, i64) {
    // Civil calendar algorithm from Howard Hinnant (public domain).
    days += 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d)
}

fn default_categories() -> Vec<Category> {
    vec![
        Category {
            id: "cat-general".to_string(),
            name: "General".to_string(),
            color: "#5B8DEF".to_string(),
            icon: "folder".to_string(),
        },
        Category {
            id: "cat-email".to_string(),
            name: "Email".to_string(),
            color: "#4ECDC4".to_string(),
            icon: "mail".to_string(),
        },
        Category {
            id: "cat-banking".to_string(),
            name: "Banking".to_string(),
            color: "#45B07D".to_string(),
            icon: "bank".to_string(),
        },
        Category {
            id: "cat-social".to_string(),
            name: "Social".to_string(),
            color: "#E8A44A".to_string(),
            icon: "people".to_string(),
        },
        Category {
            id: "cat-work".to_string(),
            name: "Work".to_string(),
            color: "#9B7ED9".to_string(),
            icon: "work".to_string(),
        },
    ]
}

#[tauri::command]
fn vault_status(app: AppHandle, state: tauri::State<AppState>) -> VResult<VaultStatus> {
    let path = vault_path(&app)?;
    let exists = path.exists();
    let unlocked = state.session.lock().map_err(|_| VaultError::Storage("State lock poisoned".into()))?.key.is_some();
    Ok(VaultStatus {
        exists,
        unlocked,
        path: path.to_string_lossy().to_string(),
    })
}

#[tauri::command]
fn create_vault(app: AppHandle, state: tauri::State<AppState>, password: String) -> VResult<VaultData> {
    if password.chars().count() < 8 {
        return Err(VaultError::WeakPassword);
    }
    let path = vault_path(&app)?;
    if path.exists() {
        return Err(VaultError::AlreadyExists);
    }

    let now = now_iso();
    let data = VaultData {
        categories: default_categories(),
        entries: vec![],
        meta: VaultMeta {
            created_at: now.clone(),
            updated_at: now,
            version: 1,
        },
    };

    let file = encrypt_vault(&data, &password)?;
    write_vault_file(&path, &file)?;

    // Keep session unlocked with derived key.
    let salt = B64.decode(&file.kdf.salt).map_err(|e| VaultError::Data(format!("Invalid salt: {e}")))?;
    let key = derive_key(&password, &salt, file.kdf.m_cost, file.kdf.t_cost, file.kdf.p_cost)?;

    let mut session = state.session.lock().map_err(|_| VaultError::Storage("State lock poisoned".into()))?;
    session.key = Some(key);
    session.data = Some(data.clone());

    Ok(data)
}

#[tauri::command]
fn unlock_vault(app: AppHandle, state: tauri::State<AppState>, password: String) -> VResult<VaultData> {
    let path = vault_path(&app)?;
    if !path.exists() {
        return Err(VaultError::NotFound);
    }
    let file = read_vault_file(&path)?;
    let data = decrypt_vault(&file, &password)?;

    let salt = B64.decode(&file.kdf.salt).map_err(|e| VaultError::Data(format!("Invalid salt: {e}")))?;
    let key = derive_key(&password, &salt, file.kdf.m_cost, file.kdf.t_cost, file.kdf.p_cost)?;

    let mut session = state.session.lock().map_err(|_| VaultError::Storage("State lock poisoned".into()))?;
    session.key = Some(key);
    session.data = Some(data.clone());
    Ok(data)
}

#[tauri::command]
fn get_vault(state: tauri::State<AppState>) -> VResult<VaultData> {
    let session = state.session.lock().map_err(|_| VaultError::Storage("State lock poisoned".into()))?;
    session.data.clone().ok_or(VaultError::Locked)
}

#[tauri::command]
fn save_vault(app: AppHandle, state: tauri::State<AppState>, mut data: VaultData) -> VResult<()> {
    let path = vault_path(&app)?;

    // Read existing file to preserve KDF params/salt (we keep the same derived key).
    let existing = read_vault_file(&path)?;
    let salt_bytes = B64
        .decode(&existing.kdf.salt)
        .map_err(|e| VaultError::Data(format!("Invalid salt: {e}")))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut session = state
        .session
        .lock()
        .map_err(|_| VaultError::Storage("State lock poisoned".into()))?;
    let key = session.key.as_ref().ok_or(VaultError::Locked)?;

    data.meta.updated_at = now_iso();

    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key.as_ref()));
    let nonce = XNonce::from_slice(&nonce_bytes);
    let aad = b"atlante-vault-v1";
    let plaintext = serde_json::to_vec(&data)
        .map_err(|e| VaultError::Data(format!("Serialization failed: {e}")))?;
    let ciphertext = cipher
        .encrypt(nonce, Payload { msg: &plaintext, aad })
        .map_err(|_| VaultError::Crypto("Encryption failed".to_string()))?;

    let file = VaultFile {
        version: 1,
        kdf: KdfParams {
            alg: "argon2id".to_string(),
            salt: B64.encode(&salt_bytes),
            m_cost: existing.kdf.m_cost,
            t_cost: existing.kdf.t_cost,
            p_cost: existing.kdf.p_cost,
        },
        cipher: CipherParams {
            alg: "xchacha20-poly1305".to_string(),
            nonce: B64.encode(nonce_bytes),
            ciphertext: B64.encode(ciphertext),
        },
    };
    write_vault_file(&path, &file)?;
    session.data = Some(data);
    Ok(())
}

#[tauri::command]
fn lock_vault(state: tauri::State<AppState>) -> VResult<()> {
    let mut session = state.session.lock().map_err(|_| VaultError::Storage("State lock poisoned".into()))?;
    session.key = None;
    session.data = None;
    Ok(())
}

#[tauri::command]
fn change_master_password(app: AppHandle, state: tauri::State<AppState>, current_password: String, new_password: String) -> VResult<()> {
    if new_password.chars().count() < 8 {
        return Err(VaultError::WeakPassword);
    }
    let path = vault_path(&app)?;
    if !path.exists() {
        return Err(VaultError::NotFound);
    }
    // Verify current password by decrypting.
    let file = read_vault_file(&path)?;
    let data = decrypt_vault(&file, &current_password)?;

    // Re-encrypt with new password (new salt).
    let new_file = encrypt_vault(&data, &new_password)?;
    write_vault_file(&path, &new_file)?;

    // Update session key.
    let salt = B64.decode(&new_file.kdf.salt).map_err(|e| VaultError::Data(format!("Invalid salt: {e}")))?;
    let key = derive_key(&new_password, &salt, new_file.kdf.m_cost, new_file.kdf.t_cost, new_file.kdf.p_cost)?;
    let mut session = state.session.lock().map_err(|_| VaultError::Storage("State lock poisoned".into()))?;
    session.key = Some(key);
    session.data = Some(data);
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordOptions {
    length: usize,
    uppercase: bool,
    lowercase: bool,
    numbers: bool,
    symbols: bool,
}

#[tauri::command]
fn generate_password(options: PasswordOptions) -> VResult<String> {
    let length = options.length.clamp(6, 128);
    let mut pool: Vec<u8> = Vec::new();
    if options.uppercase { pool.extend(b"ABCDEFGHJKLMNPQRSTUVWXYZ"); } // no ambiguous I/O
    if options.lowercase { pool.extend(b"abcdefghijkmnopqrstuvwxyz"); } // no l
    if options.numbers { pool.extend(b"23456789"); } // no 0/1
    if options.symbols { pool.extend(b"!@#$%^&*()-_=+[]{}:,.?"); }
    if pool.is_empty() {
        return Err(VaultError::Data("Select at least one character type".into()));
    }

    let mut rng = OsRng;
    let mut out = Vec::with_capacity(length);
    for _ in 0..length {
        let idx = (rng.next_u32() as usize) % pool.len();
        out.push(pool[idx]);
    }

    // Ensure at least one of each selected class is present.
    let mut password = String::from_utf8(out).map_err(|_| VaultError::Crypto("Password generation failed".into()))?;
    fn replace_at(s: &str, idx: usize, ch: u8) -> String {
        let mut bytes = s.as_bytes().to_vec();
        if idx < bytes.len() { bytes[idx] = ch; }
        String::from_utf8(bytes).unwrap_or_else(|_| s.to_string())
    }
    let mut required: Vec<u8> = Vec::new();
    let pick = |chars: &[u8]| -> u8 {
        let idx = (OsRng.next_u32() as usize) % chars.len();
        chars[idx]
    };
    if options.uppercase { required.push(pick(b"ABCDEFGHJKLMNPQRSTUVWXYZ")); }
    if options.lowercase { required.push(pick(b"abcdefghijkmnopqrstuvwxyz")); }
    if options.numbers { required.push(pick(b"23456789")); }
    if options.symbols { required.push(pick(b"!@#$%^&*()-_=+[]{}:,.?")); }
    // Place required chars at random positions.
    let mut positions: Vec<usize> = (0..length).collect();
    // simple shuffle
    for i in (1..positions.len()).rev() {
        let j = (OsRng.next_u32() as usize) % (i + 1);
        positions.swap(i, j);
    }
    for (i, ch) in required.into_iter().enumerate() {
        if i < positions.len() {
            password = replace_at(&password, positions[i], ch);
        }
    }

    Ok(password)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            create_vault,
            unlock_vault,
            get_vault,
            save_vault,
            lock_vault,
            change_master_password,
            generate_password,
        ])
        .run(tauri::generate_context!())
        .expect("error while building tauri application");
}
