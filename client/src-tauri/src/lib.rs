use oubliette_core::{
    backup::{export_encrypted_backup, import_encrypted_backup, EncryptedBackupFile},
    change_pw::{resolve_local, ChangePasswordResolution},
    crypto::{
        decrypt_aead, derive_auth_key_b64, derive_master_key, derive_vault_key, encrypt_aead,
        generate_salt_hex, Key256,
    },
    generator::{
        generate_passphrase, generate_password, GeneratedSecret, PassphraseOptions,
        PasswordOptions,
    },
    models::{
        AuthParamsResponse, AuthResponse, BulkImportRequest, BulkImportResponse,
        EncryptedVaultItem, LoginRequest, PasskeyData, RegisterRequest, SecurityMode,
        SyncResponse, TotpConfig, UpsertItemRequest, VaultItemPayload,
    },
    passkey::create_passkey,
    totp::{generate_totp_now, parse_otpauth_uri, TotpCode},
};
use serde::Serialize;
use std::collections::HashMap;
use tokio::sync::Mutex;
use uuid::Uuid;

struct VaultSession {
    server_url: String,
    token: String,
    user_id: Uuid,
    email: String,
    security_mode: SecurityMode,
    /// Present only in E2EE mode; kept strictly in memory and zeroized on lock.
    vault_key: Option<Key256>,
    items: HashMap<Uuid, VaultItemPayload>,
}

struct ClientState {
    http: reqwest::Client,
    session: Mutex<Option<VaultSession>>,
}

#[derive(Serialize)]
struct SessionInfo {
    server_url: String,
    email: String,
    user_id: String,
    security_mode: SecurityMode,
}

fn normalize_server_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

#[tauri::command]
async fn register_account(
    state: tauri::State<'_, ClientState>,
    server_url: String,
    email: String,
    master_password: String,
    security_mode: SecurityMode,
) -> Result<SessionInfo, String> {
    let base = normalize_server_url(&server_url);
    let salt_hex = generate_salt_hex();

    let (auth_secret, vault_key) = match security_mode {
        SecurityMode::E2ee => {
            let salt_bytes = hex::decode(&salt_hex).map_err(|e| e.to_string())?;
            let master_key = derive_master_key(&master_password, &salt_bytes)
                .map_err(|e| e.to_string())?;
            let auth_key = derive_auth_key_b64(&master_key).map_err(|e| e.to_string())?;
            let v_key = derive_vault_key(&master_key).map_err(|e| e.to_string())?;
            (auth_key, Some(v_key))
        }
        SecurityMode::ServerManaged => (master_password.clone(), None),
    };

    let req = RegisterRequest {
        email: email.clone(),
        security_mode,
        auth_secret,
        kdf_salt_hex: Some(salt_hex),
    };

    let resp = state
        .http
        .post(format!("{base}/api/v1/auth/register"))
        .json(&req)
        .send()
        .await
        .map_err(|e| format!("connection failed: {e}"))?;

    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("registration failed: {txt}"));
    }

    let auth: AuthResponse = resp.json().await.map_err(|e| e.to_string())?;
    let info = SessionInfo {
        server_url: base.clone(),
        email: auth.email.clone(),
        user_id: auth.user_id.to_string(),
        security_mode: auth.security_mode,
    };

    let mut guard = state.session.lock().await;
    *guard = Some(VaultSession {
        server_url: base,
        token: auth.token,
        user_id: auth.user_id,
        email: auth.email,
        security_mode: auth.security_mode,
        vault_key,
        items: HashMap::new(),
    });

    Ok(info)
}

#[tauri::command]
async fn login_account(
    state: tauri::State<'_, ClientState>,
    server_url: String,
    email: String,
    master_password: String,
) -> Result<SessionInfo, String> {
    let base = normalize_server_url(&server_url);

    // Step 1: fetch account security mode & salt
    let params_resp = state
        .http
        .get(format!("{base}/api/v1/auth/params"))
        .query(&[("email", email.as_str())])
        .send()
        .await
        .map_err(|e| format!("connection failed: {e}"))?;

    if !params_resp.status().is_success() {
        let txt = params_resp.text().await.unwrap_or_default();
        return Err(format!("login failed: {txt}"));
    }

    let params: AuthParamsResponse = params_resp.json().await.map_err(|e| e.to_string())?;

    let (auth_secret, vault_key) = match params.security_mode {
        SecurityMode::E2ee => {
            let salt_bytes = hex::decode(&params.kdf_salt_hex).map_err(|e| e.to_string())?;
            let master_key = derive_master_key(&master_password, &salt_bytes)
                .map_err(|e| e.to_string())?;
            let auth_key = derive_auth_key_b64(&master_key).map_err(|e| e.to_string())?;
            let v_key = derive_vault_key(&master_key).map_err(|e| e.to_string())?;
            (auth_key, Some(v_key))
        }
        SecurityMode::ServerManaged => (master_password.clone(), None),
    };

    let resp = state
        .http
        .post(format!("{base}/api/v1/auth/login"))
        .json(&LoginRequest {
            email: email.clone(),
            auth_secret,
        })
        .send()
        .await
        .map_err(|e| format!("connection failed: {e}"))?;

    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("login failed: {txt}"));
    }

    let auth: AuthResponse = resp.json().await.map_err(|e| e.to_string())?;
    let info = SessionInfo {
        server_url: base.clone(),
        email: auth.email.clone(),
        user_id: auth.user_id.to_string(),
        security_mode: auth.security_mode,
    };

    let mut guard = state.session.lock().await;
    *guard = Some(VaultSession {
        server_url: base,
        token: auth.token,
        user_id: auth.user_id,
        email: auth.email,
        security_mode: auth.security_mode,
        vault_key,
        items: HashMap::new(),
    });

    Ok(info)
}

#[tauri::command]
async fn lock_vault(state: tauri::State<'_, ClientState>) -> Result<(), String> {
    let mut guard = state.session.lock().await;
    *guard = None;
    Ok(())
}

#[tauri::command]
async fn sync_vault(state: tauri::State<'_, ClientState>) -> Result<Vec<VaultItemPayload>, String> {
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("vault is locked")?;

    let resp = state
        .http
        .get(format!("{}/api/v1/vault/sync", sess.server_url))
        .bearer_auth(&sess.token)
        .send()
        .await
        .map_err(|e| format!("sync failed: {e}"))?;

    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("sync failed: {txt}"));
    }

    let sync: SyncResponse = resp.json().await.map_err(|e| e.to_string())?;
    sess.items.clear();

    match sync {
        SyncResponse::E2ee { items, .. } => {
            let v_key = sess.vault_key.as_ref().ok_or("missing vault key")?;
            for enc in items {
                if enc.deleted {
                    continue;
                }
                let aad = format!("{}:{}", sess.user_id, enc.id);
                let pt = decrypt_aead(v_key, &enc.ciphertext_b64, &enc.nonce_b64, aad.as_bytes())
                    .map_err(|e| format!("decrypt failed for {}: {e}", enc.id))?;
                let payload: VaultItemPayload =
                    serde_json::from_slice(&pt).map_err(|e| e.to_string())?;
                sess.items.insert(payload.id, payload);
            }
        }
        SyncResponse::ServerManaged { items, .. } => {
            for entry in items {
                if entry.deleted {
                    continue;
                }
                sess.items.insert(entry.item.id, entry.item);
            }
        }
    }

    let mut list: Vec<VaultItemPayload> = sess.items.values().cloned().collect();
    list.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
    Ok(list)
}

#[tauri::command]
async fn save_vault_item(
    state: tauri::State<'_, ClientState>,
    mut item: VaultItemPayload,
) -> Result<VaultItemPayload, String> {
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("vault is locked")?;
    item.updated_at = chrono::Utc::now();

    let req = match sess.security_mode {
        SecurityMode::E2ee => {
            let v_key = sess.vault_key.as_ref().ok_or("missing vault key")?;
            let json_bytes = serde_json::to_vec(&item).map_err(|e| e.to_string())?;
            let aad = format!("{}:{}", sess.user_id, item.id);
            let (ct, nonce) = encrypt_aead(v_key, &json_bytes, aad.as_bytes())
                .map_err(|e| e.to_string())?;
            UpsertItemRequest::E2ee {
                item: EncryptedVaultItem {
                    id: item.id,
                    item_type: item.item_type,
                    ciphertext_b64: ct,
                    nonce_b64: nonce,
                    version: 1,
                    deleted: false,
                    updated_at: item.updated_at,
                },
            }
        }
        SecurityMode::ServerManaged => UpsertItemRequest::ServerManaged {
            item: item.clone(),
            version: 1,
            deleted: false,
        },
    };

    let resp = state
        .http
        .post(format!("{}/api/v1/vault/items", sess.server_url))
        .bearer_auth(&sess.token)
        .json(&req)
        .send()
        .await
        .map_err(|e| format!("save failed: {e}"))?;

    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("save failed: {txt}"));
    }

    sess.items.insert(item.id, item.clone());
    Ok(item)
}

#[tauri::command]
async fn delete_vault_item(state: tauri::State<'_, ClientState>, id: String) -> Result<(), String> {
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("vault is locked")?;
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;

    let resp = state
        .http
        .delete(format!("{}/api/v1/vault/items/{id}", sess.server_url))
        .bearer_auth(&sess.token)
        .send()
        .await
        .map_err(|e| format!("delete failed: {e}"))?;

    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("delete failed: {txt}"));
    }

    sess.items.remove(&uuid);
    Ok(())
}

#[tauri::command]
fn compute_totp(config: TotpConfig) -> Result<TotpCode, String> {
    generate_totp_now(&config).map_err(|e| e.to_string())
}

#[tauri::command]
fn parse_otpauth(uri: String) -> Result<TotpConfig, String> {
    parse_otpauth_uri(&uri).map_err(|e| e.to_string())
}

#[tauri::command]
fn create_passkey_cmd(
    rp_id: String,
    rp_name: Option<String>,
    user_name: Option<String>,
) -> Result<PasskeyData, String> {
    create_passkey(&rp_id, rp_name, user_name).map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_password_cmd(opts: PasswordOptions) -> GeneratedSecret {
    generate_password(&opts)
}

#[tauri::command]
fn generate_passphrase_cmd(opts: PassphraseOptions) -> GeneratedSecret {
    generate_passphrase(&opts)
}

#[tauri::command]
async fn resolve_change_password_cmd(
    state: tauri::State<'_, ClientState>,
    site_url: String,
    override_url: Option<String>,
) -> Result<ChangePasswordResolution, String> {
    // Try server resolver first for live /.well-known/change-password probing; fall back to local core.
    let server_url_opt = {
        let guard = state.session.lock().await;
        guard.as_ref().map(|s| s.server_url.clone())
    };

    if let Some(base) = server_url_opt {
        if let Ok(resp) = state
            .http
            .get(format!("{base}/api/v1/change-password/resolve"))
            .query(&[
                ("url", site_url.as_str()),
                ("override_url", override_url.as_deref().unwrap_or("")),
            ])
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(res) = resp.json::<ChangePasswordResolution>().await {
                    return Ok(res);
                }
            }
        }
    }

    resolve_local(&site_url, override_url.as_deref())
        .ok_or_else(|| "could not parse site URL".to_string())
}

#[tauri::command]
async fn export_encrypted_backup_cmd(
    state: tauri::State<'_, ClientState>,
    passphrase: String,
) -> Result<String, String> {
    let guard = state.session.lock().await;
    let sess = guard.as_ref().ok_or("vault is locked")?;
    let items: Vec<VaultItemPayload> = sess.items.values().cloned().collect();
    let backup = export_encrypted_backup(&items, &passphrase).map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&backup).map_err(|e| e.to_string())
}

#[tauri::command]
async fn import_encrypted_backup_cmd(
    state: tauri::State<'_, ClientState>,
    backup_json: String,
    passphrase: String,
) -> Result<usize, String> {
    let backup: EncryptedBackupFile =
        serde_json::from_str(&backup_json).map_err(|_| "invalid .oubliette backup file")?;
    let items = import_encrypted_backup(&backup, &passphrase).map_err(|e| e.to_string())?;

    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("vault is locked")?;

    let req = match sess.security_mode {
        SecurityMode::E2ee => {
            let v_key = sess.vault_key.as_ref().ok_or("missing vault key")?;
            let mut enc_items = Vec::with_capacity(items.len());
            for item in &items {
                let json_bytes = serde_json::to_vec(item).map_err(|e| e.to_string())?;
                let aad = format!("{}:{}", sess.user_id, item.id);
                let (ct, nonce) = encrypt_aead(v_key, &json_bytes, aad.as_bytes())
                    .map_err(|e| e.to_string())?;
                enc_items.push(EncryptedVaultItem {
                    id: item.id,
                    item_type: item.item_type,
                    ciphertext_b64: ct,
                    nonce_b64: nonce,
                    version: 1,
                    deleted: false,
                    updated_at: item.updated_at,
                });
            }
            BulkImportRequest::E2ee { items: enc_items }
        }
        SecurityMode::ServerManaged => BulkImportRequest::ServerManaged {
            items: items.clone(),
        },
    };

    let resp = state
        .http
        .post(format!("{}/api/v1/vault/import", sess.server_url))
        .bearer_auth(&sess.token)
        .json(&req)
        .send()
        .await
        .map_err(|e| format!("import failed: {e}"))?;

    if !resp.status().is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("import failed: {txt}"));
    }

    let body: BulkImportResponse = resp.json().await.map_err(|e| e.to_string())?;
    for item in items {
        sess.items.insert(item.id, item);
    }
    Ok(body.imported_count)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let http = reqwest::Client::builder()
        .user_agent("Oubliette-Client/0.1")
        .build()
        .expect("failed to build HTTP client");

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(ClientState {
            http,
            session: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            register_account,
            login_account,
            lock_vault,
            sync_vault,
            save_vault_item,
            delete_vault_item,
            compute_totp,
            parse_otpauth,
            create_passkey_cmd,
            generate_password_cmd,
            generate_passphrase_cmd,
            resolve_change_password_cmd,
            export_encrypted_backup_cmd,
            import_encrypted_backup_cmd,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Oubliette");
}
