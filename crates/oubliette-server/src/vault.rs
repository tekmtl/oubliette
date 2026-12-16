use crate::{
    auth::{unwrap_user_dek, AppState, AuthUser},
    error::ApiError,
};
use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use oubliette_core::{
    crypto::{decrypt_aead, encrypt_aead},
    models::{
        BulkImportRequest, BulkImportResponse, EncryptedVaultItem, SecurityMode,
        ServerManagedSyncItem, SyncResponse, UpsertItemRequest, VaultItemPayload, VaultItemType,
    },
};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct SyncQuery {
    pub since: Option<DateTime<Utc>>,
}

pub async fn sync_vault(
    State(state): State<AppState>,
    user: AuthUser,
    Query(query): Query<SyncQuery>,
) -> Result<Json<SyncResponse>, ApiError> {
    let since_str = query.since.map(|dt| dt.to_rfc3339());
    let rows = if let Some(since) = since_str {
        sqlx::query(
            "SELECT id, item_type, ciphertext_b64, nonce_b64, version, deleted, updated_at
             FROM vault_items WHERE user_id = ? AND updated_at > ? ORDER BY updated_at ASC",
        )
        .bind(user.user_id.to_string())
        .bind(since)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT id, item_type, ciphertext_b64, nonce_b64, version, deleted, updated_at
             FROM vault_items WHERE user_id = ? ORDER BY updated_at ASC",
        )
        .bind(user.user_id.to_string())
        .fetch_all(&state.pool)
        .await?
    };

    let now = Utc::now();

    match user.security_mode {
        SecurityMode::E2ee => {
            let mut items = Vec::with_capacity(rows.len());
            for r in rows {
                let id_str: String = r.get("id");
                let type_str: String = r.get("item_type");
                let updated_str: String = r.get("updated_at");
                let deleted_int: i64 = r.get("deleted");
                items.push(EncryptedVaultItem {
                    id: Uuid::parse_str(&id_str)
                        .map_err(|e| ApiError::Internal(e.to_string()))?,
                    item_type: VaultItemType::from_str(&type_str)
                        .ok_or_else(|| ApiError::Internal("invalid item_type".to_string()))?,
                    ciphertext_b64: r.get("ciphertext_b64"),
                    nonce_b64: r.get("nonce_b64"),
                    version: r.get("version"),
                    deleted: deleted_int != 0,
                    updated_at: DateTime::parse_from_rfc3339(&updated_str)
                        .map_err(|e| ApiError::Internal(e.to_string()))?
                        .with_timezone(&Utc),
                });
            }
            Ok(Json(SyncResponse::E2ee {
                items,
                server_time: now,
            }))
        }
        SecurityMode::ServerManaged => {
            let dek = load_user_dek(&state, user.user_id).await?;
            let mut items = Vec::with_capacity(rows.len());
            for r in rows {
                let id_str: String = r.get("id");
                let ct: String = r.get("ciphertext_b64");
                let nonce: String = r.get("nonce_b64");
                let version: i64 = r.get("version");
                let deleted_int: i64 = r.get("deleted");
                let updated_str: String = r.get("updated_at");

                let aad = format!("{}:{}", user.user_id, id_str);
                let pt = decrypt_aead(&dek, &ct, &nonce, aad.as_bytes())
                    .map_err(|e| ApiError::Internal(format!("decrypt failed: {e}")))?;
                let payload: VaultItemPayload = serde_json::from_slice(&pt)
                    .map_err(|e| ApiError::Internal(format!("json parse failed: {e}")))?;

                items.push(ServerManagedSyncItem {
                    item: payload,
                    version,
                    deleted: deleted_int != 0,
                    updated_at: DateTime::parse_from_rfc3339(&updated_str)
                        .map_err(|e| ApiError::Internal(e.to_string()))?
                        .with_timezone(&Utc),
                });
            }
            Ok(Json(SyncResponse::ServerManaged {
                items,
                server_time: now,
            }))
        }
    }
}

pub async fn upsert_item(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<UpsertItemRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let now = Utc::now().to_rfc3339();

    match (user.security_mode, req) {
        (SecurityMode::E2ee, UpsertItemRequest::E2ee { item }) => {
            sqlx::query(
                "INSERT INTO vault_items (id, user_id, item_type, ciphertext_b64, nonce_b64, version, deleted, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(user_id, id) DO UPDATE SET
                    item_type = excluded.item_type,
                    ciphertext_b64 = excluded.ciphertext_b64,
                    nonce_b64 = excluded.nonce_b64,
                    version = excluded.version,
                    deleted = excluded.deleted,
                    updated_at = excluded.updated_at",
            )
            .bind(item.id.to_string())
            .bind(user.user_id.to_string())
            .bind(item.item_type.as_str())
            .bind(&item.ciphertext_b64)
            .bind(&item.nonce_b64)
            .bind(item.version)
            .bind(if item.deleted { 1 } else { 0 })
            .bind(&now)
            .execute(&state.pool)
            .await?;

            Ok(Json(serde_json::json!({ "status": "ok", "id": item.id, "updated_at": now })))
        }
        (
            SecurityMode::ServerManaged,
            UpsertItemRequest::ServerManaged {
                item,
                version,
                deleted,
            },
        ) => {
            let dek = load_user_dek(&state, user.user_id).await?;
            let json_bytes = serde_json::to_vec(&item)
                .map_err(|e| ApiError::Internal(format!("json encode failed: {e}")))?;
            let aad = format!("{}:{}", user.user_id, item.id);
            let (ct, nonce) = encrypt_aead(&dek, &json_bytes, aad.as_bytes())
                .map_err(|e| ApiError::Internal(format!("encrypt failed: {e}")))?;

            sqlx::query(
                "INSERT INTO vault_items (id, user_id, item_type, ciphertext_b64, nonce_b64, version, deleted, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(user_id, id) DO UPDATE SET
                    item_type = excluded.item_type,
                    ciphertext_b64 = excluded.ciphertext_b64,
                    nonce_b64 = excluded.nonce_b64,
                    version = excluded.version,
                    deleted = excluded.deleted,
                    updated_at = excluded.updated_at",
            )
            .bind(item.id.to_string())
            .bind(user.user_id.to_string())
            .bind(item.item_type.as_str())
            .bind(&ct)
            .bind(&nonce)
            .bind(version)
            .bind(if deleted { 1 } else { 0 })
            .bind(&now)
            .execute(&state.pool)
            .await?;

            Ok(Json(serde_json::json!({ "status": "ok", "id": item.id, "updated_at": now })))
        }
        _ => Err(ApiError::BadRequest(
            "payload mode does not match account security_mode".to_string(),
        )),
    }
}

pub async fn delete_item(
    State(state): State<AppState>,
    user: AuthUser,
    Path(item_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let now = Utc::now().to_rfc3339();
    let res = sqlx::query(
        "UPDATE vault_items SET deleted = 1, version = version + 1, updated_at = ?
         WHERE user_id = ? AND id = ?",
    )
    .bind(&now)
    .bind(user.user_id.to_string())
    .bind(item_id.to_string())
    .execute(&state.pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("vault item not found".to_string()));
    }

    Ok(Json(serde_json::json!({ "status": "deleted", "id": item_id })))
}

pub async fn bulk_import(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<BulkImportRequest>,
) -> Result<Json<BulkImportResponse>, ApiError> {
    let now = Utc::now().to_rfc3339();
    let mut tx = state.pool.begin().await?;
    let mut imported_count = 0usize;

    match (user.security_mode, req) {
        (SecurityMode::E2ee, BulkImportRequest::E2ee { items }) => {
            for item in items {
                sqlx::query(
                    "INSERT INTO vault_items (id, user_id, item_type, ciphertext_b64, nonce_b64, version, deleted, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(user_id, id) DO UPDATE SET
                        item_type = excluded.item_type,
                        ciphertext_b64 = excluded.ciphertext_b64,
                        nonce_b64 = excluded.nonce_b64,
                        version = vault_items.version + 1,
                        deleted = 0,
                        updated_at = excluded.updated_at",
                )
                .bind(item.id.to_string())
                .bind(user.user_id.to_string())
                .bind(item.item_type.as_str())
                .bind(&item.ciphertext_b64)
                .bind(&item.nonce_b64)
                .bind(item.version)
                .bind(if item.deleted { 1 } else { 0 })
                .bind(&now)
                .execute(&mut *tx)
                .await?;
                imported_count += 1;
            }
        }
        (SecurityMode::ServerManaged, BulkImportRequest::ServerManaged { items }) => {
            let dek = load_user_dek(&state, user.user_id).await?;
            for item in items {
                let json_bytes = serde_json::to_vec(&item)
                    .map_err(|e| ApiError::Internal(format!("json encode failed: {e}")))?;
                let aad = format!("{}:{}", user.user_id, item.id);
                let (ct, nonce) = encrypt_aead(&dek, &json_bytes, aad.as_bytes())
                    .map_err(|e| ApiError::Internal(format!("encrypt failed: {e}")))?;

                sqlx::query(
                    "INSERT INTO vault_items (id, user_id, item_type, ciphertext_b64, nonce_b64, version, deleted, updated_at)
                     VALUES (?, ?, ?, ?, ?, 1, 0, ?)
                     ON CONFLICT(user_id, id) DO UPDATE SET
                        item_type = excluded.item_type,
                        ciphertext_b64 = excluded.ciphertext_b64,
                        nonce_b64 = excluded.nonce_b64,
                        version = vault_items.version + 1,
                        deleted = 0,
                        updated_at = excluded.updated_at",
                )
                .bind(item.id.to_string())
                .bind(user.user_id.to_string())
                .bind(item.item_type.as_str())
                .bind(&ct)
                .bind(&nonce)
                .bind(&now)
                .execute(&mut *tx)
                .await?;
                imported_count += 1;
            }
        }
        _ => {
            return Err(ApiError::BadRequest(
                "import payload mode does not match account security_mode".to_string(),
            ));
        }
    }

    tx.commit().await?;
    Ok(Json(BulkImportResponse { imported_count }))
}

async fn load_user_dek(
    state: &AppState,
    user_id: Uuid,
) -> Result<oubliette_core::crypto::Key256, ApiError> {
    let row = sqlx::query(
        "SELECT wrapped_dek_b64, wrapped_dek_nonce_b64 FROM users WHERE id = ?",
    )
    .bind(user_id.to_string())
    .fetch_one(&state.pool)
    .await?;

    let wrapped: Option<String> = row.get("wrapped_dek_b64");
    let nonce: Option<String> = row.get("wrapped_dek_nonce_b64");
    match (wrapped, nonce) {
        (Some(w), Some(n)) => unwrap_user_dek(&state.config.server_master_key, user_id, &w, &n),
        _ => Err(ApiError::Internal("missing wrapped DEK for server_managed user".to_string())),
    }
}
