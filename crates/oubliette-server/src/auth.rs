use crate::{config::AppConfig, error::ApiError};
use axum::{
    extract::{FromRequestParts, Query, State},
    http::{header, request::Parts},
    Json,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use oubliette_core::{
    crypto::{encrypt_aead, generate_random_key, generate_salt_hex, hash_secret, verify_secret},
    models::{AuthParamsResponse, AuthResponse, LoginRequest, RegisterRequest, SecurityMode},
};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Arc<AppConfig>,
    pub http: reqwest::Client,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub email: String,
    pub mode: SecurityMode,
    pub exp: usize,
}

pub struct AuthUser {
    pub user_id: Uuid,
    #[allow(dead_code)]
    pub email: String,
    pub security_mode: SecurityMode,
}

#[axum::async_trait]
impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::Unauthorized("missing Authorization header".to_string()))?;

        let token = auth_header
            .strip_prefix("Bearer ")
            .ok_or_else(|| ApiError::Unauthorized("expected Bearer token".to_string()))?;

        let decoded = decode::<Claims>(
            token,
            &DecodingKey::from_secret(state.config.jwt_secret.as_bytes()),
            &Validation::default(),
        )
        .map_err(|_| ApiError::Unauthorized("invalid or expired token".to_string()))?;

        let user_id = Uuid::parse_str(&decoded.claims.sub)
            .map_err(|_| ApiError::Unauthorized("invalid subject in token".to_string()))?;

        Ok(AuthUser {
            user_id,
            email: decoded.claims.email,
            security_mode: decoded.claims.mode,
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct AuthParamsQuery {
    pub email: String,
}

pub async fn get_auth_params(
    State(state): State<AppState>,
    Query(query): Query<AuthParamsQuery>,
) -> Result<Json<AuthParamsResponse>, ApiError> {
    let email = query.email.trim().to_lowercase();
    let row = sqlx::query("SELECT email, security_mode, kdf_salt_hex FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("account not found".to_string()))?;

    let mode_str: String = row.get("security_mode");
    let security_mode = SecurityMode::from_str(&mode_str)
        .ok_or_else(|| ApiError::Internal("invalid security_mode in db".to_string()))?;

    Ok(Json(AuthParamsResponse {
        email: row.get("email"),
        security_mode,
        kdf_salt_hex: row.get("kdf_salt_hex"),
    }))
}

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    if !state.config.allow_registration {
        return Err(ApiError::Forbidden("registration is disabled on this server".to_string()));
    }

    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(ApiError::BadRequest("valid email is required".to_string()));
    }
    if req.auth_secret.len() < 8 {
        return Err(ApiError::BadRequest("password/secret too short".to_string()));
    }

    let existing = sqlx::query("SELECT id FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.pool)
        .await?;
    if existing.is_some() {
        return Err(ApiError::Conflict("email already registered".to_string()));
    }

    let user_id = Uuid::new_v4();
    let kdf_salt_hex = match req.kdf_salt_hex {
        Some(s) if !s.trim().is_empty() => s,
        _ => generate_salt_hex(),
    };

    let auth_hash = hash_secret(&req.auth_secret)
        .map_err(|e| ApiError::Internal(format!("hash error: {e}")))?;

    let (wrapped_dek_b64, wrapped_dek_nonce_b64) = match req.security_mode {
        SecurityMode::E2ee => (None, None),
        SecurityMode::ServerManaged => {
            let dek = generate_random_key();
            let aad = format!("dek:{}", user_id);
            let (ct, nonce) = encrypt_aead(&state.config.server_master_key, &*dek, aad.as_bytes())
                .map_err(|e| ApiError::Internal(format!("dek wrap error: {e}")))?;
            (Some(ct), Some(nonce))
        }
    };

    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO users (id, email, security_mode, kdf_salt_hex, auth_hash, wrapped_dek_b64, wrapped_dek_nonce_b64, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(user_id.to_string())
    .bind(&email)
    .bind(req.security_mode.as_str())
    .bind(&kdf_salt_hex)
    .bind(&auth_hash)
    .bind(&wrapped_dek_b64)
    .bind(&wrapped_dek_nonce_b64)
    .bind(&now)
    .execute(&state.pool)
    .await?;

    record_audit(&state.pool, Some(user_id), "register").await;

    let token = issue_jwt(&state.config.jwt_secret, user_id, &email, req.security_mode)?;
    Ok(Json(AuthResponse {
        token,
        user_id,
        email,
        security_mode: req.security_mode,
        kdf_salt_hex,
    }))
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let email = req.email.trim().to_lowercase();
    let row = sqlx::query(
        "SELECT id, email, security_mode, kdf_salt_hex, auth_hash FROM users WHERE email = ?",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::Unauthorized("invalid credentials".to_string()))?;

    let auth_hash: String = row.get("auth_hash");
    let valid = verify_secret(&req.auth_secret, &auth_hash)
        .map_err(|e| ApiError::Internal(format!("verify error: {e}")))?;
    if !valid {
        return Err(ApiError::Unauthorized("invalid credentials".to_string()));
    }

    let id_str: String = row.get("id");
    let user_id = Uuid::parse_str(&id_str)
        .map_err(|e| ApiError::Internal(format!("uuid parse: {e}")))?;
    let mode_str: String = row.get("security_mode");
    let security_mode = SecurityMode::from_str(&mode_str)
        .ok_or_else(|| ApiError::Internal("invalid security_mode".to_string()))?;
    let kdf_salt_hex: String = row.get("kdf_salt_hex");

    record_audit(&state.pool, Some(user_id), "login").await;

    let token = issue_jwt(&state.config.jwt_secret, user_id, &email, security_mode)?;
    Ok(Json(AuthResponse {
        token,
        user_id,
        email,
        security_mode,
        kdf_salt_hex,
    }))
}

pub fn unwrap_user_dek(
    master_key: &[u8; 32],
    user_id: Uuid,
    wrapped_dek_b64: &str,
    nonce_b64: &str,
) -> Result<oubliette_core::crypto::Key256, ApiError> {
    let aad = format!("dek:{}", user_id);
    let dek_bytes = oubliette_core::crypto::decrypt_aead(
        master_key,
        wrapped_dek_b64,
        nonce_b64,
        aad.as_bytes(),
    )
    .map_err(|_| ApiError::Internal("failed to unwrap user DEK".to_string()))?;
    if dek_bytes.len() != 32 {
        return Err(ApiError::Internal("invalid DEK length".to_string()));
    }
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&dek_bytes);
    Ok(key)
}

fn issue_jwt(
    secret: &str,
    user_id: Uuid,
    email: &str,
    mode: SecurityMode,
) -> Result<String, ApiError> {
    let exp = (Utc::now() + Duration::days(7)).timestamp() as usize;
    let claims = Claims {
        sub: user_id.to_string(),
        email: email.to_string(),
        mode,
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| ApiError::Internal(format!("jwt encode failed: {e}")))
}

async fn record_audit(pool: &SqlitePool, user_id: Option<Uuid>, action: &str) {
    let id = Uuid::new_v4().to_string();
    let uid = user_id.map(|u| u.to_string());
    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, ip_addr, created_at) VALUES (?, ?, ?, NULL, ?)",
    )
    .bind(id)
    .bind(uid)
    .bind(action)
    .bind(now)
    .execute(pool)
    .await;
}
