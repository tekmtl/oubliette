use crate::{
    crypto::{decrypt_aead, derive_master_key, encrypt_aead, generate_salt_hex},
    models::VaultItemPayload,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const BACKUP_FORMAT: &str = "oubliette-encrypted-backup";
const BACKUP_AAD: &[u8] = b"oubliette-backup-v1";

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("backup passphrase must be at least 8 characters")]
    WeakPassphrase,
    #[error("invalid backup file format")]
    InvalidFormat,
    #[error("decryption failed (wrong passphrase or corrupted backup)")]
    DecryptionFailed,
    #[error("serialization error: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupFile {
    pub format: String,
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub kdf: String,
    pub cipher: String,
    pub salt_hex: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Encrypts a list of vault items with a user-chosen backup passphrase using Argon2id + XChaCha20-Poly1305.
pub fn export_encrypted_backup(
    items: &[VaultItemPayload],
    passphrase: &str,
) -> Result<EncryptedBackupFile, BackupError> {
    if passphrase.len() < 8 {
        return Err(BackupError::WeakPassphrase);
    }

    let salt_hex = generate_salt_hex();
    let salt_bytes = hex::decode(&salt_hex).map_err(|_| BackupError::InvalidFormat)?;
    let key = derive_master_key(passphrase, &salt_bytes)
        .map_err(|e| BackupError::Serialization(e.to_string()))?;

    let plaintext =
        serde_json::to_vec(items).map_err(|e| BackupError::Serialization(e.to_string()))?;
    let (ciphertext_b64, nonce_b64) = encrypt_aead(&key, &plaintext, BACKUP_AAD)
        .map_err(|e| BackupError::Serialization(e.to_string()))?;

    Ok(EncryptedBackupFile {
        format: BACKUP_FORMAT.to_string(),
        version: 1,
        created_at: Utc::now(),
        kdf: "argon2id".to_string(),
        cipher: "xchacha20poly1305".to_string(),
        salt_hex,
        nonce_b64,
        ciphertext_b64,
    })
}

/// Decrypts an `EncryptedBackupFile` using the user's backup passphrase.
pub fn import_encrypted_backup(
    backup: &EncryptedBackupFile,
    passphrase: &str,
) -> Result<Vec<VaultItemPayload>, BackupError> {
    if backup.format != BACKUP_FORMAT || backup.version != 1 {
        return Err(BackupError::InvalidFormat);
    }

    let salt_bytes = hex::decode(&backup.salt_hex).map_err(|_| BackupError::InvalidFormat)?;
    let key = derive_master_key(passphrase, &salt_bytes)
        .map_err(|_| BackupError::DecryptionFailed)?;

    let pt = decrypt_aead(&key, &backup.ciphertext_b64, &backup.nonce_b64, BACKUP_AAD)
        .map_err(|_| BackupError::DecryptionFailed)?;

    serde_json::from_slice(&pt).map_err(|e| BackupError::Serialization(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::VaultItemType;
    use uuid::Uuid;

    #[test]
    fn encrypted_backup_roundtrip_and_wrong_passphrase() {
        let now = Utc::now();
        let items = vec![VaultItemPayload {
            id: Uuid::new_v4(),
            item_type: VaultItemType::Password,
            title: "Facebook".to_string(),
            url: Some("https://facebook.com".to_string()),
            username: Some("alice@example.com".to_string()),
            password: Some("s3cr3t!".to_string()),
            change_password_url: None,
            totp: None,
            passkey: None,
            notes: None,
            tags: vec![],
            favorite: false,
            password_history: vec![],
            created_at: now,
            updated_at: now,
        }];

        let enc = export_encrypted_backup(&items, "backup-pass-123").unwrap();
        assert_eq!(enc.format, BACKUP_FORMAT);

        let dec = import_encrypted_backup(&enc, "backup-pass-123").unwrap();
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].title, "Facebook");

        assert!(import_encrypted_backup(&enc, "wrong-passphrase").is_err());
    }
}
