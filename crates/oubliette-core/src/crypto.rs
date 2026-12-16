use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    KdfFailed(String),
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed (invalid key or tampered ciphertext)")]
    DecryptionFailed,
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("password hashing failed: {0}")]
    HashFailed(String),
}

/// 256-bit symmetric key wrapped in Zeroizing so it is wiped from memory on drop.
pub type Key256 = Zeroizing<[u8; 32]>;

/// Generates a cryptographically secure random 32-byte key.
pub fn generate_random_key() -> Key256 {
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    key
}

/// Generates a cryptographically secure random salt (16 bytes, hex-encoded).
pub fn generate_salt_hex() -> String {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    hex::encode(salt)
}

/// Derives a 32-byte Master Key from a master password and a user-specific salt using Argon2id.
/// Parameters: 64 MiB memory, 3 iterations, 1 lane (OWASP recommended minimum-strong for interactive).
pub fn derive_master_key(master_password: &str, salt: &[u8]) -> Result<Key256, CryptoError> {
    let params = Params::new(65536, 3, 1, Some(32))
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(master_password.as_bytes(), salt, &mut *out)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(out)
}

/// Derives a domain-separated 32-byte subkey using HKDF-SHA256.
pub fn derive_subkey(master_key: &[u8; 32], info: &[u8]) -> Result<Key256, CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, master_key);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *okm)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(okm)
}

/// Derives the E2EE authentication key sent to the server (never the vault encryption key).
pub fn derive_auth_key_b64(master_key: &[u8; 32]) -> Result<String, CryptoError> {
    let auth_key = derive_subkey(master_key, b"oubliette-e2ee-auth-v1")?;
    Ok(B64.encode(&*auth_key))
}

/// Derives the E2EE vault encryption key kept strictly on the client.
pub fn derive_vault_key(master_key: &[u8; 32]) -> Result<Key256, CryptoError> {
    derive_subkey(master_key, b"oubliette-e2ee-vault-v1")
}

/// Encrypts plaintext using XChaCha20-Poly1305 with a random 24-byte nonce and associated data (AAD).
/// Returns `(ciphertext_b64, nonce_b64)`.
pub fn encrypt_aead(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(String, String), CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok((B64.encode(ciphertext), B64.encode(nonce_bytes)))
}

/// Decrypts base64-encoded XChaCha20-Poly1305 ciphertext with AAD verification.
pub fn decrypt_aead(
    key: &[u8; 32],
    ciphertext_b64: &str,
    nonce_b64: &str,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let ciphertext = B64
        .decode(ciphertext_b64)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce_bytes = B64
        .decode(nonce_b64)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    if nonce_bytes.len() != 24 {
        return Err(CryptoError::DecryptionFailed);
    }

    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

/// Hashes a password or client auth-key using Argon2id with a fresh random salt (PHC string format).
pub fn hash_secret(secret: &str) -> Result<String, CryptoError> {
    let salt = SaltString::generate(&mut OsRng);
    let params = Params::new(65536, 3, 1, Some(32))
        .map_err(|e| CryptoError::HashFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password(secret.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| CryptoError::HashFailed(e.to_string()))
}

/// Verifies a password or client auth-key against a stored Argon2id PHC hash.
pub fn verify_secret(secret: &str, phc_hash: &str) -> Result<bool, CryptoError> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|e| CryptoError::HashFailed(e.to_string()))?;
    Ok(Argon2::default()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2ee_key_derivation_and_aead_roundtrip() {
        let salt = hex::decode(generate_salt_hex()).unwrap();
        let master = derive_master_key("correct-horse-battery-staple", &salt).unwrap();
        let vault_key = derive_vault_key(&master).unwrap();
        let auth_key = derive_auth_key_b64(&master).unwrap();

        assert_ne!(&*vault_key, &*master);
        assert!(!auth_key.is_empty());

        let aad = b"user-1:item-1";
        let (ct, nonce) = encrypt_aead(&vault_key, b"super secret password", aad).unwrap();
        let pt = decrypt_aead(&vault_key, &ct, &nonce, aad).unwrap();
        assert_eq!(&*pt, b"super secret password");

        // Wrong AAD must fail
        assert!(decrypt_aead(&vault_key, &ct, &nonce, b"user-2:item-1").is_err());
    }

    #[test]
    fn argon2id_hash_and_verify() {
        let hash = hash_secret("my-auth-verifier").unwrap();
        assert!(verify_secret("my-auth-verifier", &hash).unwrap());
        assert!(!verify_secret("wrong-verifier", &hash).unwrap());
    }
}
