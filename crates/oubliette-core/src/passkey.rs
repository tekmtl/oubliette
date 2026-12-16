use crate::models::PasskeyData;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use p256::ecdsa::{
    signature::Signer, Signature, SigningKey, VerifyingKey,
};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PasskeyError {
    #[error("key generation failed: {0}")]
    KeyGenFailed(String),
    #[error("signing failed: {0}")]
    SigningFailed(String),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PasskeyAssertion {
    pub credential_id_b64: String,
    pub client_data_json_b64: String,
    pub authenticator_data_b64: String,
    pub signature_b64: String,
    pub user_handle_b64: String,
}

/// Creates a new WebAuthn/FIDO2 ES256 (P-256) Passkey credential for a Relying Party.
pub fn create_passkey(
    rp_id: &str,
    rp_name: Option<String>,
    user_name: Option<String>,
) -> Result<PasskeyData, PasskeyError> {
    let signing_key = SigningKey::random(&mut OsRng);
    let verifying_key = VerifyingKey::from(&signing_key);

    let pkcs8_der = signing_key
        .to_pkcs8_der()
        .map_err(|e| PasskeyError::KeyGenFailed(e.to_string()))?;
    let spki_der = verifying_key
        .to_public_key_der()
        .map_err(|e| PasskeyError::KeyGenFailed(e.to_string()))?;

    // Suppress unused import warning on LineEnding while keeping pkcs8 traits in scope
    let _ = LineEnding::LF;

    let mut cred_id = [0u8; 32];
    OsRng.fill_bytes(&mut cred_id);
    let mut user_handle = [0u8; 16];
    OsRng.fill_bytes(&mut user_handle);

    Ok(PasskeyData {
        rp_id: rp_id.to_string(),
        rp_name,
        credential_id_b64: B64URL.encode(cred_id),
        user_handle_b64: B64URL.encode(user_handle),
        user_name,
        private_key_pkcs8_b64: B64URL.encode(pkcs8_der.as_bytes()),
        public_key_spki_b64: B64URL.encode(spki_der.as_bytes()),
        sign_count: 0,
        algorithm: "ES256".to_string(),
    })
}

/// Signs a WebAuthn `navigator.credentials.get` assertion challenge using the stored P-256 passkey.
pub fn sign_assertion(
    passkey: &mut PasskeyData,
    origin: &str,
    challenge_b64url: &str,
) -> Result<PasskeyAssertion, PasskeyError> {
    let pkcs8_bytes = B64URL
        .decode(&passkey.private_key_pkcs8_b64)
        .map_err(|e| PasskeyError::SigningFailed(e.to_string()))?;
    let signing_key = SigningKey::from_pkcs8_der(&pkcs8_bytes)
        .map_err(|e| PasskeyError::SigningFailed(e.to_string()))?;

    let client_data_json = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge_b64url,
        "origin": origin,
        "crossOrigin": false
    })
    .to_string();

    let client_data_hash = Sha256::digest(client_data_json.as_bytes());

    // Build WebAuthn authenticatorData: rpIdHash (32) || flags (1) || signCount (4)
    passkey.sign_count = passkey.sign_count.saturating_add(1);
    let rp_id_hash = Sha256::digest(passkey.rp_id.as_bytes());
    let flags: u8 = 0x01 | 0x04 | 0x08 | 0x10; // UP | UV | BE | BS (multi-device synced passkey)
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&passkey.sign_count.to_be_bytes());

    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    let signature: Signature = signing_key.sign(&signed_payload);
    let der_sig = signature.to_der();

    Ok(PasskeyAssertion {
        credential_id_b64: passkey.credential_id_b64.clone(),
        client_data_json_b64: B64URL.encode(client_data_json.as_bytes()),
        authenticator_data_b64: B64URL.encode(&auth_data),
        signature_b64: B64URL.encode(der_sig.as_bytes()),
        user_handle_b64: passkey.user_handle_b64.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    #[test]
    fn passkey_create_and_sign_assertion() {
        let mut pk = create_passkey(
            "github.com",
            Some("GitHub".to_string()),
            Some("alice".to_string()),
        )
        .unwrap();
        assert_eq!(pk.algorithm, "ES256");
        assert_eq!(pk.sign_count, 0);

        let assertion = sign_assertion(&mut pk, "https://github.com", "dGVzdC1jaGFsbGVuZ2U").unwrap();
        assert_eq!(pk.sign_count, 1);

        // Verify signature with stored public key
        let spki_bytes = B64URL.decode(&pk.public_key_spki_b64).unwrap();
        let vk = p256::pkcs8::DecodePublicKey::from_public_key_der(&spki_bytes).unwrap();
        let vk: VerifyingKey = vk;

        let auth_data = B64URL.decode(&assertion.authenticator_data_b64).unwrap();
        let client_data = B64URL.decode(&assertion.client_data_json_b64).unwrap();
        let client_hash = Sha256::digest(&client_data);
        let mut payload = Vec::new();
        payload.extend_from_slice(&auth_data);
        payload.extend_from_slice(&client_hash);

        let sig_bytes = B64URL.decode(&assertion.signature_b64).unwrap();
        let sig = Signature::from_der(&sig_bytes).unwrap();
        assert!(vk.verify(&payload, &sig).is_ok());
    }
}
