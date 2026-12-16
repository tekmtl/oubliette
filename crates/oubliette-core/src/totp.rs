use crate::models::{TotpAlgorithm, TotpConfig};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum TotpError {
    #[error("invalid base32 secret: {0}")]
    InvalidSecret(String),
    #[error("invalid otpauth URI: {0}")]
    InvalidUri(String),
    #[error("unsupported digit count (must be 6..=8)")]
    InvalidDigits,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

fn decode_base32_secret(secret: &str) -> Result<Vec<u8>, TotpError> {
    let normalized: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let trimmed = normalized.trim_end_matches('=');
    BASE32_NOPAD
        .decode(trimmed.as_bytes())
        .map_err(|e| TotpError::InvalidSecret(e.to_string()))
}

/// Computes an RFC 4226 / RFC 6238 TOTP code at the given Unix timestamp (seconds).
pub fn generate_totp_at(config: &TotpConfig, unix_secs: u64) -> Result<TotpCode, TotpError> {
    if config.digits < 6 || config.digits > 8 {
        return Err(TotpError::InvalidDigits);
    }
    let period = if config.period == 0 { 30 } else { config.period };
    let key = decode_base32_secret(&config.secret_base32)?;
    let counter = unix_secs / period;
    let counter_bytes = counter.to_be_bytes();

    let hash: Vec<u8> = match config.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1>>::new_from_slice(&key)
                .map_err(|e| TotpError::InvalidSecret(e.to_string()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256>>::new_from_slice(&key)
                .map_err(|e| TotpError::InvalidSecret(e.to_string()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512>>::new_from_slice(&key)
                .map_err(|e| TotpError::InvalidSecret(e.to_string()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);

    let modulo = 10u32.pow(config.digits);
    let otp = binary % modulo;
    let code = format!("{:0width$}", otp, width = config.digits as usize);
    let remaining_seconds = period - (unix_secs % period);

    Ok(TotpCode {
        code,
        remaining_seconds,
        period,
    })
}

/// Computes the current TOTP code using system wall-clock time.
pub fn generate_totp_now(config: &TotpConfig) -> Result<TotpCode, TotpError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    generate_totp_at(config, now)
}

/// Parses an `otpauth://totp/...` URI into a `TotpConfig`.
pub fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig, TotpError> {
    let parsed = Url::parse(uri).map_err(|e| TotpError::InvalidUri(e.to_string()))?;
    if parsed.scheme() != "otpauth" || parsed.host_str() != Some("totp") {
        return Err(TotpError::InvalidUri(
            "expected otpauth://totp/...".to_string(),
        ));
    }

    let raw_label = parsed.path().trim_start_matches('/');
    let decoded_label = url::form_urlencoded::parse(raw_label.as_bytes())
        .next()
        .map(|(k, _)| k.into_owned())
        .unwrap_or_else(|| raw_label.to_string());

    let (label_issuer, account_name) = match decoded_label.split_once(':') {
        Some((iss, acc)) => (Some(iss.trim().to_string()), Some(acc.trim().to_string())),
        None if !decoded_label.is_empty() => (None, Some(decoded_label)),
        None => (None, None),
    };

    let mut secret_base32 = None;
    let mut issuer = label_issuer;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits = 6u32;
    let mut period = 30u64;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "secret" => secret_base32 = Some(v.to_string()),
            "issuer" if !v.is_empty() => issuer = Some(v.to_string()),
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().as_str() {
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    _ => TotpAlgorithm::Sha1,
                };
            }
            "digits" => {
                if let Ok(d) = v.parse::<u32>() {
                    digits = d;
                }
            }
            "period" => {
                if let Ok(p) = v.parse::<u64>() {
                    period = p;
                }
            }
            _ => {}
        }
    }

    let secret = secret_base32
        .ok_or_else(|| TotpError::InvalidUri("missing secret parameter".to_string()))?;
    decode_base32_secret(&secret)?;

    Ok(TotpConfig {
        secret_base32: secret.to_ascii_uppercase(),
        algorithm,
        digits,
        period,
        issuer,
        account_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector() {
        // RFC 6238 test vector for SHA1 at t = 59s -> 94287082 (8 digits)
        // Secret ASCII: "12345678901234567890" -> Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let cfg = TotpConfig {
            secret_base32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 8,
            period: 30,
            issuer: Some("Test".to_string()),
            account_name: Some("user@example.com".to_string()),
        };
        let res = generate_totp_at(&cfg, 59).unwrap();
        assert_eq!(res.code, "94287082");
        assert_eq!(res.remaining_seconds, 1);
    }

    #[test]
    fn parse_otpauth_roundtrip() {
        let uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30";
        let cfg = parse_otpauth_uri(uri).unwrap();
        assert_eq!(cfg.issuer.as_deref(), Some("GitHub"));
        assert_eq!(cfg.account_name.as_deref(), Some("alice"));
        assert_eq!(cfg.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(cfg.digits, 6);
        assert_eq!(cfg.period, 30);
    }
}
