use std::env;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct AppConfig {
    pub host: String,
    pub port: u16,
    pub database_url: String,
    pub jwt_secret: Zeroizing<String>,
    pub server_master_key: Zeroizing<[u8; 32]>,
    pub allow_registration: bool,
    pub cors_origins: Vec<String>,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, String> {
        let host = env::var("OUBLIETTE_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
        let port = env::var("OUBLIETTE_PORT")
            .unwrap_or_else(|_| "8443".to_string())
            .parse::<u16>()
            .map_err(|e| format!("invalid OUBLIETTE_PORT: {e}"))?;

        let database_url = env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite://oubliette.db?mode=rwc".to_string());

        let jwt_secret = Zeroizing::new(
            env::var("OUBLIETTE_JWT_SECRET")
                .unwrap_or_else(|_| "dev-insecure-jwt-secret-change-in-production".to_string()),
        );

        let master_hex = env::var("OUBLIETTE_SERVER_MASTER_KEY").unwrap_or_else(|_| {
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".to_string()
        });
        let master_bytes = hex::decode(master_hex.trim())
            .map_err(|e| format!("invalid OUBLIETTE_SERVER_MASTER_KEY hex: {e}"))?;
        if master_bytes.len() != 32 {
            return Err("OUBLIETTE_SERVER_MASTER_KEY must be 32 bytes (64 hex chars)".to_string());
        }
        let mut server_master_key = Zeroizing::new([0u8; 32]);
        server_master_key.copy_from_slice(&master_bytes);

        let allow_registration = env::var("OUBLIETTE_ALLOW_REGISTRATION")
            .unwrap_or_else(|_| "true".to_string())
            .eq_ignore_ascii_case("true");

        let cors_origins = env::var("OUBLIETTE_CORS_ORIGINS")
            .unwrap_or_else(|_| "*".to_string())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            host,
            port,
            database_url,
            jwt_secret,
            server_master_key,
            allow_registration,
            cors_origins,
        })
    }
}
