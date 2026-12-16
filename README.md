# Oubliette

**Oubliette** is a self-hosted universal vault integrating **Passwords**, **TOTP Authenticator**, **WebAuthn Passkeys**, **Password/Passphrase Generation**, and **1-Click Password Change** assistance.

## Architecture

- **`crates/oubliette-core`**: Shared Rust cryptography and domain library used by both the server and Tauri v2 client:
  - **Argon2id** (64 MiB, 3 iterations) + **HKDF-SHA256** key derivation
  - **XChaCha20-Poly1305** AEAD encryption with Associated Data (AAD)
  - **Dual Security Modes** (selectable per user at registration):
    - `e2ee` (**Zero-Knowledge**): Master password never leaves the client; server only stores an HKDF-derived auth verifier and encrypted vault blobs.
    - `server_managed` (**Server-Encrypted**): Server encrypts vault items at rest with a per-user DEK wrapped by `OUBLIETTE_SERVER_MASTER_KEY`.
  - **TOTP** (RFC 6238 / RFC 4226) + `otpauth://` URI parser
  - **Passkeys** (WebAuthn ES256 / P-256 keypair creation and assertion signing)
  - **Password & Passphrase Generator** (CSPRNG + entropy estimation)
  - **1-Click Password Change Resolver**: Curated direct URLs for popular services + W3C `/.well-known/change-password` discovery + heuristic fallback.
- **`crates/oubliette-server`**: Hardened Rust (Axum + SQLite via `sqlx`) self-hosted API server packaged as a minimal non-root Docker container.
- **`client/`**: **Tauri v2 + React + TypeScript** desktop client (targeting Windows first via NSIS/MSI, with macOS, Linux, iOS, and Android support on the roadmap).

---

## Quick Start: Self-Hosted Docker Server

1. Copy `.env.example` to `.env` and generate strong secrets:
   ```bash
   cp .env.example .env
   openssl rand -hex 32  # use for OUBLIETTE_JWT_SECRET
   openssl rand -hex 32  # use for OUBLIETTE_SERVER_MASTER_KEY
   ```

2. Start the server with Docker Compose:
   ```bash
   docker compose up -d --build
   ```

3. Verify health:
   ```bash
   curl http://localhost:8443/health
   ```

> **Production Note:** Put Oubliette behind a TLS reverse proxy (Caddy, Traefik, or Nginx) so all client-to-server traffic uses HTTPS.

---

## Building & Running the Windows Client

Prerequisites on Windows:
- [Rust](https://rustup.rs/)
- [Node.js 20+](https://nodejs.org/)
- Microsoft Edge WebView2 (preinstalled on Windows 10/11)

```bash
cd client
npm install
npm run tauri dev      # Run in development mode
npm run tauri build    # Build Windows .exe (NSIS) & .msi installers
```

---

## Running Tests

```bash
cargo test --workspace
```