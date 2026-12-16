import React, { useState } from "react";
import { ShieldCheck, Lock, Server } from "lucide-react";
import { loginAccount, registerAccount } from "../api/tauri";
import type { SecurityMode, SessionInfo } from "../types";

interface Props {
  onAuthenticated: (session: SessionInfo) => void;
}

export const AuthScreen: React.FC<Props> = ({ onAuthenticated }) => {
  const [tab, setTab] = useState<"login" | "register">("login");
  const [serverUrl, setServerUrl] = useState("http://localhost:8443");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [securityMode, setSecurityMode] = useState<SecurityMode>("e2ee");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const session =
        tab === "login"
          ? await loginAccount(serverUrl, email, password)
          : await registerAccount(serverUrl, email, password, securityMode);
      onAuthenticated(session);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-wrapper">
      <div className="auth-card">
        <div className="auth-brand">
          <div className="auth-logo">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1 style={{ fontSize: 18, fontWeight: 700 }}>Oubliette</h1>
            <p style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Self-hosted Passwords, TOTP &amp; Passkeys
            </p>
          </div>
        </div>

        <div className="auth-tabs">
          <button
            type="button"
            className={`auth-tab ${tab === "login" ? "active" : ""}`}
            onClick={() => {
              setTab("login");
              setError(null);
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            className={`auth-tab ${tab === "register" ? "active" : ""}`}
            onClick={() => {
              setTab("register");
              setError(null);
            }}
          >
            Create Account
          </button>
        </div>

        {error && <div className="error-banner">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label">Oubliette Server URL</label>
            <input
              type="url"
              value={serverUrl}
              onChange={(e) => setServerUrl(e.target.value)}
              placeholder="https://vault.yourdomain.com"
              required
            />
          </div>

          <div className="form-group">
            <label className="form-label">Email</label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@example.com"
              required
            />
          </div>

          <div className="form-group">
            <label className="form-label">Master Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="At least 8 characters"
              minLength={8}
              required
            />
          </div>

          {tab === "register" && (
            <div className="form-group">
              <label className="form-label">Encryption Model</label>
              <div className="mode-cards">
                <button
                  type="button"
                  className={`mode-card ${securityMode === "e2ee" ? "selected" : ""}`}
                  onClick={() => setSecurityMode("e2ee")}
                >
                  <div className="mode-card-title" style={{ display: "flex", alignItems: "center", gap: 5 }}>
                    <Lock size={13} /> Zero-Knowledge E2EE
                  </div>
                  <div className="mode-card-desc">
                    Master password never leaves this device. Maximum privacy.
                  </div>
                </button>
                <button
                  type="button"
                  className={`mode-card ${securityMode === "server_managed" ? "selected" : ""}`}
                  onClick={() => setSecurityMode("server_managed")}
                >
                  <div className="mode-card-title" style={{ display: "flex", alignItems: "center", gap: 5 }}>
                    <Server size={13} /> Server-Encrypted
                  </div>
                  <div className="mode-card-desc">
                    Encrypted at rest on server. Easier recovery if password is lost.
                  </div>
                </button>
              </div>
            </div>
          )}

          <button
            type="submit"
            className="btn btn-primary"
            style={{ width: "100%", marginTop: 6, padding: "10px 14px" }}
            disabled={loading}
          >
            {loading
              ? "Connecting..."
              : tab === "login"
              ? "Unlock Vault"
              : "Create Vault Account"}
          </button>
        </form>
      </div>
    </div>
  );
};
