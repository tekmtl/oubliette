import React, { useState } from "react";
import { X, Download, Upload, Server, ShieldCheck } from "lucide-react";
import { exportEncryptedBackup, importEncryptedBackup } from "../api/tauri";
import type { SessionInfo } from "../types";

interface Props {
  session: SessionInfo;
  itemCount: number;
  onClose: () => void;
  onImported: () => void;
}

export const SettingsModal: React.FC<Props> = ({
  session,
  itemCount,
  onClose,
  onImported,
}) => {
  const [exportPass, setExportPass] = useState("");
  const [importPass, setImportPass] = useState("");
  const [importFileText, setImportFileText] = useState<string | null>(null);
  const [importFileName, setImportFileName] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  const handleExport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatus(null);
    setBusy(true);
    try {
      const json = await exportEncryptedBackup(exportPass);
      const blob = new Blob([json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const dateStr = new Date().toISOString().slice(0, 10);
      a.href = url;
      a.download = `oubliette-backup-${dateStr}.oubliette`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setExportPass("");
      setStatus(`Exported ${itemCount} encrypted item(s) to .oubliette backup.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setImportFileName(file.name);
    setImportFileText(await file.text());
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importFileText) {
      setError("Please select an encrypted .oubliette backup file first.");
      return;
    }
    setError(null);
    setStatus(null);
    setBusy(true);
    try {
      const count = await importEncryptedBackup(importFileText, importPass);
      setImportPass("");
      setImportFileText(null);
      setImportFileName(null);
      setStatus(`Successfully decrypted and imported ${count} item(s) to your server.`);
      onImported();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3 style={{ fontSize: 16, fontWeight: 700 }}>Vault Settings &amp; Encrypted Backups</h3>
          <button onClick={onClose}>
            <X size={18} />
          </button>
        </div>

        {error && <div className="error-banner">{error}</div>}
        {status && (
          <div
            style={{
              background: "rgba(34, 197, 94, 0.12)",
              border: "1px solid rgba(34, 197, 94, 0.35)",
              color: "#86efac",
              padding: "9px 12px",
              borderRadius: 8,
              fontSize: 12.5,
              marginBottom: 14,
            }}
          >
            {status}
          </div>
        )}

        <div className="field-card">
          <div className="field-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <Server size={13} /> Connected Server
          </div>
          <div className="mono" style={{ fontSize: 13, marginTop: 4, wordBreak: "break-all" }}>
            {session.server_url}
          </div>
          <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 6, display: "grid", gap: 3 }}>
            <div>Account: <span className="mono">{session.email}</span></div>
            <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <ShieldCheck size={13} color="var(--success)" />
              Encryption Mode: <strong>{session.security_mode === "e2ee" ? "Zero-Knowledge E2EE" : "Server-Encrypted"}</strong>
            </div>
          </div>
        </div>

        <form onSubmit={handleExport} className="field-card">
          <div className="field-label">Export Encrypted Backup (.oubliette)</div>
          <p style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 10 }}>
            All backups are encrypted with Argon2id + XChaCha20-Poly1305 using the passphrase below.
          </p>
          <div className="form-group">
            <input
              type="password"
              value={exportPass}
              onChange={(e) => setExportPass(e.target.value)}
              placeholder="Backup passphrase (min 8 chars)"
              minLength={8}
              required
            />
          </div>
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
            <Download size={13} /> Export {itemCount} Item(s)
          </button>
        </form>

        <form onSubmit={handleImport} className="field-card" style={{ marginBottom: 0 }}>
          <div className="field-label">Import Encrypted Backup</div>
          <div className="form-group" style={{ marginTop: 8 }}>
            <input
              type="file"
              accept=".oubliette,.json"
              onChange={handleFileChange}
            />
            {importFileName && (
              <div style={{ fontSize: 11.5, color: "var(--text-secondary)", marginTop: 4 }}>
                Selected: {importFileName}
              </div>
            )}
          </div>
          <div className="form-group">
            <input
              type="password"
              value={importPass}
              onChange={(e) => setImportPass(e.target.value)}
              placeholder="Backup passphrase"
              minLength={8}
              required
            />
          </div>
          <button type="submit" className="btn btn-secondary btn-sm" disabled={busy}>
            <Upload size={13} /> Decrypt &amp; Import to Vault
          </button>
        </form>
      </div>
    </div>
  );
};
