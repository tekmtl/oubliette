import React, { useState } from "react";
import { X, Wand2 } from "lucide-react";
import { createPasskey, generatePassword, parseOtpauth, saveVaultItem } from "../api/tauri";
import type { VaultItemPayload, VaultItemType } from "../types";

interface Props {
  onClose: () => void;
  onCreated: (item: VaultItemPayload) => void;
}

export const NewItemModal: React.FC<Props> = ({ onClose, onCreated }) => {
  const [itemType, setItemType] = useState<VaultItemType>("password");
  const [title, setTitle] = useState("");
  const [url, setUrl] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totpSecret, setTotpSecret] = useState("");
  const [otpauthUri, setOtpauthUri] = useState("");
  const [rpId, setRpId] = useState("");
  const [notes, setNotes] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleParseOtpauth = async (uri: string) => {
    setOtpauthUri(uri);
    if (uri.startsWith("otpauth://")) {
      try {
        const cfg = await parseOtpauth(uri);
        setTotpSecret(cfg.secret_base32);
        if (!title && cfg.issuer) setTitle(cfg.issuer);
        if (!username && cfg.account_name) setUsername(cfg.account_name);
      } catch {
        // wait until valid
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const now = new Date().toISOString();
      const passkey =
        itemType === "passkey"
          ? await createPasskey(rpId.trim() || "example.com", title.trim(), username.trim() || undefined)
          : null;

      const totp =
        totpSecret.trim().length > 0
          ? {
              secret_base32: totpSecret.trim().toUpperCase(),
              algorithm: "SHA1" as const,
              digits: 6,
              period: 30,
              issuer: title.trim() || null,
              account_name: username.trim() || null,
            }
          : null;

      const payload: VaultItemPayload = {
        id: crypto.randomUUID(),
        item_type: itemType,
        title: title.trim(),
        url: url.trim() || null,
        username: username.trim() || null,
        password: password || null,
        change_password_url: null,
        totp,
        passkey,
        notes: notes.trim() || null,
        tags: [],
        favorite: false,
        password_history: [],
        created_at: now,
        updated_at: now,
      };

      const saved = await saveVaultItem(payload);
      onCreated(saved);
      onClose();
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3 style={{ fontSize: 16, fontWeight: 700 }}>New Vault Item</h3>
          <button onClick={onClose}>
            <X size={18} />
          </button>
        </div>

        {error && <div className="error-banner">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label">Item Type</label>
            <select value={itemType} onChange={(e) => setItemType(e.target.value as VaultItemType)}>
              <option value="password">Password (+ Optional TOTP)</option>
              <option value="totp">TOTP Authenticator</option>
              <option value="passkey">WebAuthn Passkey (ES256)</option>
              <option value="note">Secure Note</option>
            </select>
          </div>

          <div className="form-group">
            <label className="form-label">Title</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. GitHub"
              required
            />
          </div>

          {itemType !== "note" && (
            <div className="form-group">
              <label className="form-label">Website URL</label>
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://github.com"
              />
            </div>
          )}

          {itemType !== "note" && (
            <div className="form-group">
              <label className="form-label">Username / Email</label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="alice@example.com"
              />
            </div>
          )}

          {itemType === "password" && (
            <div className="form-group">
              <label className="form-label">Password</label>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  type="text"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="mono"
                  placeholder="Enter or generate"
                />
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={async () => {
                    const g = await generatePassword({
                      length: 20,
                      lowercase: true,
                      uppercase: true,
                      digits: true,
                      symbols: true,
                      exclude_ambiguous: false,
                    });
                    setPassword(g.value);
                  }}
                >
                  <Wand2 size={14} />
                </button>
              </div>
            </div>
          )}

          {(itemType === "totp" || itemType === "password") && (
            <>
              <div className="form-group">
                <label className="form-label">otpauth:// URI (optional quick import)</label>
                <input
                  type="text"
                  value={otpauthUri}
                  onChange={(e) => handleParseOtpauth(e.target.value)}
                  placeholder="otpauth://totp/..."
                />
              </div>
              <div className="form-group">
                <label className="form-label">TOTP Base32 Secret {itemType === "password" ? "(optional)" : ""}</label>
                <input
                  type="text"
                  value={totpSecret}
                  onChange={(e) => setTotpSecret(e.target.value)}
                  className="mono"
                  placeholder="JBSWY3DPEHPK3PXP"
                  required={itemType === "totp"}
                />
              </div>
            </>
          )}

          {itemType === "passkey" && (
            <div className="form-group">
              <label className="form-label">Relying Party ID (Domain)</label>
              <input
                type="text"
                value={rpId}
                onChange={(e) => setRpId(e.target.value)}
                placeholder="github.com"
                required
              />
            </div>
          )}

          <div className="form-group">
            <label className="form-label">Notes</label>
            <textarea
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Optional secure notes..."
            />
          </div>

          <button type="submit" className="btn btn-primary" style={{ width: "100%" }} disabled={saving}>
            {saving ? "Encrypting & Saving..." : "Save to Vault"}
          </button>
        </form>
      </div>
    </div>
  );
};
