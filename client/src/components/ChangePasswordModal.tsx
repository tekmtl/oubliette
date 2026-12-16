import React, { useEffect, useState } from "react";
import { X, ExternalLink, Copy, Check, RefreshCw, Save } from "lucide-react";
import {
  generatePassword,
  openExternalUrl,
  resolveChangePassword,
  saveVaultItem,
} from "../api/tauri";
import type { ChangePasswordResolution, VaultItemPayload } from "../types";

interface Props {
  item: VaultItemPayload;
  onClose: () => void;
  onUpdated: (updated: VaultItemPayload) => void;
}

export const ChangePasswordModal: React.FC<Props> = ({ item, onClose, onUpdated }) => {
  const [resolution, setResolution] = useState<ChangePasswordResolution | null>(null);
  const [newPassword, setNewPassword] = useState("");
  const [entropy, setEntropy] = useState<number>(0);
  const [copied, setCopied] = useState<"old" | "new" | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const regen = async () => {
    const gen = await generatePassword({
      length: 22,
      lowercase: true,
      uppercase: true,
      digits: true,
      symbols: true,
      exclude_ambiguous: false,
    });
    setNewPassword(gen.value);
    setEntropy(gen.entropy_bits);
  };

  useEffect(() => {
    regen();
    if (item.url) {
      resolveChangePassword(item.url, item.change_password_url)
        .then(setResolution)
        .catch(() => {});
    }
  }, [item]);

  const launchAndCopyNew = async () => {
    await navigator.clipboard.writeText(newPassword);
    setCopied("new");
    const target = resolution?.change_url || item.change_password_url || item.url;
    if (target) {
      await openExternalUrl(target);
    }
  };

  const handleSaveNewPassword = async () => {
    setSaving(true);
    setError(null);
    try {
      const history = [...(item.password_history || [])];
      if (item.password) {
        history.unshift({
          password: item.password,
          changed_at: new Date().toISOString(),
        });
      }
      const updated = await saveVaultItem({
        ...item,
        password: newPassword,
        change_password_url: resolution?.change_url || item.change_password_url,
        password_history: history,
      });
      onUpdated(updated);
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
          <h3 style={{ fontSize: 16, fontWeight: 700 }}>1-Click Password Change: {item.title}</h3>
          <button onClick={onClose}>
            <X size={18} />
          </button>
        </div>

        {error && <div className="error-banner">{error}</div>}

        {resolution && (
          <div className="field-card" style={{ marginBottom: 14 }}>
            <div className="field-label">
              Resolved Page ({resolution.source.replace("_", " ")})
            </div>
            <div className="mono" style={{ fontSize: 12, wordBreak: "break-all", color: "#a5b4fc" }}>
              {resolution.change_url}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 6 }}>
              {resolution.notes}
            </div>
          </div>
        )}

        {item.password && (
          <div className="form-group">
            <label className="form-label">1. Current Password (for verification on site)</label>
            <div style={{ display: "flex", gap: 8 }}>
              <input type="text" readOnly value={item.password} className="mono" />
              <button
                className="btn btn-secondary"
                onClick={async () => {
                  await navigator.clipboard.writeText(item.password!);
                  setCopied("old");
                }}
              >
                {copied === "old" ? <Check size={14} /> : <Copy size={14} />}
              </button>
            </div>
          </div>
        )}

        <div className="form-group">
          <label className="form-label">
            2. New Generated Password ({entropy} bits entropy)
          </label>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              type="text"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="mono"
            />
            <button className="btn btn-secondary" onClick={regen} title="Regenerate">
              <RefreshCw size={14} />
            </button>
          </div>
        </div>

        <div style={{ display: "grid", gap: 8, marginTop: 16 }}>
          <button className="btn btn-primary" onClick={launchAndCopyNew}>
            <ExternalLink size={15} /> Copy New Password &amp; Open Change Page
          </button>
          <button className="btn btn-secondary" onClick={handleSaveNewPassword} disabled={saving}>
            <Save size={15} /> {saving ? "Saving to Vault..." : "3. Save New Password to Vault"}
          </button>
        </div>
      </div>
    </div>
  );
};
