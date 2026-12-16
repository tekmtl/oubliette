import React, { useState } from "react";
import { X, Wand2, SlidersHorizontal } from "lucide-react";
import { createPasskey, generatePassword, parseOtpauth, saveVaultItem } from "../api/tauri";
import type { VaultItemPayload, VaultItemType } from "../types";

interface Props {
  onClose: () => void;
  onCreated: (item: VaultItemPayload) => void;
}

export const NewItemModal: React.FC<Props> = ({ onClose, onCreated }) => {
  const [kind, setKind] = useState<"account" | "note">("account");
  const [title, setTitle] = useState("");
  const [url, setUrl] = useState("");
  const [username, setUsername] = useState("");

  // Optional credential checkboxes for Account items
  const [enablePassword, setEnablePassword] = useState(true);
  const [enableTotp, setEnableTotp] = useState(false);
  const [enablePasskey, setEnablePasskey] = useState(false);

  const [password, setPassword] = useState("");
  const [showGenOpts, setShowGenOpts] = useState(false);
  const [minLen, setMinLen] = useState(16);
  const [maxLen, setMaxLen] = useState(24);
  const [useRange, setUseRange] = useState(false);
  const [genUpper, setGenUpper] = useState(true);
  const [genLower, setGenLower] = useState(true);
  const [genDigits, setGenDigits] = useState(true);
  const [genSymbols, setGenSymbols] = useState(true);
  const [genNoAmbiguous, setGenNoAmbiguous] = useState(false);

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

  const handleGenerateInline = async () => {
    const g = await generatePassword({
      length: maxLen,
      min_length: useRange ? minLen : null,
      max_length: useRange ? maxLen : null,
      lowercase: genLower,
      uppercase: genUpper,
      digits: genDigits,
      symbols: genSymbols,
      exclude_ambiguous: genNoAmbiguous,
    });
    setPassword(g.value);
  };

  const deriveDomainFromUrl = (raw: string): string => {
    try {
      const u = new URL(raw.includes("://") ? raw : `https://${raw}`);
      return u.hostname.replace(/^www\./, "");
    } catch {
      return "";
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const now = new Date().toISOString();

      if (kind === "note") {
        const payload: VaultItemPayload = {
          id: crypto.randomUUID(),
          item_type: "note",
          title: title.trim(),
          url: null,
          username: null,
          password: null,
          change_password_url: null,
          totp: null,
          passkey: null,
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
        return;
      }

      if (!enablePassword && !enableTotp && !enablePasskey) {
        throw new Error("Select at least one credential option (Password, TOTP, or Passkey).");
      }

      const effectiveRpId =
        rpId.trim() || deriveDomainFromUrl(url) || "example.com";

      const passkey = enablePasskey
        ? await createPasskey(effectiveRpId, title.trim(), username.trim() || undefined)
        : null;

      const totp =
        enableTotp && totpSecret.trim().length > 0
          ? {
              secret_base32: totpSecret.trim().toUpperCase(),
              algorithm: "SHA1" as const,
              digits: 6,
              period: 30,
              issuer: title.trim() || null,
              account_name: username.trim() || null,
            }
          : null;

      let primaryType: VaultItemType = "password";
      if (!enablePassword && enableTotp) primaryType = "totp";
      else if (!enablePassword && !enableTotp && enablePasskey) primaryType = "passkey";

      const payload: VaultItemPayload = {
        id: crypto.randomUUID(),
        item_type: primaryType,
        title: title.trim(),
        url: url.trim() || null,
        username: username.trim() || null,
        password: enablePassword ? password || null : null,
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

        <div className="auth-tabs">
          <button
            type="button"
            className={`auth-tab ${kind === "account" ? "active" : ""}`}
            onClick={() => setKind("account")}
          >
            Account / Login
          </button>
          <button
            type="button"
            className={`auth-tab ${kind === "note" ? "active" : ""}`}
            onClick={() => setKind("note")}
          >
            Secure Note
          </button>
        </div>

        {error && <div className="error-banner">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label">Title</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder={kind === "note" ? "e.g. Recovery Codes" : "e.g. Facebook"}
              required
            />
          </div>

          {kind === "account" && (
            <>
              <div className="form-group">
                <label className="form-label">Website URL</label>
                <input
                  type="text"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://facebook.com"
                />
              </div>

              <div className="form-group">
                <label className="form-label">Username / Email</label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="alice@example.com"
                />
              </div>

              <div className="form-group">
                <label className="form-label">Included Credentials</label>
                <div style={{ display: "flex", gap: 14, flexWrap: "wrap", padding: "4px 0" }}>
                  <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={enablePassword}
                      onChange={(e) => setEnablePassword(e.target.checked)}
                      style={{ width: "auto" }}
                    />
                    Password
                  </label>
                  <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={enableTotp}
                      onChange={(e) => setEnableTotp(e.target.checked)}
                      style={{ width: "auto" }}
                    />
                    TOTP Authenticator
                  </label>
                  <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={enablePasskey}
                      onChange={(e) => setEnablePasskey(e.target.checked)}
                      style={{ width: "auto" }}
                    />
                    Passkey (ES256)
                  </label>
                </div>
              </div>

              {enablePassword && (
                <div className="form-group">
                  <label className="form-label">Password</label>
                  <div style={{ display: "flex", gap: 6 }}>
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
                      onClick={handleGenerateInline}
                      title="Generate password"
                    >
                      <Wand2 size={14} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => setShowGenOpts(!showGenOpts)}
                      title="Generator options"
                    >
                      <SlidersHorizontal size={14} />
                    </button>
                  </div>

                  {showGenOpts && (
                    <div className="field-card" style={{ marginTop: 8, padding: 12 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                        <span style={{ fontSize: 12, fontWeight: 600 }}>Generator Options</span>
                        <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12 }}>
                          <input
                            type="checkbox"
                            checked={useRange}
                            onChange={(e) => setUseRange(e.target.checked)}
                            style={{ width: "auto" }}
                          />
                          Random length range
                        </label>
                      </div>
                      <div style={{ display: "flex", gap: 8, marginBottom: 8 }}>
                        {useRange && (
                          <div style={{ flex: 1 }}>
                            <label className="form-label">Min ({minLen})</label>
                            <input
                              type="number"
                              min={8}
                              max={maxLen}
                              value={minLen}
                              onChange={(e) => setMinLen(Math.max(8, Math.min(Number(e.target.value), maxLen)))}
                            />
                          </div>
                        )}
                        <div style={{ flex: 1 }}>
                          <label className="form-label">{useRange ? `Max (${maxLen})` : `Length (${maxLen})`}</label>
                          <input
                            type="number"
                            min={useRange ? minLen : 8}
                            max={128}
                            value={maxLen}
                            onChange={(e) => setMaxLen(Math.max(useRange ? minLen : 8, Math.min(Number(e.target.value), 128)))}
                          />
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: 10, flexWrap: "wrap", fontSize: 12 }}>
                        <label style={{ display: "flex", alignItems: "center", gap: 4 }}>
                          <input type="checkbox" checked={genUpper} onChange={(e) => setGenUpper(e.target.checked)} style={{ width: "auto" }} />
                          A-Z
                        </label>
                        <label style={{ display: "flex", alignItems: "center", gap: 4 }}>
                          <input type="checkbox" checked={genLower} onChange={(e) => setGenLower(e.target.checked)} style={{ width: "auto" }} />
                          a-z
                        </label>
                        <label style={{ display: "flex", alignItems: "center", gap: 4 }}>
                          <input type="checkbox" checked={genDigits} onChange={(e) => setGenDigits(e.target.checked)} style={{ width: "auto" }} />
                          0-9
                        </label>
                        <label style={{ display: "flex", alignItems: "center", gap: 4 }}>
                          <input type="checkbox" checked={genSymbols} onChange={(e) => setGenSymbols(e.target.checked)} style={{ width: "auto" }} />
                          !@#$
                        </label>
                        <label style={{ display: "flex", alignItems: "center", gap: 4 }}>
                          <input type="checkbox" checked={genNoAmbiguous} onChange={(e) => setGenNoAmbiguous(e.target.checked)} style={{ width: "auto" }} />
                          No 0O1lI
                        </label>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {enableTotp && (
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
                    <label className="form-label">TOTP Base32 Secret</label>
                    <input
                      type="text"
                      value={totpSecret}
                      onChange={(e) => setTotpSecret(e.target.value)}
                      className="mono"
                      placeholder="JBSWY3DPEHPK3PXP"
                      required
                    />
                  </div>
                </>
              )}

              {enablePasskey && (
                <div className="form-group">
                  <label className="form-label">Passkey Relying Party Domain</label>
                  <input
                    type="text"
                    value={rpId}
                    onChange={(e) => setRpId(e.target.value)}
                    placeholder={deriveDomainFromUrl(url) || "facebook.com"}
                  />
                </div>
              )}
            </>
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
