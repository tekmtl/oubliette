import React, { useEffect, useState } from "react";
import {
  Copy,
  Eye,
  EyeOff,
  ExternalLink,
  KeyRound,
  RefreshCw,
  Trash2,
  Check,
  Fingerprint,
  ShieldAlert,
} from "lucide-react";
import { computeTotp, openExternalUrl } from "../api/tauri";
import type { TotpCode, VaultItemPayload } from "../types";

interface Props {
  item: VaultItemPayload | null;
  onDelete: (id: string) => void;
  onStartChangePassword: (item: VaultItemPayload) => void;
}

export const ItemDetail: React.FC<Props> = ({
  item,
  onDelete,
  onStartChangePassword,
}) => {
  const [showPw, setShowPw] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [totp, setTotp] = useState<TotpCode | null>(null);

  useEffect(() => {
    setShowPw(false);
    setTotp(null);
    if (!item?.totp) return;

    let cancelled = false;
    const tick = async () => {
      try {
        const res = await computeTotp(item.totp!);
        if (!cancelled) setTotp(res);
      } catch {
        // ignore invalid secret
      }
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [item]);

  if (!item) {
    return (
      <main className="detail-pane">
        <div className="detail-empty">
          <KeyRound size={38} strokeWidth={1.4} />
          <div style={{ fontSize: 15, fontWeight: 500 }}>Select an item to view details</div>
          <div style={{ fontSize: 12.5 }}>
            Passwords, live TOTP codes, and WebAuthn Passkeys appear here.
          </div>
        </div>
      </main>
    );
  }

  const copyText = async (label: string, val: string) => {
    await navigator.clipboard.writeText(val);
    setCopiedField(label);
    setTimeout(() => setCopiedField(null), 1600);
  };

  return (
    <main className="detail-pane">
      <div className="detail-header">
        <div>
          <div style={{ fontSize: 11, textTransform: "uppercase", color: "var(--accent)", fontWeight: 600, marginBottom: 4 }}>
            {item.item_type}
          </div>
          <h2 style={{ fontSize: 22, fontWeight: 700 }}>{item.title}</h2>
          {item.url && (
            <button
              className="btn btn-sm"
              style={{ paddingLeft: 0, color: "var(--text-secondary)", marginTop: 4 }}
              onClick={() => openExternalUrl(item.url!)}
            >
              {item.url} <ExternalLink size={12} />
            </button>
          )}
        </div>

        <div style={{ display: "flex", gap: 8 }}>
          {(item.password || item.url) && (
            <button
              className="btn btn-primary btn-sm"
              onClick={() => onStartChangePassword(item)}
              title="Open site password-change page with a new generated password"
            >
              <RefreshCw size={13} /> 1-Click Change Password
            </button>
          )}
          <button
            className="btn btn-danger btn-sm"
            onClick={() => onDelete(item.id)}
            title="Delete item"
          >
            <Trash2 size={13} />
          </button>
        </div>
      </div>

      {item.username && (
        <div className="field-card">
          <div className="field-label">Username / Email</div>
          <div className="field-row">
            <span className="mono">{item.username}</span>
            <button className="btn btn-secondary btn-sm" onClick={() => copyText("username", item.username!)}>
              {copiedField === "username" ? <Check size={13} /> : <Copy size={13} />}
              {copiedField === "username" ? "Copied" : "Copy"}
            </button>
          </div>
        </div>
      )}

      {item.password && (
        <div className="field-card">
          <div className="field-label">Password</div>
          <div className="field-row">
            <span className="mono" style={{ letterSpacing: showPw ? "normal" : 2 }}>
              {showPw ? item.password : "••••••••••••••••"}
            </span>
            <div style={{ display: "flex", gap: 6 }}>
              <button className="btn btn-secondary btn-sm" onClick={() => setShowPw(!showPw)}>
                {showPw ? <EyeOff size={13} /> : <Eye size={13} />}
              </button>
              <button className="btn btn-secondary btn-sm" onClick={() => copyText("password", item.password!)}>
                {copiedField === "password" ? <Check size={13} /> : <Copy size={13} />}
                {copiedField === "password" ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
        </div>
      )}

      {item.totp && (
        <div className="field-card">
          <div className="field-label">
            TOTP Authenticator ({item.totp.algorithm} · {item.totp.period}s)
          </div>
          <div className="field-row" style={{ marginTop: 4 }}>
            <div>
              <div className="totp-code">{totp ? totp.code : "------"}</div>
              {totp && (
                <div style={{ fontSize: 11.5, color: totp.remaining_seconds <= 5 ? "var(--warning)" : "var(--text-secondary)", marginTop: 2 }}>
                  Refreshes in {totp.remaining_seconds}s
                </div>
              )}
            </div>
            {totp && (
              <button className="btn btn-secondary btn-sm" onClick={() => copyText("totp", totp.code)}>
                {copiedField === "totp" ? <Check size={13} /> : <Copy size={13} />}
                {copiedField === "totp" ? "Copied" : "Copy Code"}
              </button>
            )}
          </div>
        </div>
      )}

      {item.passkey && (
        <div className="field-card">
          <div className="field-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <Fingerprint size={13} /> WebAuthn Passkey ({item.passkey.algorithm})
          </div>
          <div style={{ fontSize: 13, marginTop: 6, display: "grid", gap: 6 }}>
            <div>
              <span style={{ color: "var(--text-muted)" }}>Relying Party:</span>{" "}
              <span className="mono">{item.passkey.rp_id}</span>
            </div>
            <div>
              <span style={{ color: "var(--text-muted)" }}>Credential ID:</span>{" "}
              <span className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>
                {item.passkey.credential_id_b64}
              </span>
            </div>
            <div>
              <span style={{ color: "var(--text-muted)" }}>Sign Count:</span>{" "}
              <span>{item.passkey.sign_count}</span>
            </div>
          </div>
        </div>
      )}

      {item.notes && (
        <div className="field-card">
          <div className="field-label">Notes</div>
          <div style={{ whiteSpace: "pre-wrap", fontSize: 13.5, color: "var(--text-secondary)" }}>
            {item.notes}
          </div>
        </div>
      )}

      {item.password_history && item.password_history.length > 0 && (
        <div className="field-card">
          <div className="field-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <ShieldAlert size={13} /> Password History ({item.password_history.length})
          </div>
          <div style={{ marginTop: 8, display: "grid", gap: 6 }}>
            {item.password_history.slice(0, 5).map((h, idx) => (
              <div key={idx} className="field-row" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                <span>{new Date(h.changed_at).toLocaleString()}</span>
                <button className="btn btn-secondary btn-sm" onClick={() => copyText(`hist-${idx}`, h.password)}>
                  Copy Old
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </main>
  );
};
