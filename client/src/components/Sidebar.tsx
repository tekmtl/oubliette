import React from "react";
import {
  KeyRound,
  Smartphone,
  Fingerprint,
  FileText,
  Layers,
  Wand2,
  RefreshCw,
  Lock,
  ShieldCheck,
  Settings,
} from "lucide-react";
import type { SessionInfo, VaultItemPayload, VaultItemType } from "../types";

export type FilterCategory = "all" | VaultItemType;

interface Props {
  session: SessionInfo;
  items: VaultItemPayload[];
  activeFilter: FilterCategory;
  onSelectFilter: (f: FilterCategory) => void;
  onOpenGenerator: () => void;
  onOpenSettings: () => void;
  onSync: () => void;
  onLock: () => void;
  syncing: boolean;
}

export const Sidebar: React.FC<Props> = ({
  session,
  items,
  activeFilter,
  onSelectFilter,
  onOpenGenerator,
  onOpenSettings,
  onSync,
  onLock,
  syncing,
}) => {
  const passwordCount = items.filter((i) => i.item_type === "password" || Boolean(i.password)).length;
  const totpCount = items.filter((i) => i.item_type === "totp" || Boolean(i.totp)).length;
  const passkeyCount = items.filter((i) => i.item_type === "passkey" || Boolean(i.passkey)).length;
  const noteCount = items.filter((i) => i.item_type === "note").length;

  const navItems: { id: FilterCategory; label: string; icon: React.ReactNode; count: number }[] = [
    { id: "all", label: "All Items", icon: <Layers size={15} />, count: items.length },
    { id: "password", label: "Passwords", icon: <KeyRound size={15} />, count: passwordCount },
    { id: "totp", label: "TOTP Codes", icon: <Smartphone size={15} />, count: totpCount },
    { id: "passkey", label: "Passkeys", icon: <Fingerprint size={15} />, count: passkeyCount },
    { id: "note", label: "Secure Notes", icon: <FileText size={15} />, count: noteCount },
  ];

  return (
    <aside className="sidebar">
      <div className="sidebar-header">
        <div
          style={{
            width: 30,
            height: 30,
            borderRadius: 8,
            background: "var(--accent-soft)",
            color: "var(--accent)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
          }}
        >
          <ShieldCheck size={17} />
        </div>
        <div style={{ overflow: "hidden" }}>
          <div style={{ fontWeight: 700, fontSize: 14 }}>Oubliette</div>
          <div
            style={{
              fontSize: 11,
              color: "var(--text-muted)",
              whiteSpace: "nowrap",
              overflow: "hidden",
              textOverflow: "ellipsis",
            }}
          >
            {session.security_mode === "e2ee" ? "Zero-Knowledge E2EE" : "Server-Encrypted"}
          </div>
        </div>
      </div>

      <nav>
        {navItems.map((n) => (
          <button
            key={n.id}
            className={`nav-item ${activeFilter === n.id ? "active" : ""}`}
            onClick={() => onSelectFilter(n.id)}
          >
            <span className="nav-item-left">
              {n.icon}
              {n.label}
            </span>
            <span className="badge">{n.count}</span>
          </button>
        ))}
      </nav>

      <div style={{ marginTop: 16, display: "grid", gap: 2 }}>
        <button className="nav-item" onClick={onOpenGenerator}>
          <span className="nav-item-left">
            <Wand2 size={15} />
            Password Generator
          </span>
        </button>
        <button className="nav-item" onClick={onOpenSettings}>
          <span className="nav-item-left">
            <Settings size={15} />
            Settings &amp; Backups
          </span>
        </button>
      </div>

      <div className="sidebar-footer">
        <div style={{ fontSize: 11.5, color: "var(--text-muted)", padding: "0 6px 4px", overflow: "hidden", textOverflow: "ellipsis" }}>
          {session.email}
        </div>
        <button className="btn btn-secondary btn-sm" onClick={onSync} disabled={syncing}>
          <RefreshCw size={13} /> {syncing ? "Syncing..." : "Sync Now"}
        </button>
        <button className="btn btn-danger btn-sm" onClick={onLock}>
          <Lock size={13} /> Lock Vault
        </button>
      </div>
    </aside>
  );
};
