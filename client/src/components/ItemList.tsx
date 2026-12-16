import React from "react";
import { KeyRound, Smartphone, Fingerprint, FileText, Plus, Search } from "lucide-react";
import type { VaultItemPayload, VaultItemType } from "../types";

interface Props {
  items: VaultItemPayload[];
  selectedId: string | null;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onSelect: (id: string) => void;
  onNewItem: () => void;
}

const iconForType = (t: VaultItemType) => {
  switch (t) {
    case "password":
      return <KeyRound size={16} />;
    case "totp":
      return <Smartphone size={16} />;
    case "passkey":
      return <Fingerprint size={16} />;
    case "note":
      return <FileText size={16} />;
  }
};

export const ItemList: React.FC<Props> = ({
  items,
  selectedId,
  searchQuery,
  onSearchChange,
  onSelect,
  onNewItem,
}) => {
  return (
    <section className="list-pane">
      <div className="list-header">
        <div style={{ position: "relative", flex: 1 }}>
          <Search
            size={14}
            style={{
              position: "absolute",
              left: 10,
              top: "50%",
              transform: "translateY(-50%)",
              color: "var(--text-muted)",
            }}
          />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search vault..."
            style={{ paddingLeft: 30 }}
          />
        </div>
        <button className="btn btn-primary" onClick={onNewItem} title="Add new item">
          <Plus size={16} />
        </button>
      </div>

      <div className="list-scroll">
        {items.length === 0 ? (
          <div style={{ textAlign: "center", padding: "36px 16px", color: "var(--text-muted)", fontSize: 13 }}>
            No items found. Click <strong>+</strong> to add one.
          </div>
        ) : (
          items.map((item) => (
            <button
              key={item.id}
              className={`item-row ${selectedId === item.id ? "selected" : ""}`}
              onClick={() => onSelect(item.id)}
            >
              <div className="item-icon">{iconForType(item.item_type)}</div>
              <div style={{ overflow: "hidden", flex: 1 }}>
                <div
                  style={{
                    fontWeight: 600,
                    fontSize: 13.5,
                    whiteSpace: "nowrap",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                  }}
                >
                  {item.title}
                </div>
                <div
                  style={{
                    fontSize: 12,
                    color: "var(--text-secondary)",
                    whiteSpace: "nowrap",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                  }}
                >
                  {item.username || item.passkey?.rp_id || item.url || item.item_type.toUpperCase()}
                </div>
              </div>
            </button>
          ))
        )}
      </div>
    </section>
  );
};
