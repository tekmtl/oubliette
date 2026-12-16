import React, { useEffect, useMemo, useState } from "react";
import { deleteVaultItem, lockVault, syncVault } from "./api/tauri";
import { AuthScreen } from "./components/AuthScreen";
import { ChangePasswordModal } from "./components/ChangePasswordModal";
import { GeneratorModal } from "./components/GeneratorModal";
import { ItemDetail } from "./components/ItemDetail";
import { ItemList } from "./components/ItemList";
import { NewItemModal } from "./components/NewItemModal";
import { SettingsModal } from "./components/SettingsModal";
import { FilterCategory, Sidebar } from "./components/Sidebar";
import type { SessionInfo, VaultItemPayload } from "./types";

export const App: React.FC = () => {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [items, setItems] = useState<VaultItemPayload[]>([]);
  const [filter, setFilter] = useState<FilterCategory>("all");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [showNewModal, setShowNewModal] = useState(false);
  const [showGenModal, setShowGenModal] = useState(false);
  const [showSettingsModal, setShowSettingsModal] = useState(false);
  const [changePwItem, setChangePwItem] = useState<VaultItemPayload | null>(null);

  const handleSync = async () => {
    setSyncing(true);
    try {
      const synced = await syncVault();
      setItems(synced);
    } finally {
      setSyncing(false);
    }
  };

  useEffect(() => {
    if (session) {
      handleSync();
    }
  }, [session]);

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((item) => {
      if (filter === "password" && item.item_type !== "password" && !item.password) return false;
      if (filter === "totp" && item.item_type !== "totp" && !item.totp) return false;
      if (filter === "passkey" && item.item_type !== "passkey" && !item.passkey) return false;
      if (filter === "note" && item.item_type !== "note") return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        (item.username && item.username.toLowerCase().includes(q)) ||
        (item.url && item.url.toLowerCase().includes(q)) ||
        (item.passkey?.rp_id && item.passkey.rp_id.toLowerCase().includes(q))
      );
    });
  }, [items, filter, search]);

  const selectedItem = useMemo(
    () => items.find((i) => i.id === selectedId) ?? null,
    [items, selectedId]
  );

  const handleLock = async () => {
    await lockVault();
    setSession(null);
    setItems([]);
    setSelectedId(null);
  };

  const handleDelete = async (id: string) => {
    await deleteVaultItem(id);
    setItems((prev) => prev.filter((i) => i.id !== id));
    if (selectedId === id) setSelectedId(null);
  };

  if (!session) {
    return <AuthScreen onAuthenticated={setSession} />;
  }

  return (
    <div className="app-shell">
      <Sidebar
        session={session}
        items={items}
        activeFilter={filter}
        onSelectFilter={setFilter}
        onOpenGenerator={() => setShowGenModal(true)}
        onOpenSettings={() => setShowSettingsModal(true)}
        onSync={handleSync}
        onLock={handleLock}
        syncing={syncing}
      />

      <ItemList
        items={filteredItems}
        selectedId={selectedId}
        searchQuery={search}
        onSearchChange={setSearch}
        onSelect={setSelectedId}
        onNewItem={() => setShowNewModal(true)}
      />

      <ItemDetail
        item={selectedItem}
        onDelete={handleDelete}
        onStartChangePassword={(it) => setChangePwItem(it)}
      />

      {showNewModal && (
        <NewItemModal
          onClose={() => setShowNewModal(false)}
          onCreated={(created) => {
            setItems((prev) => [...prev, created]);
            setSelectedId(created.id);
          }}
        />
      )}

      {showGenModal && <GeneratorModal onClose={() => setShowGenModal(false)} />}

      {showSettingsModal && (
        <SettingsModal
          session={session}
          itemCount={items.length}
          onClose={() => setShowSettingsModal(false)}
          onImported={handleSync}
        />
      )}

      {changePwItem && (
        <ChangePasswordModal
          item={changePwItem}
          onClose={() => setChangePwItem(null)}
          onUpdated={(updated) => {
            setItems((prev) => prev.map((i) => (i.id === updated.id ? updated : i)));
          }}
        />
      )}
    </div>
  );
};
