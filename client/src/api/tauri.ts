import { invoke } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import type {
  ChangePasswordResolution,
  GeneratedSecret,
  PasskeyData,
  SecurityMode,
  SessionInfo,
  TotpCode,
  TotpConfig,
  VaultItemPayload,
} from "../types";

export async function registerAccount(
  serverUrl: string,
  email: string,
  masterPassword: string,
  securityMode: SecurityMode
): Promise<SessionInfo> {
  return invoke("register_account", {
    serverUrl,
    email,
    masterPassword,
    securityMode,
  });
}

export async function loginAccount(
  serverUrl: string,
  email: string,
  masterPassword: string
): Promise<SessionInfo> {
  return invoke("login_account", {
    serverUrl,
    email,
    masterPassword,
  });
}

export async function lockVault(): Promise<void> {
  return invoke("lock_vault");
}

export async function syncVault(): Promise<VaultItemPayload[]> {
  return invoke("sync_vault");
}

export async function saveVaultItem(item: VaultItemPayload): Promise<VaultItemPayload> {
  return invoke("save_vault_item", { item });
}

export async function deleteVaultItem(id: string): Promise<void> {
  return invoke("delete_vault_item", { id });
}

export async function computeTotp(config: TotpConfig): Promise<TotpCode> {
  return invoke("compute_totp", { config });
}

export async function parseOtpauth(uri: string): Promise<TotpConfig> {
  return invoke("parse_otpauth", { uri });
}

export async function createPasskey(
  rpId: string,
  rpName?: string,
  userName?: string
): Promise<PasskeyData> {
  return invoke("create_passkey_cmd", { rpId, rpName, userName });
}

export async function generatePassword(opts: {
  length: number;
  min_length?: number | null;
  max_length?: number | null;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  exclude_ambiguous: boolean;
}): Promise<GeneratedSecret> {
  return invoke("generate_password_cmd", { opts });
}

export async function generatePassphrase(opts: {
  word_count: number;
  separator: string;
  capitalize: boolean;
  include_number: boolean;
}): Promise<GeneratedSecret> {
  return invoke("generate_passphrase_cmd", { opts });
}

export async function resolveChangePassword(
  siteUrl: string,
  overrideUrl?: string | null
): Promise<ChangePasswordResolution> {
  return invoke("resolve_change_password_cmd", { siteUrl, overrideUrl });
}

export async function exportEncryptedBackup(passphrase: string): Promise<string> {
  return invoke("export_encrypted_backup_cmd", { passphrase });
}

export async function importEncryptedBackup(
  backupJson: string,
  passphrase: string
): Promise<number> {
  return invoke("import_encrypted_backup_cmd", { backupJson, passphrase });
}

export async function openExternalUrl(url: string): Promise<void> {
  await openUrl(url);
}
