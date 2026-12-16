export type SecurityMode = "e2ee" | "server_managed";
export type VaultItemType = "password" | "totp" | "passkey" | "note";
export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface PasswordHistoryEntry {
  password: string;
  changed_at: string;
}

export interface TotpConfig {
  secret_base32: string;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
  issuer?: string | null;
  account_name?: string | null;
}

export interface PasskeyData {
  rp_id: string;
  rp_name?: string | null;
  credential_id_b64: string;
  user_handle_b64: string;
  user_name?: string | null;
  private_key_pkcs8_b64: string;
  public_key_spki_b64: string;
  sign_count: number;
  algorithm: string;
}

export interface VaultItemPayload {
  id: string;
  item_type: VaultItemType;
  title: string;
  url?: string | null;
  username?: string | null;
  password?: string | null;
  change_password_url?: string | null;
  totp?: TotpConfig | null;
  passkey?: PasskeyData | null;
  notes?: string | null;
  tags: string[];
  favorite: boolean;
  password_history: PasswordHistoryEntry[];
  created_at: string;
  updated_at: string;
}

export interface SessionInfo {
  server_url: string;
  email: string;
  user_id: string;
  security_mode: SecurityMode;
}

export interface TotpCode {
  code: string;
  remaining_seconds: number;
  period: number;
}

export interface GeneratedSecret {
  value: string;
  entropy_bits: number;
}

export interface ChangePasswordResolution {
  domain: string;
  change_url: string;
  source: "vault_override" | "curated_directory" | "well_known" | "heuristic";
  notes: string;
}
