import { getSupabase } from "../config/supabase";
import { decrypt, encrypt } from "../crypto/cipher";
import type { PasswordRow, VaultEntry } from "../types/database.types";

/**
 * Vault CRUD. Every method takes the vault key explicitly rather than reaching
 * for a module-level secret, which keeps it obvious that nothing here can run
 * without the user's master password having been derived first.
 *
 * Row ownership is enforced by row-level security in the database (see
 * supabase/migrations); the user_id filters here are for clarity and to keep
 * single-row lookups unambiguous.
 */
export class PasswordService {
  static async add(
    userId: string,
    vaultKey: Buffer,
    service: string,
    username: string,
    password: string
  ): Promise<VaultEntry> {
    const { data, error } = await getSupabase()
      .from("passwords")
      .insert({
        user_id: userId,
        service,
        username,
        encrypted_password: encrypt(password, vaultKey),
      })
      .select()
      .single<PasswordRow>();

    if (error) throw error;
    return toEntry(data, vaultKey);
  }

  static async get(
    userId: string,
    vaultKey: Buffer,
    service: string
  ): Promise<VaultEntry | null> {
    const { data, error } = await getSupabase()
      .from("passwords")
      .select()
      .eq("user_id", userId)
      .eq("service", service)
      .maybeSingle<PasswordRow>();

    if (error) throw error;
    return data ? toEntry(data, vaultKey) : null;
  }

  /** Metadata only — listing never decrypts, so `list` cannot leak secrets. */
  static async list(userId: string): Promise<Omit<PasswordRow, "encrypted_password">[]> {
    const { data, error } = await getSupabase()
      .from("passwords")
      .select("id, user_id, service, username, created_at, updated_at")
      .eq("user_id", userId)
      .order("service");

    if (error) throw error;
    return data ?? [];
  }

  static async update(
    userId: string,
    vaultKey: Buffer,
    service: string,
    newPassword: string
  ): Promise<VaultEntry | null> {
    const { data, error } = await getSupabase()
      .from("passwords")
      .update({
        encrypted_password: encrypt(newPassword, vaultKey),
        updated_at: new Date().toISOString(),
      })
      .eq("user_id", userId)
      .eq("service", service)
      .select()
      .maybeSingle<PasswordRow>();

    if (error) throw error;
    return data ? toEntry(data, vaultKey) : null;
  }

  /** Returns how many rows were removed so callers can report a miss. */
  static async remove(userId: string, service: string): Promise<number> {
    const { data, error } = await getSupabase()
      .from("passwords")
      .delete()
      .eq("user_id", userId)
      .eq("service", service)
      .select("id");

    if (error) throw error;
    return data?.length ?? 0;
  }
}

function toEntry(row: PasswordRow, vaultKey: Buffer): VaultEntry {
  return {
    id: row.id,
    service: row.service,
    username: row.username,
    password: decrypt(row.encrypted_password, vaultKey),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}
