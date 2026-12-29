import { getSupabase } from "../config/supabase";
import { decrypt, encrypt } from "../crypto/cipher";
import type { PasswordRow, VaultEntry } from "../types/database.types";

const UNIQUE_VIOLATION = "23505"; // Postgres error code

/** Ties a record to its owner and service, so it cannot be moved to another entry. */
function contextFor(userId: string, service: string): string {
  return JSON.stringify([userId, service]);
}

/**
 * The vault key is passed in rather than read from module state, so nothing
 * here can run without the master password having been derived first. Row
 * ownership is enforced by row-level security (see supabase/migrations); the
 * user_id filters only keep single-row lookups unambiguous.
 *
 * Supabase returns database errors as plain objects, so they are rethrown as
 * real Errors here.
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
        encrypted_password: encrypt(password, vaultKey, contextFor(userId, service)),
      })
      .select()
      .single<PasswordRow>();

    if (error?.code === UNIQUE_VIOLATION) {
      throw new Error(`An entry for "${service}" already exists. Use \`update\` to change it.`);
    }
    if (error) throw new Error(error.message);
    return toEntry(data, vaultKey, userId, service);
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

    if (error) throw new Error(error.message);
    return data ? toEntry(data, vaultKey, userId, service) : null;
  }

  /** Metadata only — listing never decrypts, so `list` cannot leak secrets. */
  static async list(userId: string): Promise<Omit<PasswordRow, "encrypted_password">[]> {
    const { data, error } = await getSupabase()
      .from("passwords")
      .select("id, user_id, service, username, created_at, updated_at")
      .eq("user_id", userId)
      .order("service");

    if (error) throw new Error(error.message);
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
        encrypted_password: encrypt(newPassword, vaultKey, contextFor(userId, service)),
        updated_at: new Date().toISOString(),
      })
      .eq("user_id", userId)
      .eq("service", service)
      .select()
      .maybeSingle<PasswordRow>();

    if (error) throw new Error(error.message);
    return data ? toEntry(data, vaultKey, userId, service) : null;
  }

  /** Returns how many rows were removed so callers can report a miss. */
  static async remove(userId: string, service: string): Promise<number> {
    const { data, error } = await getSupabase()
      .from("passwords")
      .delete()
      .eq("user_id", userId)
      .eq("service", service)
      .select("id");

    if (error) throw new Error(error.message);
    return data?.length ?? 0;
  }
}

/** Takes the service that was asked for, not the row's, which the server could change. */
function toEntry(
  row: PasswordRow,
  vaultKey: Buffer,
  userId: string,
  service: string
): VaultEntry {
  return {
    id: row.id,
    service,
    username: row.username,
    password: decrypt(row.encrypted_password, vaultKey, contextFor(userId, service)),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}
