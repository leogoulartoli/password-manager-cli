import type { SupabaseClient } from "@supabase/supabase-js";
import { decrypt, encrypt } from "./crypto/cipher";
import type { VaultKey } from "./crypto/keys";
import type { PasswordRow, VaultEntry } from "./types";

const UNIQUE_VIOLATION = "23505";

export class DuplicateEntryError extends Error {
  constructor(service: string) {
    super(`An entry for "${service}" already exists.`);
    this.name = "DuplicateEntryError";
  }
}

// Stops a record from being moved to another user or service.
function contextFor(userId: string, service: string): string {
  return JSON.stringify([userId, service]);
}

// Supabase returns database errors as plain objects, so rethrow them as real Errors.
export class PasswordService {
  constructor(private readonly supabase: SupabaseClient) {}

  async add(
    userId: string,
    vaultKey: VaultKey,
    service: string,
    username: string,
    password: string
  ): Promise<VaultEntry> {
    const { data, error } = await this.supabase
      .from("passwords")
      .insert({
        user_id: userId,
        service,
        username,
        encrypted_password: await encrypt(password, vaultKey, contextFor(userId, service)),
      })
      .select()
      .single<PasswordRow>();

    if (error?.code === UNIQUE_VIOLATION) throw new DuplicateEntryError(service);
    if (error) throw new Error(error.message);
    return toEntry(data, vaultKey, userId, service);
  }

  async get(userId: string, vaultKey: VaultKey, service: string): Promise<VaultEntry | null> {
    const { data, error } = await this.supabase
      .from("passwords")
      .select()
      .eq("user_id", userId)
      .eq("service", service)
      .maybeSingle<PasswordRow>();

    if (error) throw new Error(error.message);
    return data ? toEntry(data, vaultKey, userId, service) : null;
  }

  async list(userId: string): Promise<Omit<PasswordRow, "encrypted_password">[]> {
    const { data, error } = await this.supabase
      .from("passwords")
      .select("id, user_id, service, username, created_at, updated_at")
      .eq("user_id", userId)
      .order("service");

    if (error) throw new Error(error.message);
    return data ?? [];
  }

  async update(
    userId: string,
    vaultKey: VaultKey,
    service: string,
    newPassword: string
  ): Promise<VaultEntry | null> {
    const { data, error } = await this.supabase
      .from("passwords")
      .update({
        encrypted_password: await encrypt(newPassword, vaultKey, contextFor(userId, service)),
        updated_at: new Date().toISOString(),
      })
      .eq("user_id", userId)
      .eq("service", service)
      .select()
      .maybeSingle<PasswordRow>();

    if (error) throw new Error(error.message);
    return data ? toEntry(data, vaultKey, userId, service) : null;
  }

  async remove(userId: string, service: string): Promise<number> {
    const { data, error } = await this.supabase
      .from("passwords")
      .delete()
      .eq("user_id", userId)
      .eq("service", service)
      .select("id");

    if (error) throw new Error(error.message);
    return data?.length ?? 0;
  }
}

// Use the requested service, because the server could change the one in the row.
async function toEntry(
  row: PasswordRow,
  vaultKey: VaultKey,
  userId: string,
  service: string
): Promise<VaultEntry> {
  return {
    id: row.id,
    service,
    username: row.username,
    password: await decrypt(row.encrypted_password, vaultKey, contextFor(userId, service)),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}
