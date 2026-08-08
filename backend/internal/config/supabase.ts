import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { env } from "./env";

let client: SupabaseClient | undefined;

/**
 * Created on first use so that offline commands work without configuration.
 *
 * The CLI is a one-shot process, so there is nothing for the client to persist
 * between commands — SessionManager owns that. Disabling the built-in storage
 * keeps a single source of truth for where the session lives on disk.
 */
export function getSupabase(): SupabaseClient {
  if (!client) {
    client = createClient(env.supabaseUrl, env.supabaseAnonKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false,
      },
    });
  }
  return client;
}
