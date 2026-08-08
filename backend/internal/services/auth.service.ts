import type { User } from "@supabase/supabase-js";
import { getSupabase } from "../config/supabase";
import { deriveCredentials } from "../crypto/keys";
import { SessionManager } from "../utils/session.util";

/** Refresh once the access token is within this window of expiring. */
const REFRESH_THRESHOLD_SECONDS = 60;

export class NotAuthenticatedError extends Error {
  constructor(message = "Not logged in. Run `pass-manager login <email>` first.") {
    super(message);
    this.name = "NotAuthenticatedError";
  }
}

export interface ActiveSession {
  user: User;
  vaultKey: Buffer;
}

export class AuthService {
  /**
   * Supabase receives the derived auth secret, never the master password, so
   * the account password and the vault key stay cryptographically separate.
   */
  static async signUp(email: string, masterPassword: string): Promise<void> {
    const { authSecret } = deriveCredentials(masterPassword, email);

    const { error } = await getSupabase().auth.signUp({ email, password: authSecret });
    if (error) throw error;
  }

  static async signIn(email: string, masterPassword: string): Promise<void> {
    const { authSecret, vaultKey } = deriveCredentials(masterPassword, email);

    const { data, error } = await getSupabase().auth.signInWithPassword({
      email,
      password: authSecret,
    });
    if (error) throw error;
    if (!data.session) throw new Error("Supabase returned no session");

    SessionManager.save({
      supabase: data.session,
      vaultKey: vaultKey.toString("base64"),
      email,
    });
  }

  /**
   * Loads the stored session, refreshing the access token when it is close to
   * expiry. Throws NotAuthenticatedError rather than returning a falsy user,
   * so callers cannot forget to check.
   */
  static async requireSession(): Promise<ActiveSession> {
    const stored = SessionManager.get();
    if (!stored) throw new NotAuthenticatedError();

    let session = stored.supabase;

    const expiresAt = session.expires_at ?? 0;
    const secondsLeft = expiresAt - Math.floor(Date.now() / 1000);

    if (secondsLeft <= REFRESH_THRESHOLD_SECONDS) {
      const { data, error } = await getSupabase().auth.refreshSession({
        refresh_token: session.refresh_token,
      });

      if (error || !data.session) {
        SessionManager.clear();
        throw new NotAuthenticatedError("Session expired. Please log in again.");
      }

      session = data.session;
      SessionManager.save({ ...stored, supabase: session });
    }

    const { data, error } = await getSupabase().auth.setSession(session);
    if (error || !data.user) {
      SessionManager.clear();
      throw new NotAuthenticatedError("Session is no longer valid. Please log in again.");
    }

    return {
      user: data.user,
      vaultKey: Buffer.from(stored.vaultKey, "base64"),
    };
  }

  static async signOut(): Promise<void> {
    const stored = SessionManager.get();

    if (stored) {
      await getSupabase().auth.setSession(stored.supabase);
      // A failure here only means the server-side token outlives the local
      // one; clearing local state is what actually logs this machine out.
      await getSupabase()
        .auth.signOut()
        .catch(() => undefined);
    }

    SessionManager.clear();
  }
}
