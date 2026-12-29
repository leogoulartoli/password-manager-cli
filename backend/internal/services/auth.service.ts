import type { AuthError, User } from "@supabase/supabase-js";
import { getSupabase } from "../config/supabase";
import { deriveCredentials } from "../crypto/keys";
import { SessionManager } from "../utils/session.util";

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

/**
 * Only a 4xx says the session itself is bad. An outage, a rate limit or being
 * offline says nothing about it, so those must not log the user out.
 */
function sessionFailure(error: AuthError | null, message: string): Error {
  const status = error?.status ?? 0;
  if (error && (status < 400 || status >= 500 || status === 429)) return error;

  SessionManager.clear();
  return new NotAuthenticatedError(message);
}

export class AuthService {
  static async signUp(email: string, masterPassword: string): Promise<void> {
    const { authSecret } = deriveCredentials(masterPassword, email);

    const { data, error } = await getSupabase().auth.signUp({ email, password: authSecret });
    if (error) throw error;

    // Supabase hides an existing account behind a fake user with no identities.
    if (data.user?.identities?.length === 0) {
      throw new Error("This email may already be registered. Try `pass-manager login`.");
    }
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

  /** Throws rather than returning a falsy user, so callers cannot skip the check. */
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
        throw sessionFailure(error, "Session expired. Please log in again.");
      }

      session = data.session;
      SessionManager.save({ ...stored, supabase: session });
    }

    const { data, error } = await getSupabase().auth.setSession(session);
    if (error || !data.user) {
      throw sessionFailure(error, "Session is no longer valid. Please log in again.");
    }

    return {
      user: data.user,
      vaultKey: Buffer.from(stored.vaultKey, "base64"),
    };
  }

  static async signOut(): Promise<void> {
    const stored = SessionManager.get();

    if (stored) {
      try {
        const { auth } = getSupabase();
        await auth.setSession(stored.supabase);
        await auth.signOut({ scope: "local" }); // the default ends every device's session
      } catch {
        // A failure here only means the server-side token outlives the local
        // one; clearing local state is what actually logs this machine out.
      }
    }

    SessionManager.clear();
  }
}
