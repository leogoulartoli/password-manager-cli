import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Session } from "@supabase/supabase-js";

export interface StoredSession {
  supabase: Session;
  vaultKey: string;
  email: string;
  /** Set at login. A token refresh must not extend it. */
  expiresAt?: number;
}

const SESSION_DIR = path.join(os.homedir(), ".password-manager");
const SESSION_FILE = path.join(SESSION_DIR, "session.json");

// Only the owner can read the session, because it holds the vault key.
const DIR_MODE = 0o700;
const FILE_MODE = 0o600;

const SESSION_DURATION_MS = 60 * 60 * 1000;

export class SessionManager {
  static save(session: StoredSession): void {
    fs.mkdirSync(SESSION_DIR, { recursive: true, mode: DIR_MODE });

    const payload: StoredSession = {
      ...session,
      expiresAt: session.expiresAt ?? Date.now() + SESSION_DURATION_MS,
    };

    // Write a new file and rename it, because `mode` is ignored for existing files.
    const tmp = `${SESSION_FILE}.${process.pid}.tmp`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(payload), { encoding: "utf8", mode: FILE_MODE });
      fs.renameSync(tmp, SESSION_FILE);
    } catch (error) {
      fs.rmSync(tmp, { force: true });
      throw error;
    }
  }

  static get(): StoredSession | null {
    let raw: string;
    try {
      raw = fs.readFileSync(SESSION_FILE, "utf8");
    } catch {
      return null; // not logged in
    }

    let session: Partial<StoredSession>;
    try {
      session = JSON.parse(raw) as Partial<StoredSession>;
    } catch {
      this.clear();
      return null;
    }

    const { supabase, vaultKey, email, expiresAt } = session;

    // Files from older versions have no vault key.
    if (!supabase || !vaultKey || !email || !expiresAt || Date.now() > expiresAt) {
      this.clear();
      return null;
    }

    return { supabase, vaultKey, email, expiresAt };
  }

  // Must throw if the delete fails, because the vault key would still be on disk.
  static clear(): void {
    fs.rmSync(SESSION_FILE, { force: true });
  }

  static get path(): string {
    return SESSION_FILE;
  }
}
