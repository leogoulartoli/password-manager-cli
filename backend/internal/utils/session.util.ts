import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Session } from "@supabase/supabase-js";

/**
 * This file holds both the Supabase tokens and the derived vault key, so it is
 * the most sensitive thing the tool writes. Anyone who can read it can read the
 * vault, which is the price of not re-prompting for the master password on
 * every command.
 */

export interface StoredSession {
  supabase: Session;
  /** Base64 vault key. Derived locally at login and never sent to the server. */
  vaultKey: string;
  email: string;
  /** Set at login. Pass it back when saving, so a token refresh cannot extend it. */
  expiresAt?: number;
}

const SESSION_DIR = path.join(os.homedir(), ".password-manager");
const SESSION_FILE = path.join(SESSION_DIR, "session.json");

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

    // Temp file then rename, so the session is never briefly visible at
    // default permissions.
    const tmp = `${SESSION_FILE}.${process.pid}.tmp`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(payload), { encoding: "utf8", mode: FILE_MODE });
      fs.renameSync(tmp, SESSION_FILE);
    } catch (error) {
      fs.rmSync(tmp, { force: true }); // it holds the vault key
      throw error;
    }
  }

  static get(): StoredSession | null {
    let raw: string;
    try {
      raw = fs.readFileSync(SESSION_FILE, "utf8");
    } catch {
      return null; // missing file is the normal logged-out state
    }

    let session: Partial<StoredSession>;
    try {
      session = JSON.parse(raw) as Partial<StoredSession>;
    } catch {
      this.clear();
      return null;
    }

    const { supabase, vaultKey, email, expiresAt } = session;

    // Files written by older versions have no vault key, so they count as invalid.
    if (!supabase || !vaultKey || !email || !expiresAt || Date.now() > expiresAt) {
      this.clear();
      return null;
    }

    return { supabase, vaultKey, email, expiresAt };
  }

  /** A missing file is fine. Any other failure throws, because the key is still there. */
  static clear(): void {
    fs.rmSync(SESSION_FILE, { force: true });
  }

  static get path(): string {
    return SESSION_FILE;
  }
}
