import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Session } from "@supabase/supabase-js";

/**
 * On-disk session for the CLI.
 *
 * This file holds both the Supabase tokens and the derived vault key, so it is
 * the most sensitive thing the tool writes. It is created 0600 inside a 0700
 * directory; anyone who can read it can read the vault, which is the price of
 * not re-prompting for the master password on every single command.
 */

export interface StoredSession {
  supabase: Session;
  /** Base64 vault key. Derived locally at login and never sent to the server. */
  vaultKey: string;
  email: string;
}

interface SessionFile extends StoredSession {
  createdAt: number;
  expiresAt: number;
}

const SESSION_DIR = path.join(os.homedir(), ".password-manager");
const SESSION_FILE = path.join(SESSION_DIR, "session.json");

const DIR_MODE = 0o700;
const FILE_MODE = 0o600;

const SESSION_DURATION_MS = 60 * 60 * 1000;

export class SessionManager {
  static save(session: StoredSession): void {
    fs.mkdirSync(SESSION_DIR, { recursive: true, mode: DIR_MODE });

    const now = Date.now();
    const payload: SessionFile = {
      ...session,
      createdAt: now,
      expiresAt: now + SESSION_DURATION_MS,
    };

    // Write via a private temp file then rename, so the session is never
    // briefly visible at default permissions.
    const tmp = `${SESSION_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(payload), { encoding: "utf8", mode: FILE_MODE });
    fs.renameSync(tmp, SESSION_FILE);
  }

  static get(): StoredSession | null {
    let raw: string;
    try {
      raw = fs.readFileSync(SESSION_FILE, "utf8");
    } catch {
      return null; // no session file is the normal logged-out state
    }

    let session: SessionFile;
    try {
      session = JSON.parse(raw) as SessionFile;
    } catch {
      this.clear();
      return null;
    }

    if (!session.expiresAt || Date.now() > session.expiresAt) {
      this.clear();
      return null;
    }

    const { supabase, vaultKey, email } = session;
    return { supabase, vaultKey, email };
  }

  static clear(): void {
    try {
      fs.unlinkSync(SESSION_FILE);
    } catch {
      // Already gone, which is the state the caller wanted.
    }
  }

  static get path(): string {
    return SESSION_FILE;
  }
}
