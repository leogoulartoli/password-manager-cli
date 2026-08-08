import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Session } from "@supabase/supabase-js";
import type { StoredSession } from "./session.util";

/**
 * These run against a real temporary directory rather than a mocked fs, so the
 * file mode assertions actually prove the session is written 0600.
 */

let mockHome = "";

jest.mock("node:os", () => ({
  ...jest.requireActual<typeof os>("node:os"),
  homedir: () => mockHome,
}));

// Required lazily, because the session paths are resolved at module load and
// need the mocked home directory to already be in place.
let SessionManager: typeof import("./session.util").SessionManager;

const stored: StoredSession = {
  supabase: { access_token: "at", refresh_token: "rt", expires_at: 4102444800 } as Session,
  vaultKey: Buffer.alloc(32, 7).toString("base64"),
  email: "user@example.com",
};

beforeAll(() => {
  mockHome = fs.mkdtempSync(
    path.join(jest.requireActual<typeof os>("node:os").tmpdir(), "pm-")
  );
  SessionManager = require("./session.util").SessionManager;
});

afterEach(() => SessionManager.clear());
afterAll(() => fs.rmSync(mockHome, { recursive: true, force: true }));

const modeOf = (target: string) => fs.statSync(target).mode & 0o777;

describe("SessionManager", () => {
  it("round-trips a session", () => {
    SessionManager.save(stored);
    expect(SessionManager.get()).toEqual(stored);
  });

  it("returns null when no session exists", () => {
    expect(SessionManager.get()).toBeNull();
  });

  it("writes the session file readable only by its owner", () => {
    SessionManager.save(stored);
    expect(modeOf(SessionManager.path)).toBe(0o600);
  });

  it("writes the session directory traversable only by its owner", () => {
    SessionManager.save(stored);
    expect(modeOf(path.dirname(SessionManager.path))).toBe(0o700);
  });

  it("leaves no temp file behind", () => {
    SessionManager.save(stored);
    const leftovers = fs
      .readdirSync(path.dirname(SessionManager.path))
      .filter((name) => name.endsWith(".tmp"));
    expect(leftovers).toEqual([]);
  });

  it("does not expose createdAt/expiresAt bookkeeping to callers", () => {
    SessionManager.save(stored);
    expect(Object.keys(SessionManager.get() ?? {}).sort()).toEqual([
      "email",
      "supabase",
      "vaultKey",
    ]);
  });

  it("discards an expired session and removes the file", () => {
    SessionManager.save(stored);

    const onDisk = JSON.parse(fs.readFileSync(SessionManager.path, "utf8"));
    onDisk.expiresAt = Date.now() - 1_000;
    fs.writeFileSync(SessionManager.path, JSON.stringify(onDisk));

    expect(SessionManager.get()).toBeNull();
    expect(fs.existsSync(SessionManager.path)).toBe(false);
  });

  it("discards a corrupt session file", () => {
    SessionManager.save(stored);
    fs.writeFileSync(SessionManager.path, "{ not json");

    expect(SessionManager.get()).toBeNull();
    expect(fs.existsSync(SessionManager.path)).toBe(false);
  });

  it("clears an existing session", () => {
    SessionManager.save(stored);
    SessionManager.clear();
    expect(SessionManager.get()).toBeNull();
  });

  it("does not throw when clearing with no session", () => {
    expect(() => SessionManager.clear()).not.toThrow();
  });
});
