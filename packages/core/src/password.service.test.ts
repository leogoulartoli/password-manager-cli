import { randomBytes } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { decrypt, encrypt } from "./crypto/cipher";
import { importVaultKey, type VaultKey } from "./crypto/keys";
import { DuplicateEntryError, PasswordService } from "./password.service";
import type { PasswordRow } from "./types";

const mockFrom = jest.fn();
const passwords = new PasswordService({ from: mockFrom } as unknown as SupabaseClient);

let vaultKey: VaultKey;
beforeAll(async () => {
  vaultKey = await importVaultKey(new Uint8Array(randomBytes(32)));
});

const userId = "user-1";
const githubContext = JSON.stringify([userId, "github"]);

// Fake Supabase query that records each call and returns `result`.
function stubChain(result: { data: unknown; error: unknown }) {
  const calls: Array<{ method: string; args: unknown[] }> = [];

  const proxy: Record<string, unknown> = new Proxy(
    {},
    {
      get(_target, prop: string) {
        if (prop === "then") {
          return (resolve: (value: unknown) => unknown) =>
            Promise.resolve(result).then(resolve);
        }
        return (...args: unknown[]) => {
          calls.push({ method: prop, args });
          return proxy;
        };
      },
    }
  );

  mockFrom.mockReturnValue(proxy);
  return {
    calls,
    argsFor: (method: string) => calls.find((call) => call.method === method)?.args,
  };
}

const row = (encrypted: string): PasswordRow => ({
  id: "row-1",
  user_id: userId,
  service: "github",
  username: "leo",
  encrypted_password: encrypted,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-02T00:00:00Z",
});

beforeEach(() => mockFrom.mockReset());

describe("PasswordService.add", () => {
  it("encrypts before it ever reaches the database", async () => {
    const chain = stubChain({ data: row("placeholder"), error: null });

    await passwords.add(userId, vaultKey, "github", "leo", "hunter2").catch(() => undefined);

    const [payload] = chain.argsFor("insert") as [
      { encrypted_password: string; user_id: string },
    ];
    expect(payload.encrypted_password).not.toContain("hunter2");
    expect(await decrypt(payload.encrypted_password, vaultKey, githubContext)).toBe("hunter2");
    expect(payload.user_id).toBe(userId);
  });

  it("surfaces database errors", async () => {
    // Supabase returns a plain object, not an Error.
    stubChain({ data: null, error: { code: "42501", message: "permission denied" } });

    await expect(passwords.add(userId, vaultKey, "github", "leo", "hunter2")).rejects.toThrow(
      new Error("permission denied")
    );
  });

  it("explains a duplicate service", async () => {
    stubChain({ data: null, error: { code: "23505", message: "duplicate key value" } });

    await expect(passwords.add(userId, vaultKey, "github", "leo", "hunter2")).rejects.toThrow(
      DuplicateEntryError
    );
  });
});

describe("PasswordService.get", () => {
  it("returns the decrypted entry", async () => {
    stubChain({ data: row(await encrypt("hunter2", vaultKey, githubContext)), error: null });

    const entry = await passwords.get(userId, vaultKey, "github");

    expect(entry).toMatchObject({ service: "github", username: "leo", password: "hunter2" });
  });

  it("rejects another entry's record, even if the server relabels the row", async () => {
    const bank = await encrypt("bank-secret", vaultKey, JSON.stringify([userId, "bank"]));

    stubChain({ data: row(bank), error: null });
    await expect(passwords.get(userId, vaultKey, "github")).rejects.toThrow(/modified/);

    stubChain({ data: { ...row(bank), service: "bank" }, error: null });
    await expect(passwords.get(userId, vaultKey, "github")).rejects.toThrow(/modified/);
  });

  it("returns null when nothing matches", async () => {
    stubChain({ data: null, error: null });
    await expect(passwords.get(userId, vaultKey, "nope")).resolves.toBeNull();
  });

  it("fails loudly when the stored record cannot be decrypted", async () => {
    stubChain({ data: row("v1.aaa.bbb.ccc"), error: null });

    await expect(passwords.get(userId, vaultKey, "github")).rejects.toThrow(
      /wrong vault key|modified/
    );
  });
});

describe("PasswordService.list", () => {
  it("never requests the encrypted column", async () => {
    const chain = stubChain({ data: [], error: null });

    await passwords.list(userId);

    const [columns] = chain.argsFor("select") as [string];
    expect(columns).not.toContain("encrypted_password");
  });

  it("returns an empty array when the table is empty", async () => {
    stubChain({ data: null, error: null });
    await expect(passwords.list(userId)).resolves.toEqual([]);
  });
});

describe("PasswordService.update", () => {
  it("re-encrypts the new password and stamps updated_at", async () => {
    const chain = stubChain({ data: row("placeholder"), error: null });

    await passwords.update(userId, vaultKey, "github", "newpass").catch(() => undefined);

    const [payload] = chain.argsFor("update") as [
      { encrypted_password: string; updated_at: string },
    ];
    expect(await decrypt(payload.encrypted_password, vaultKey, githubContext)).toBe("newpass");
    expect(payload.updated_at).toBeDefined();
  });

  it("returns null when the service does not exist", async () => {
    stubChain({ data: null, error: null });
    await expect(passwords.update(userId, vaultKey, "nope", "x")).resolves.toBeNull();
  });
});

describe("PasswordService.remove", () => {
  it("reports how many rows were deleted", async () => {
    stubChain({ data: [{ id: "row-1" }], error: null });
    await expect(passwords.remove(userId, "github")).resolves.toBe(1);
  });

  it("reports zero when nothing matched", async () => {
    stubChain({ data: [], error: null });
    await expect(passwords.remove(userId, "nope")).resolves.toBe(0);
  });
});
