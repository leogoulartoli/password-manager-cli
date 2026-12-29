import { randomBytes } from "node:crypto";
import { decrypt } from "../crypto/cipher";
import type { PasswordRow } from "../types/database.types";

const mockFrom = jest.fn();
jest.mock("../config/supabase", () => ({
  getSupabase: () => ({ from: mockFrom }),
}));

import { PasswordService } from "./password.service";

const vaultKey = randomBytes(32);
const userId = "user-1";
const githubContext = JSON.stringify([userId, "github"]);

/**
 * Supabase query builders are chainable and awaitable. This records every call
 * in the chain and resolves to a canned result, so the assertions can check
 * what the service sends without standing a database up.
 */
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

    await PasswordService.add(userId, vaultKey, "github", "leo", "hunter2").catch(
      () => undefined
    );

    const [payload] = chain.argsFor("insert") as [
      { encrypted_password: string; user_id: string },
    ];
    expect(payload.encrypted_password).not.toContain("hunter2");
    expect(decrypt(payload.encrypted_password, vaultKey, githubContext)).toBe("hunter2");
    expect(payload.user_id).toBe(userId);
  });

  it("surfaces database errors", async () => {
    // A plain object, because that is what Supabase returns.
    stubChain({ data: null, error: { code: "42501", message: "permission denied" } });

    await expect(
      PasswordService.add(userId, vaultKey, "github", "leo", "hunter2")
    ).rejects.toThrow(new Error("permission denied"));
  });

  it("explains a duplicate service", async () => {
    stubChain({ data: null, error: { code: "23505", message: "duplicate key value" } });

    await expect(
      PasswordService.add(userId, vaultKey, "github", "leo", "hunter2")
    ).rejects.toThrow(/"github" already exists/);
  });
});

describe("PasswordService.get", () => {
  it("returns the decrypted entry", async () => {
    const { encrypt } = await import("../crypto/cipher");
    stubChain({ data: row(encrypt("hunter2", vaultKey, githubContext)), error: null });

    const entry = await PasswordService.get(userId, vaultKey, "github");

    expect(entry).toMatchObject({ service: "github", username: "leo", password: "hunter2" });
  });

  it("rejects another entry's record, even if the server relabels the row", async () => {
    const { encrypt } = await import("../crypto/cipher");
    const bank = encrypt("bank-secret", vaultKey, JSON.stringify([userId, "bank"]));

    stubChain({ data: row(bank), error: null });
    await expect(PasswordService.get(userId, vaultKey, "github")).rejects.toThrow(/modified/);

    stubChain({ data: { ...row(bank), service: "bank" }, error: null });
    await expect(PasswordService.get(userId, vaultKey, "github")).rejects.toThrow(/modified/);
  });

  it("returns null when nothing matches", async () => {
    stubChain({ data: null, error: null });
    await expect(PasswordService.get(userId, vaultKey, "nope")).resolves.toBeNull();
  });

  it("fails loudly when the stored record cannot be decrypted", async () => {
    stubChain({ data: row("v1.aaa.bbb.ccc"), error: null });

    await expect(PasswordService.get(userId, vaultKey, "github")).rejects.toThrow(
      /wrong vault key|modified/
    );
  });
});

describe("PasswordService.list", () => {
  it("never requests the encrypted column", async () => {
    const chain = stubChain({ data: [], error: null });

    await PasswordService.list(userId);

    const [columns] = chain.argsFor("select") as [string];
    expect(columns).not.toContain("encrypted_password");
  });

  it("returns an empty array when the table is empty", async () => {
    stubChain({ data: null, error: null });
    await expect(PasswordService.list(userId)).resolves.toEqual([]);
  });
});

describe("PasswordService.update", () => {
  it("re-encrypts the new password and stamps updated_at", async () => {
    const chain = stubChain({ data: row("placeholder"), error: null });

    await PasswordService.update(userId, vaultKey, "github", "newpass").catch(() => undefined);

    const [payload] = chain.argsFor("update") as [
      { encrypted_password: string; updated_at: string },
    ];
    expect(decrypt(payload.encrypted_password, vaultKey, githubContext)).toBe("newpass");
    expect(payload.updated_at).toBeDefined();
  });

  it("returns null when the service does not exist", async () => {
    stubChain({ data: null, error: null });
    await expect(PasswordService.update(userId, vaultKey, "nope", "x")).resolves.toBeNull();
  });
});

describe("PasswordService.remove", () => {
  it("reports how many rows were deleted", async () => {
    stubChain({ data: [{ id: "row-1" }], error: null });
    await expect(PasswordService.remove(userId, "github")).resolves.toBe(1);
  });

  it("reports zero when nothing matched", async () => {
    stubChain({ data: [], error: null });
    await expect(PasswordService.remove(userId, "nope")).resolves.toBe(0);
  });
});
