import { deriveAuthSecret, deriveCredentials, deriveMasterKey, deriveVaultKey } from "./keys";

// scrypt is slow on purpose.
jest.setTimeout(30_000);

const email = "user@example.com";
const master = "correct horse battery staple";

describe("key derivation", () => {
  it("is deterministic for the same inputs", () => {
    expect(deriveMasterKey(master, email)).toEqual(deriveMasterKey(master, email));
  });

  it("produces 32-byte keys", () => {
    const { vaultKey } = deriveCredentials(master, email);
    expect(vaultKey).toHaveLength(32);
  });

  it("treats the email as a salt, so identical passwords diverge", () => {
    expect(deriveMasterKey(master, email)).not.toEqual(
      deriveMasterKey(master, "other@example.com")
    );
  });

  it("normalises email case and surrounding whitespace", () => {
    expect(deriveMasterKey(master, "  USER@Example.com ")).toEqual(
      deriveMasterKey(master, email)
    );
  });

  it("changes completely when the master password changes", () => {
    expect(deriveMasterKey(master, email)).not.toEqual(deriveMasterKey(`${master}!`, email));
  });

  it("keeps the auth secret and the vault key independent", () => {
    const masterKey = deriveMasterKey(master, email);
    const authSecret = Buffer.from(deriveAuthSecret(masterKey), "base64");

    expect(authSecret).not.toEqual(deriveVaultKey(masterKey));
  });

  it("emits an auth secret Supabase will accept", () => {
    const authSecret = deriveAuthSecret(deriveMasterKey(master, email));

    // bcrypt, which Supabase uses, ignores everything after 72 bytes.
    expect(Buffer.byteLength(authSecret)).toBeLessThanOrEqual(72);
    expect(authSecret).not.toContain(master);
  });
});
