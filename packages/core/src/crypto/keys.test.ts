import { deriveAuthSecret, deriveCredentials, deriveMasterKey, deriveVaultKey } from "./keys";

// scrypt is slow on purpose.
jest.setTimeout(30_000);

const email = "user@example.com";
const master = "correct horse battery staple";

describe("key derivation", () => {
  it("is deterministic for the same inputs", async () => {
    expect(await deriveMasterKey(master, email)).toEqual(await deriveMasterKey(master, email));
  });

  it("produces 32-byte keys", async () => {
    const { vaultKey } = await deriveCredentials(master, email);
    expect(vaultKey).toHaveLength(32);
  });

  it("treats the email as a salt, so identical passwords diverge", async () => {
    expect(await deriveMasterKey(master, email)).not.toEqual(
      await deriveMasterKey(master, "other@example.com")
    );
  });

  it("normalises email case and surrounding whitespace", async () => {
    expect(await deriveMasterKey(master, "  USER@Example.com ")).toEqual(
      await deriveMasterKey(master, email)
    );
  });

  it("changes completely when the master password changes", async () => {
    expect(await deriveMasterKey(master, email)).not.toEqual(
      await deriveMasterKey(`${master}!`, email)
    );
  });

  it("keeps the auth secret and the vault key independent", async () => {
    const masterKey = await deriveMasterKey(master, email);
    const authSecret = new Uint8Array(Buffer.from(await deriveAuthSecret(masterKey), "base64"));

    expect(authSecret).not.toEqual(await deriveVaultKey(masterKey));
  });

  it("emits an auth secret Supabase will accept", async () => {
    const authSecret = await deriveAuthSecret(await deriveMasterKey(master, email));

    // bcrypt, which Supabase uses, ignores everything after 72 bytes.
    expect(Buffer.byteLength(authSecret)).toBeLessThanOrEqual(72);
    expect(authSecret).not.toContain(master);
  });
});

// Existing vaults depend on these exact values. If one changes, users can no longer log in
// or decrypt their entries, so fix the code, not the test.
describe("known outputs", () => {
  it.each([
    {
      name: "plain ASCII",
      master,
      email,
      authSecret: "A5jXoO4bMNLFRf04Sb0j9YZrS+uUdeFgBud5p5mA6Yk=",
      vaultKey: "f9695db07156f1891646ef7904af479f1c2436efbabc09387acdf0d4628a125c",
    },
    {
      name: "characters that NFKC rewrites, and an email that needs trimming",
      master: "pa\u0308ssw\u00f6rd \u{1F511} \uFB01ne",
      email: " Ana.Souza@Example.com ",
      authSecret: "EHXl/m2E+NfUAtGd9ROHRSoJy/HoN63Uzyk9rO+VGUs=",
      vaultKey: "5bfabb222203ea7c342e71ebd65ff06514635312bf63368a05e53e46eea8bb3a",
    },
  ])(
    "derives the same secrets as always: $name",
    async ({ authSecret, vaultKey, ...input }) => {
      const derived = await deriveCredentials(input.master, input.email);

      expect(derived.authSecret).toBe(authSecret);
      expect(Buffer.from(derived.vaultKey).toString("hex")).toBe(vaultKey);
    }
  );
});
