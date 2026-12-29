import { randomBytes } from "node:crypto";
import { DecryptionError, decrypt, encrypt } from "./cipher";
import { importVaultKey, type VaultKey } from "./keys";

const randomKey = () => importVaultKey(new Uint8Array(randomBytes(32)));
const context = "user-1/github";

let key: VaultKey;
beforeAll(async () => {
  key = await randomKey();
});

describe("cipher", () => {
  it("round-trips a value", async () => {
    const record = await encrypt("correct horse battery staple", key, context);
    expect(await decrypt(record, key, context)).toBe("correct horse battery staple");
  });

  it.each(["", "\uFEFFstarts with a byte order mark", "ünïcödé ✅ 🔐", "a".repeat(10_000)])(
    "round-trips edge-case input (%#)",
    async (plaintext) => {
      expect(await decrypt(await encrypt(plaintext, key, context), key, context)).toBe(
        plaintext
      );
    }
  );

  it("produces a different record each time for the same input", async () => {
    // Two equal records would mean the IV was reused, which is unsafe.
    const records = new Set(
      await Promise.all(Array.from({ length: 50 }, () => encrypt("same", key, context)))
    );
    expect(records.size).toBe(50);
  });

  it("emits the versioned four-part format", async () => {
    const record = await encrypt("x", key, context);
    expect(record.split(".")).toHaveLength(4);
    expect(record.startsWith("v1.")).toBe(true);
  });

  it("does not leak the plaintext into the record", async () => {
    expect(await encrypt("hunter2", key, context)).not.toContain("hunter2");
  });

  it("rejects the wrong key", async () => {
    const record = await encrypt("secret", key, context);
    await expect(decrypt(record, await randomKey(), context)).rejects.toThrow(DecryptionError);
  });

  it("rejects a record moved to another context", async () => {
    const record = await encrypt("secret", key, context);
    await expect(decrypt(record, key, "user-1/forum")).rejects.toThrow(DecryptionError);
  });

  it("rejects a genuine auth tag that has been cut short", async () => {
    const [version, iv, tag, ciphertext] = (await encrypt("secret", key, context)).split(".");
    const short = Buffer.from(tag as string, "base64url")
      .subarray(0, 4)
      .toString("base64url");

    await expect(
      decrypt([version, iv, short, ciphertext].join("."), key, context)
    ).rejects.toThrow(DecryptionError);
  });

  it("rejects a tampered ciphertext", async () => {
    const [version, iv, tag, ciphertext] = (await encrypt("secret", key, context)).split(
      "."
    ) as [string, string, string, string];

    const flipped = Buffer.from(ciphertext, "base64url");
    flipped.writeUInt8(flipped.readUInt8(0) ^ 0xff, 0);

    const tampered = [version, iv, tag, flipped.toString("base64url")].join(".");
    await expect(decrypt(tampered, key, context)).rejects.toThrow(DecryptionError);
  });

  it("rejects a tampered auth tag", async () => {
    const [version, iv, , ciphertext] = (await encrypt("secret", key, context)).split(".");
    const forged = randomBytes(16).toString("base64url");

    await expect(
      decrypt([version, iv, forged, ciphertext].join("."), key, context)
    ).rejects.toThrow(DecryptionError);
  });

  it.each([
    ["malformed record", "not-a-record"],
    ["wrong part count", "v1.aaa.bbb"],
    ["unsupported version", "v2.aaa.bbb.ccc"],
  ])("rejects %s", async (_label, record) => {
    await expect(decrypt(record, key, context)).rejects.toThrow(DecryptionError);
  });

  it("rejects bytes moved between the ciphertext and the tag", async () => {
    const [version, iv, tag, ciphertext] = (await encrypt("secret", key, context)).split(".");
    const tagBytes = Buffer.from(tag as string, "base64url");
    const longer = Buffer.concat([
      Buffer.from(ciphertext as string, "base64url"),
      tagBytes.subarray(0, 3),
    ]).toString("base64url");
    const shorter = tagBytes.subarray(3).toString("base64url");

    await expect(
      decrypt([version, iv, shorter, longer].join("."), key, context)
    ).rejects.toThrow(DecryptionError);
  });

  it("refuses keys that are not 32 bytes", async () => {
    await expect(importVaultKey(new Uint8Array(16))).rejects.toThrow(/32 bytes/);
  });

  it("does not let the key be read back out", async () => {
    await expect(crypto.subtle.exportKey("raw", key)).rejects.toThrow(/not extractable/);
  });

  // Existing vaults hold records like this one, so it must always decrypt.
  it("decrypts a record written by version 2.0.0", async () => {
    const vaultKey = await importVaultKey(
      new Uint8Array(
        Buffer.from("f9695db07156f1891646ef7904af479f1c2436efbabc09387acdf0d4628a125c", "hex")
      )
    );
    const record = "v1.LGtmWmec6clR7St_.dFuht0S7MC1_ZC6VnkfTCw.w95zMAGyYsUWDkmpHQ";

    expect(await decrypt(record, vaultKey, JSON.stringify(["user-1", "github"]))).toBe(
      "hünter2 🔐"
    );
  });
});
