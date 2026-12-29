import { randomBytes } from "node:crypto";
import { DecryptionError, decrypt, encrypt } from "./cipher";

const key = randomBytes(32);
const context = "user-1/github";

describe("cipher", () => {
  it("round-trips a value", () => {
    expect(decrypt(encrypt("correct horse battery staple", key, context), key, context)).toBe(
      "correct horse battery staple"
    );
  });

  it.each(["", "ünïcödé ✅ 🔐", "a".repeat(10_000)])(
    "round-trips edge-case input (%#)",
    (plaintext) => {
      expect(decrypt(encrypt(plaintext, key, context), key, context)).toBe(plaintext);
    }
  );

  it("produces a different record each time for the same input", () => {
    // Two equal records would mean the IV was reused, which is unsafe.
    const records = new Set(Array.from({ length: 50 }, () => encrypt("same", key, context)));
    expect(records.size).toBe(50);
  });

  it("emits the versioned four-part format", () => {
    expect(encrypt("x", key, context).split(".")).toHaveLength(4);
    expect(encrypt("x", key, context).startsWith("v1.")).toBe(true);
  });

  it("does not leak the plaintext into the record", () => {
    expect(encrypt("hunter2", key, context)).not.toContain("hunter2");
  });

  it("rejects the wrong key", () => {
    const record = encrypt("secret", key, context);
    expect(() => decrypt(record, randomBytes(32), context)).toThrow(DecryptionError);
  });

  it("rejects a record moved to another context", () => {
    const record = encrypt("secret", key, context);
    expect(() => decrypt(record, key, "user-1/forum")).toThrow(DecryptionError);
  });

  it("rejects a genuine auth tag that has been cut short", () => {
    const [version, iv, tag, ciphertext] = encrypt("secret", key, context).split(".");
    const short = Buffer.from(tag as string, "base64url")
      .subarray(0, 4)
      .toString("base64url");

    expect(() => decrypt([version, iv, short, ciphertext].join("."), key, context)).toThrow(
      DecryptionError
    );
  });

  it("rejects a tampered ciphertext", () => {
    const [version, iv, tag, ciphertext] = encrypt("secret", key, context).split(".") as [
      string,
      string,
      string,
      string,
    ];

    const flipped = Buffer.from(ciphertext, "base64url");
    flipped.writeUInt8(flipped.readUInt8(0) ^ 0xff, 0);

    const tampered = [version, iv, tag, flipped.toString("base64url")].join(".");
    expect(() => decrypt(tampered, key, context)).toThrow(DecryptionError);
  });

  it("rejects a tampered auth tag", () => {
    const [version, iv, , ciphertext] = encrypt("secret", key, context).split(".");
    const forged = randomBytes(16).toString("base64url");

    expect(() => decrypt([version, iv, forged, ciphertext].join("."), key, context)).toThrow(
      DecryptionError
    );
  });

  it.each([
    ["malformed record", "not-a-record"],
    ["wrong part count", "v1.aaa.bbb"],
    ["unsupported version", "v2.aaa.bbb.ccc"],
  ])("rejects %s", (_label, record) => {
    expect(() => decrypt(record, key, context)).toThrow(DecryptionError);
  });

  it("refuses keys that are not 32 bytes", () => {
    expect(() => encrypt("x", randomBytes(16), context)).toThrow(/32 bytes/);
    expect(() => decrypt(encrypt("x", key, context), randomBytes(16), context)).toThrow(
      /32 bytes/
    );
  });

  // Existing vaults hold records like this one, so it must always decrypt.
  it("decrypts a record written by version 2.0.0", () => {
    const vaultKey = Buffer.from(
      "f9695db07156f1891646ef7904af479f1c2436efbabc09387acdf0d4628a125c",
      "hex"
    );
    const record = "v1.LGtmWmec6clR7St_.dFuht0S7MC1_ZC6VnkfTCw.w95zMAGyYsUWDkmpHQ";

    expect(decrypt(record, vaultKey, JSON.stringify(["user-1", "github"]))).toBe("hünter2 🔐");
  });
});
