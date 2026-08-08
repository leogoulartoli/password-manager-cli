import { randomBytes } from "node:crypto";
import { DecryptionError, decrypt, encrypt } from "./cipher";

const key = randomBytes(32);

describe("cipher", () => {
  it("round-trips a value", () => {
    expect(decrypt(encrypt("correct horse battery staple", key), key)).toBe(
      "correct horse battery staple"
    );
  });

  it.each(["", "ünïcödé ✅ 🔐", "a".repeat(10_000)])(
    "round-trips edge-case input (%#)",
    (plaintext) => {
      expect(decrypt(encrypt(plaintext, key), key)).toBe(plaintext);
    }
  );

  it("produces a different record each time for the same input", () => {
    // A fresh IV per call is what makes key reuse safe; identical output here
    // would mean the IV was fixed.
    const records = new Set(Array.from({ length: 50 }, () => encrypt("same", key)));
    expect(records.size).toBe(50);
  });

  it("emits the versioned four-part format", () => {
    expect(encrypt("x", key).split(".")).toHaveLength(4);
    expect(encrypt("x", key).startsWith("v1.")).toBe(true);
  });

  it("does not leak the plaintext into the record", () => {
    expect(encrypt("hunter2", key)).not.toContain("hunter2");
  });

  it("rejects the wrong key", () => {
    const record = encrypt("secret", key);
    expect(() => decrypt(record, randomBytes(32))).toThrow(DecryptionError);
  });

  it("rejects a tampered ciphertext", () => {
    const [version, iv, tag, ciphertext] = encrypt("secret", key).split(".") as [
      string,
      string,
      string,
      string,
    ];

    const flipped = Buffer.from(ciphertext, "base64url");
    flipped.writeUInt8(flipped.readUInt8(0) ^ 0xff, 0);

    const tampered = [version, iv, tag, flipped.toString("base64url")].join(".");
    expect(() => decrypt(tampered, key)).toThrow(DecryptionError);
  });

  it("rejects a tampered auth tag", () => {
    const [version, iv, , ciphertext] = encrypt("secret", key).split(".") as string[];
    const forged = randomBytes(16).toString("base64url");

    expect(() => decrypt([version, iv, forged, ciphertext].join("."), key)).toThrow(
      DecryptionError
    );
  });

  it.each([
    ["malformed record", "not-a-record"],
    ["wrong part count", "v1.aaa.bbb"],
    ["unsupported version", "v2.aaa.bbb.ccc"],
  ])("rejects %s", (_label, record) => {
    expect(() => decrypt(record, key)).toThrow(DecryptionError);
  });

  it("refuses keys that are not 32 bytes", () => {
    expect(() => encrypt("x", randomBytes(16))).toThrow(/32 bytes/);
    expect(() => decrypt(encrypt("x", key), randomBytes(16))).toThrow(/32 bytes/);
  });
});
