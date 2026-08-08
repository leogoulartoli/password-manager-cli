import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

/**
 * AES-256-GCM authenticates as well as encrypts, so a tampered ciphertext
 * fails to decrypt rather than returning plausible garbage. Records carry a
 * version prefix so the format can change without a flag day.
 */

const ALGORITHM = "aes-256-gcm";
const VERSION = "v1";
const IV_LENGTH = 12; // 96 bits, the size GCM is specified for
const KEY_LENGTH = 32;

export class DecryptionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DecryptionError";
  }
}

function assertKey(key: Buffer): void {
  if (key.length !== KEY_LENGTH) {
    throw new Error(`Vault key must be ${KEY_LENGTH} bytes, received ${key.length}`);
  }
}

/** Returns `v1.<iv>.<tag>.<ciphertext>`. A fresh IV per call makes key reuse safe. */
export function encrypt(plaintext: string, key: Buffer): string {
  assertKey(key);

  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ALGORITHM, key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);

  return [
    VERSION,
    iv.toString("base64url"),
    cipher.getAuthTag().toString("base64url"),
    ciphertext.toString("base64url"),
  ].join(".");
}

export function decrypt(record: string, key: Buffer): string {
  assertKey(key);

  const parts = record.split(".");
  if (parts.length !== 4) {
    throw new DecryptionError("Malformed encrypted record");
  }

  const [version, iv, tag, ciphertext] = parts as [string, string, string, string];
  if (version !== VERSION) {
    throw new DecryptionError(`Unsupported record version "${version}"`);
  }

  try {
    const decipher = createDecipheriv(ALGORITHM, key, Buffer.from(iv, "base64url"));
    decipher.setAuthTag(Buffer.from(tag, "base64url"));
    return Buffer.concat([
      decipher.update(Buffer.from(ciphertext, "base64url")),
      decipher.final(),
    ]).toString("utf8");
  } catch {
    // Not distinguishing a wrong key from a tampered record is deliberate.
    throw new DecryptionError(
      "Could not decrypt entry: wrong vault key or the record has been modified"
    );
  }
}
