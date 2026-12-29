import { fromBase64Url, toBase64Url } from "./bytes";
import type { VaultKey } from "./keys";

const VERSION = "v1";
const IV_LENGTH = 12; // standard size for GCM
const TAG_LENGTH = 16;

export class DecryptionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DecryptionError";
  }
}

function parameters(iv: Uint8Array<ArrayBuffer>, context: string) {
  return {
    name: "AES-GCM",
    iv,
    additionalData: new TextEncoder().encode(context),
    tagLength: TAG_LENGTH * 8,
  };
}

/** `context` says where the record belongs. Decrypting with a different one fails. */
export async function encrypt(
  plaintext: string,
  key: VaultKey,
  context: string
): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      parameters(iv, context),
      key,
      new TextEncoder().encode(plaintext)
    )
  );

  // Web Crypto puts the tag after the ciphertext, but records store it before.
  const tagStart = sealed.length - TAG_LENGTH;
  return [
    VERSION,
    toBase64Url(iv),
    toBase64Url(sealed.subarray(tagStart)),
    toBase64Url(sealed.subarray(0, tagStart)),
  ].join(".");
}

export async function decrypt(record: string, key: VaultKey, context: string): Promise<string> {
  const parts = record.split(".");
  if (parts.length !== 4) {
    throw new DecryptionError("Malformed encrypted record");
  }

  const [version, iv, tag, ciphertext] = parts as [string, string, string, string];
  if (version !== VERSION) {
    throw new DecryptionError(`Unsupported record version "${version}"`);
  }

  try {
    const tagBytes = fromBase64Url(tag);
    if (tagBytes.length !== TAG_LENGTH) throw new Error("Wrong tag length");

    const ciphertextBytes = fromBase64Url(ciphertext);
    const sealed = new Uint8Array(ciphertextBytes.length + TAG_LENGTH);
    sealed.set(ciphertextBytes);
    sealed.set(tagBytes, ciphertextBytes.length);

    const plaintext = await crypto.subtle.decrypt(
      parameters(fromBase64Url(iv), context),
      key,
      sealed
    );
    // By default the decoder would drop a leading byte order mark from the password.
    return new TextDecoder("utf-8", { ignoreBOM: true }).decode(plaintext);
  } catch {
    throw new DecryptionError(
      "Could not decrypt entry: wrong vault key or the record has been modified"
    );
  }
}
