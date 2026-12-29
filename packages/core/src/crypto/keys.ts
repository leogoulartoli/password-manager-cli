import { scryptAsync } from "@noble/hashes/scrypt";
import { toBase64 } from "./bytes";

// The auth secret is sent to Supabase as the account password.
// The master password and the vault key must never be sent.

const KEY_LENGTH = 32;

// scrypt uses 128 * N * r bytes, which is 32 MiB here.
const SCRYPT_N = 2 ** 15;
const SCRYPT_R = 8;
const SCRYPT_P = 1;

const AUTH_INFO = "password-manager:auth:v1";
const VAULT_INFO = "password-manager:vault:v1";
const SALT_PREFIX = "password-manager:salt:v1:";

// Same as CryptoKey, but also works where the browser types are not loaded.
export type VaultKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

export interface Credentials {
  authSecret: string;
  vaultKey: Uint8Array<ArrayBuffer>;
}

function saltFor(email: string): string {
  return SALT_PREFIX + email.trim().toLowerCase();
}

export async function deriveMasterKey(
  masterPassword: string,
  email: string
): Promise<Uint8Array<ArrayBuffer>> {
  // The async version lets a browser keep drawing while it runs.
  const key = await scryptAsync(masterPassword.normalize("NFKC"), saltFor(email), {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    dkLen: KEY_LENGTH,
  });
  return new Uint8Array(key);
}

async function expand(
  masterKey: Uint8Array<ArrayBuffer>,
  info: string
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: new TextEncoder().encode(info),
    },
    key,
    KEY_LENGTH * 8
  );
  return new Uint8Array(bits);
}

export async function deriveAuthSecret(masterKey: Uint8Array<ArrayBuffer>): Promise<string> {
  return toBase64(await expand(masterKey, AUTH_INFO));
}

export function deriveVaultKey(
  masterKey: Uint8Array<ArrayBuffer>
): Promise<Uint8Array<ArrayBuffer>> {
  return expand(masterKey, VAULT_INFO);
}

export async function deriveCredentials(
  masterPassword: string,
  email: string
): Promise<Credentials> {
  const masterKey = await deriveMasterKey(masterPassword, email);
  return {
    authSecret: await deriveAuthSecret(masterKey),
    vaultKey: await deriveVaultKey(masterKey),
  };
}

/** The result can encrypt and decrypt, but its bytes cannot be read back out. */
export async function importVaultKey(bytes: Uint8Array<ArrayBuffer>): Promise<VaultKey> {
  // AES would also accept 16 or 24 bytes, which are weaker.
  if (bytes.length !== KEY_LENGTH) {
    throw new Error(`Vault key must be ${KEY_LENGTH} bytes, received ${bytes.length}`);
  }
  return crypto.subtle.importKey("raw", bytes, "AES-GCM", false, ["encrypt", "decrypt"]);
}
