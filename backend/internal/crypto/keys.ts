import { hkdfSync, scryptSync } from "node:crypto";

// The auth secret is sent to Supabase as the account password.
// The master password and the vault key must never be sent.

const KEY_LENGTH = 32;

// scrypt uses 128 * N * r bytes (32 MiB here), and SCRYPT_MAXMEM must be higher.
const SCRYPT_N = 2 ** 15;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

const AUTH_INFO = "password-manager:auth:v1";
const VAULT_INFO = "password-manager:vault:v1";
const SALT_PREFIX = "password-manager:salt:v1:";

function saltFor(email: string): string {
  return SALT_PREFIX + email.trim().toLowerCase();
}

export function deriveMasterKey(masterPassword: string, email: string): Buffer {
  return scryptSync(masterPassword.normalize("NFKC"), saltFor(email), KEY_LENGTH, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
}

function expand(masterKey: Buffer, info: string): Buffer {
  return Buffer.from(hkdfSync("sha256", masterKey, Buffer.alloc(0), info, KEY_LENGTH));
}

export function deriveAuthSecret(masterKey: Buffer): string {
  return expand(masterKey, AUTH_INFO).toString("base64");
}

export function deriveVaultKey(masterKey: Buffer): Buffer {
  return expand(masterKey, VAULT_INFO);
}

export function deriveCredentials(masterPassword: string, email: string) {
  const masterKey = deriveMasterKey(masterPassword, email);
  return {
    authSecret: deriveAuthSecret(masterKey),
    vaultKey: deriveVaultKey(masterKey),
  };
}
