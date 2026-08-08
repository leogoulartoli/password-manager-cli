import { hkdfSync, scryptSync } from "node:crypto";

/**
 * The master password never leaves this machine. scrypt stretches it into a
 * master key, which HKDF splits into an auth secret (sent to Supabase in place
 * of a password) and a vault key (never transmitted). Because the server only
 * ever sees the auth secret, a database dump does not decrypt anyone's vault.
 */

const KEY_LENGTH = 32;

// Memory cost is roughly 128 * N * r bytes, so these settings need ~32 MiB per call.
const SCRYPT_N = 2 ** 15;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

const AUTH_INFO = "password-manager:auth:v1";
const VAULT_INFO = "password-manager:vault:v1";
const SALT_PREFIX = "password-manager:salt:v1:";

/** Salting by email means two users with the same master password diverge. */
function saltFor(email: string): string {
  return SALT_PREFIX + email.trim().toLowerCase();
}

/** The deliberately slow step, and the only barrier to offline guessing. */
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

/** Base64 of 32 bytes is 44 characters, inside bcrypt's 72-byte input limit. */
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
