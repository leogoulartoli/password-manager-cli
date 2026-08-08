import { hkdfSync, scryptSync } from "node:crypto";

/**
 * Key derivation for the vault.
 *
 * The master password never leaves this machine. It is stretched with scrypt
 * into a master key, which is then split by HKDF into two independent secrets:
 *
 *   - the auth secret, sent to Supabase in place of a password
 *   - the vault key, used to encrypt entries and never transmitted
 *
 * Because the server only ever sees the auth secret, a full database dump
 * plus the service credentials still does not decrypt anyone's vault.
 */

const KEY_LENGTH = 32;

// scrypt cost parameters. N is the dominant term: memory is roughly
// 128 * N * r bytes, so these settings need ~32 MiB per derivation.
const SCRYPT_N = 2 ** 15;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

// Domain separation tags. Changing one invalidates every key derived under it,
// so they are versioned rather than edited in place.
const AUTH_INFO = "password-manager:auth:v1";
const VAULT_INFO = "password-manager:vault:v1";
const SALT_PREFIX = "password-manager:salt:v1:";

/**
 * Normalises an email into a stable per-user salt. Two users who happen to
 * choose the same master password still derive completely different keys.
 */
function saltFor(email: string): string {
  return SALT_PREFIX + email.trim().toLowerCase();
}

/**
 * Stretches the master password. This is the deliberately slow step — it is
 * the only thing standing between a stolen ciphertext and an offline guess.
 */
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

/**
 * The value handed to Supabase as the account password. Base64 of 32 bytes is
 * 44 characters, comfortably inside the 72-byte bcrypt input limit.
 */
export function deriveAuthSecret(masterKey: Buffer): string {
  return expand(masterKey, AUTH_INFO).toString("base64");
}

/** The key that actually encrypts vault entries. Never sent anywhere. */
export function deriveVaultKey(masterKey: Buffer): Buffer {
  return expand(masterKey, VAULT_INFO);
}

/** Convenience wrapper: everything the CLI needs from one master password. */
export function deriveCredentials(masterPassword: string, email: string) {
  const masterKey = deriveMasterKey(masterPassword, email);
  return {
    authSecret: deriveAuthSecret(masterKey),
    vaultKey: deriveVaultKey(masterKey),
  };
}
