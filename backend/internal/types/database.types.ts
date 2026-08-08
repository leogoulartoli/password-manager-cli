/** A row of the `passwords` table exactly as it is stored. */
export interface PasswordRow {
  id: string;
  user_id: string;
  service: string;
  username: string;
  /** `v1.<iv>.<tag>.<ciphertext>` — see crypto/cipher.ts. */
  encrypted_password: string;
  created_at: string;
  updated_at: string;
}

/** A decrypted entry as the CLI presents it. Never persisted in this shape. */
export interface VaultEntry {
  id: string;
  service: string;
  username: string;
  password: string;
  createdAt: string;
  updatedAt: string;
}
