export interface PasswordRow {
  id: string;
  user_id: string;
  service: string;
  username: string;
  encrypted_password: string;
  created_at: string;
  updated_at: string;
}

export interface VaultEntry {
  id: string;
  service: string;
  username: string;
  password: string;
  createdAt: string;
  updatedAt: string;
}
