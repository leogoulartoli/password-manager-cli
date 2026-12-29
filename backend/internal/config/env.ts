import fs from "node:fs";
import path from "node:path";
import dotenv from "dotenv";

// dotenv only looks in the current folder, so search upward from this file instead.
function loadDotenv(): void {
  let dir = __dirname;

  while (true) {
    const candidate = path.join(dir, ".env");
    if (fs.existsSync(candidate)) {
      dotenv.config({ path: candidate });
      return;
    }

    const parent = path.dirname(dir);
    if (parent === dir) return;
    dir = parent;
  }
}

loadDotenv();

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(
      `Missing required environment variable ${name}. ` +
        `Copy .env.example to .env and fill it in.`
    );
  }
  return value;
}

// Read only when used, so `generate` and `--help` work without a .env file.
export const env = {
  get supabaseUrl(): string {
    return required("SUPABASE_URL");
  },
  get supabaseAnonKey(): string {
    return required("SUPABASE_ANON_KEY");
  },
};
