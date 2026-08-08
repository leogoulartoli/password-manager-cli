import fs from "node:fs";
import path from "node:path";
import dotenv from "dotenv";

/**
 * Loads configuration from the first .env found walking up from this file.
 * dotenv's default resolves against process.cwd(), which breaks the moment
 * the CLI is run from anywhere other than backend/.
 */

function loadDotenv(): void {
  let dir = __dirname;

  while (true) {
    const candidate = path.join(dir, ".env");
    if (fs.existsSync(candidate)) {
      dotenv.config({ path: candidate });
      return;
    }

    const parent = path.dirname(dir);
    if (parent === dir) return; // reached the filesystem root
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

/**
 * Getters rather than eager reads: commands that never talk to Supabase
 * (`generate`, `--help`) must not fail because the project isn't configured.
 */
export const env = {
  get supabaseUrl(): string {
    return required("SUPABASE_URL");
  },
  get supabaseAnonKey(): string {
    return required("SUPABASE_ANON_KEY");
  },
};
