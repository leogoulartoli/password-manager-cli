import fs from "node:fs";
import path from "node:path";
import dotenv from "dotenv";

// Walks up from this file rather than using dotenv's default, which resolves
// against process.cwd() and so breaks when the CLI runs from anywhere but backend/.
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

// Getters, not eager reads: `generate` and `--help` must work unconfigured.
export const env = {
  get supabaseUrl(): string {
    return required("SUPABASE_URL");
  },
  get supabaseAnonKey(): string {
    return required("SUPABASE_ANON_KEY");
  },
};
