import { randomInt } from "node:crypto";

// Kept separate so every generated password contains at least one of each;
// many sites reject passwords that don't.
const UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*()_+[]{}|;:,.<>?";

const ALPHABET = UPPERCASE + LOWERCASE + DIGITS + SYMBOLS;
const CLASSES = [UPPERCASE, LOWERCASE, DIGITS, SYMBOLS];

export const MIN_PASSWORD_LENGTH = CLASSES.length;
export const DEFAULT_PASSWORD_LENGTH = 20;

function pick(alphabet: string): string {
  // randomInt draws from the OS CSPRNG and rejects modulo-biased samples.
  return alphabet[randomInt(alphabet.length)] as string;
}

/** Without this the guaranteed classes would always sit in the first four slots. */
function shuffle(characters: string[]): string[] {
  for (let i = characters.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [characters[i], characters[j]] = [characters[j] as string, characters[i] as string];
  }
  return characters;
}

export function generatePassword(length: number = DEFAULT_PASSWORD_LENGTH): string {
  if (!Number.isInteger(length) || length < MIN_PASSWORD_LENGTH) {
    throw new Error(`Password length must be an integer of at least ${MIN_PASSWORD_LENGTH}`);
  }

  const characters = CLASSES.map(pick);
  while (characters.length < length) {
    characters.push(pick(ALPHABET));
  }

  return shuffle(characters).join("");
}
