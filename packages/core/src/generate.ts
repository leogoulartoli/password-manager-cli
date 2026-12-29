// Every password gets at least one of each, because many sites require it.
const UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*()_+[]{}|;:,.<>?";

const ALPHABET = UPPERCASE + LOWERCASE + DIGITS + SYMBOLS;
const CLASSES = [UPPERCASE, LOWERCASE, DIGITS, SYMBOLS];

export const MIN_PASSWORD_LENGTH = CLASSES.length;
export const DEFAULT_PASSWORD_LENGTH = 20;

function randomInt(max: number): number {
  // Drop the last, incomplete block of values, or low results would come up more often.
  const limit = 2 ** 32 - (2 ** 32 % max);
  const buffer = new Uint32Array(1);

  do {
    crypto.getRandomValues(buffer);
  } while ((buffer[0] as number) >= limit);

  return (buffer[0] as number) % max;
}

function pick(alphabet: string): string {
  return alphabet[randomInt(alphabet.length)] as string;
}

// Without this, the first four characters would always be the same types in order.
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
