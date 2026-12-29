import { DEFAULT_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, generatePassword } from "./generate";

describe("generatePassword", () => {
  it("defaults to a sensible length", () => {
    expect(generatePassword()).toHaveLength(DEFAULT_PASSWORD_LENGTH);
  });

  it.each([4, 8, 16, 64, 128])("honours the requested length (%i)", (length) => {
    expect(generatePassword(length)).toHaveLength(length);
  });

  it("always includes every character class", () => {
    for (let i = 0; i < 200; i++) {
      const generated = generatePassword(MIN_PASSWORD_LENGTH);
      expect(generated).toMatch(/[A-Z]/);
      expect(generated).toMatch(/[a-z]/);
      expect(generated).toMatch(/[0-9]/);
      expect(generated).toMatch(/[!@#$%^&*()_+[\]{}|;:,.<>?]/);
    }
  });

  it("does not place the guaranteed classes in a fixed order", () => {
    const firstChars = new Set(
      Array.from({ length: 200 }, () => generatePassword()[0] as string)
    );
    expect(firstChars.size).toBeGreaterThan(4);
  });

  it("does not repeat itself", () => {
    const generated = new Set(Array.from({ length: 500 }, () => generatePassword()));
    expect(generated.size).toBe(500);
  });

  it("draws on the OS CSPRNG rather than Math.random", () => {
    const spy = jest.spyOn(Math, "random");
    generatePassword(32);
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });

  it("skips random values that would make some characters more likely", () => {
    const spy = jest.spyOn(crypto, "getRandomValues");
    spy.mockImplementationOnce((buffer) => {
      (buffer as Uint32Array)[0] = 2 ** 32 - 1; // in the incomplete last block for 26 letters
      return buffer;
    });

    expect(generatePassword(MIN_PASSWORD_LENGTH)).toHaveLength(MIN_PASSWORD_LENGTH);
    // Four characters and three shuffle steps, plus one retry.
    expect(spy.mock.calls.length).toBeGreaterThanOrEqual(8);
    spy.mockRestore();
  });

  it.each([0, 1, 3, -5, 2.5, NaN])("rejects invalid length %p", (length) => {
    expect(() => generatePassword(length)).toThrow(/at least/);
  });
});
