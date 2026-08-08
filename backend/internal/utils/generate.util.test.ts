import {
  DEFAULT_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  generatePassword,
} from "./generate.util";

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
    // Without the shuffle the first character would always be uppercase.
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

  it.each([0, 1, 3, -5, 2.5, NaN])("rejects invalid length %p", (length) => {
    expect(() => generatePassword(length)).toThrow(/at least/);
  });
});
