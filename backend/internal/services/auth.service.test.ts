import type { Session } from "@supabase/supabase-js";

const auth = {
  signUp: jest.fn(),
  setSession: jest.fn(),
  refreshSession: jest.fn(),
  signOut: jest.fn(),
};
const mockGetSupabase = jest.fn();
jest.mock("../config/supabase", () => ({ getSupabase: () => mockGetSupabase() }));

const mockSession = { get: jest.fn(), save: jest.fn(), clear: jest.fn() };
jest.mock("../utils/session.util", () => ({ SessionManager: mockSession }));

import { AuthService, NotAuthenticatedError } from "./auth.service";

const nowSeconds = () => Math.floor(Date.now() / 1000);
const stored = (secondsLeft: number) => ({
  supabase: { refresh_token: "old", expires_at: nowSeconds() + secondsLeft } as Session,
  vaultKey: Buffer.alloc(32, 7).toString("base64"),
  email: "user@example.com",
  expiresAt: 4102444800000,
});
const failure = (status: number) => ({
  data: { user: null, session: null },
  error: Object.assign(new Error(`status ${status}`), { status }),
});

beforeEach(() => {
  jest.resetAllMocks();
  mockGetSupabase.mockReturnValue({ auth });
});

describe("AuthService.requireSession", () => {
  // 0 is what supabase-js reports when the network is unreachable.
  it.each([0, 429, 500, 503])(
    "keeps the session on a temporary failure (%i)",
    async (status) => {
      mockSession.get.mockReturnValue(stored(3000));
      auth.setSession.mockResolvedValue(failure(status));

      await expect(AuthService.requireSession()).rejects.toThrow(`status ${status}`);
      expect(mockSession.clear).not.toHaveBeenCalled();
    }
  );

  it.each([400, 401, 403])("ends the session when it is rejected (%i)", async (status) => {
    mockSession.get.mockReturnValue(stored(3000));
    auth.setSession.mockResolvedValue(failure(status));

    await expect(AuthService.requireSession()).rejects.toThrow(NotAuthenticatedError);
    expect(mockSession.clear).toHaveBeenCalled();
  });

  it("does not extend the session when it refreshes tokens", async () => {
    const before = stored(10);
    const refreshed = { refresh_token: "new" } as Session;
    mockSession.get.mockReturnValue(before);
    auth.refreshSession.mockResolvedValue({ data: { session: refreshed }, error: null });
    auth.setSession.mockResolvedValue({ data: { user: { id: "u1" } }, error: null });

    await AuthService.requireSession();

    expect(mockSession.save).toHaveBeenCalledWith({ ...before, supabase: refreshed });
  });
});

describe("AuthService.signOut", () => {
  it("only ends this machine's session", async () => {
    mockSession.get.mockReturnValue(stored(3000));
    await AuthService.signOut();
    expect(auth.signOut).toHaveBeenCalledWith({ scope: "local" });
    expect(mockSession.clear).toHaveBeenCalled();
  });

  it("clears the local session even when Supabase is not configured", async () => {
    mockSession.get.mockReturnValue(stored(3000));
    mockGetSupabase.mockImplementation(() => {
      throw new Error("Missing required environment variable SUPABASE_URL");
    });

    await AuthService.signOut();
    expect(mockSession.clear).toHaveBeenCalled();
  });
});

describe("AuthService.signUp", () => {
  it("reports an email that is already registered", async () => {
    auth.signUp.mockResolvedValue({ data: { user: { identities: [] } }, error: null });
    await expect(AuthService.signUp("user@example.com", "a long password")).rejects.toThrow(
      /already be registered/
    );
  });
});
