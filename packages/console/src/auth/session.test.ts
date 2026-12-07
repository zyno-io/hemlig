import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const oidc = vi.hoisted(() => ({
  settings: undefined as Record<string, unknown> | undefined,
  endSession: "https://login.example.com/logout" as string | undefined,
  calls: [] as string[],
  signoutArgs: undefined as unknown,
  signoutThrows: false,
  stored: null as Record<string, unknown> | null,
  signinSilentFails: false,
  signinSilentImpl: undefined as (() => Promise<unknown>) | undefined,
  signinSilentArgs: [] as unknown[],
  handlers: new Map<string, Set<(...args: unknown[]) => void>>(),
}));

const emit = (event: string, ...args: unknown[]): void => {
  for (const handler of [...(oidc.handlers.get(event) ?? [])]) handler(...args);
};

vi.mock("oidc-client-ts", () => ({
  ErrorResponse: class extends Error {
    public readonly error: string;
    public constructor(error: string) {
      super(error);
      this.error = error;
    }
  },
  WebStorageStateStore: class {},
  UserManager: class {
    public events = Object.fromEntries(
      ["UserLoaded", "UserUnloaded", "AccessTokenExpiring", "AccessTokenExpired", "SilentRenewError"].flatMap((name) => [
        [`add${name}`, (handler: (...args: unknown[]) => void) => {
          if (!oidc.handlers.has(name)) oidc.handlers.set(name, new Set());
          oidc.handlers.get(name)!.add(handler);
        }],
        [`remove${name}`, (handler: (...args: unknown[]) => void) => {
          oidc.handlers.get(name)?.delete(handler);
        }],
      ]),
    );
    public stopSilentRenew() {
      oidc.calls.push("stopSilentRenew");
    }
    public metadataService = {
      getEndSessionEndpoint: async () => oidc.endSession,
    };
    public constructor(settings: Record<string, unknown>) {
      oidc.settings = settings;
    }
    public async getUser() {
      return oidc.stored;
    }
    public async removeUser() {
      oidc.calls.push("removeUser");
    }
    public async signoutRedirect(args: unknown) {
      oidc.calls.push("signoutRedirect");
      oidc.signoutArgs = args;
      if (oidc.signoutThrows) {
        throw new Error("No end session endpoint");
      }
    }
    public async signinSilent(args?: unknown) {
      oidc.calls.push("signinSilent");
      oidc.signinSilentArgs.push(args);
      if (oidc.signinSilentImpl !== undefined) {
        return oidc.signinSilentImpl();
      }
      if (oidc.signinSilentFails) {
        throw new Error("login_required");
      }
      return { access_token: "secret.access.token", expires_at: 4_000_000_000, profile: { sub: "s", email: "a@example.test" } };
    }
    public async signinRedirectCallback() {
      return { access_token: "secret.access.token", expires_at: 4_000_000_000, profile: { sub: "s" }, state: { returnTo: "/cli-login?x=1" } };
    }
  },
}));

import { createAuthDriver, safeReturnTo, TabUserStore } from "./session";

describe("OidcDriver session state", () => {
  const driver = createAuthDriver({
    deploymentName: "d",
    adminApiUrl: "https://admin.example.test",
    auth: { mode: "oidc", authority: "https://login.example.com", clientId: "c", scopes: ["s"] },
  });

  it("initialize never returns the access token into reactive state", async () => {
    const session = await driver.initialize();
    expect(session).toMatchObject({ subject: "s", email: "a@example.test" });
    expect(JSON.stringify(session)).not.toContain("secret.access.token");
    expect(session).not.toHaveProperty("token");
  });

  it("completeSignIn does not expose it either, and keeps returnTo", async () => {
    const session = await driver.completeSignIn();
    expect(JSON.stringify(session)).not.toContain("secret.access.token");
    expect(session?.returnTo).toBe("/cli-login?x=1");
  });

  it("the token is still available through accessToken()", async () => {
    await driver.initialize();
    expect(await driver.accessToken()).toBe("secret.access.token");
  });
});

describe("OidcDriver reload", () => {
  const make = () =>
    createAuthDriver({
      deploymentName: "d",
      adminApiUrl: "https://admin.example.test",
      auth: { mode: "oidc", authority: "https://login.example.com", clientId: "c", scopes: ["s"] },
    });

  beforeEach(() => {
    oidc.calls.length = 0;
  });
  afterEach(() => {
    oidc.stored = null;
  });

  it("reuses this tab's stored session without asking the provider", async () => {
    oidc.stored = { access_token: "stored.token", expires_in: 600, expires_at: Date.now() / 1000 + 600, profile: { sub: "kept" } };
    const driver = make();
    expect(await driver.initialize()).toMatchObject({ subject: "kept" });
    expect(await driver.accessToken()).toBe("stored.token");
    expect(oidc.calls).toEqual([]);
  });

  it("discard stops renewal and forgets the stored session", async () => {
    await make().discard();
    expect(oidc.calls).toEqual(["stopSilentRenew", "removeUser"]);
  });

  it("clears an unreadable stored session before renewing silently", async () => {
    const driver = make();
    const manager = (driver as unknown as { manager: { getUser: () => Promise<unknown> } }).manager;
    manager.getUser = async () => {
      throw new SyntaxError("bad entry");
    };
    expect(await driver.initialize()).toMatchObject({ subject: "s" });
    expect(oidc.calls).toEqual(["removeUser", "signinSilent"]);
  });

  it("drops a stored session about to expire and renews silently", async () => {
    oidc.stored = { access_token: "stale.token", expires_in: 30, profile: { sub: "kept" } };
    expect(await make().initialize()).toMatchObject({ subject: "s" });
    expect(oidc.calls).toEqual(["removeUser", "signinSilent"]);
  });
});

describe("OidcDriver session expiry", () => {
  const make = () =>
    createAuthDriver({
      deploymentName: "d",
      adminApiUrl: "https://admin.example.test",
      auth: { mode: "oidc", authority: "https://login.example.com", clientId: "c", scopes: ["s"] },
    });
  const renewed = { access_token: "renewed", expires_at: 4_000_000_000, profile: { sub: "s" } };
  const silentCalls = () => oidc.calls.filter((call) => call === "signinSilent").length;

  beforeEach(() => {
    vi.useFakeTimers();
    oidc.handlers.clear();
    oidc.calls = [];
    oidc.signinSilentArgs = [];
    oidc.signinSilentFails = false;
    oidc.signinSilentImpl = undefined;
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("drives renewal itself, bounded, instead of the library's automatic renewal", async () => {
    make();
    expect(oidc.settings?.automaticSilentRenew).toBe(false);
    emit("AccessTokenExpiring");
    await vi.runAllTimersAsync();
    expect(oidc.signinSilentArgs).toEqual([{ silentRequestTimeoutInSeconds: 20 }]);
    expect(oidc.settings?.requestTimeoutInSeconds).toBe(20);
  });

  it("joins the renewal already in flight instead of sending a second one", async () => {
    let finish: (user: unknown) => void = () => {};
    oidc.signinSilentImpl = () => new Promise((resolve) => (finish = resolve));
    const driver = make();
    const listener = vi.fn();
    driver.onSessionExpired(listener);
    emit("AccessTokenExpiring");
    emit("AccessTokenExpired");
    const token = driver.accessToken();
    await vi.advanceTimersByTimeAsync(18_000);
    finish(renewed);
    await vi.runAllTimersAsync();
    expect(await token).toBe("renewed");
    expect(silentCalls()).toBe(1);
    expect(listener).not.toHaveBeenCalled();
  });

  it("retries network failures until the network is back", async () => {
    let attempts = 0;
    oidc.signinSilentImpl = async () => {
      attempts += 1;
      if (attempts < 3) throw new TypeError("Failed to fetch");
      return renewed;
    };
    const driver = make();
    const listener = vi.fn();
    driver.onSessionExpired(listener);
    emit("AccessTokenExpired");
    await vi.runAllTimersAsync();
    expect(attempts).toBe(3);
    expect(listener).not.toHaveBeenCalled();
  });

  it("ends the session at once, and only once, when the provider refuses", async () => {
    const { ErrorResponse } = await import("oidc-client-ts");
    oidc.signinSilentImpl = async () => {
      throw new (ErrorResponse as unknown as new (error: string) => Error)("login_required");
    };
    const driver = make();
    const listener = vi.fn();
    driver.onSessionExpired(listener);
    emit("AccessTokenExpired");
    emit("AccessTokenExpired");
    await vi.advanceTimersByTimeAsync(0);
    expect(listener).toHaveBeenCalledTimes(1);
    expect(silentCalls()).toBe(1);
  });

  it("retries a transient provider error instead of ending the session", async () => {
    const { ErrorResponse } = await import("oidc-client-ts");
    let attempts = 0;
    oidc.signinSilentImpl = async () => {
      attempts += 1;
      if (attempts === 1) {
        throw new (ErrorResponse as unknown as new (error: string) => Error)("temporarily_unavailable");
      }
      return renewed;
    };
    const driver = make();
    const listener = vi.fn();
    driver.onSessionExpired(listener);
    emit("AccessTokenExpired");
    await vi.runAllTimersAsync();
    expect(attempts).toBe(2);
    expect(listener).not.toHaveBeenCalled();
  });

  it("ends the session after the grace period when the network never returns", async () => {
    oidc.signinSilentImpl = async () => {
      throw new TypeError("Failed to fetch");
    };
    const driver = make();
    const listener = vi.fn();
    driver.onSessionExpired(listener);
    emit("AccessTokenExpired");
    await vi.advanceTimersByTimeAsync(14_000);
    expect(listener).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(2_000);
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("renews nothing after sign-out, and drops a renewal that lands afterwards", async () => {
    let finish: (user: unknown) => void = () => {};
    oidc.signinSilentImpl = () => new Promise((resolve) => (finish = resolve));
    oidc.endSession = undefined;
    vi.stubGlobal("location", { origin: "https://console.example.test", assign: vi.fn() });
    const driver = make();
    const listener = vi.fn();
    driver.onSessionExpired(listener);
    emit("AccessTokenExpiring");
    await driver.signOut();
    emit("AccessTokenExpired");
    finish(renewed);
    emit("UserLoaded", renewed);
    await vi.runAllTimersAsync();
    expect(silentCalls()).toBe(1);
    expect(listener).not.toHaveBeenCalled();
    expect(await driver.accessToken()).toBeUndefined();
    expect(oidc.calls.filter((call) => call === "removeUser").length).toBeGreaterThanOrEqual(2);
    vi.unstubAllGlobals();
    oidc.endSession = "https://login.example.com/logout";
  });
});

describe("TabUserStore", () => {
  const user = JSON.stringify({ access_token: "a", refresh_token: "r", profile: { sub: "s" } });

  beforeEach(() => {
    window.sessionStorage.clear();
  });

  it("persists the user to sessionStorage without the refresh token", async () => {
    const store = new TabUserStore(window.sessionStorage);
    await store.set("user:x", user);
    const persisted = window.sessionStorage.getItem("hemlig.oidc.user:x");
    expect(persisted).not.toBeNull();
    expect(persisted).not.toContain("refresh_token");
    expect(JSON.parse((await store.get("user:x")) ?? "{}")).toMatchObject({ access_token: "a", refresh_token: "r" });
  });

  it("after a reload returns the user without a refresh token", async () => {
    await new TabUserStore(window.sessionStorage).set("user:x", user);
    const reloaded = new TabUserStore(window.sessionStorage);
    const value = JSON.parse((await reloaded.get("user:x")) ?? "{}") as Record<string, unknown>;
    expect(value).toMatchObject({ access_token: "a" });
    expect(value).not.toHaveProperty("refresh_token");
    expect(await reloaded.getAllKeys()).toEqual(["user:x"]);
  });

  it("remove clears memory and storage", async () => {
    const store = new TabUserStore(window.sessionStorage);
    await store.set("user:x", user);
    await store.remove("user:x");
    expect(await store.get("user:x")).toBeNull();
    expect(window.sessionStorage.length).toBe(0);
  });

  it("works from memory when storage throws", async () => {
    const throwing = {
      get length(): number {
        throw new Error("denied");
      },
      getItem: () => {
        throw new Error("denied");
      },
      setItem: () => {
        throw new Error("denied");
      },
      removeItem: () => {
        throw new Error("denied");
      },
      key: () => null,
      clear: () => undefined,
    } as Storage;
    const store = new TabUserStore(throwing);
    await store.set("user:x", user);
    expect(JSON.parse((await store.get("user:x")) ?? "{}")).toMatchObject({ refresh_token: "r" });
    expect(await store.getAllKeys()).toEqual(["user:x"]);
    await store.remove("user:x");
    expect(await store.get("user:x")).toBeNull();
  });
});

describe("OidcDriver sign-out and authorize params", () => {
  const make = (extraQueryParams?: Record<string, string>) =>
    createAuthDriver({
      deploymentName: "d",
      adminApiUrl: "https://admin.example.test",
      auth: {
        mode: "oidc",
        authority: "https://login.example.com",
        clientId: "c",
        scopes: ["s"],
        ...(extraQueryParams === undefined ? {} : { extraQueryParams }),
      },
    });
  const assign = vi.fn();

  beforeEach(() => {
    oidc.calls.length = 0;
    oidc.endSession = "https://login.example.com/logout";
    oidc.signoutThrows = false;
    oidc.signoutArgs = undefined;
    assign.mockClear();
    vi.stubGlobal("window", {
      location: { origin: "https://console.example.test", assign },
      sessionStorage: {},
    });
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("passes extraQueryParams to UserManager only when configured", () => {
    make();
    expect(oidc.settings).not.toHaveProperty("extraQueryParams");
    make({ audience: "https://api.example.com" });
    expect(oidc.settings?.extraQueryParams).toEqual({ audience: "https://api.example.com" });
  });

  it("redirects through the end session endpoint, without the authorize-only params", async () => {
    await make({ audience: "x" }).signOut();
    expect(oidc.calls).toEqual(["signoutRedirect"]);
    expect(oidc.signoutArgs).toEqual({ extraQueryParams: {} });
    expect(assign).not.toHaveBeenCalled();
  });

  it("with no end_session_endpoint, clears the session and goes to the console origin", async () => {
    oidc.endSession = undefined;
    await make().signOut();
    expect(oidc.calls).toEqual(["removeUser"]);
    expect(assign).toHaveBeenCalledWith("https://console.example.test");
  });

  it("falls back to the same local sign-out if the redirect throws", async () => {
    oidc.signoutThrows = true;
    await make().signOut();
    expect(oidc.calls).toEqual(["signoutRedirect", "removeUser"]);
    expect(assign).toHaveBeenCalledWith("https://console.example.test");
  });
});

describe("safeReturnTo", () => {
  it("keeps same-origin paths with their query string", () => {
    expect(safeReturnTo("/cli-login?port=40000&state=abc")).toBe("/cli-login?port=40000&state=abc");
  });
  it.each(["//evil.example.com", "/\\evil.example.com", "https://evil.example.com", "/auth/callback?x", "", undefined, 5])(
    "rejects %s",
    (value) => {
      expect(safeReturnTo(value)).toBeUndefined();
    },
  );
});
