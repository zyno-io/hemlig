import { UserManager, WebStorageStateStore, type StateStore, type User } from "oidc-client-ts";
import type { OidcConfig, RuntimeConfig } from "../config";
import type { TokenSource } from "../api/client";

export interface Session {
  readonly subject: string;
  /** The OIDC email claim, when the provider chooses to issue one. */
  readonly email?: string;
  readonly displayName?: string;
}

export interface CompletedSession extends Session {
  /** Same-origin path the operator was heading to before sign-in began. */
  readonly returnTo?: string;
}

export interface AuthDriver extends TokenSource {
  initialize(): Promise<Session | undefined>;
  /** `returnTo` survives the identity-provider round trip, query string included. */
  signIn(returnTo?: string): Promise<void>;
  completeSignIn(): Promise<CompletedSession | undefined>;
  signOut(): Promise<void>;
  /** Returns a token valid for at least `minValidityMs`, renewing it first when needed. */
  accessToken(minValidityMs?: number): Promise<string | undefined>;
  /** Called when the access token expires without a successful renewal. */
  onSessionExpired(listener: () => void): void;
  /** Forgets any stored session and stops renewal, for a tab that signed out. */
  discard(): Promise<void>;
}

/** Only a plain absolute path on this origin may be restored after sign-in. */
export const safeReturnTo = (value: unknown): string | undefined =>
  typeof value === "string" && /^\/(?![/\\])/.test(value) && !value.startsWith("/auth/callback")
    ? value
    : undefined;

/** A stored session must stay valid at least this long to skip the provider on reload. */
const RELOAD_MIN_VALIDITY_MS = 60_000;
/** How long an expired session waits for an in-flight renewal (the silent iframe times out after 10 s). */
const EXPIRY_GRACE_MS = 15_000;

/**
 * The signed-in user is kept in this tab's sessionStorage (see TabUserStore),
 * so a reload reuses an unexpired access token instead of a provider round
 * trip. It never reaches localStorage or a cookie, and the refresh token is
 * never persisted. Otherwise a reload attempts a silent renew, then redirects.
 */
class OidcDriver implements AuthDriver {
  private readonly manager: UserManager;
  private token: string | undefined;
  private expiresAt = 0;

  public constructor(config: OidcConfig) {
    this.manager = new UserManager({
      authority: config.authority,
      client_id: config.clientId,
      redirect_uri: `${window.location.origin}/auth/callback`,
      // A standalone document, not an SPA route: the provider redirects the
      // hidden renewal iframe back to it, so the console frames its own
      // origin here, which needs its own `frame-ancestors 'self'` response
      // header policy. Booting the whole app in that iframe just to call
      // one function would also be wasted work.
      silent_redirect_uri: `${window.location.origin}/silent.html`,
      post_logout_redirect_uri: window.location.origin,
      response_type: "code",
      scope: config.scopes.join(" "),
      automaticSilentRenew: true,
      // Keeps the refresh token out of storage, under a prefix of its own.
      userStore: new TabUserStore(tabStorage()),
      stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
      loadUserInfo: false,
      // Sent on sign-in only: signOut() overrides it so it never reaches a
      // logout URL (oidc-client-ts reuses this setting for both requests).
      ...(config.extraQueryParams === undefined ? {} : { extraQueryParams: config.extraQueryParams }),
    });
    this.manager.events.addUserLoaded((user) => {
      this.adopt(user);
    });
    this.manager.events.addUserUnloaded(() => {
      this.token = undefined;
      this.expiresAt = 0;
    });
  }

  public async initialize(): Promise<Session | undefined> {
    const stored = await this.storedUser();
    if (stored !== undefined) {
      return this.publicSession(stored);
    }
    try {
      const user = await this.manager.signinSilent();
      return user === null ? undefined : this.publicSession(user);
    } catch {
      return undefined;
    }
  }

  /**
   * The user this tab stored before a reload, while its access token has
   * at least RELOAD_MIN_VALIDITY_MS left. getUser() also arms the expiry
   * timers, so automatic silent renew carries on from here.
   */
  private async storedUser(): Promise<User | undefined> {
    try {
      const user = await this.manager.getUser();
      if (user === null) {
        return undefined;
      }
      if ((user.expires_in ?? 0) * 1000 > RELOAD_MIN_VALIDITY_MS) {
        return user;
      }
      await this.manager.removeUser();
    } catch {
      // An unreadable entry. signinSilent() would trip over it too, so clear it first.
      await this.manager.removeUser().catch(() => undefined);
    }
    return undefined;
  }

  /** The session view held in reactive state; it never carries the access token. */
  private publicSession(user: User): Session {
    const { token: _token, ...session } = this.adopt(user);
    return session;
  }

  public async signIn(returnTo?: string): Promise<void> {
    const target = safeReturnTo(returnTo);
    await this.manager.signinRedirect(target === undefined ? {} : { state: { returnTo: target } });
  }

  public async completeSignIn(): Promise<CompletedSession | undefined> {
    const user = await this.manager.signinRedirectCallback();
    const session = this.publicSession(user);
    const returnTo = safeReturnTo((user.state as { returnTo?: unknown } | undefined)?.returnTo);
    return returnTo === undefined ? session : { ...session, returnTo };
  }


  public async signOut(): Promise<void> {
    this.token = undefined;
    this.expiresAt = 0;
    // oidc-client-ts (v3) removes the stored user and then throws
    // "No end session endpoint" when discovery lacks one (Cognito, Google, Dex).
    // Check first so those providers still get a clean local sign-out.
    let hasEndSession = false;
    try {
      hasEndSession = Boolean(await this.manager.metadataService.getEndSessionEndpoint());
    } catch {
      // Discovery unreachable: fall through to the local sign-out.
    }
    if (hasEndSession) {
      try {
        // `{}` stops the sign-in extraQueryParams (Auth0 `audience`) leaking into the logout URL.
        await this.manager.signoutRedirect({ extraQueryParams: {} });
        return;
      } catch {
        // The user is already removed; finish locally below.
      }
    }
    await this.manager.removeUser();
    window.location.assign(window.location.origin);
  }

  public async accessToken(minValidityMs = 30_000): Promise<string | undefined> {
    if (this.token !== undefined && Date.now() < this.expiresAt - minValidityMs) {
      return this.token;
    }
    try {
      const user = await this.manager.signinSilent();
      return user === null ? undefined : this.adopt(user).token;
    } catch {
      return undefined;
    }
  }

  /**
   * Calls the listener once the session has really ended: no renewal could
   * replace the expired token. After a sleep, oidc-client-ts fires
   * "expiring" and "expired" back to back, so the automatic renewal may
   * still be in flight when "expired" arrives. Wait for it to settle, then
   * try one renewal of our own before giving up.
   */
  public onSessionExpired(listener: () => void): void {
    this.manager.events.addAccessTokenExpired(() => {
      if (this.expiryCheck !== undefined) return;
      this.expiryCheck = this.confirmExpired().finally(() => {
        this.expiryCheck = undefined;
      });
      void this.expiryCheck.then((expired) => {
        if (expired) listener();
      });
    });
  }

  private expiryCheck: Promise<boolean> | undefined;

  private async confirmExpired(): Promise<boolean> {
    await this.renewalSettled(EXPIRY_GRACE_MS);
    // A fresh token (from the automatic renewal) is returned as is; otherwise this renews once.
    return (await this.accessToken(0)) === undefined;
  }

  /** Resolves when a renewal loads a user or fails, or after `ms`. */
  private renewalSettled(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const done = (): void => {
        clearTimeout(timer);
        this.manager.events.removeUserLoaded(done);
        this.manager.events.removeSilentRenewError(done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.manager.events.addUserLoaded(done);
      this.manager.events.addSilentRenewError(done);
    });
  }

  public async discard(): Promise<void> {
    this.manager.stopSilentRenew();
    this.token = undefined;
    this.expiresAt = 0;
    await this.manager.removeUser().catch(() => undefined);
  }

  private adopt(user: User): Session & { token: string | undefined } {
    this.token = user.access_token;
    this.expiresAt = (user.expires_at ?? 0) * 1000;
    const claims = user.profile as Record<string, unknown>;
    const email = typeof claims.email === "string" ? claims.email : undefined;
    return {
      subject: user.profile.sub,
      ...(email === undefined ? {} : { email }),
      displayName:
        email ??
        (typeof user.profile.preferred_username === "string"
          ? user.profile.preferred_username
          : typeof claims.name === "string"
            ? claims.name
            : undefined),
      token: this.token,
    };
  }
}

const USER_KEY_PREFIX = "hemlig.oidc.";

/** sessionStorage, or nothing when the browser refuses it (some private modes throw). */
const tabStorage = (): Storage | undefined => {
  try {
    return window.sessionStorage;
  } catch {
    return undefined;
  }
};

/**
 * The oidc-client-ts user store. It writes the user to this tab's
 * sessionStorage without its refresh token, which stays in memory: a script
 * that reads storage gets the short-lived access token, the ID token and its
 * profile claims, but never a refresh token. After a reload renewal falls
 * back to the silent iframe. The prefix keeps the entry
 * out of the stateStore's stale-state sweep, which also uses sessionStorage.
 * A storage failure degrades to memory only, as before.
 */
export class TabUserStore implements StateStore {
  private readonly memory = new Map<string, string>();
  private readonly refreshTokens = new Map<string, string>();

  public constructor(private readonly storage: Storage | undefined) {}

  public async set(key: string, value: string): Promise<void> {
    const { refresh_token: refreshToken, ...rest } = JSON.parse(value) as Record<string, unknown>;
    const persisted = JSON.stringify(rest);
    this.memory.set(key, persisted);
    if (typeof refreshToken === "string") {
      this.refreshTokens.set(key, refreshToken);
    } else {
      this.refreshTokens.delete(key);
    }
    try {
      this.storage?.setItem(USER_KEY_PREFIX + key, persisted);
    } catch {
      // Quota or a disabled store: memory still holds this tab's session.
    }
  }

  public async get(key: string): Promise<string | null> {
    const persisted = this.memory.get(key) ?? this.read(key);
    if (persisted === null) {
      return null;
    }
    const refreshToken = this.refreshTokens.get(key);
    if (refreshToken === undefined) {
      return persisted;
    }
    return JSON.stringify({ ...(JSON.parse(persisted) as object), refresh_token: refreshToken });
  }

  public async remove(key: string): Promise<string | null> {
    const value = await this.get(key);
    this.memory.delete(key);
    this.refreshTokens.delete(key);
    try {
      this.storage?.removeItem(USER_KEY_PREFIX + key);
    } catch {
      // Nothing more to clear.
    }
    return value;
  }

  public async getAllKeys(): Promise<string[]> {
    const keys = new Set(this.memory.keys());
    try {
      for (let index = 0; index < (this.storage?.length ?? 0); index += 1) {
        const key = this.storage?.key(index);
        if (key?.startsWith(USER_KEY_PREFIX) === true) {
          keys.add(key.slice(USER_KEY_PREFIX.length));
        }
      }
    } catch {
      // Memory keys only.
    }
    return [...keys];
  }

  private read(key: string): string | null {
    try {
      return this.storage?.getItem(USER_KEY_PREFIX + key) ?? null;
    } catch {
      return null;
    }
  }
}

/**
 * MiniStack has no API Gateway and no identity provider, so local development
 * cannot obtain a real token. The dev bridge resolves the actor from a header
 * instead. `parseRuntimeConfig` refuses this mode for a non-loopback API.
 */
class DevBridgeDriver implements AuthDriver {
  public constructor(private readonly subject: string) {}
  public get devSubject(): string {
    return this.subject;
  }
  public async initialize(): Promise<Session> {
    return { subject: this.subject, displayName: `${this.subject} (dev bridge)` };
  }
  public async signIn(): Promise<void> {}
  public async completeSignIn(): Promise<CompletedSession> {
    return this.initialize();
  }
  public async signOut(): Promise<void> {}
  public async accessToken(): Promise<undefined> {
    return undefined;
  }
  public onSessionExpired(): void {}
  public async discard(): Promise<void> {}
}

export const createAuthDriver = (config: RuntimeConfig): AuthDriver =>
  config.auth.mode === "oidc"
    ? new OidcDriver(config.auth)
    : new DevBridgeDriver(config.auth.subject);
