import {
  assertEdgeConfig,
  deploymentConfigFromContext,
  resolveEdgeConfig,
  resolveOidcDefaults,
} from "./config";
import { edgeTestProps } from "./test-app";

const CERT =
  "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012";

/** Context exactly as given, with no edge defaults (for the edge tests). */
const rawContext = (values: Record<string, string | undefined>) => ({
  tryGetContext: (name: string): unknown => values[name],
});

/**
 * The edge is mandatory, so every deployment context carries the viewer
 * certificate and both origin names. They default from zoneDomain; an explicit
 * key (even undefined) wins.
 */
const context = (values: Record<string, string | undefined>) =>
  rawContext({
    ...(values.zoneDomain === undefined ? {} : edgeTestProps(values.zoneDomain)),
    ...values,
  });

describe("deploymentConfigFromContext", () => {
  it("accepts service FQDNs in the supplied zone", () => {
    const config = deploymentConfigFromContext(
      context({
        environment: "prod",
        adminFqdn: "admin.example.com",
        apiFqdn: "api.example.com",
        zoneDomain: "example.com",
        oidcIssuer: "https://login.example.com/tenant/v2.0",
        oidcAudience: "hemlig-api",
        existingHostedZoneId: "Z0123456789ABCDEF",
      }),
    );
    expect(config).toEqual({
      environmentName: "prod",
      adminFqdn: "admin.example.com",
      apiFqdn: "api.example.com",
      zoneDomain: "example.com",
      ...edgeTestProps("example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
      existingHostedZoneId: "Z0123456789ABCDEF",
    });
  });

  it("rejects an FQDN outside the zone", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({
          adminFqdn: "admin.example.com",
          apiFqdn: "api.other.example",
          zoneDomain: "example.com",
          oidcIssuer: "https://login.example.com/tenant/v2.0",
          oidcAudience: "hemlig-api",
        }),
      ),
    ).toThrow("within zoneDomain");
  });

  it("requires a scope when a console origin enables browser access", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({
          adminFqdn: "admin.example.com",
          apiFqdn: "api.example.com",
          consoleFqdn: "console.example.com",
          zoneDomain: "example.com",
          oidcIssuer: "https://login.example.com/tenant/v2.0",
          oidcAudience: "hemlig-api",
        }),
      ),
    ).toThrow("oidcAdminScope is required");
  });

  it("accepts a scoped console origin in the deployment zone", () => {
    const config = deploymentConfigFromContext(
      context({
        adminFqdn: "admin.example.com",
        apiFqdn: "api.example.com",
        consoleFqdn: "console.example.com",
        zoneDomain: "example.com",
        oidcIssuer: "https://login.example.com/tenant/v2.0",
        oidcAudience: "hemlig-api",
        oidcAdminScope: "hemlig.admin",
        oidcConsoleAccessScope: "api://hemlig-api/hemlig.admin",
        oidcAdminRole: "Hemlig.Administrator",
        oidcClientId: "console-client",
      }),
    );
    expect(config.consoleFqdn).toBe("console.example.com");
    expect(config.oidcAdminScope).toBe("hemlig.admin");
    expect(config.oidcConsoleAccessScope).toBe("api://hemlig-api/hemlig.admin");
    expect(config.oidcAdminRole).toBe("Hemlig.Administrator");
    expect(config.oidcClientId).toBe("console-client");
  });

  it("rejects a malformed optional administrator role", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({
          adminFqdn: "admin.example.com",
          apiFqdn: "api.example.com",
          zoneDomain: "example.com",
          oidcIssuer: "https://login.example.com/tenant/v2.0",
          oidcAudience: "hemlig-api",
          oidcAdminRole: "[not a role",
        }),
      ),
    ).toThrow("oidcAdminRole");
  });

  it("accepts a bootstrap qualifier for a separately bootstrapped account", () => {
    const config = deploymentConfigFromContext(
      context({
        adminFqdn: "admin.example.com",
        apiFqdn: "api.example.com",
        zoneDomain: "example.com",
        oidcIssuer: "https://login.example.com/tenant/v2.0",
        oidcAudience: "hemlig-api",
        bootstrapQualifier: "hmlsec01",
      }),
    );
    expect(config.bootstrapQualifier).toBe("hmlsec01");
  });

  it("defaults tracing off and accepts only true or false", () => {
    const base = {
      adminFqdn: "admin.example.com",
      apiFqdn: "api.example.com",
      zoneDomain: "example.com",
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
    };
    expect(deploymentConfigFromContext(context(base)).tracing).toBeUndefined();
    expect(
      deploymentConfigFromContext(context({ ...base, tracing: "true" }))
        .tracing,
    ).toBe(true);
    expect(
      deploymentConfigFromContext(context({ ...base, tracing: "false" }))
        .tracing,
    ).toBeUndefined();
    expect(() =>
      deploymentConfigFromContext(context({ ...base, tracing: "yes" })),
    ).toThrow('context tracing must be "true" or "false".');
  });

  it("accepts an existing application key ARN for explicit key adoption", () => {
    const config = deploymentConfigFromContext(
      context({
        adminFqdn: "admin.example.com",
        apiFqdn: "api.example.com",
        zoneDomain: "example.com",
        oidcIssuer: "https://login.example.com/tenant/v2.0",
        oidcAudience: "hemlig-api",
        existingApplicationKeyArn:
          "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
      }),
    );
    expect(config.existingApplicationKeyArn).toContain(":key/");
  });

  it("requires oidcClientId when a console origin is configured", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({
          adminFqdn: "admin.example.com",
          apiFqdn: "api.example.com",
          consoleFqdn: "console.example.com",
          zoneDomain: "example.com",
          oidcIssuer: "https://login.example.com/tenant/v2.0",
          oidcAudience: "hemlig-api",
          oidcAdminScope: "hemlig.admin",
          oidcConsoleAccessScope: "api://hemlig-api/hemlig.admin",
        }),
      ),
    ).toThrow("oidcClientId is required");
  });

  it("accepts a consoleCertificateArn in us-east-1", () => {
    const config = deploymentConfigFromContext(
      context({
        adminFqdn: "admin.example.com",
        apiFqdn: "api.example.com",
        consoleFqdn: "console.example.com",
        consoleCertificateArn:
          "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
        zoneDomain: "example.com",
        oidcIssuer: "https://login.example.com/tenant/v2.0",
        oidcAudience: "hemlig-api",
        oidcAdminScope: "hemlig.admin",
        oidcConsoleAccessScope: "api://hemlig-api/hemlig.admin",
        oidcClientId: "console-client",
      }),
    );
    expect(config.consoleCertificateArn).toBe(
      "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
    );
  });

  it("rejects a consoleCertificateArn outside us-east-1", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({
          adminFqdn: "admin.example.com",
          apiFqdn: "api.example.com",
          consoleFqdn: "console.example.com",
          consoleCertificateArn:
            "arn:aws:acm:us-west-2:123456789012:certificate/12345678-1234-1234-1234-123456789012",
          zoneDomain: "example.com",
          oidcIssuer: "https://login.example.com/tenant/v2.0",
          oidcAudience: "hemlig-api",
          oidcAdminScope: "hemlig.admin",
          oidcConsoleAccessScope: "api://hemlig-api/hemlig.admin",
          oidcClientId: "console-client",
        }),
      ),
    ).toThrow("ACM certificate ARN in us-east-1");
  });

  it("rejects a malformed consoleCertificateArn", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({
          adminFqdn: "admin.example.com",
          apiFqdn: "api.example.com",
          consoleFqdn: "console.example.com",
          consoleCertificateArn: "not-an-arn",
          zoneDomain: "example.com",
          oidcIssuer: "https://login.example.com/tenant/v2.0",
          oidcAudience: "hemlig-api",
          oidcAdminScope: "hemlig.admin",
          oidcConsoleAccessScope: "api://hemlig-api/hemlig.admin",
          oidcClientId: "console-client",
        }),
      ),
    ).toThrow("ACM certificate ARN in us-east-1");
  });

  it("rejects a consoleCertificateArn without a console origin", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({
          adminFqdn: "admin.example.com",
          apiFqdn: "api.example.com",
          consoleCertificateArn:
            "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
          zoneDomain: "example.com",
          oidcIssuer: "https://login.example.com/tenant/v2.0",
          oidcAudience: "hemlig-api",
        }),
      ),
    ).toThrow("must not be supplied unless consoleFqdn");
  });
});

describe("one-app OIDC defaults", () => {
  const base = {
    adminFqdn: "admin.example.com",
    apiFqdn: "api.example.com",
    zoneDomain: "example.com",
  };
  const entra = "https://login.microsoftonline.com/tenant/v2.0";

  it("defaults the audience to the client ID", () => {
    const config = deploymentConfigFromContext(
      context({
        ...base,
        oidcIssuer: entra,
        oidcClientId: "app-id",
        oidcAdminScope: "hemlig.admin",
      }),
    );
    expect(config.oidcAudience).toBe("app-id");
  });

  it("lets an explicit audience win over the client ID", () => {
    const config = deploymentConfigFromContext(
      context({
        ...base,
        oidcIssuer: entra,
        oidcClientId: "console-id",
        oidcAudience: "api-id",
      }),
    );
    expect(config.oidcAudience).toBe("api-id");
  });

  it("requires oidcAdminScope when the audience is derived from the client ID", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({ ...base, oidcIssuer: entra, oidcClientId: "app-id" }),
      ),
    ).toThrow("oidcAdminScope is required when oidcAudience is omitted");
  });

  it("fails when neither client ID nor audience is set", () => {
    expect(() =>
      deploymentConfigFromContext(context({ ...base, oidcIssuer: entra })),
    ).toThrow(
      "set oidcClientId (or oidcAudience for an API-only deployment without the console)",
    );
  });

  it("still validates the resolved audience", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({
          ...base,
          oidcIssuer: entra,
          oidcClientId: "x".repeat(513),
          oidcAdminScope: "hemlig.admin",
        }),
      ),
    ).toThrow("oidcAudience must be at most 512 characters");
  });

  it("derives an api:// console scope on Entra issuers", () => {
    for (const host of [
      "login.microsoftonline.com",
      "login.microsoftonline.us",
      "login.chinacloudapi.cn",
    ]) {
      const config = deploymentConfigFromContext(
        context({
          ...base,
          consoleFqdn: "console.example.com",
          oidcIssuer: `https://${host}/tenant/v2.0`,
          oidcClientId: "app-id",
          oidcAdminScope: "hemlig.admin",
        }),
      );
      expect(config.oidcConsoleAccessScope).toBe("api://app-id/hemlig.admin");
    }
  });

  it("derives the scope from the audience when it differs from the client ID", () => {
    const config = deploymentConfigFromContext(
      context({
        ...base,
        oidcIssuer: entra,
        oidcAudience: "api-id",
        oidcClientId: "console-id",
        oidcAdminScope: "hemlig.admin",
      }),
    );
    expect(config.oidcConsoleAccessScope).toBe("api://api-id/hemlig.admin");
  });

  it("uses the bare admin scope on non-Entra issuers", () => {
    const config = deploymentConfigFromContext(
      context({
        ...base,
        consoleFqdn: "console.example.com",
        oidcIssuer: "https://login.example.com/tenant/v2.0",
        oidcClientId: "console-client",
        oidcAdminScope: "hemlig.admin",
      }),
    );
    expect(config.oidcConsoleAccessScope).toBe("hemlig.admin");
  });

  it("lets an explicit console scope win", () => {
    const config = deploymentConfigFromContext(
      context({
        ...base,
        oidcIssuer: entra,
        oidcClientId: "app-id",
        oidcAdminScope: "hemlig.admin",
        oidcConsoleAccessScope: "https://custom.example.com/hemlig.admin",
      }),
    );
    expect(config.oidcConsoleAccessScope).toBe(
      "https://custom.example.com/hemlig.admin",
    );
  });

  it("does not derive a console scope without an admin scope or client ID", () => {
    const audienceOnly = deploymentConfigFromContext(
      context({ ...base, oidcIssuer: entra, oidcAudience: "api-id" }),
    );
    expect(audienceOnly.oidcConsoleAccessScope).toBeUndefined();
    const noScope = deploymentConfigFromContext(
      context({
        ...base,
        oidcIssuer: entra,
        oidcClientId: "app-id",
        oidcAudience: "api-id",
      }),
    );
    expect(noScope.oidcConsoleAccessScope).toBeUndefined();
  });

  it("still requires oidcAdminScope and oidcClientId with a console origin", () => {
    expect(() =>
      deploymentConfigFromContext(
        context({
          ...base,
          consoleFqdn: "console.example.com",
          oidcIssuer: entra,
          oidcAudience: "api-id",
          oidcAdminScope: "hemlig.admin",
        }),
      ),
    ).toThrow("oidcClientId is required");
    expect(() =>
      deploymentConfigFromContext(
        context({
          ...base,
          consoleFqdn: "console.example.com",
          oidcIssuer: entra,
          oidcClientId: "app-id",
        }),
      ),
    ).toThrow("oidcAdminScope is required");
  });

  it("accepts an API-only deployment with just an audience", () => {
    const config = deploymentConfigFromContext(
      context({ ...base, oidcIssuer: entra, oidcAudience: "api-id" }),
    );
    expect(config.oidcAudience).toBe("api-id");
    expect(config.consoleFqdn).toBeUndefined();
    expect(config.oidcClientId).toBeUndefined();
  });

  it("keeps an explicit two-app context's resolved config unchanged", () => {
    const config = deploymentConfigFromContext(
      context({
        ...base,
        consoleFqdn: "console.example.com",
        oidcIssuer: entra,
        oidcAudience: "api-id",
        oidcAdminScope: "hemlig.admin",
        oidcConsoleAccessScope: "api://api-id/hemlig.admin",
        oidcClientId: "console-id",
      }),
    );
    expect(config).toEqual({
      environmentName: "dev",
      ...base,
      consoleFqdn: "console.example.com",
      zoneDomain: "example.com",
      ...edgeTestProps("example.com"),
      oidcIssuer: entra,
      oidcAudience: "api-id",
      oidcSubjectClaim: "sub",
      oidcAdminScope: "hemlig.admin",
      oidcConsoleAccessScope: "api://api-id/hemlig.admin",
      oidcClientId: "console-id",
    });
  });
});

describe("PKI deployment context", () => {
  const base = {
    adminFqdn: "admin.example.com",
    apiFqdn: "api.example.com",
    zoneDomain: "example.com",
    oidcIssuer: "https://login.example.com/tenant/v2.0",
    oidcAudience: "hemlig-api",
  };
  const load = (extra: Record<string, unknown>) =>
    deploymentConfigFromContext({
      tryGetContext: (name: string): unknown =>
        ({ ...edgeTestProps("example.com"), ...base, ...extra })[name as keyof typeof base],
    });

  it("accepts and returns both PKI role tokens", () => {
    const config = load({
      oidcPkiCaAdminRole: "hemlig-pki-ca-admin",
      oidcPkiOperatorRole: "hemlig-pki-operator",
    });
    expect(config.oidcPkiCaAdminRole).toBe("hemlig-pki-ca-admin");
    expect(config.oidcPkiOperatorRole).toBe("hemlig-pki-operator");
  });

  it("accepts and returns the PKI root admin role, as a string or a list", () => {
    expect(load({ oidcPkiRootAdminRole: "hemlig-pki-root" }).oidcPkiRootAdminRole).toBe("hemlig-pki-root");
    expect(load({ oidcPkiRootAdminRole: "root-a,root-b" }).oidcPkiRootAdminRole).toEqual(["root-a", "root-b"]);
    expect(load({})).not.toHaveProperty("oidcPkiRootAdminRole");
    expect(() => load({ oidcPkiRootAdminRole: "[root" })).toThrow("context oidcPkiRootAdminRole values must be");
  });

  it("rejects malformed PKI role tokens naming the key", () => {
    expect(() => load({ oidcPkiCaAdminRole: "[two" })).toThrow(
      "context oidcPkiCaAdminRole values must be",
    );
    expect(() => load({ oidcPkiOperatorRole: "[op" })).toThrow(
      "context oidcPkiOperatorRole values must be",
    );
  });

  it("leaves the throttle keys absent when unset", () => {
    const config = load({});
    expect(config).not.toHaveProperty("pkiIssuanceRateLimit");
    expect(config).not.toHaveProperty("pkiIssuanceBurstLimit");
  });

  it("accepts numeric and string throttle values", () => {
    expect(
      load({ pkiIssuanceRateLimit: "25", pkiIssuanceBurstLimit: "50" }),
    ).toMatchObject({ pkiIssuanceRateLimit: 25, pkiIssuanceBurstLimit: 50 });
    expect(
      load({ pkiIssuanceRateLimit: 5, pkiIssuanceBurstLimit: 10 }),
    ).toMatchObject({ pkiIssuanceRateLimit: 5, pkiIssuanceBurstLimit: 10 });
  });

  it("rejects invalid throttle values", () => {
    for (const bad of ["0", "-1", "1.5", "abc"]) {
      expect(() => load({ pkiIssuanceRateLimit: bad })).toThrow(
        "context pkiIssuanceRateLimit must be a positive integer.",
      );
    }
    expect(() =>
      load({ pkiIssuanceRateLimit: 5001, pkiIssuanceBurstLimit: 5001 }),
    ).toThrow("pkiIssuanceRateLimit must be an integer from 1 to 5000.");
  });

  it("names the burst when only the burst is out of range", () => {
    expect(() =>
      load({ pkiIssuanceRateLimit: 10, pkiIssuanceBurstLimit: 5001 }),
    ).toThrow("pkiIssuanceBurstLimit must be an integer from 1 to 5000.");
  });

  it("names the rate when only the rate is out of range", () => {
    expect(() =>
      load({ pkiIssuanceRateLimit: 5001, pkiIssuanceBurstLimit: 10 }),
    ).toThrow("pkiIssuanceRateLimit must be an integer from 1 to 5000.");
  });

  it("rejects a rate above the default burst", () => {
    expect(() => load({ pkiIssuanceRateLimit: "50" })).toThrow(
      "pkiIssuanceBurstLimit must be at least pkiIssuanceRateLimit.",
    );
  });
});

describe("resolveOidcDefaults role values (props path)", () => {
  const input = { oidcIssuer: "https://issuer.example.test", oidcAudience: "api" };

  it.each(["oidcAdminRole", "oidcPkiCaAdminRole", "oidcPkiOperatorRole", "oidcPkiRootAdminRole"] as const)(
    "rejects a comma, a leading bracket or a blank in %s, and allows inner spaces",
    (name) => {
      expect(() => resolveOidcDefaults({ ...input, [name]: "Hemlig,Admin" })).toThrow(`${name} must be one role value`);
      for (const value of ["[Admin", ""]) {
        expect(() => resolveOidcDefaults({ ...input, [name]: value })).toThrow(`${name} values must be`);
      }
      expect((resolveOidcDefaults({ ...input, [name]: "Hemlig Admins" }) as Record<string, unknown>)[name]).toBe("Hemlig Admins");
      expect((resolveOidcDefaults({ ...input, [name]: "Hemlig.Administrator" }) as Record<string, unknown>)[name]).toBe("Hemlig.Administrator");
    },
  );
});

describe("provider-neutral OIDC context parsing", () => {
  const base: Record<string, unknown> = {
    adminFqdn: "admin.example.com",
    apiFqdn: "api.example.com",
    zoneDomain: "example.com",
    oidcIssuer: "https://login.example.com/realms/hemlig",
    oidcAudience: "hemlig-api",
  };
  const load = (extra: Record<string, unknown>) =>
    deploymentConfigFromContext({
      tryGetContext: (name: string): unknown => ({ ...edgeTestProps("example.com"), ...base, ...extra })[name],
    });

  it("splits comma-separated audience and role lists, keeping spaces inside a value", () => {
    const config = load({
      oidcAudience: "a, b",
      oidcAdminRole: "Hemlig Admins, ops",
      oidcPkiCaAdminRole: "ca",
      oidcRoleClaim: "/realm_access/roles",
    });
    expect(config.oidcAudience).toEqual(["a", "b"]);
    expect(config.oidcAdminRole).toEqual(["Hemlig Admins", "ops"]);
    expect(config.oidcPkiCaAdminRole).toBe("ca");
    expect(config.oidcRoleClaim).toBe("/realm_access/roles");
  });

  it("accepts array context and a JSON string for authorize params", () => {
    const config = load({
      oidcAdminRole: ["x", "y"],
      oidcAuthorizeParams: '{"audience":"https://api.example.com"}',
      oidcProviderOrigins: "https://a.example.com,https://b.example.com",
    });
    expect(config.oidcAdminRole).toEqual(["x", "y"]);
    expect(config.oidcAuthorizeParams).toEqual({ audience: "https://api.example.com" });
    expect(config.oidcProviderOrigins).toEqual(["https://a.example.com", "https://b.example.com"]);
  });

  it("omitted new fields leave the config untouched", () => {
    const config = load({});
    for (const key of ["oidcRoleClaim", "oidcAuthorizeParams", "oidcProviderOrigins"]) {
      expect(config).not.toHaveProperty(key);
    }
  });

  it.each([
    [{ oidcRoleClaim: "roles" }, "context oidcRoleClaim requires oidcAdminRole"],
    [{ oidcAdminRole: "r", oidcRoleClaim: "has space" }, "must not contain whitespace"],
    [{ oidcAdminRole: "r", oidcRoleClaim: "/a//b" }, "empty segment"],
    [{ oidcAdminRole: "r", oidcRoleClaim: "/1/2/3/4/5/6/7/8/9" }, "at most 8 segments"],
    [{ oidcAudience: "a,,b" }, "must not contain a blank value"],
    [{ oidcAudience: "1,2,3,4,5,6,7,8,9" }, "1 to 8 audiences"],
    [{ oidcAudience: "[a" }, "start with '['"],
    [{ oidcAdminRole: Array.from({ length: 17 }, (_, i) => `r${i}`).join(",") }, "1 to 16 roles"],
    [{ oidcAdminRole: "a,[b" }, "oidcAdminRole values must be"],
    [{ oidcAuthorizeParams: '{"Audience":"x"}' }, "must match"],
    [{ oidcAuthorizeParams: '{"prompt":"none"}' }, 'must not set "prompt"'],
    [{ oidcAuthorizeParams: "not json" }, "must be a JSON object"],
    [{ oidcProviderOrigins: "https://a.example.com/path" }, "bare HTTPS origin"],
    [{ oidcProviderOrigins: "http://a.example.com" }, "bare HTTPS origin"],
    [{ oidcProviderOrigins: "https://a.example.com/" }, "bare HTTPS origin"],
    [
      { oidcProviderOrigins: "https://a.x.com,https://b.x.com,https://c.x.com,https://d.x.com,https://e.x.com" },
      "at most 4 origins",
    ],
    [{ oidcClientId: "hemlig-api" }, "oidcAdminScope is required when an oidcAudience equals oidcClientId"],
  ])("rejects %j", (extra, message) => {
    expect(() => load(extra)).toThrow(message);
  });

  it("props path: an audience that equals the client ID needs the admin scope, two apps do not", () => {
    expect(() =>
      resolveOidcDefaults({
        oidcIssuer: "https://issuer.example.test",
        oidcAudience: ["x", "app"],
        oidcClientId: "app",
      }),
    ).toThrow("oidcAdminScope is required when an oidcAudience equals oidcClientId");
    expect(
      resolveOidcDefaults({
        oidcIssuer: "https://issuer.example.test",
        oidcAudience: "api",
        oidcClientId: "console",
      }).oidcAudience,
    ).toBe("api");
  });
});

describe("review follow-ups: list typing, origin characters, env budget", () => {
  const base: Record<string, unknown> = {
    adminFqdn: "admin.example.com",
    apiFqdn: "api.example.com",
    zoneDomain: "example.com",
    oidcIssuer: "https://login.example.com/realms/hemlig",
    oidcAudience: "hemlig-api",
  };
  const load = (extra: Record<string, unknown>) =>
    deploymentConfigFromContext({
      tryGetContext: (name: string): unknown => ({ ...edgeTestProps("example.com"), ...base, ...extra })[name],
    });

  it.each(["oidcAdminRole", "oidcPkiCaAdminRole", "oidcPkiOperatorRole", "oidcPkiRootAdminRole", "oidcAudience", "oidcProviderOrigins"])(
    "context %s refuses a list holding null or a number, and a bare number",
    (name) => {
      for (const value of [["ok", null], ["ok", 7], 7, { a: 1 }, true]) {
        expect(() => load({ [name]: value })).toThrow(`context ${name} must be a string or a list of strings.`);
      }
    },
  );

  it("an unset (null) list context value is just unset", () => {
    expect(load({ oidcAdminRole: null })).not.toHaveProperty("oidcAdminRole");
  });

  it.each(["oidcAdminRole", "oidcPkiCaAdminRole", "oidcPkiOperatorRole", "oidcPkiRootAdminRole", "oidcAudience"] as const)(
    "props %s refuses a non-string entry",
    (name) => {
      for (const value of [["ok", null], ["ok", 7], 7]) {
        expect(() =>
          resolveOidcDefaults({
            oidcIssuer: "https://issuer.example.test",
            oidcAudience: "api",
            [name]: value,
          } as never),
        ).toThrow(`${name} must be a string or a list of strings.`);
      }
    },
  );

  it("props oidcProviderOrigins refuses a non-string entry", () => {
    expect(() =>
      resolveOidcDefaults({
        oidcIssuer: "https://issuer.example.test",
        oidcAudience: "api",
        oidcProviderOrigins: ["https://a.example.com", 5],
      } as never),
    ).toThrow("oidcProviderOrigins must be a list of HTTPS origins");
  });

  it.each(["https://evil;sandbox", "https://a,b", "https://a'b", "https://a b", "https://-.x"])(
    "refuses CSP metacharacters in an origin: %s",
    (origin) => {
      expect(() => load({ oidcProviderOrigins: [origin] })).toThrow("bare HTTPS origin");
    },
  );

  it("accepts a host with a port", () => {
    expect(load({ oidcProviderOrigins: ["https://auth.example.com:8443"] }).oidcProviderOrigins).toEqual([
      "https://auth.example.com:8443",
    ]);
  });

  it("caps the combined audience, role and role-claim bytes", () => {
    const roles = Array.from({ length: 3 }, (_, i) => `${i}`.repeat(256)).join(",");
    expect(() => load({ oidcAdminRole: roles, oidcPkiCaAdminRole: roles, oidcPkiOperatorRole: roles })).toThrow(
      "combined limit is 1536",
    );
    expect(() => load({ oidcAdminRole: roles })).not.toThrow();
  });
});

const RETIRED =
  "is no longer supported: since Hemlig v0.6.0 the %PLANE% is served only through CloudFront. On v0.5.0, move %KEY% to \"parallel\" and then \"primary\" before upgrading. See docs/operations/upgrades.md#retire-the-legacy-api-gateway-domains.";
const retiredMessage = (key: "adminEdge" | "apiEdge", mode: string): string =>
  `${key} "${mode}" ${RETIRED.replace(
    "%PLANE%",
    key === "adminEdge" ? "admin API" : "consumer API",
  ).replace("%KEY%", key)}`;

describe("deploymentConfigFromContext: admin edge", () => {
  const base = {
    adminFqdn: "admin.example.com",
    apiFqdn: "api.example.com",
    zoneDomain: "example.com",
    oidcIssuer: "https://login.example.com/tenant/v2.0",
    oidcAudience: "hemlig-api",
  };
  const edge = {
    edgeCertificateArn: CERT,
    adminCanaryFqdn: "Admin-Canary.example.com",
    adminOriginFqdn: "admin-origin.example.com",
    apiOriginFqdn: "api-origin.example.com",
  };

  it("treats an unset adminEdge as primary and reads the optional canary, lowercased", () => {
    const config = deploymentConfigFromContext(rawContext({ ...base, ...edge }));
    expect(config).not.toHaveProperty("adminEdge");
    expect(config).toMatchObject({
      edgeCertificateArn: CERT,
      adminCanaryFqdn: "admin-canary.example.com",
      adminOriginFqdn: "admin-origin.example.com",
    });
    expect(
      deploymentConfigFromContext(
        rawContext({ ...base, ...edge, adminEdge: "Primary", adminCanaryFqdn: undefined }),
      ),
    ).toMatchObject({ adminEdge: "primary" });
  });

  it.each(["off", "OFF", "parallel", "Parallel"])(
    "refuses the retired mode %s with the upgrade guidance",
    (mode) => {
      expect(() =>
        deploymentConfigFromContext(rawContext({ ...base, ...edge, adminEdge: mode })),
      ).toThrow(`context ${retiredMessage("adminEdge", mode.toLowerCase())}`);
    },
  );

  it.each([
    ["an unknown mode", { adminEdge: "on" }, 'must be "primary"'],
    ["no certificate", { edgeCertificateArn: undefined }, "edgeCertificateArn is required."],
    ["a certificate outside us-east-1", { edgeCertificateArn: CERT.replace("us-east-1", "eu-west-1") }, "us-east-1"],
    ["no origin name", { adminOriginFqdn: undefined }, "adminOriginFqdn is required."],
    ["an origin name outside the zone", { adminOriginFqdn: "origin.other.example" }, "within zoneDomain"],
    ["a canary that is not an FQDN", { adminCanaryFqdn: "canary" }, "lowercase FQDN"],
    ["a duplicate name", { adminOriginFqdn: "api.example.com" }, "must all be different"],
    ["generation 0", { edgeCertificateGeneration: "0" }, "positive integer"],
    ["generation 1001", { edgeCertificateGeneration: "1001" }, "1 to 1000"],
  ])("rejects %s", (_name, override, message) => {
    expect(() =>
      deploymentConfigFromContext(rawContext({ ...base, ...edge, ...override })),
    ).toThrow(message);
  });

  it("does not require a canary", () => {
    expect(() =>
      deploymentConfigFromContext(
        rawContext({ ...base, ...edge, adminCanaryFqdn: undefined }),
      ),
    ).not.toThrow();
  });
});

describe("assertEdgeConfig: admin edge prop path", () => {
  const names = {
    adminFqdn: "admin.example.com",
    apiFqdn: "api.example.com",
    zoneDomain: "example.com",
  };
  const complete = {
    ...names,
    edgeCertificateArn: CERT,
    adminOriginFqdn: "admin-origin.example.com",
    apiOriginFqdn: "api-origin.example.com",
  };
  it("treats unset adminEdge and apiEdge as primary", () => {
    expect(() => assertEdgeConfig(complete)).not.toThrow();
    expect(resolveEdgeConfig(complete)).toMatchObject({
      adminEdgeMode: "primary",
      apiEdgeMode: "primary",
      adminViewerCertificateArn: CERT,
      apiViewerCertificateArn: CERT,
    });
  });
  it.each(["off", "parallel"] as const)(
    "refuses adminEdge %s with the retired-mode message",
    (mode) => {
      expect(() => assertEdgeConfig({ ...complete, adminEdge: mode })).toThrow(
        retiredMessage("adminEdge", mode),
      );
    },
  );
  it("requires the certificate and both origin names even when unset", () => {
    expect(() => assertEdgeConfig({ ...names })).toThrow(
      "edgeCertificateArn is required.",
    );
    expect(() =>
      assertEdgeConfig({ ...names, edgeCertificateArn: CERT }),
    ).toThrow("adminOriginFqdn is required.");
    expect(() =>
      assertEdgeConfig({
        ...names,
        edgeCertificateArn: CERT,
        adminOriginFqdn: "admin-origin.example.com",
      }),
    ).toThrow("apiOriginFqdn is required.");
  });
});

describe("deploymentConfigFromContext: api edge", () => {
  const base = {
    adminFqdn: "admin.example.com",
    apiFqdn: "api.example.com",
    zoneDomain: "example.com",
    oidcIssuer: "https://login.example.com/tenant/v2.0",
    oidcAudience: "hemlig-api",
    edgeCertificateArn: CERT,
    adminOriginFqdn: "admin-origin.example.com",
  };
  const edge = {
    apiEdgeCertificateArn: CERT,
    apiCanaryFqdn: "Api-Canary.example.com",
    apiOriginFqdn: "api-origin.example.com",
  };

  it("treats an unset apiEdge as primary and reads the optional canary and the throttle", () => {
    const config = deploymentConfigFromContext(
      rawContext({ ...base, ...edge, apiRateLimit: "50", apiBurstLimit: "90" }),
    );
    expect(config).not.toHaveProperty("apiEdge");
    expect(config).toMatchObject({
      apiEdgeCertificateArn: CERT,
      apiCanaryFqdn: "api-canary.example.com",
      apiOriginFqdn: "api-origin.example.com",
      apiRateLimit: 50,
      apiBurstLimit: 90,
    });
    expect(
      deploymentConfigFromContext(
        rawContext({ ...base, ...edge, apiEdge: "Primary", apiCanaryFqdn: undefined }),
      ),
    ).toMatchObject({ apiEdge: "primary" });
  });

  it.each(["off", "OFF", "parallel", "Parallel"])(
    "refuses the retired mode %s with the upgrade guidance",
    (mode) => {
      expect(() =>
        deploymentConfigFromContext(rawContext({ ...base, ...edge, apiEdge: mode })),
      ).toThrow(`context ${retiredMessage("apiEdge", mode.toLowerCase())}`);
    },
  );

  it("defaults the viewer certificate to edgeCertificateArn", () => {
    expect(() =>
      deploymentConfigFromContext(
        rawContext({ ...base, ...edge, apiEdgeCertificateArn: undefined }),
      ),
    ).not.toThrow();
    expect(
      resolveEdgeConfig({
        adminFqdn: "admin.example.com",
        apiFqdn: "api.example.com",
        zoneDomain: "example.com",
        edgeCertificateArn: CERT,
        adminOriginFqdn: "admin-origin.example.com",
        apiOriginFqdn: "api-origin.example.com",
      }).apiViewerCertificateArn,
    ).toBe(CERT);
    const other = CERT.replace("12345678-1234", "99999999-1234");
    expect(
      resolveEdgeConfig({
        adminFqdn: "admin.example.com",
        apiFqdn: "api.example.com",
        zoneDomain: "example.com",
        edgeCertificateArn: CERT,
        apiEdgeCertificateArn: other,
        adminOriginFqdn: "admin-origin.example.com",
        apiOriginFqdn: "api-origin.example.com",
      }).apiViewerCertificateArn,
    ).toBe(other);
  });

  it.each([
    ["an unknown mode", { apiEdge: "on" }, 'must be "primary"'],
    ["no certificate at all", { apiEdgeCertificateArn: undefined, edgeCertificateArn: undefined }, "edgeCertificateArn is required."],
    ["a certificate outside us-east-1", { apiEdgeCertificateArn: CERT.replace("us-east-1", "eu-west-1") }, "apiEdgeCertificateArn must be an ACM certificate ARN in us-east-1"],
    ["a default certificate outside us-east-1", { apiEdgeCertificateArn: undefined, edgeCertificateArn: CERT.replace("us-east-1", "eu-west-1") }, "us-east-1"],
    ["no origin name", { apiOriginFqdn: undefined }, "apiOriginFqdn is required."],
    ["an origin name outside the zone", { apiOriginFqdn: "origin.other.example" }, "within zoneDomain"],
    ["a canary that is not an FQDN", { apiCanaryFqdn: "canary" }, "lowercase FQDN"],
    ["an origin equal to apiFqdn", { apiOriginFqdn: "api.example.com" }, "must all be different"],
    ["an origin equal to adminFqdn", { apiOriginFqdn: "admin.example.com" }, "must all be different"],
    ["an origin equal to the canary", { apiOriginFqdn: "api-canary.example.com" }, "must all be different"],
    ["an origin equal to the admin origin", { adminOriginFqdn: "api-origin.example.com" }, "must all be different"],
    ["a canary equal to the admin canary", { adminCanaryFqdn: "api-canary.example.com" }, "must all be different"],
    ["generation 0", { apiEdgeCertificateGeneration: "0" }, "positive integer"],
    ["generation 1001", { apiEdgeCertificateGeneration: "1001" }, "1 to 1000"],
    ["a burst below the rate", { apiRateLimit: "10", apiBurstLimit: "5" }, "apiBurstLimit must be at least apiRateLimit"],
    ["a rate of zero", { apiRateLimit: "0" }, "context apiRateLimit must be a positive integer"],
  ])("rejects %s", (_name, override, message) => {
    expect(() =>
      deploymentConfigFromContext(rawContext({ ...base, ...edge, ...override })),
    ).toThrow(message);
  });

  it("lets both planes run together with distinct names", () => {
    expect(() =>
      deploymentConfigFromContext(
        rawContext({
          ...base,
          ...edge,
          adminCanaryFqdn: "admin-canary.example.com",
        }),
      ),
    ).not.toThrow();
  });
});

describe("assertEdgeConfig: api edge prop path", () => {
  const complete = {
    adminFqdn: "admin.example.com",
    apiFqdn: "api.example.com",
    zoneDomain: "example.com",
    edgeCertificateArn: CERT,
    adminOriginFqdn: "admin-origin.example.com",
    apiOriginFqdn: "api-origin.example.com",
  };
  it.each(["off", "parallel"] as const)(
    "refuses apiEdge %s with the retired-mode message",
    (mode) => {
      expect(() => assertEdgeConfig({ ...complete, apiEdge: mode })).toThrow(
        retiredMessage("apiEdge", mode),
      );
    },
  );
  it("accepts an explicit primary", () => {
    expect(() =>
      assertEdgeConfig({ ...complete, adminEdge: "primary", apiEdge: "primary" }),
    ).not.toThrow();
  });
});

describe("pkiKmsCaKeys context", () => {
  const base = {
    environment: "prod",
    adminFqdn: "admin.example.com",
    apiFqdn: "api.example.com",
    zoneDomain: "example.com",
    oidcIssuer: "https://login.example.com",
    oidcAudience: "hemlig-api",
  };
  const ARN =
    "arn:aws:kms:us-east-1:123456789012:key/eb7df88a-a286-4c8e-8e78-da7a2faadf65";
  const parse = (extra: Record<string, unknown>) =>
    deploymentConfigFromContext({
      tryGetContext: (name: string): unknown =>
        ({ ...edgeTestProps("example.com"), ...base, ...extra })[name as keyof typeof base],
    });
  const one = (key: Record<string, unknown>) =>
    parse({ pkiKmsCaKeys: [key] });

  it("parses a JSON array string and a real array the same way", () => {
    const keys = [{ name: "pq-int", keySpec: "ML_DSA_65", use: "cas" }];
    expect(parse({ pkiKmsCaKeys: JSON.stringify(keys) }).pkiKmsCaKeys).toEqual(keys);
    expect(parse({ pkiKmsCaKeys: keys }).pkiKmsCaKeys).toEqual(keys);
    expect(parse({ pkiKmsCaKeys: "" })).not.toHaveProperty("pkiKmsCaKeys");
    expect(parse({ pkiKmsCaKeys: "[]" })).not.toHaveProperty("pkiKmsCaKeys");
    expect(() => parse({ pkiKmsCaKeys: "{" })).toThrow("must be a JSON array");
    expect(() => parse({ pkiKmsCaKeys: '{"a":1}' })).toThrow("must be a JSON array");
  });

  it("validates names, duplicates and the cap", () => {
    for (const name of ["ab", "Upper", "1abc", "a--b", "trailing-", "x".repeat(33), "has_underscore"]) {
      expect(() => one({ name, keySpec: "ML_DSA_65" })).toThrow("pkiKmsCaKeys[0].name");
    }
    expect(() =>
      parse({
        pkiKmsCaKeys: [
          { name: "dup", keySpec: "ML_DSA_65" },
          { name: "dup", keySpec: "ML_DSA_44" },
        ],
      }),
    ).toThrow('declares the name "dup" twice');
    const many = Array.from({ length: 11 }, (_, i) => ({ name: `key-${i}`, keySpec: "ML_DSA_65" }));
    expect(() => parse({ pkiKmsCaKeys: many })).toThrow("at most 10 keys");
    expect(() => parse({ pkiKmsCaKeys: many.slice(0, 10) })).not.toThrow();
    expect(() => one({ name: "okay", keySpec: "ML_DSA_65", extra: 1 })).toThrow("unknown properties");
    expect(() => one({ name: "okay", keySpec: "ML_DSA_65", use: "both" })).toThrow('"leaves" or "cas"');
  });

  it("refuses unsupported key specs with a reason", () => {
    expect(() => one({ name: "okay", keySpec: "ECC_NIST_EDWARDS25519" })).toThrow("Ed25519");
    expect(() => one({ name: "okay", keySpec: "ECC_SECG_P256K1" })).toThrow("secp256k1");
    expect(() => one({ name: "okay", keySpec: "ECC_NIST_P521" })).toThrow("P-521");
    expect(() => one({ name: "okay", keySpec: "RSA_2048" })).toThrow("RSA 2048");
    expect(() => one({ name: "okay", keySpec: "SYMMETRIC_DEFAULT" })).toThrow("keySpec must be one of");
  });

  it("accepts a single-Region adopted ARN and refuses mrk- and malformed ARNs", () => {
    expect(() => one({ name: "okay", keySpec: "ML_DSA_44", keyArn: ARN })).not.toThrow();
    for (const keyArn of [
      "arn:aws:kms:us-east-1:123456789012:key/mrk-eb7df88aa2864c8e8e78da7a2faadf65",
      "arn:aws:kms:us-east-1:123456789012:alias/x",
      "arn:aws:kms:us-east-1:123456789012:key/not-a-uuid",
      "arn:aws:kms:us-east-1:12345:key/eb7df88a-a286-4c8e-8e78-da7a2faadf65",
    ]) {
      expect(() => one({ name: "okay", keySpec: "ML_DSA_44", keyArn })).toThrow("complete single-Region KMS key ARN");
    }
    expect(() =>
      parse({
        pkiKmsCaKeys: [
          { name: "one", keySpec: "ML_DSA_44", keyArn: ARN },
          { name: "two", keySpec: "ML_DSA_44", keyArn: ARN },
        ],
      }),
    ).toThrow("twice");
    // The same key ID in another Region or partition is still a duplicate to the runtime parser.
    for (const other of [
      "arn:aws:kms:eu-west-1:123456789012:key/eb7df88a-a286-4c8e-8e78-da7a2faadf65",
      "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/eb7df88a-a286-4c8e-8e78-da7a2faadf65",
    ]) {
      expect(() =>
        parse({
          pkiKmsCaKeys: [
            { name: "one", keySpec: "ML_DSA_44", keyArn: ARN },
            { name: "two", keySpec: "ML_DSA_44", keyArn: other },
          ],
        }),
      ).toThrow("same key ID");
    }
  });

  it("caps the issuance rate at the lowest default quota of the configured families", () => {
    const rate = (spec: string, limit: number, extra: Record<string, unknown> = {}) => () =>
      parse({
        pkiKmsCaKeys: [{ name: "okay", keySpec: spec }],
        pkiIssuanceRateLimit: limit,
        pkiIssuanceBurstLimit: limit,
        ...extra,
      });
    expect(rate("ECC_NIST_P256", 300)).not.toThrow();
    expect(rate("ECC_NIST_P384", 301)).toThrow("ECC keys (300/s");
    expect(rate("RSA_3072", 500)).not.toThrow();
    expect(rate("RSA_4096", 501)).toThrow("RSA keys (500/s");
    expect(rate("ML_DSA_65", 1000)).not.toThrow();
    expect(rate("ML_DSA_87", 1001)).toThrow("ML-DSA keys (1000/s");
    // Mixed families use the lowest.
    expect(() =>
      parse({
        pkiKmsCaKeys: [
          { name: "pq-key", keySpec: "ML_DSA_65" },
          { name: "ec-key", keySpec: "ECC_NIST_P256" },
        ],
        pkiIssuanceRateLimit: 400,
        pkiIssuanceBurstLimit: 400,
      }),
    ).toThrow("ECC keys");
    // The override replaces the default; it is validated.
    expect(rate("ECC_NIST_P256", 1000, { pkiKmsSignRateQuota: 1000 })).not.toThrow();
    expect(rate("ML_DSA_65", 400, { pkiKmsSignRateQuota: 300 })).toThrow("pkiKmsSignRateQuota (300/s)");
    expect(rate("ML_DSA_65", 20, { pkiKmsSignRateQuota: "x" })).toThrow("positive integer");
    expect(rate("ML_DSA_65", 20, { pkiKmsSignRateQuota: 200000 })).toThrow("1 to 100000");
    // No keys: the override does nothing.
    expect(() =>
      parse({ pkiKmsSignRateQuota: 10, pkiIssuanceRateLimit: 400, pkiIssuanceBurstLimit: 400 }),
    ).not.toThrow();
  });
});
