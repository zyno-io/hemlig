import { App } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import {
  ADMIN_EDGE_CACHE_KEY_HEADERS,
  ADMIN_EDGE_ORIGIN_HEADERS,
} from "./edge";
import { HemligStack } from "./stack";

const VIEWER_CERT =
  "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012";
/** CloudFront alias targets use CDK's partition map, not a literal zone ID. */
const isCloudFrontTarget = (target: { HostedZoneId: unknown }): boolean =>
  JSON.stringify(target.HostedZoneId).includes(
    "AWSCloudFrontPartitionHostedZoneIdMap",
  );

type Props = ConstructorParameters<typeof HemligStack>[2];

const base: Props = {
  environmentName: "test",
  adminFqdn: "admin.test.example.com",
  apiFqdn: "api.test.example.com",
  zoneDomain: "test.example.com",
  oidcIssuer: "https://login.example.com/tenant/v2.0",
  oidcAudience: "hemlig-api",
  oidcSubjectClaim: "sub",
  oidcAdminScope: "hemlig.admin",
  oidcAdminRole: "Hemlig Admins",
  oidcClientId: "console-client",
};

const edgeFields: Partial<Props> = {
  edgeCertificateArn: VIEWER_CERT,
  adminCanaryFqdn: "admin-canary.test.example.com",
  adminOriginFqdn: "admin-origin.test.example.com",
};

const synth = (extra: Partial<Props> = {}): Template =>
  Template.fromStack(
    new HemligStack(new App(), "hml-test", { ...base, ...extra } as Props),
  );

let off: Template;
let parallel: Template;
let primary: Template;

beforeAll(() => {
  off = synth();
  parallel = synth({ ...edgeFields, adminEdge: "parallel" });
  primary = synth({ ...edgeFields, adminEdge: "primary" });
}, 120_000);

const functionEnvironment = (
  template: Template,
  functionName: string,
): Record<string, unknown> => {
  const found = Object.values(template.findResources("AWS::Lambda::Function")).find(
    (resource) => resource.Properties.FunctionName === functionName,
  );
  expect(found).toBeDefined();
  return found?.Properties.Environment.Variables as Record<string, unknown>;
};

const roleStatements = (template: Template, functionName: string): unknown[] => {
  const found = Object.values(template.findResources("AWS::Lambda::Function")).find(
    (resource) => resource.Properties.FunctionName === functionName,
  );
  const role = found?.Properties.Role["Fn::GetAtt"][0] as string;
  return Object.values(template.findResources("AWS::IAM::Policy"))
    .filter((policy) =>
      (policy.Properties.Roles as { Ref: string }[]).some((r) => r.Ref === role),
    )
    .flatMap((policy) => policy.Properties.PolicyDocument.Statement as unknown[]);
};

const aliasRecords = (template: Template, name: string) =>
  Object.entries(template.findResources("AWS::Route53::RecordSet")).filter(
    ([, resource]) => resource.Properties.Name === `${name}.`,
  );

describe("admin edge: off", () => {
  it("is the same template with or without inert edge fields", () => {
    const inert = synth({ ...edgeFields, edgeCertificateGeneration: 7 });
    expect(inert.toJSON()).toEqual(off.toJSON());
    expect(synth({ ...edgeFields }).toJSON()).toEqual(off.toJSON());
  });

  it("creates no edge resources and no edge environment", () => {
    off.resourceCountIs("AWS::CloudFront::Distribution", 0);
    off.resourceCountIs("AWS::CloudFront::OriginRequestPolicy", 0);
    off.resourceCountIs("AWS::CloudFormation::CustomResource", 0);
    expect(JSON.stringify(off.toJSON())).not.toMatch(/HemligEdgeCertificate|ADMIN_EDGE_MODE|EDGE_CLIENT_CERT/);
    off.resourceCountIs("AWS::ApiGatewayV2::ApiMapping", 2);
  });
});

describe.each([
  ["parallel", () => parallel],
  ["primary", () => primary],
] as const)("admin edge: %s", (mode, template) => {
  it("keeps execute-api disabled and the legacy domains mapped", () => {
    template().resourceCountIs("AWS::ApiGatewayV2::Api", 2);
    for (const api of Object.values(template().findResources("AWS::ApiGatewayV2::Api"))) {
      expect(api.Properties.DisableExecuteApiEndpoint).toBe(true);
    }
    for (const name of ["admin.test.example.com", "api.test.example.com"]) {
      template().hasResourceProperties("AWS::ApiGatewayV2::DomainName", {
        DomainName: name,
      });
    }
  });

  it("gives only the origin domain a truststore, and it is the edge object", () => {
    const domains = Object.values(
      template().findResources("AWS::ApiGatewayV2::DomainName"),
    );
    expect(domains).toHaveLength(3);
    const withTruststore = domains.filter(
      (domain) => domain.Properties.MutualTlsAuthentication !== undefined,
    );
    expect(withTruststore).toHaveLength(1);
    expect(withTruststore[0]?.Properties.DomainName).toBe(
      "admin-origin.test.example.com",
    );
    const mtls = JSON.stringify(withTruststore[0]?.Properties.MutualTlsAuthentication);
    // The URI and the version both come from the custom resource's output, and the
    // custom resource writes only under edge/.
    expect(mtls).toContain("TruststoreKey");
    expect(mtls).toContain("TruststoreVersion");
    template().hasResourceProperties("Custom::HemligEdgeCertificate", {
      TruststoreKeyPrefix: "edge",
      Generation: "1",
      EnvironmentName: "test",
    });
    template().resourceCountIs("AWS::ApiGatewayV2::ApiMapping", 3);
  });

  it("serves a no-cache, origin-mTLS distribution without viewer mTLS", () => {
    template().resourceCountIs("AWS::CloudFront::Distribution", 1);
    const [distribution] = Object.values(
      template().findResources("AWS::CloudFront::Distribution"),
    );
    const config = distribution?.Properties.DistributionConfig;
    const behavior = config.DefaultCacheBehavior;
    // A custom no-cache policy: Authorization can only reach the origin through it.
    expect(behavior.CachePolicyId).toEqual({ Ref: expect.stringMatching(/CachePolicy/) });
    expect(behavior.ViewerProtocolPolicy).toBe("https-only");
    expect(behavior.AllowedMethods).toEqual(
      expect.arrayContaining(["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]),
    );
    expect(behavior.Compress).toBe(false);
    expect(config.ViewerCertificate.AcmCertificateArn).toBe(VIEWER_CERT);
    expect(config.ViewerCertificate.MinimumProtocolVersion).toBe("TLSv1.2_2021");
    expect(config.HttpVersion).toBe("http2");
    expect(config.ViewerMtlsConfig).toBeUndefined();
    const origin = config.Origins[0];
    expect(origin.DomainName).toBe("admin-origin.test.example.com");
    expect(origin.CustomOriginConfig.OriginProtocolPolicy).toBe("https-only");
    expect(origin.CustomOriginConfig.OriginSSLProtocols).toEqual(["TLSv1.2"]);
    expect(JSON.stringify(origin.CustomOriginConfig.OriginMtlsConfig)).toContain(
      "CertificateArn",
    );
    expect(origin.OriginCustomHeaders).toBeUndefined();
    // 4xx/5xx are never cached at the edge.
    for (const status of [403, 500, 502]) {
      expect(config.CustomErrorResponses).toContainEqual({
        ErrorCode: status,
        ErrorCachingMinTTL: 0,
      });
    }
  });

  it("never caches: zero default TTL, Authorization in the key, a one-second ceiling", () => {
    template().hasResourceProperties("AWS::CloudFront::CachePolicy", {
      CachePolicyConfig: Match.objectLike({
        MinTTL: 0,
        DefaultTTL: 0,
        MaxTTL: 1,
        ParametersInCacheKeyAndForwardedToOrigin: Match.objectLike({
          HeadersConfig: {
            HeaderBehavior: "whitelist",
            Headers: [...ADMIN_EDGE_CACHE_KEY_HEADERS],
          },
          CookiesConfig: { CookieBehavior: "none" },
          EnableAcceptEncodingGzip: false,
          EnableAcceptEncodingBrotli: false,
        }),
      }),
    });
  });

  it("forwards at most ten headers, never Host", () => {
    expect(
      ADMIN_EDGE_CACHE_KEY_HEADERS.length + ADMIN_EDGE_ORIGIN_HEADERS.length,
    ).toBeLessThanOrEqual(10);
    template().hasResourceProperties("AWS::CloudFront::OriginRequestPolicy", {
      OriginRequestPolicyConfig: Match.objectLike({
        HeadersConfig: {
          HeaderBehavior: "whitelist",
          Headers: [...ADMIN_EDGE_ORIGIN_HEADERS],
        },
      }),
    });
    expect(ADMIN_EDGE_ORIGIN_HEADERS.map((h) => h.toLowerCase())).not.toContain("host");
    expect(ADMIN_EDGE_ORIGIN_HEADERS).toContain("CloudFront-Viewer-Address");
    expect(ADMIN_EDGE_CACHE_KEY_HEADERS).toEqual(["Authorization"]);
    expect(ADMIN_EDGE_ORIGIN_HEADERS).not.toContain("Authorization");
  });

  it("points the canary at CloudFront", () => {
    for (const type of ["A", "AAAA"]) {
      const records = aliasRecords(template(), "admin-canary.test.example.com").filter(
        ([, record]) => record.Properties.Type === type,
      );
      expect(records).toHaveLength(1);
      expect(isCloudFrontTarget(records[0]?.[1].Properties.AliasTarget)).toBe(true);
    }
  });

  it("passes the edge settings to the admin-plane Lambdas only", () => {
    for (const name of ["admin", "audit-query", "bootstrap", "pki-admin"]) {
      const env = functionEnvironment(template(), `hml-test-${name}`);
      expect(env.ADMIN_EDGE_MODE).toBe(mode);
      expect(env.ADMIN_LEGACY_FQDN).toBe("admin.test.example.com");
      expect(env.ADMIN_ORIGIN_FQDN).toBe("admin-origin.test.example.com");
      expect(JSON.stringify(env.EDGE_CLIENT_CERT_SHA256)).toContain("ClientCertSha256List");
    }
    for (const name of [
      "consumer",
      "identity-rotation",
      "pki-issuer",
      "pki-maintenance",
      "recovery",
      "retention",
      "notification-publisher",
    ]) {
      const env = functionEnvironment(template(), `hml-test-${name}`);
      expect(Object.keys(env).filter((key) => /EDGE/.test(key))).toEqual([]);
    }
  });

  it("confines edge/ to the certificate function", () => {
    const writers = (name: string): string =>
      JSON.stringify(roleStatements(template(), name));
    const edgeFunction = writers("hml-test-edge-certificate");
    expect(edgeFunction).toContain("/edge/*");
    expect(edgeFunction).not.toContain("/truststores/*");
    expect(edgeFunction).toContain("acm:ImportCertificate");
    expect(edgeFunction).toContain("arn:");
    for (const name of [
      "admin",
      "audit-query",
      "bootstrap",
      "consumer",
      "identity-rotation",
      "recovery",
      "retention",
      "notification-publisher",
      "pki-admin",
      "pki-issuer",
      "pki-maintenance",
    ]) {
      expect(writers(`hml-test-${name}`)).not.toContain("/edge/*");
    }
  });

  it("reports the origin and canary in outputs", () => {
    const outputs = JSON.stringify(template().toJSON().Outputs);
    expect(outputs).toContain("https://admin-canary.test.example.com");
    expect(outputs).toContain("https://admin-origin.test.example.com");
  });
});

describe("admin edge: DNS per mode", () => {
  const records = (template: Template, type: string) =>
    aliasRecords(template, "admin.test.example.com").filter(
      ([, record]) => record.Properties.Type === type,
    );

  it("parallel leaves adminFqdn on API Gateway", () => {
    expect(records(parallel, "A")).toHaveLength(1);
    expect(records(parallel, "AAAA")).toHaveLength(0);
    expect(
      isCloudFrontTarget(records(parallel, "A")[0]?.[1].Properties.AliasTarget),
    ).toBe(false);
    const distribution = Object.values(
      parallel.findResources("AWS::CloudFront::Distribution"),
    )[0];
    expect(distribution?.Properties.DistributionConfig.Aliases).toEqual([
      "admin-canary.test.example.com",
    ]);
  });

  it("primary moves adminFqdn to CloudFront in place, keeping the canary", () => {
    const [a] = records(primary, "A");
    expect(records(primary, "A")).toHaveLength(1);
    expect(records(primary, "AAAA")).toHaveLength(1);
    expect(isCloudFrontTarget(a?.[1].Properties.AliasTarget)).toBe(true);
    // The same logical ID as off and parallel: CloudFormation UPSERTs the record.
    expect(a?.[0]).toBe(records(off, "A")[0]?.[0]);
    expect(a?.[0]).toBe(records(parallel, "A")[0]?.[0]);
    const distribution = Object.values(
      primary.findResources("AWS::CloudFront::Distribution"),
    )[0];
    expect(distribution?.Properties.DistributionConfig.Aliases).toEqual([
      "admin.test.example.com",
      "admin-canary.test.example.com",
    ]);
  });

  it("primary needs no canary", () => {
    const { adminCanaryFqdn: _canary, ...withoutCanary } = edgeFields;
    const template = synth({ ...withoutCanary, adminEdge: "primary" });
    const distribution = Object.values(
      template.findResources("AWS::CloudFront::Distribution"),
    )[0];
    expect(distribution?.Properties.DistributionConfig.Aliases).toEqual([
      "admin.test.example.com",
    ]);
  });
});

describe("admin edge: rotation and validation", () => {
  it("passes the generation to the custom resource", () => {
    synth({ ...edgeFields, adminEdge: "parallel", edgeCertificateGeneration: 4 }).hasResourceProperties(
      "Custom::HemligEdgeCertificate",
      { Generation: "4" },
    );
  });

  it.each([
    ["no certificate", { edgeCertificateArn: undefined }, "edgeCertificateArn is required"],
    ["no origin name", { adminOriginFqdn: undefined }, "adminOriginFqdn is required"],
    ["no canary in parallel", { adminCanaryFqdn: undefined }, "adminCanaryFqdn is required"],
    [
      "a certificate outside us-east-1",
      {
        edgeCertificateArn:
          "arn:aws:acm:eu-west-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
      },
      "us-east-1",
    ],
    ["an origin name equal to adminFqdn", { adminOriginFqdn: "admin.test.example.com" }, "must all be different"],
    ["a canary equal to the origin", { adminCanaryFqdn: "admin-origin.test.example.com" }, "must all be different"],
    ["an origin outside the zone", { adminOriginFqdn: "origin.other.example" }, "within zoneDomain"],
    ["a bad generation", { edgeCertificateGeneration: 0 }, "edgeCertificateGeneration"],
  ])("refuses %s", (_name, override, message) => {
    expect(
      () =>
        new HemligStack(new App(), "hml-test", {
          ...base,
          ...edgeFields,
          adminEdge: "parallel",
          ...override,
        } as Props),
    ).toThrow(message);
  });
});
