import { testApp } from "./test-app";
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
    new HemligStack(testApp(), "hml-test", { ...base, ...extra } as Props),
  );

let off: Template;
let offExplicit: Template;
let parallel: Template;
let primary: Template;

beforeAll(() => {
  off = synth();
  offExplicit = synth({ adminEdge: "off" });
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

  it('treats the prop value "off" as unset, with or without edge fields', () => {
    expect(offExplicit.toJSON()).toEqual(off.toJSON());
    expect(synth({ ...edgeFields, adminEdge: "off" }).toJSON()).toEqual(off.toJSON());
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
  const aliases = (template: Template): string[] =>
    (
      Object.values(template.findResources("AWS::CloudFront::Distribution"))[0]
        ?.Properties.DistributionConfig.Aliases as string[]
    ).slice();

  it("parallel leaves adminFqdn's record on API Gateway", () => {
    expect(records(parallel, "A")).toHaveLength(1);
    expect(
      isCloudFrontTarget(records(parallel, "A")[0]?.[1].Properties.AliasTarget),
    ).toBe(false);
  });

  it("primary moves adminFqdn's A record to CloudFront in place", () => {
    const [a] = records(primary, "A");
    expect(records(primary, "A")).toHaveLength(1);
    expect(isCloudFrontTarget(a?.[1].Properties.AliasTarget)).toBe(true);
    // The same logical ID as off and parallel: CloudFormation UPSERTs the record.
    expect(a?.[0]).toBe(records(off, "A")[0]?.[0]);
    expect(a?.[0]).toBe(records(parallel, "A")[0]?.[0]);
  });

  it("never creates an AAAA record for adminFqdn, in any mode", () => {
    for (const template of [off, parallel, primary]) {
      expect(records(template, "AAAA")).toHaveLength(0);
    }
  });

  it("keeps adminFqdn a distribution alias in both modes, so a rollback moves DNS only", () => {
    expect(aliases(primary)).toEqual([
      "admin.test.example.com",
      "admin-canary.test.example.com",
    ]);
    expect(aliases(parallel)).toEqual(aliases(primary));
  });

  it("rolling primary back to parallel only retargets one record", () => {
    const primaryRecords = primary.findResources("AWS::Route53::RecordSet");
    const parallelRecords = parallel.findResources("AWS::Route53::RecordSet");
    // No record is created or deleted, so nothing disappears from DNS.
    expect(Object.keys(parallelRecords).sort()).toEqual(
      Object.keys(primaryRecords).sort(),
    );
    const changed = Object.keys(primaryRecords).filter(
      (id) =>
        JSON.stringify(primaryRecords[id]) !== JSON.stringify(parallelRecords[id]),
    );
    expect(changed).toEqual([records(primary, "A")[0]?.[0]]);
    // The distribution is identical, apart from nothing: same aliases, same origin.
    const distribution = (template: Template) =>
      JSON.stringify(template.findResources("AWS::CloudFront::Distribution"));
    expect(distribution(parallel)).toEqual(distribution(primary));
  });

  it("primary needs no canary", () => {
    const { adminCanaryFqdn: _canary, ...withoutCanary } = edgeFields;
    const template = synth({ ...withoutCanary, adminEdge: "primary" });
    expect(aliases(template)).toEqual(["admin.test.example.com"]);
  });
});

describe("admin edge: origin DNS and ordering", () => {
  it.each([
    ["parallel", () => parallel],
    ["primary", () => primary],
  ] as const)("%s resolves the origin name to the API Gateway domain", (_mode, template) => {
    const originRecords = aliasRecords(template(), "admin-origin.test.example.com");
    expect(originRecords).toHaveLength(1);
    const [[, record]] = originRecords as [[string, { Properties: Record<string, any> }]];
    expect(record.Properties.Type).toBe("A");
    expect(JSON.stringify(record.Properties.AliasTarget)).toContain(
      "RegionalDomainName",
    );
    expect(isCloudFrontTarget(record.Properties.AliasTarget)).toBe(false);
  });

  it.each([
    ["parallel", () => parallel],
    ["primary", () => primary],
  ] as const)("%s updates the distribution only after the record, mapping, domain and Lambdas", (_mode, template) => {
    const resources = template().toJSON().Resources as Record<
      string,
      { Type: string; Properties?: Record<string, any>; DependsOn?: string[] }
    >;
    const find = (predicate: (r: (typeof resources)[string]) => boolean) =>
      Object.entries(resources)
        .filter(([, r]) => predicate(r))
        .map(([id]) => id);
    const [distributionId] = find((r) => r.Type === "AWS::CloudFront::Distribution");
    const dependsOn = resources[distributionId as string]?.DependsOn ?? [];
    const one = (ids: string[]) => {
      expect(ids).toHaveLength(1);
      return ids[0] as string;
    };
    const originRecord = one(
      find(
        (r) =>
          r.Type === "AWS::Route53::RecordSet" &&
          r.Properties?.Name === "admin-origin.test.example.com.",
      ),
    );
    const originDomain = one(
      find(
        (r) =>
          r.Type === "AWS::ApiGatewayV2::DomainName" &&
          r.Properties?.DomainName === "admin-origin.test.example.com",
      ),
    );
    const originMapping = one(
      find(
        (r) =>
          r.Type === "AWS::ApiGatewayV2::ApiMapping" &&
          JSON.stringify(r.Properties?.DomainName).includes(originDomain),
      ),
    );
    expect(dependsOn).toEqual(
      expect.arrayContaining([originRecord, originDomain, originMapping]),
    );
    for (const name of ["admin", "audit-query", "bootstrap", "pki-admin"]) {
      const lambdaId = one(
        find(
          (r) =>
            r.Type === "AWS::Lambda::Function" &&
            r.Properties?.FunctionName === `hml-test-${name}`,
        ),
      );
      expect(dependsOn).toContain(lambdaId);
    }
  });

  it("creates the stack outputs under their documented IDs", () => {
    const outputs = Object.keys(
      (parallel.toJSON().Outputs ?? {}) as Record<string, unknown>,
    );
    for (const id of [
      "AdminEdgeDistributionDomain",
      "AdminEdgeCanaryUrl",
      "AdminEdgeOriginUrl",
      "EdgeClientCertificateArn",
    ]) {
      expect(outputs).toContain(id);
    }
  });
});

describe("admin edge: certificate rotation wiring", () => {
  const statements = (template: Template): any[] =>
    roleStatements(template, "hml-test-edge-certificate") as any[];

  it("scopes ACM: tagged import, tag-conditioned delete, unconditioned reads", () => {
    const all = statements(parallel);
    const acmStatements = all.filter((statement) =>
      [statement.Action].flat().some((action: string) => action.startsWith("acm:")),
    );
    const actionsOf = (statement: any): string[] => [statement.Action].flat().sort();
    expect(acmStatements.map(actionsOf)).toEqual(
      expect.arrayContaining([
        ["acm:AddTagsToCertificate", "acm:ImportCertificate"],
        ["acm:DeleteCertificate"],
        ["acm:GetCertificate", "acm:ListTagsForCertificate"],
      ]),
    );
    expect(acmStatements).toHaveLength(3);
    const creating = acmStatements.find((statement) =>
      actionsOf(statement).includes("acm:ImportCertificate"),
    );
    expect(creating.Condition.StringEquals).toEqual({
      "aws:RequestTag/hemlig:purpose": "edge-client",
      "aws:RequestTag/hemlig:environment": "test",
    });
    expect(creating.Condition["ForAllValues:StringEquals"]["aws:TagKeys"]).toEqual([
      "hemlig:purpose",
      "hemlig:environment",
      "hemlig:generation",
    ]);
    const deleting = acmStatements.find((statement) =>
      actionsOf(statement).includes("acm:DeleteCertificate"),
    );
    expect(deleting.Condition.StringEquals).toEqual({
      "aws:ResourceTag/hemlig:purpose": "edge-client",
      "aws:ResourceTag/hemlig:environment": "test",
    });
    // Reads carry no tag condition (a ResourceTag condition turns "gone" into
    // AccessDenied); the handler checks the tags itself.
    const reading = acmStatements.find((statement) =>
      actionsOf(statement).includes("acm:GetCertificate"),
    );
    expect(reading.Condition).toBeUndefined();
    // Nothing lists certificates, and the role needs no ListBucket.
    const text = JSON.stringify(all);
    expect(text).not.toContain("acm:ListCertificates");
    expect(text).not.toContain("s3:ListBucket");
  });

  it("limits the bundle bucket access to edge/* object reads and writes", () => {
    const s3 = statements(parallel).find((statement) =>
      [statement.Action].flat().includes("s3:PutObject"),
    );
    expect([s3.Action].flat().sort()).toEqual(["s3:GetObject", "s3:PutObject"]);
    expect(JSON.stringify(s3.Resource)).toContain("/edge/*");
    expect(s3.Condition).toBeUndefined();
  });

  it("follows the truststore bucket on create and precedes it on delete", () => {
    const resources = parallel.toJSON().Resources as Record<
      string,
      { Type: string; Properties?: Record<string, any>; DependsOn?: string[] }
    >;
    const [[, custom]] = Object.entries(resources).filter(
      ([, r]) => r.Type === "Custom::HemligEdgeCertificate",
    ) as [[string, (typeof resources)[string]]];
    const bucketId = (custom.Properties?.TruststoreBucket as { Ref: string }).Ref;
    expect(custom.DependsOn).toContain(bucketId);
    // The bucket's auto-delete custom resource is part of the bucket construct.
    const autoDelete = Object.entries(resources)
      .filter(
        ([, r]) =>
          r.Type === "Custom::S3AutoDeleteObjects" &&
          JSON.stringify(r.Properties).includes(bucketId),
      )
      .map(([id]) => id);
    expect(autoDelete.length).toBeGreaterThan(0);
    for (const id of autoDelete) {
      expect(custom.DependsOn).toContain(id);
    }
  });

  describe("the origin waiters", () => {
    type R = { Type: string; Properties?: Record<string, any>; DependsOn?: string[] };
    const resourcesOf = (template: Template) =>
      template.toJSON().Resources as Record<string, R>;
    const idsOfType = (template: Template, type: string): string[] =>
      Object.entries(resourcesOf(template))
        .filter(([, r]) => r.Type === type)
        .map(([id]) => id);
    const waiters = (template: Template) => {
      const resources = resourcesOf(template);
      const ids = idsOfType(template, "Custom::HemligEdgeOriginReady");
      const byRole = (role: string) =>
        ids.filter((id) => resources[id]?.Properties?.Role === role);
      expect(byRole("before-domain")).toHaveLength(1);
      expect(byRole("after-domain")).toHaveLength(1);
      return {
        resources,
        idle: byRole("before-domain")[0] as string,
        ready: byRole("after-domain")[0] as string,
      };
    };

    it.each([
      ["parallel", () => parallel],
      ["primary", () => primary],
    ] as const)("%s has a waiter before and after the domain, on the certificate's service token", (_mode, template) => {
      template().resourceCountIs("Custom::HemligEdgeOriginReady", 2);
      const { resources, idle, ready } = waiters(template());
      const [certificateId] = idsOfType(template(), "Custom::HemligEdgeCertificate");
      const token = resources[certificateId as string]?.Properties?.ServiceToken;
      for (const id of [idle, ready]) {
        const waiter = resources[id] as R;
        expect(waiter.Properties?.ServiceToken).toEqual(token);
        expect(waiter.Properties?.DomainName).toBe("admin-origin.test.example.com");
        expect(JSON.stringify(waiter.Properties?.TruststoreUri)).toContain("TruststoreKey");
        expect(JSON.stringify(waiter.Properties?.TruststoreVersion)).toContain("TruststoreVersion");
      }
      const { Role: _a, ...idleRest } = resources[idle]?.Properties ?? {};
      const { Role: _b, ...readyRest } = resources[ready]?.Properties ?? {};
      expect(idleRest).toEqual(readyRest);
    });

    it("orders idle waiter, domain, mapping, ready waiter, distribution", () => {
      const { resources, idle, ready } = waiters(parallel);
      const [domainId] = Object.entries(resources)
        .filter(
          ([, r]) =>
            r.Type === "AWS::ApiGatewayV2::DomainName" &&
            r.Properties?.DomainName === "admin-origin.test.example.com",
        )
        .map(([id]) => id) as [string];
      const [mappingId] = Object.entries(resources)
        .filter(
          ([, r]) =>
            r.Type === "AWS::ApiGatewayV2::ApiMapping" &&
            JSON.stringify(r.Properties?.DomainName).includes(domainId),
        )
        .map(([id]) => id) as [string];
      expect(resources[domainId]?.DependsOn).toContain(idle);
      expect(resources[idle]?.DependsOn ?? []).not.toContain(domainId);
      expect(resources[ready]?.DependsOn).toEqual(
        expect.arrayContaining([domainId, mappingId]),
      );
      const [distributionId] = idsOfType(parallel, "AWS::CloudFront::Distribution") as [string];
      expect(resources[distributionId]?.DependsOn).toContain(ready);
    });

    it("grants apigateway:GET on the origin domain only", () => {
      const reading = statements(parallel).filter((statement) =>
        [statement.Action].flat().some((action: string) => action.startsWith("apigateway:")),
      );
      expect(reading).toHaveLength(1);
      expect([reading[0].Action].flat()).toEqual(["apigateway:GET"]);
      const resource = JSON.stringify(reading[0].Resource);
      expect(resource).toContain(":apigateway:");
      expect(resource).toContain("::/domainnames/admin-origin.test.example.com");
      expect(resource).not.toContain("*");
      expect(reading[0].Condition).toBeUndefined();
    });

    it("gives the function a 10-minute timeout", () => {
      const fn = Object.values(parallel.findResources("AWS::Lambda::Function")).find(
        (resource) => resource.Properties.FunctionName === "hml-test-edge-certificate",
      );
      expect(fn?.Properties.Timeout).toBe(600);
    });
  });

  describe("nothing consumes the replaceable certificate resource's attributes", () => {
    type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
    const resourcesOf = (template: Template) =>
      template.toJSON().Resources as Record<
        string,
        { Type: string; Properties?: Record<string, Json>; DependsOn?: string[] }
      >;
    const idOfType = (template: Template, type: string): string => {
      const ids = Object.entries(resourcesOf(template))
        .filter(([, r]) => r.Type === type)
        .map(([id]) => id);
      expect(ids).toHaveLength(1);
      return ids[0] as string;
    };
    /** Every Fn::GetAtt in the template as [logical id, attribute], and every Ref target. */
    const references = (value: Json, found: { getAtt: string[][]; refs: string[] } = { getAtt: [], refs: [] }) => {
      if (Array.isArray(value)) {
        value.forEach((item) => references(item, found));
      } else if (value !== null && typeof value === "object") {
        for (const [key, inner] of Object.entries(value)) {
          if (key === "Fn::GetAtt" && Array.isArray(inner)) {
            found.getAtt.push(inner.map(String));
          } else if (key === "Ref" && typeof inner === "string") {
            found.refs.push(inner);
          } else {
            references(inner, found);
          }
        }
      }
      return found;
    };

    it.each([
      ["parallel", () => parallel],
      ["primary", () => primary],
    ])("%s: no Fn::GetAtt of the certificate resource anywhere in the template", (_mode, get) => {
      const template = get();
      const certificate = idOfType(template, "Custom::HemligEdgeCertificate");
      const json = template.toJSON() as Json;
      const { getAtt } = references(json);
      expect(getAtt.filter(([id]) => id === certificate)).toEqual([]);
    });

    it("the distribution, the expiry alarm and the output take the ARN from Ref", () => {
      const certificate = idOfType(parallel, "Custom::HemligEdgeCertificate");
      const [distribution] = Object.values(
        parallel.findResources("AWS::CloudFront::Distribution"),
      );
      expect(
        distribution?.Properties.DistributionConfig.Origins[0].CustomOriginConfig
          .OriginMtlsConfig,
      ).toEqual({ ClientCertificateArn: { Ref: certificate } });
      const alarm = Object.values(parallel.findResources("AWS::CloudWatch::Alarm")).find(
        (resource) => JSON.stringify(resource.Properties).includes("DaysToExpiry"),
      );
      expect(alarm?.Properties.Dimensions).toEqual([
        { Name: "CertificateArn", Value: { Ref: certificate } },
      ]);
      expect(
        (parallel.toJSON().Outputs as Record<string, { Value: unknown }>)
          .EdgeClientCertificateArn?.Value,
      ).toEqual({ Ref: certificate });
    });

    it("the origin domain truststore and the four Lambdas' fingerprints come from the reader", () => {
      const reader = idOfType(parallel, "Custom::HemligEdgeTruststore");
      const [domain] = Object.values(
        parallel.findResources("AWS::ApiGatewayV2::DomainName"),
      ).filter((resource) => resource.Properties.MutualTlsAuthentication !== undefined);
      const mtls = JSON.stringify(domain?.Properties.MutualTlsAuthentication);
      expect(mtls).toContain(JSON.stringify({ "Fn::GetAtt": [reader, "TruststoreKey"] }));
      expect(mtls).toContain(JSON.stringify({ "Fn::GetAtt": [reader, "TruststoreVersion"] }));
      for (const name of ["admin", "audit-query", "bootstrap", "pki-admin"]) {
        const env = functionEnvironment(parallel, `hml-test-${name}`);
        expect(env.EDGE_CLIENT_CERT_SHA256).toEqual({
          "Fn::GetAtt": [reader, "ClientCertSha256List"],
        });
      }
    });

    it("the reader follows the certificate and the bucket, shares the provider and is not replaced by an ARN change", () => {
      const certificate = idOfType(parallel, "Custom::HemligEdgeCertificate");
      const reader = idOfType(parallel, "Custom::HemligEdgeTruststore");
      const resources = resourcesOf(parallel);
      const readerResource = resources[reader];
      const certificateResource = resources[certificate];
      expect(readerResource?.Properties?.CertificateArn).toEqual({ Ref: certificate });
      expect(readerResource?.Properties?.TruststoreKeyPrefix).toBe("edge");
      expect(readerResource?.Properties?.ServiceToken).toEqual(
        certificateResource?.Properties?.ServiceToken,
      );
      expect(readerResource?.DependsOn).toEqual(
        expect.arrayContaining([...(certificateResource?.DependsOn ?? [])]),
      );
      // Nothing about the reader carries the generation, so a rotation updates it in place.
      expect(JSON.stringify(readerResource?.Properties)).not.toContain("Generation");
    });

    it("the distribution still switches only after the domain and the Lambdas", () => {
      const distribution = Object.entries(resourcesOf(parallel)).find(
        ([, r]) => r.Type === "AWS::CloudFront::Distribution",
      )?.[1];
      const lambdaIds = ["admin", "audit-query", "bootstrap", "pki-admin"].map(
        (name) =>
          Object.entries(parallel.findResources("AWS::Lambda::Function")).find(
            ([, r]) => r.Properties.FunctionName === `hml-test-${name}`,
          )?.[0] as string,
      );
      const domainId = Object.entries(parallel.findResources("AWS::ApiGatewayV2::DomainName")).find(
        ([, r]) => r.Properties.MutualTlsAuthentication !== undefined,
      )?.[0] as string;
      expect(distribution?.DependsOn).toEqual(
        expect.arrayContaining([domainId, ...lambdaIds]),
      );
    });
  });

  it("passes the origin name for the leaf's DNS SAN", () => {
    parallel.hasResourceProperties("Custom::HemligEdgeCertificate", {
      OriginFqdn: "admin-origin.test.example.com",
    });
  });

  it("creates the expiry alarm behind a us-east-1 condition", () => {
    const template = parallel.toJSON();
    const [alarmId, alarm] = Object.entries(
      parallel.findResources("AWS::CloudWatch::Alarm"),
    ).find(([, resource]) =>
      JSON.stringify(resource.Properties).includes("DaysToExpiry"),
    ) as [string, { Condition?: string }];
    expect(alarmId).toBeDefined();
    expect(alarm.Condition).toBeDefined();
    expect(
      JSON.stringify(template.Conditions[alarm.Condition as string]),
    ).toContain("us-east-1");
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
        new HemligStack(testApp(), "hml-test", {
          ...base,
          ...edgeFields,
          adminEdge: "parallel",
          ...override,
        } as Props),
    ).toThrow(message);
  });
});

describe("admin edge: logical IDs are pinned", () => {
  // The admin edge is live in production in primary. A changed logical ID
  // replaces the resource, so these IDs (and the child IDs they derive from)
  // must survive any refactor of cdk/edge.ts.
  const ADMIN_EDGE_LOGICAL_IDS = [
    "AdminEdgeCachePolicyEE8C62E4",
    "AdminEdgeCanaryAliasA5AC3B6B3",
    "AdminEdgeCanaryAliasAAAAF07FF72C",
    "AdminEdgeDistribution8A5FD32D",
    "AdminEdgeEdgeCertificateExpiry9C409817",
    "AdminEdgeOriginAliasF84975EA",
    "AdminEdgeOriginCertificateDEEFED88",
    "AdminEdgeOriginDomainB5D9DF28",
    "AdminEdgeOriginIdleDB97D71B",
    "AdminEdgeOriginMapping1B5DB314",
    "AdminEdgeOriginReady81742B02",
    "AdminEdgeOriginRequestPolicy196C9A3F",
    "EdgeCertificateFunction22FBE0CD",
    "EdgeCertificateFunctionServiceRoleDefaultPolicy662ED594",
    "EdgeCertificateFunctionServiceRoleEB726520",
    "EdgeClientCertificate10545837",
    "EdgeClientCertificateProviderframeworkonEventC3D790EB",
    "EdgeClientCertificateProviderframeworkonEventServiceRoleDefaultPolicyCEAD5541",
    "EdgeClientCertificateProviderframeworkonEventServiceRoleEE81AB5C",
    "EdgeClientCertificateTruststoreReaderADB68F8C",
  ];
  const added = (template: Template): string[] =>
    Object.keys(template.toJSON().Resources as object)
      .filter((id) => !(id in (off.toJSON().Resources as object)))
      .sort();

  it.each([
    ["parallel", () => parallel],
    ["primary", () => primary],
  ] as const)("%s adds exactly the pinned resources", (_mode, template) => {
    expect(added(template())).toEqual(ADMIN_EDGE_LOGICAL_IDS);
  });

  it("keeps the condition, the outputs and the AdminAlias ID", () => {
    for (const template of [parallel, primary]) {
      const json = template.toJSON();
      expect(Object.keys(json.Conditions)).toContain(
        "AdminEdgeEdgeCertificateInUsEast12DA52606",
      );
      expect(Object.keys(json.Outputs)).toEqual(
        expect.arrayContaining([
          "AdminEdgeDistributionDomain",
          "AdminEdgeCanaryUrl",
          "AdminEdgeOriginUrl",
          "EdgeClientCertificateArn",
        ]),
      );
      expect(
        Object.keys(json.Resources).some((id) => id.startsWith("AdminAlias")),
      ).toBe(true);
    }
  });

  it("keeps the alarm name and the canary records", () => {
    parallel.hasResourceProperties("AWS::CloudWatch::Alarm", {
      AlarmName: "hml-test-edge-certificate-expiry",
    });
    expect(
      aliasRecords(parallel, "admin-canary.test.example.com").map(
        ([, r]) => r.Properties.Type,
      ).sort(),
    ).toEqual(["A", "AAAA"]);
  });
});
