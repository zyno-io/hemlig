import { testApp } from "./test-app";
import { Template } from "aws-cdk-lib/assertions";
import { loadFrontDoorConfig } from "../src/aws/config";
import { API_EDGE_ORIGIN_HEADERS } from "./edge";
import { HemligStack } from "./stack";

const VIEWER_CERT =
  "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012";
const ORIGIN = "api-origin.test.example.com";
const CANARY = "api-canary.test.example.com";
const MANAGED_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad";

type Props = ConstructorParameters<typeof HemligStack>[2];
type Resource = {
  Type: string;
  Properties?: Record<string, any>;
  DependsOn?: string[];
};
type Resources = Record<string, Resource>;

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
const adminEdgeFields: Partial<Props> = {
  edgeCertificateArn: VIEWER_CERT,
  adminCanaryFqdn: "admin-canary.test.example.com",
  adminOriginFqdn: "admin-origin.test.example.com",
};
const apiFields: Partial<Props> = {
  apiEdgeCertificateArn: VIEWER_CERT,
  apiCanaryFqdn: CANARY,
  apiOriginFqdn: ORIGIN,
};

const synth = (extra: Partial<Props> = {}): Template =>
  Template.fromStack(
    new HemligStack(testApp(), "hml-test", { ...base, ...extra } as Props),
  );
const resourcesOf = (template: Template): Resources =>
  template.toJSON().Resources as Resources;
const idsOf = (
  resources: Resources,
  predicate: (resource: Resource) => boolean,
): string[] =>
  Object.entries(resources)
    .filter(([, resource]) => predicate(resource))
    .map(([id]) => id);
const one = (ids: string[]): string => {
  expect(ids).toHaveLength(1);
  return ids[0] as string;
};
const lambdaId = (resources: Resources, name: string): string =>
  one(
    idsOf(
      resources,
      (r) =>
        r.Type === "AWS::Lambda::Function" &&
        r.Properties?.FunctionName === `hml-test-${name}`,
    ),
  );
const lambdaOf = (resources: Resources, name: string): Resource =>
  resources[lambdaId(resources, name)] as Resource;
const environmentOf = (
  resources: Resources,
  name: string,
): Record<string, unknown> =>
  lambdaOf(resources, name).Properties?.Environment.Variables;
const statementsOf = (
  template: Template,
  functionName: string,
): Record<string, any>[] => {
  const role = lambdaOf(resourcesOf(template), functionName).Properties?.Role[
    "Fn::GetAtt"
  ][0] as string;
  return Object.values(template.findResources("AWS::IAM::Policy"))
    .filter((policy) =>
      (policy.Properties.Roles as { Ref: string }[]).some((r) => r.Ref === role),
    )
    .flatMap((policy) => policy.Properties.PolicyDocument.Statement);
};
const records = (template: Template, name: string) =>
  Object.entries(template.findResources("AWS::Route53::RecordSet")).filter(
    ([, resource]) => resource.Properties.Name === `${name}.`,
  );
const isCloudFrontTarget = (target: { HostedZoneId: unknown }): boolean =>
  JSON.stringify(target.HostedZoneId).includes(
    "AWSCloudFrontPartitionHostedZoneIdMap",
  );

let off: Template;
let parallel: Template;
let primary: Template;
let both: Template;

beforeAll(() => {
  off = synth();
  parallel = synth({ ...apiFields, apiEdge: "parallel" });
  primary = synth({ ...apiFields, apiEdge: "primary" });
  both = synth({
    ...adminEdgeFields,
    ...apiFields,
    adminEdge: "primary",
    apiEdge: "primary",
  });
}, 300_000);

describe("api edge: off is a no-op", () => {
  it("is the same template with or without the inert fields", () => {
    const inert = synth({
      ...apiFields,
      apiEdgeCertificateGeneration: 9,
      apiRateLimit: 10,
      apiBurstLimit: 20,
    });
    expect(inert.toJSON()).toEqual(off.toJSON());
    expect(synth({ ...apiFields, apiEdge: "off" }).toJSON()).toEqual(
      off.toJSON(),
    );
    expect(synth({ apiEdge: "off" }).toJSON()).toEqual(off.toJSON());
  });

  it("adds no resource, output, environment variable or IAM read", () => {
    const json = JSON.stringify(off.toJSON());
    expect(json).not.toMatch(
      /ApiEdge|API_EDGE_MODE|API_ORIGIN_FQDN|api-edge/,
    );
    off.resourceCountIs("AWS::CloudFront::Distribution", 0);
    const issuer = statementsOf(off, "pki-issuer");
    expect(JSON.stringify(issuer)).not.toContain("SYSTEM#ISSUER");
    const stage = Object.values(off.findResources("AWS::ApiGatewayV2::Stage"));
    for (const resource of stage) {
      expect(resource.Properties.DefaultRouteSettings?.ThrottlingRateLimit).not.toBe(
        100,
      );
    }
  });
});

describe.each([
  ["parallel", () => parallel],
  ["primary", () => primary],
] as const)("api edge: %s", (_mode, template) => {
  const distributionOf = () => {
    const [distribution] = Object.values(
      template().findResources("AWS::CloudFront::Distribution"),
    );
    return distribution?.Properties.DistributionConfig;
  };

  it("sets every distribution invariant", () => {
    template().resourceCountIs("AWS::CloudFront::Distribution", 1);
    const config = distributionOf();
    // Verified against the CloudFormation resource reference (allowed values:
    // required | optional | passthrough), not the bundled CDK types.
    expect(config.ViewerMtlsConfig).toEqual({ Mode: "passthrough" });
    expect(config.ViewerMtlsConfig.TrustStoreConfig).toBeUndefined();
    expect(config.HttpVersion).toBe("http2");
    const behavior = config.DefaultCacheBehavior;
    expect(behavior.CachePolicyId).toBe(MANAGED_CACHING_DISABLED);
    expect(behavior.ViewerProtocolPolicy).toBe("https-only");
    expect(behavior.Compress).toBe(false);
    expect(config.ViewerCertificate.AcmCertificateArn).toBe(VIEWER_CERT);
    expect(config.ViewerCertificate.MinimumProtocolVersion).toBe("TLSv1.2_2021");
    expect(config.Aliases).toEqual(["api.test.example.com", CANARY]);
    const origin = config.Origins[0];
    expect(origin.DomainName).toBe(ORIGIN);
    expect(origin.CustomOriginConfig.OriginProtocolPolicy).toBe("https-only");
    expect(origin.CustomOriginConfig.OriginSSLProtocols).toEqual(["TLSv1.2"]);
    expect(origin.CustomOriginConfig.OriginReadTimeout).toBe(30);
    expect(origin.CustomOriginConfig.OriginMtlsConfig).toEqual({
      ClientCertificateArn: { Ref: expect.stringMatching(/^ApiEdgeClientCertificate/) },
    });
    // The Ref is the API certificate resource, not the admin one.
    expect(
      (resourcesOf(template())[
        origin.CustomOriginConfig.OriginMtlsConfig.ClientCertificateArn.Ref
      ] as Resource).Type,
    ).toBe("Custom::HemligEdgeCertificate");
    for (const status of [400, 403, 404, 405, 414, 416, 500, 501, 502, 503, 504]) {
      expect(config.CustomErrorResponses).toContainEqual({
        ErrorCode: status,
        ErrorCachingMinTTL: 0,
      });
    }
  });

  it("forwards exactly the seven headers", () => {
    expect([...API_EDGE_ORIGIN_HEADERS]).toEqual([
      "Content-Type",
      "Accept",
      "Idempotency-Key",
      "If-Match",
      "If-None-Match",
      "Client-Cert",
      "CloudFront-Viewer-Address",
    ]);
    const policies = Object.values(
      template().findResources("AWS::CloudFront::OriginRequestPolicy"),
    );
    expect(policies).toHaveLength(1);
    const config = policies[0]?.Properties.OriginRequestPolicyConfig;
    expect(config.Name).toBe("hml-test-api-edge");
    expect(config.HeadersConfig).toEqual({
      HeaderBehavior: "whitelist",
      Headers: [...API_EDGE_ORIGIN_HEADERS],
    });
    expect(config.HeadersConfig.Headers).not.toContain("Client-Cert-Chain");
    expect(config.HeadersConfig.Headers).not.toContain("Host");
    expect(config.CookiesConfig).toEqual({ CookieBehavior: "none" });
    expect(config.QueryStringsConfig).toEqual({ QueryStringBehavior: "all" });
    // No custom cache policy: the managed one is referenced by ID.
    template().resourceCountIs("AWS::CloudFront::CachePolicy", 0);
  });

  it("gives the origin domain its own truststore object, not admin's", () => {
    const domains = Object.values(
      template().findResources("AWS::ApiGatewayV2::DomainName"),
    );
    const withTruststore = domains.filter(
      (domain) => domain.Properties.MutualTlsAuthentication !== undefined,
    );
    expect(withTruststore).toHaveLength(1);
    expect(withTruststore[0]?.Properties.DomainName).toBe(ORIGIN);
    const mtls = JSON.stringify(withTruststore[0]?.Properties.MutualTlsAuthentication);
    expect(mtls).toMatch(/ApiEdgeClientCertificateTruststoreReader/);
    template().hasResourceProperties("Custom::HemligEdgeCertificate", {
      OriginFqdn: ORIGIN,
      TruststoreKeyPrefix: "edge",
      Generation: "1",
    });
  });

  it("creates the documented outputs and the alarm", () => {
    const outputs = template().toJSON().Outputs as Record<string, any>;
    expect(Object.keys(outputs)).toEqual(
      expect.arrayContaining([
        "ApiEdgeDistributionDomain",
        "ApiEdgeCanaryUrl",
        "ApiEdgeOriginUrl",
        "ApiEdgeClientCertificateArn",
      ]),
    );
    expect(outputs.ApiEdgeOriginUrl.Value).toBe(`https://${ORIGIN}`);
    expect(outputs.ApiEdgeCanaryUrl.Value).toBe(`https://${CANARY}`);
    template().hasResourceProperties("AWS::CloudWatch::Alarm", {
      AlarmName: "hml-test-api-edge-certificate-expiry",
    });
    const alarmId = one(
      idsOf(
        resourcesOf(template()),
        (r) =>
          r.Type === "AWS::CloudWatch::Alarm" &&
          r.Properties?.AlarmName === "hml-test-api-edge-certificate-expiry",
      ),
    );
    const condition = (resourcesOf(template())[alarmId] as any).Condition;
    expect(condition).toMatch(/ApiEdge.*InUsEast1/);
    expect(
      (template().toJSON().Conditions as Record<string, unknown>)[condition],
    ).toEqual({ "Fn::Equals": [{ Ref: "AWS::Region" }, "us-east-1"] });
  });

  it("applies the default throttle to the consumer stage, keeping the PKI route's own", () => {
    const stages = Object.values(
      template().findResources("AWS::ApiGatewayV2::Stage"),
    );
    const consumer = stages.find(
      (stage) => stage.Properties.RouteSettings !== undefined,
    );
    expect(consumer?.Properties.DefaultRouteSettings).toEqual({
      ThrottlingBurstLimit: 200,
      ThrottlingRateLimit: 100,
    });
    expect(
      consumer?.Properties.RouteSettings["POST /v1/pki/{proxy+}"],
    ).toEqual({ ThrottlingRateLimit: 20, ThrottlingBurstLimit: 40 });
  });

  it("lets config override the throttle", () => {
    const custom = synth({
      ...apiFields,
      apiEdge: "parallel",
      apiRateLimit: 30,
      apiBurstLimit: 60,
    });
    const consumer = Object.values(
      custom.findResources("AWS::ApiGatewayV2::Stage"),
    ).find((stage) => stage.Properties.RouteSettings !== undefined);
    expect(consumer?.Properties.DefaultRouteSettings).toEqual({
      ThrottlingBurstLimit: 60,
      ThrottlingRateLimit: 30,
    });
  });
});

describe("api edge: Client-Cert isolation", () => {
  it.each([
    ["api only", () => parallel],
    ["admin and api", () => both],
  ] as const)(
    "%s: one policy lists Client-Cert, on the one distribution with viewer mTLS",
    (_name, template) => {
      const resources = resourcesOf(template());
      const withClientCert = idsOf(
        resources,
        (r) =>
          r.Type === "AWS::CloudFront::OriginRequestPolicy" &&
          JSON.stringify(r.Properties).toLowerCase().includes("client-cert"),
      );
      const policyId = one(withClientCert);
      const attached = idsOf(
        resources,
        (r) =>
          r.Type === "AWS::CloudFront::Distribution" &&
          JSON.stringify(r.Properties).includes(`"${policyId}"`),
      );
      expect(attached).toHaveLength(1);
      const attachedConfig = (resources[attached[0] as string] as Resource)
        .Properties?.DistributionConfig;
      expect(attachedConfig.ViewerMtlsConfig).toEqual({ Mode: "passthrough" });
      expect(attachedConfig.DefaultCacheBehavior.OriginRequestPolicyId).toEqual({
        Ref: policyId,
      });
      // Every other distribution lacks the policy and has no viewer mTLS.
      for (const id of idsOf(
        resources,
        (r) => r.Type === "AWS::CloudFront::Distribution",
      )) {
        if (id === attached[0]) {
          continue;
        }
        const config = (resources[id] as Resource).Properties?.DistributionConfig;
        expect(JSON.stringify(config)).not.toContain(policyId);
        expect(config.ViewerMtlsConfig).toBeUndefined();
      }
    },
  );

  it("never mentions Client-Cert-Chain or a Host header anywhere", () => {
    const json = JSON.stringify(both.toJSON());
    expect(json).not.toMatch(/Client-Cert-Chain/i);
    expect(json).not.toMatch(/"Headers":\[[^\]]*"Host"/);
  });
});

describe("api edge: ordering", () => {
  const dependsOn = (
    resources: Resources,
    id: string,
  ): string[] => resources[id]?.DependsOn ?? [];

  it("follows OriginCertificate, OriginIdle, OriginDomain, OriginMapping, OriginReady", () => {
    const resources = resourcesOf(parallel);
    const named = (prefix: string): string =>
      one(Object.keys(resources).filter((id) => id.startsWith(prefix)));
    const idle = named("ApiEdgeOriginIdle");
    const domain = named("ApiEdgeOriginDomain");
    const mapping = named("ApiEdgeOriginMapping");
    const ready = named("ApiEdgeOriginReady");
    const record = named("ApiEdgeOriginAlias");
    named("ApiEdgeOriginCertificate");
    expect(resources[idle]?.Properties).toMatchObject({
      DomainName: ORIGIN,
      Role: "before-domain",
    });
    expect(resources[ready]?.Properties).toMatchObject({
      DomainName: ORIGIN,
      Role: "after-domain",
    });
    expect(dependsOn(resources, domain)).toContain(idle);
    expect(dependsOn(resources, ready)).toEqual(
      expect.arrayContaining([domain, mapping]),
    );
    expect(JSON.stringify(resources[record]?.Properties)).toContain(domain);
    expect(resources[record]?.Properties?.Type).toBe("A");
    expect(JSON.stringify(resources[mapping]?.Properties)).toContain(domain);
  });

  it("creates the origin mapping only after the three Lambdas hold the edge settings", () => {
    const resources = resourcesOf(parallel);
    const mapping = one(
      Object.keys(resources).filter((id) => id.startsWith("ApiEdgeOriginMapping")),
    );
    for (const name of ["consumer", "identity-rotation", "pki-issuer"]) {
      expect(dependsOn(resources, mapping)).toContain(lambdaId(resources, name));
      // The settings are on the Lambda itself, so "after the Lambda" is "after the settings".
      expect(environmentOf(resources, name).API_EDGE_MODE).toBe("parallel");
      expect(environmentOf(resources, name).EDGE_CLIENT_CERT_SHA256).toBeDefined();
    }
  });

  it("updates the distribution after the domain, mapping, waiter, record and three Lambdas", () => {
    for (const template of [parallel, primary]) {
      const resources = resourcesOf(template);
      const distribution = one(
        idsOf(resources, (r) => r.Type === "AWS::CloudFront::Distribution"),
      );
      const deps = dependsOn(resources, distribution);
      for (const prefix of [
        "ApiEdgeOriginDomain",
        "ApiEdgeOriginMapping",
        "ApiEdgeOriginReady",
        "ApiEdgeOriginAlias",
      ]) {
        expect(deps.some((id) => id.startsWith(prefix))).toBe(true);
      }
      for (const name of ["consumer", "identity-rotation", "pki-issuer"]) {
        expect(deps).toContain(lambdaId(resources, name));
      }
    }
  });
});

describe("api edge: Lambda environment", () => {
  const API_VARIABLES = [
    "API_EDGE_MODE",
    "API_LEGACY_FQDN",
    "API_ORIGIN_FQDN",
    "EDGE_CLIENT_CERT_SHA256",
  ];

  it("sets all four on exactly consumer, identity-rotation and pki-issuer", () => {
    const resources = resourcesOf(parallel);
    const lambdas = idsOf(resources, (r) => r.Type === "AWS::Lambda::Function");
    const withAll = lambdas.filter((id) => {
      const variables = resources[id]?.Properties?.Environment?.Variables ?? {};
      return API_VARIABLES.every((name) => name in variables);
    });
    expect(
      withAll.map((id) => resources[id]?.Properties?.FunctionName).sort(),
    ).toEqual([
      "hml-test-consumer",
      "hml-test-identity-rotation",
      "hml-test-pki-issuer",
    ]);
    for (const name of ["consumer", "identity-rotation", "pki-issuer"]) {
      const variables = environmentOf(resources, name);
      expect(variables.API_EDGE_MODE).toBe("parallel");
      expect(variables.API_LEGACY_FQDN).toBe("api.test.example.com");
      expect(variables.API_ORIGIN_FQDN).toBe(ORIGIN);
      // From the API certificate's reader, not the admin plane's.
      expect(JSON.stringify(variables.EDGE_CLIENT_CERT_SHA256)).toMatch(
        /ApiEdgeClientCertificateTruststoreReader.*ClientCertSha256List/,
      );
    }
  });

  it("matches the names loadFrontDoorConfig reads for the consumer plane", () => {
    const resources = resourcesOf(primary);
    const variables = {
      ...(environmentOf(resources, "consumer") as Record<string, string>),
      EDGE_CLIENT_CERT_SHA256: "a".repeat(64),
    };
    const config = loadFrontDoorConfig("consumer", variables as never);
    expect(config).toEqual({
      mode: "primary",
      legacyDomains: ["api.test.example.com"],
      originDomain: ORIGIN,
      edgeCertSha256: ["a".repeat(64)],
    });
  });

  it("gives admin the mode alone, and no other Lambda anything", () => {
    const resources = resourcesOf(parallel);
    const admin = environmentOf(resources, "admin");
    expect(admin.API_EDGE_MODE).toBe("parallel");
    for (const name of [
      "API_LEGACY_FQDN",
      "API_ORIGIN_FQDN",
      "EDGE_CLIENT_CERT_SHA256",
    ]) {
      expect(admin[name]).toBeUndefined();
    }
    const holders = idsOf(resources, (r) => r.Type === "AWS::Lambda::Function")
      .filter(
        (id) =>
          resources[id]?.Properties?.Environment?.Variables?.API_EDGE_MODE !==
          undefined,
      )
      .map((id) => resources[id]?.Properties?.FunctionName)
      .sort();
    expect(holders).toEqual([
      "hml-test-admin",
      "hml-test-consumer",
      "hml-test-identity-rotation",
      "hml-test-pki-issuer",
    ]);
  });

  it("keeps the admin plane's variables independent of the consumer plane's", () => {
    const resources = resourcesOf(both);
    expect(JSON.stringify(environmentOf(resources, "admin"))).toContain(
      "ADMIN_EDGE_MODE",
    );
    expect(
      JSON.stringify(environmentOf(resources, "admin").EDGE_CLIENT_CERT_SHA256),
    ).not.toContain("ApiEdge");
    expect(
      environmentOf(resources, "consumer").ADMIN_EDGE_MODE,
    ).toBeUndefined();
  });
});

describe("api edge: IAM", () => {
  it("gives pki-issuer the SYSTEM#ISSUER point read only when apiEdge is on", () => {
    const reads = (template: Template): string =>
      JSON.stringify(statementsOf(template, "pki-issuer"));
    expect(reads(off)).not.toContain("SYSTEM#ISSUER");
    expect(reads(synth(adminEdgeFields)).includes("SYSTEM#ISSUER")).toBe(false);
    for (const template of [parallel, primary]) {
      expect(reads(template)).toContain("SYSTEM#ISSUER");
    }
    // Still no write: the SYSTEM#* deny and the explicit write list are untouched.
    const writes = statementsOf(parallel, "pki-issuer").filter(
      (s) =>
        s.Effect === "Allow" &&
        JSON.stringify(s.Action).includes("dynamodb:PutItem"),
    );
    expect(JSON.stringify(writes)).not.toContain("SYSTEM#ISSUER");
  });

  it("lets the API edge function read only the API origin domain", () => {
    const statements = statementsOf(parallel, "api-edge-certificate");
    const gateway = statements.filter((s) =>
      JSON.stringify(s.Action).includes("apigateway:"),
    );
    expect(gateway).toHaveLength(1);
    expect(gateway[0]?.Action).toBe("apigateway:GET");
    expect(JSON.stringify(gateway[0]?.Resource)).toContain(
      `/domainnames/${ORIGIN}`,
    );
    expect(JSON.stringify(gateway[0]?.Resource)).not.toContain(
      "admin-origin",
    );
  });

  it("lets no role patch the API origin domain; publishers stay on the legacy domain", () => {
    for (const template of [parallel, primary, both]) {
      const policies = Object.values(template.findResources("AWS::IAM::Policy"));
      const statements = policies.flatMap(
        (policy) => policy.Properties.PolicyDocument.Statement as Record<string, any>[],
      );
      const mutating = statements.filter((s) =>
        /apigateway:(PATCH|PUT|POST|DELETE|AddCertificateToDomain|RemoveCertificateFromDomain)/.test(
          JSON.stringify(s.Action),
        ),
      );
      expect(mutating.length).toBeGreaterThan(0);
      for (const statement of mutating) {
        const resource = JSON.stringify(statement.Resource);
        expect(resource).toContain("/domainnames/api.test.example.com");
        expect(resource).not.toContain(ORIGIN);
        expect(resource).not.toContain("*");
      }
    }
  });
});

describe("api edge: DNS", () => {
  it("parallel keeps ConsumerAlias on API Gateway", () => {
    const [[id, record]] = records(parallel, "api.test.example.com") as [
      [string, { Properties: Record<string, any> }],
    ];
    expect(id).toMatch(/^ConsumerAlias/);
    expect(isCloudFrontTarget(record.Properties.AliasTarget)).toBe(false);
  });

  it("primary retargets the same logical ID at CloudFront", () => {
    const parallelId = one(
      records(parallel, "api.test.example.com").map(([id]) => id),
    );
    const primaryRecords = records(primary, "api.test.example.com");
    expect(primaryRecords).toHaveLength(1);
    expect(primaryRecords[0]?.[0]).toBe(parallelId);
    expect(
      isCloudFrontTarget(primaryRecords[0]?.[1].Properties.AliasTarget),
    ).toBe(true);
    expect(primaryRecords[0]?.[1].Properties.Type).toBe("A");
  });

  it("never creates an AAAA record for apiFqdn", () => {
    for (const template of [parallel, primary, both]) {
      for (const [, record] of records(template, "api.test.example.com")) {
        expect(record.Properties.Type).toBe("A");
      }
    }
  });

  it("gives the canary A and AAAA, and the origin an IPv4 alias to API Gateway", () => {
    for (const template of [parallel, primary]) {
      expect(
        records(template, CANARY)
          .map(([, r]) => r.Properties.Type)
          .sort(),
      ).toEqual(["A", "AAAA"]);
      for (const [, r] of records(template, CANARY)) {
        expect(isCloudFrontTarget(r.Properties.AliasTarget)).toBe(true);
      }
      const origin = records(template, ORIGIN);
      expect(origin).toHaveLength(1);
      expect(origin[0]?.[1].Properties.Type).toBe("A");
      expect(isCloudFrontTarget(origin[0]?.[1].Properties.AliasTarget)).toBe(false);
    }
  });

  it("primary needs no canary", () => {
    const noCanary = synth({
      apiEdgeCertificateArn: VIEWER_CERT,
      apiOriginFqdn: ORIGIN,
      apiEdge: "primary",
    });
    expect(records(noCanary, CANARY)).toHaveLength(0);
    expect(
      Object.values(
        noCanary.findResources("AWS::CloudFront::Distribution"),
      )[0]?.Properties.DistributionConfig.Aliases,
    ).toEqual(["api.test.example.com"]);
    expect(Object.keys(noCanary.toJSON().Outputs)).not.toContain(
      "ApiEdgeCanaryUrl",
    );
  });

  it("defaults the viewer certificate to edgeCertificateArn", () => {
    const shared = synth({
      edgeCertificateArn: VIEWER_CERT,
      apiCanaryFqdn: CANARY,
      apiOriginFqdn: ORIGIN,
      apiEdge: "parallel",
    });
    expect(
      Object.values(
        shared.findResources("AWS::CloudFront::Distribution"),
      )[0]?.Properties.DistributionConfig.ViewerCertificate.AcmCertificateArn,
    ).toBe(VIEWER_CERT);
  });
});

describe("api edge: rotation scope", () => {
  it("changes only Api* edge resources when the generation is bumped", () => {
    const first = resourcesOf(
      synth({ ...apiFields, apiEdge: "parallel", apiEdgeCertificateGeneration: 1 }),
    );
    const second = resourcesOf(
      synth({ ...apiFields, apiEdge: "parallel", apiEdgeCertificateGeneration: 2 }),
    );
    expect(Object.keys(second).sort()).toEqual(Object.keys(first).sort());
    const changed = Object.keys(first).filter(
      (id) => JSON.stringify(first[id]) !== JSON.stringify(second[id]),
    );
    expect(changed.length).toBeGreaterThan(0);
    for (const id of changed) {
      expect(id).toMatch(/^ApiEdge/);
    }
    expect((first[changed[0] as string] as Resource).Type).toBe(
      "Custom::HemligEdgeCertificate",
    );
  });

  it("leaves the admin edge untouched by apiEdgeCertificateGeneration, and the converse", () => {
    const admin1 = synth({ ...adminEdgeFields, ...apiFields, adminEdge: "parallel", apiEdge: "parallel", apiEdgeCertificateGeneration: 1 });
    const admin2 = synth({ ...adminEdgeFields, ...apiFields, adminEdge: "parallel", apiEdge: "parallel", apiEdgeCertificateGeneration: 2 });
    const adminBump = synth({ ...adminEdgeFields, ...apiFields, adminEdge: "parallel", apiEdge: "parallel", edgeCertificateGeneration: 2 });
    const diff = (a: Template, b: Template): string[] => {
      const x = resourcesOf(a);
      const y = resourcesOf(b);
      return Object.keys(x).filter((id) => JSON.stringify(x[id]) !== JSON.stringify(y[id]));
    };
    for (const id of diff(admin1, admin2)) {
      expect(id).toMatch(/^ApiEdge/);
    }
    const adminChanged = diff(admin1, adminBump);
    expect(adminChanged.length).toBeGreaterThan(0);
    for (const id of adminChanged) {
      expect(id).not.toMatch(/^ApiEdge/);
    }
  });

  it("uses a separate handler function and constant-physical-ID resources per plane", () => {
    const resources = resourcesOf(both);
    lambdaId(resources, "edge-certificate");
    lambdaId(resources, "api-edge-certificate");
    expect(
      idsOf(resources, (r) => r.Type === "Custom::HemligEdgeCertificate"),
    ).toHaveLength(2);
  });
});
