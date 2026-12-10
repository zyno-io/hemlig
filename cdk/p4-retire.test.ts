import { readFileSync } from "node:fs";
import * as path from "node:path";
import { Template } from "aws-cdk-lib/assertions";
import { testApp } from "./test-app";
import { HemligStack } from "./stack";

/**
 * P4 retires the legacy API Gateway custom domains. These tests pin what the
 * deployed stacks depend on: the alias records stay put, no Lambda environment
 * changes, and the template differs from the pre-P4 one (v0.5.0, main bfcd759)
 * by exactly the five removed resources and the removed IAM statements.
 *
 * The fixtures under cdk/fixtures were captured from main bfcd759 with the two
 * edge-primary configs below. Lambda `Code` is stripped from the template
 * fixture, because asset hashes follow src/ and not what is pinned here.
 */

type Props = ConstructorParameters<typeof HemligStack>[2];
type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
interface Resource {
  Type: string;
  Properties?: Record<string, Json>;
  DependsOn?: string[];
  [key: string]: unknown;
}
type Resources = Record<string, Resource>;

const VIEWER_CERT =
  "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012";

const EDGE_PRIMARY_BASE = {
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
  edgeCertificateArn: VIEWER_CERT,
  adminOriginFqdn: "admin-origin.test.example.com",
  apiOriginFqdn: "api-origin.test.example.com",
  adminEdge: "primary",
  apiEdge: "primary",
} as const;
const CONFIGS = {
  withCanaries: {
    ...EDGE_PRIMARY_BASE,
    adminCanaryFqdn: "admin-canary.test.example.com",
    apiCanaryFqdn: "api-canary.test.example.com",
  },
  noCanaries: EDGE_PRIMARY_BASE,
} as const;
type ConfigName = keyof typeof CONFIGS;

const fixture = <T>(name: string): T =>
  JSON.parse(
    readFileSync(path.join(__dirname, "fixtures", name), "utf8"),
  ) as T;

const synth = (config: Record<string, unknown>): Template =>
  Template.fromStack(
    new HemligStack(testApp(), "hml-test", config as unknown as Props),
  );

const templates = {} as Record<ConfigName, Template>;
beforeAll(() => {
  for (const name of Object.keys(CONFIGS) as ConfigName[]) {
    templates[name] = synth(CONFIGS[name]);
  }
}, 300_000);

const resourcesOf = (template: Template): Resources =>
  template.toJSON().Resources as Resources;

describe("alias records are pinned", () => {
  const isCloudFront = (target: { HostedZoneId: unknown }): boolean =>
    JSON.stringify(target.HostedZoneId).includes(
      "AWSCloudFrontPartitionHostedZoneIdMap",
    );
  const recordSets = (template: Template): [string, Resource][] =>
    Object.entries(resourcesOf(template)).filter(
      ([, r]) => r.Type === "AWS::Route53::RecordSet",
    );

  it.each([
    ["AdminAlias25F1E175", "admin.test.example.com."],
    ["ConsumerAliasD867F09E", "api.test.example.com."],
  ])("%s keeps its logical ID, name and CloudFront alias target", (id, name) => {
    const record = resourcesOf(templates.withCanaries)[id];
    expect(record).toBeDefined();
    expect(record?.Properties).toMatchObject({ Name: name, Type: "A" });
    const target = record?.Properties?.AliasTarget as {
      HostedZoneId: unknown;
      DNSName: Json;
    };
    expect(isCloudFront(target)).toBe(true);
    expect(JSON.stringify(target.DNSName)).toContain(
      id.startsWith("Admin") ? "AdminEdgeDistribution" : "ApiEdgeDistribution",
    );
  });

  it("matches the pre-P4 records exactly", () => {
    const main = fixture<{ Resources: Resources }>(
      "pre-p4-edge-primary.template.json",
    ).Resources;
    const now = resourcesOf(templates.withCanaries);
    for (const id of ["AdminAlias25F1E175", "ConsumerAliasD867F09E"]) {
      expect(now[id]).toEqual(main[id]);
    }
  });

  it("never lets two RecordSets share a name and type", () => {
    for (const template of Object.values(templates)) {
      const keys = recordSets(template).map(
        ([, r]) =>
          String(r.Properties?.Name) + "|" + String(r.Properties?.Type),
      );
      expect(new Set(keys).size).toBe(keys.length);
    }
  });

  it("aliases no RecordSet to an API Gateway regional domain, except the two origin names", () => {
    for (const template of Object.values(templates)) {
      const toApiGateway = recordSets(template)
        .filter(([, r]) =>
          JSON.stringify(r.Properties?.AliasTarget).includes("RegionalDomainName"),
        )
        .map(([, r]) => r.Properties?.Name);
      expect(toApiGateway.sort()).toEqual([
        "admin-origin.test.example.com.",
        "api-origin.test.example.com.",
      ]);
    }
  });
});

describe("Lambda environments are byte-identical to the pre-P4 edge-primary stack", () => {
  const expected = fixture<Record<string, Record<string, Record<string, Json>>>>(
    "pre-p4-edge-primary-lambda-env.json",
  );

  it.each(Object.keys(CONFIGS))("%s", (name) => {
    const resources = resourcesOf(templates[name as ConfigName]);
    const actual: Record<string, Record<string, Json>> = {};
    for (const [id, resource] of Object.entries(resources)) {
      const variables = (
        resource.Properties?.Environment as
          | { Variables: Record<string, Json> }
          | undefined
      )?.Variables;
      if (resource.Type === "AWS::Lambda::Function" && variables) {
        actual[id] = variables;
      }
    }
    const want = expected[name] as Record<string, Record<string, Json>>;
    expect(Object.keys(actual).sort()).toEqual(Object.keys(want).sort());
    for (const id of Object.keys(want)) {
      expect(actual[id]).toEqual(want[id]);
      // Byte-identical, key order included.
      expect(JSON.stringify(actual[id])).toBe(JSON.stringify(want[id]));
    }
    // The values the retired constructs used to supply stay as plain strings.
    const admin = Object.values(actual).find(
      (v) => v.ADMIN_LEGACY_FQDN !== undefined,
    );
    expect(admin?.ADMIN_LEGACY_FQDN).toBe("admin.test.example.com");
    const consumer = Object.values(actual).find(
      (v) => v.API_LEGACY_FQDN !== undefined,
    );
    expect(consumer?.API_LEGACY_FQDN).toBe("api.test.example.com");
    const withShared = Object.values(actual).filter(
      (v) => v.TRUSTSTORE_BUCKET_NAME !== undefined,
    );
    expect(withShared.length).toBeGreaterThanOrEqual(8);
    for (const variables of withShared) {
      expect(variables.DELIVERY_API_CUSTOM_DOMAIN_NAME).toBe(
        "api.test.example.com",
      );
      expect(variables.DELIVERY_API_HOSTNAME).toBe("api.test.example.com");
      expect(variables.TRUSTSTORE_KEY_PREFIX).toBe("truststores");
    }
  });
});

/** Exactly the resources P4 deletes. */
const REMOVED_RESOURCE_IDS = [
  "AdminDomainEB6E733F",
  "AdminMappingC39E5DA6",
  "ApiCertificate1D5B2B3B",
  "ConsumerDomainEEEC38A9",
  "ConsumerMapping5A757F24",
];

describe("template diff against the pre-P4 edge-primary template", () => {
  const strip = (resources: Resources): Resources => {
    const copy = JSON.parse(JSON.stringify(resources)) as Resources;
    for (const resource of Object.values(copy)) {
      // Asset hashes change with src/, which is not what this test is about.
      if (resource.Type === "AWS::Lambda::Function" && resource.Properties) {
        delete resource.Properties.Code;
      }
    }
    return copy;
  };
  const main = fixture<{
    Resources: Resources;
    Outputs: Json;
    Conditions: Json;
    Parameters: Json;
    Mappings: Json;
    Rules: Json;
  }>("pre-p4-edge-primary.template.json");
  const branch = (): Template => templates.withCanaries;

  const statementsOf = (resource: Resource): Record<string, Json>[] =>
    ((resource.Properties?.PolicyDocument as { Statement: Json[] }).Statement ??
      []) as Record<string, Json>[];
  const isPublisherStatement = (statement: Record<string, Json>): boolean => {
    const text = JSON.stringify(statement);
    return (
      text.includes("apigateway:AddCertificateToDomain") ||
      (text.includes("s3:PutObject") && text.includes("/truststores/*"))
    );
  };
  const isApiGatewayBucketStatement = (
    statement: Record<string, Json>,
  ): boolean =>
    JSON.stringify(statement.Principal) ===
    JSON.stringify({ Service: "apigateway.amazonaws.com" });

  /** Everything that differs. */
  const diff = () => {
    const before = strip(main.Resources);
    const after = strip(resourcesOf(branch()));
    const removed = Object.keys(before)
      .filter((id) => !(id in after))
      .sort();
    const added = Object.keys(after)
      .filter((id) => !(id in before))
      .sort();
    const changed: Record<string, { type: string; removedStatements: number }> =
      {};
    const unexplained: string[] = [];
    for (const id of Object.keys(before)) {
      const was = before[id] as Resource;
      const now = after[id];
      if (now === undefined || JSON.stringify(was) === JSON.stringify(now)) {
        continue;
      }
      if (
        was.Type !== now.Type ||
        (was.Type !== "AWS::IAM::Policy" && was.Type !== "AWS::S3::BucketPolicy")
      ) {
        unexplained.push(id);
        continue;
      }
      // Statements may only be removed: the branch's list is the pre-P4 list
      // minus entries, in order, and every other property is equal.
      const wasStatements = statementsOf(was).map((s) => JSON.stringify(s));
      const nowStatements = statementsOf(now).map((s) => JSON.stringify(s));
      let cursor = 0;
      const subsequence = nowStatements.every((statement) => {
        const at = wasStatements.indexOf(statement, cursor);
        cursor = at + 1;
        return at !== -1;
      });
      const removedStatements = wasStatements.filter(
        (statement) => !nowStatements.includes(statement),
      );
      const restEqual =
        JSON.stringify({ ...was.Properties, PolicyDocument: undefined }) ===
        JSON.stringify({ ...now.Properties, PolicyDocument: undefined });
      const allowed = removedStatements.every((statement) => {
        const parsed = JSON.parse(statement) as Record<string, Json>;
        return was.Type === "AWS::IAM::Policy"
          ? isPublisherStatement(parsed)
          : isApiGatewayBucketStatement(parsed);
      });
      if (
        !subsequence ||
        !restEqual ||
        !allowed ||
        removedStatements.length === 0
      ) {
        unexplained.push(id);
        continue;
      }
      changed[id] = {
        type: was.Type,
        removedStatements: removedStatements.length,
      };
    }
    return { removed, added, changed, unexplained };
  };

  it("removes exactly the five legacy resources and adds nothing", () => {
    const { removed, added } = diff();
    expect(removed).toEqual(REMOVED_RESOURCE_IDS);
    expect(added).toEqual([]);
  });

  it("changes nothing else but removed publisher and API Gateway bucket statements", () => {
    const { changed, unexplained } = diff();
    expect(unexplained).toEqual([]);
    const byType = (type: string) =>
      Object.entries(changed).filter(([, c]) => c.type === type);
    // Admin, bootstrap and recovery each lose the two publisher statements.
    const iam = byType("AWS::IAM::Policy");
    expect(iam).toHaveLength(3);
    for (const [, change] of iam) {
      expect(change.removedStatements).toBe(2);
    }
    const buckets = byType("AWS::S3::BucketPolicy");
    expect(buckets).toHaveLength(1);
    expect(buckets[0]?.[1].removedStatements).toBe(1);
  });

  it("changes no Output, Condition, Parameter, Mapping or Rule", () => {
    const now = branch().toJSON();
    expect(now.Outputs).toEqual(main.Outputs);
    expect(now.Conditions).toEqual(main.Conditions);
    expect(now.Parameters).toEqual(main.Parameters);
    expect(now.Mappings).toEqual(main.Mappings);
    expect(now.Rules).toEqual(main.Rules);
  });

  it("leaves no reference to a removed resource", () => {
    const text = JSON.stringify(branch().toJSON());
    for (const id of REMOVED_RESOURCE_IDS) {
      expect(text).not.toContain(id);
    }
  });

  it("touches no CloudFront, origin domain, origin certificate, custom resource or RecordSet", () => {
    const before = strip(main.Resources);
    const after = strip(resourcesOf(branch()));
    const untouchable = (resource: Resource): boolean =>
      resource.Type.startsWith("AWS::CloudFront::") ||
      resource.Type.startsWith("Custom::") ||
      resource.Type === "AWS::Route53::RecordSet" ||
      resource.Type === "AWS::ApiGatewayV2::DomainName" ||
      resource.Type === "AWS::CertificateManager::Certificate";
    let checked = 0;
    for (const [id, resource] of Object.entries(before)) {
      if (!untouchable(resource) || REMOVED_RESOURCE_IDS.includes(id)) {
        continue;
      }
      checked += 1;
      expect(after[id]).toEqual(resource);
    }
    expect(checked).toBeGreaterThan(20);
  });
});

describe("synth refuses the retired edge modes", () => {
  const retired = (key: string, mode: string, plane: string): string =>
    key +
    ' "' +
    mode +
    '" is no longer supported: since Hemlig v0.6.0 the ' +
    plane +
    " is served only through CloudFront. On v0.5.0, move " +
    key +
    ' to "parallel" and then "primary" before upgrading. See ' +
    "docs/operations/upgrades.md#retire-the-legacy-api-gateway-domains.";
  it.each([
    ["adminEdge", "off", "admin API"],
    ["adminEdge", "parallel", "admin API"],
    ["apiEdge", "off", "consumer API"],
    ["apiEdge", "parallel", "consumer API"],
  ])("%s %s", (key, mode, plane) => {
    expect(() => synth({ ...CONFIGS.withCanaries, [key]: mode })).toThrow(
      retired(key, mode, plane),
    );
  });

  it("refuses a stack without the mandatory edge fields", () => {
    const { edgeCertificateArn: _cert, ...withoutCertificate } =
      CONFIGS.withCanaries;
    expect(() => synth(withoutCertificate)).toThrow(
      "edgeCertificateArn is required.",
    );
  });
});
