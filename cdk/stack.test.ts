import { edgeTestProps, testApp } from "./test-app";
import { Annotations, Match, Template } from "aws-cdk-lib/assertions";
import * as cloudfront from "aws-cdk-lib/aws-cloudfront";
import { loadPkiConfig } from "../src/aws/config";
import { PKI_METRICS } from "../src/pki/metrics";
import { deploymentConfigFromContext } from "./config";
import { existingIndexKeyAttributes, HemligStack } from "./stack";

const defaultCsp =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
  "font-src 'self'; connect-src 'self' https://admin.test.example.com https://login.example.com; " +
  "frame-src 'self' https://login.example.com; form-action http://127.0.0.1:*; base-uri 'none'; " +
  "object-src 'none'; frame-ancestors 'none'";
const silentRenewCsp = defaultCsp.replace(
  "frame-ancestors 'none'",
  "frame-ancestors 'self'",
);

type Statement = Record<string, unknown>;

const templateHelpers = (template: Template) => {
  const functions = template.findResources("AWS::Lambda::Function");
  const roleOf = (name: string): string => {
    const entry = Object.values(functions).find(
      (resource) => resource.Properties.FunctionName === name,
    );
    expect(entry).toBeDefined();
    return entry?.Properties.Role["Fn::GetAtt"][0] as string;
  };
  const statementsFor = (roleLogicalId: string): Statement[] =>
    Object.values(template.findResources("AWS::IAM::Policy"))
      .filter((policy) =>
        (policy.Properties.Roles as { Ref: string }[]).some(
          (role) => role.Ref === roleLogicalId,
        ),
      )
      .flatMap(
        (policy) => policy.Properties.PolicyDocument.Statement as Statement[],
      );
  const actionsOf = (statements: Statement[]): string[] =>
    statements.flatMap((statement) =>
      [statement.Action]
        .flat()
        .filter((a): a is string => typeof a === "string"),
    );
  const logicalIdOf = (
    type: string,
    match: Record<string, unknown>,
  ): string => {
    const found = Object.entries(
      template.findResources(type, { Properties: match }),
    );
    expect(found).toHaveLength(1);
    return (found[0] as [string, unknown])[0];
  };
  /** The Lambda logical ID an HTTP API route key invokes. */
  const targetFunctionOf = (routeKey: string): string => {
    const routes = Object.values(
      template.findResources("AWS::ApiGatewayV2::Route", {
        Properties: { RouteKey: routeKey },
      }),
    );
    expect(routes).toHaveLength(1);
    const target = JSON.stringify(
      (routes[0] as { Properties: { Target: unknown } }).Properties.Target,
    );
    const integrationId = /"Ref":"([^"]+)"/.exec(target)?.[1] as string;
    const integration = template.toJSON().Resources[integrationId] as {
      Properties: { IntegrationUri: { "Fn::GetAtt": string[] } };
    };
    return integration.Properties.IntegrationUri["Fn::GetAtt"][0] as string;
  };
  return { roleOf, statementsFor, actionsOf, logicalIdOf, targetFunctionOf };
};

describe("HemligStack", () => {
  it("creates hml-prefixed durable state and custom-domain APIs", () => {
    const app = testApp();
    const stack = new HemligStack(app, "hml-test", {
      environmentName: "test",
      adminFqdn: "admin.test.example.com",
      apiFqdn: "api.test.example.com",
      consoleFqdn: "console.test.example.com",
      consoleCertificateArn:
        "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
      zoneDomain: "test.example.com",
      ...edgeTestProps("test.example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
      oidcAdminScope: "hemlig.admin",
      oidcConsoleAccessScope: "api://hemlig-api/hemlig.admin",
      oidcClientId: "console-client",
    });
    const template = Template.fromStack(stack);
    template.hasResourceProperties("AWS::DynamoDB::Table", {
      TableName: "hml-test-control",
      PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true },
      GlobalSecondaryIndexes: Match.arrayWith([
        Match.objectLike({
          IndexName: "catalog-path",
          KeySchema: [
            { AttributeName: "catalogPk", KeyType: "HASH" },
            { AttributeName: "catalogSk", KeyType: "RANGE" },
          ],
        }),
      ]),
    });
    for (const [indexName, partitionKey, sortKey] of [
      ["consumer-directory", "consumerDirectoryPk", "consumerDirectorySk"],
      ["consumer-identity", "identityConsumerPk", "identityConsumerSk"],
      ["secret-revision", "revisionPk", "revisionSk"],
    ]) {
      template.hasResourceProperties("AWS::DynamoDB::Table", {
        GlobalSecondaryIndexes: Match.arrayWith([
          Match.objectLike({
            IndexName: indexName,
            KeySchema: [
              { AttributeName: partitionKey, KeyType: "HASH" },
              { AttributeName: sortKey, KeyType: "RANGE" },
            ],
          }),
        ]),
      });
    }
    template.resourceCountIs("AWS::S3::Bucket", 5);
    template.resourceCountIs("AWS::KMS::Key", 1);
    const resources = template.toJSON().Resources as Record<
      string,
      {
        readonly DeletionPolicy?: string;
        readonly UpdateReplacePolicy?: string;
      }
    >;
    const retainedResources = Object.entries(resources).filter(
      ([, resource]) =>
        resource.DeletionPolicy === "Retain" ||
        resource.UpdateReplacePolicy === "Retain",
    );
    expect(retainedResources).toEqual([]);
    template.hasResourceProperties("AWS::ApiGatewayV2::Api", {
      DisableExecuteApiEndpoint: true,
    });
    template.resourceCountIs("AWS::Cognito::UserPool", 0);
    template.hasResourceProperties("AWS::ApiGatewayV2::Authorizer", {
      JwtConfiguration: {
        Audience: ["hemlig-api"],
        Issuer: "https://login.example.com/tenant/v2.0",
      },
    });
    template.hasResourceProperties("AWS::ApiGatewayV2::Api", {
      CorsConfiguration: {
        AllowOrigins: ["https://console.test.example.com"],
        AllowHeaders: [
          "authorization",
          "content-type",
          "idempotency-key",
          "if-match",
          "if-none-match",
        ],
        AllowMethods: ["GET", "POST", "PUT", "DELETE"],
        AllowCredentials: false,
        ExposeHeaders: ["etag", "retry-after"],
        MaxAge: 600,
      },
    });
    template.hasResourceProperties("AWS::ApiGatewayV2::Route", {
      RouteKey: "OPTIONS /{proxy+}",
      AuthorizationType: "NONE",
    });
    // The Lambda binds the bearer in this header to the authorizer's claims.
    template.hasResourceProperties("AWS::ApiGatewayV2::Authorizer", {
      AuthorizerType: "JWT",
      IdentitySource: ["$request.header.Authorization"],
    });
    template.hasResourceProperties("AWS::ApiGatewayV2::Route", {
      RouteKey: "$default",
      AuthorizationScopes: ["hemlig.admin"],
    });
    template.hasResourceProperties("AWS::ApiGatewayV2::Route", {
      RouteKey: "GET /v1/admin/audit",
      AuthorizationType: "JWT",
      AuthorizationScopes: ["hemlig.admin"],
    });
    template.hasResourceProperties("AWS::IAM::Policy", {
      PolicyDocument: {
        Statement: Match.arrayWith([
          Match.objectLike({
            Action: "s3:ListBucket",
            Condition: { StringLike: { "s3:prefix": ["audit/*"] } },
          }),
          Match.objectLike({ Action: "s3:GetObject" }),
          Match.objectLike({ Action: "s3:PutObject" }),
        ]),
      },
    });
    template.hasResourceProperties("AWS::ApiGatewayV2::Route", {
      RouteKey: "POST /v1/bootstrap/redeem",
      AuthorizationType: "NONE",
    });
    template.hasResourceProperties("AWS::IoT::Policy", {
      PolicyName: "hml-test-agent-notifications",
      PolicyDocument: Match.objectLike({
        Statement: Match.arrayWith([
          Match.objectLike({ Action: ["iot:Connect"] }),
          Match.objectLike({ Action: ["iot:Subscribe"] }),
          Match.objectLike({ Action: ["iot:Receive"] }),
        ]),
      }),
    });
    template.hasResourceProperties("AWS::Lambda::EventSourceMapping", {
      StartingPosition: "TRIM_HORIZON",
      FilterCriteria: Match.objectLike({
        Filters: Match.arrayWith([
          Match.objectLike({ Pattern: Match.stringLikeRegexp("NOTIFICATION") }),
        ]),
      }),
    });
    template.hasResourceProperties("AWS::SQS::Queue", {
      QueueName: "hml-test-notification-dlq",
      SqsManagedSseEnabled: true,
    });
    template.hasResourceProperties("AWS::Events::Rule", {
      Name: "hml-test-recovery",
    });
    template.hasResourceProperties("AWS::Logs::LogGroup", {
      LogGroupName: "hml-test-admin-access",
      RetentionInDays: 365,
    });
    template.hasResourceProperties("AWS::Logs::LogGroup", {
      LogGroupName: "hml-test-consumer-access",
      RetentionInDays: 365,
    });
    template.hasResourceProperties("AWS::ApiGatewayV2::Stage", {
      AutoDeploy: true,
      DefaultRouteSettings: {
        ThrottlingBurstLimit: 100,
        ThrottlingRateLimit: 50,
      },
      AccessLogSettings: Match.objectLike({
        DestinationArn: Match.anyValue(),
        Format: Match.anyValue(),
      }),
    });
    template.hasOutput("ApiUrl", {
      Value: "https://api.test.example.com",
    });
    // The legacy API Gateway custom domains are retired: nothing may publish
    // a truststore or touch a domain name, and API Gateway gets no read grant
    // on the truststores/ prefix.
    const policyStatements = Object.values(
      template.findResources("AWS::IAM::Policy"),
    ).flatMap(
      (policy) => policy.Properties.PolicyDocument.Statement as Statement[],
    );
    for (const statement of policyStatements) {
      const text = JSON.stringify(statement);
      expect(text).not.toContain("apigateway:PATCH");
      expect(text).not.toContain("AddCertificateToDomain");
      expect(text).not.toContain("RemoveCertificateFromDomain");
      expect(text).not.toContain("/truststores/");
      expect(text).not.toContain("truststores/*");
    }
    for (const policy of Object.values(
      template.findResources("AWS::S3::BucketPolicy"),
    )) {
      expect(JSON.stringify(policy)).not.toContain("apigateway.amazonaws.com");
    }
    // Exactly the two edge-only origin domains and their two mappings remain.
    template.resourceCountIs("AWS::ApiGatewayV2::DomainName", 2);
    template.resourceCountIs("AWS::ApiGatewayV2::ApiMapping", 2);
    for (const name of ["admin.test.example.com", "api.test.example.com"]) {
      template.resourcePropertiesCountIs(
        "AWS::ApiGatewayV2::DomainName",
        { DomainName: name },
        0,
      );
    }
    // No ACM certificate for the public names: the viewer certificate is
    // imported by ARN and the console certificate is a separate construct.
    for (const certificate of Object.values(
      template.findResources("AWS::CertificateManager::Certificate"),
    )) {
      const domain = certificate.Properties.DomainName as string;
      expect(["admin.test.example.com", "api.test.example.com"]).not.toContain(
        domain,
      );
    }
    template.hasResourceProperties("AWS::IAM::Policy", {
      PolicyDocument: Match.objectLike({
        Statement: Match.arrayWith([
          Match.objectLike({
            Action: "kms:GenerateDataKey",
            Condition: {
              StringEquals: {
                "kms:EncryptionContext:service": "hemlig",
                "kms:EncryptionContext:purpose": Match.arrayWith([
                  "secret-payload",
                ]),
              },
            },
          }),
        ]),
      }),
    });
    template.hasResourceProperties("AWS::IAM::Policy", {
      PolicyDocument: Match.objectLike({
        Statement: Match.arrayWith([
          Match.objectLike({
            Action: "kms:Decrypt",
            Condition: {
              StringEquals: {
                "kms:EncryptionContext:service": "hemlig",
                "kms:EncryptionContext:purpose": "secret-payload",
              },
            },
          }),
        ]),
      }),
    });
    template.hasResourceProperties("AWS::IAM::Policy", {
      PolicyDocument: Match.objectLike({
        Statement: Match.arrayWith([
          Match.objectLike({
            Action: "kms:Decrypt",
            Condition: {
              StringEquals: {
                "kms:EncryptionContext:service": "hemlig",
                "kms:EncryptionContext:purpose": "issuer-ca",
              },
            },
          }),
        ]),
      }),
    });
    template.hasResourceProperties("AWS::IAM::Policy", {
      PolicyDocument: Match.objectLike({
        Statement: Match.arrayWith([
          Match.objectLike({
            Action: Match.arrayWith(["s3:GetObjectVersion"]),
          }),
        ]),
      }),
    });
    template.hasResourceProperties("AWS::IAM::Policy", {
      Roles: Match.arrayWith([
        {
          Ref: Match.stringLikeRegexp("^BootstrapFunctionServiceRole"),
        },
      ]),
      PolicyDocument: Match.objectLike({
        Statement: Match.arrayWith([
          Match.objectLike({
            Action: [
              "s3:GetObject",
              "s3:GetObjectVersion",
              "s3:GetObjectRetention",
              "s3:PutObject",
              "s3:PutObjectRetention",
            ],
          }),
        ]),
      }),
    });

    // The console distribution plus the two mandatory edge distributions.
    template.resourceCountIs("AWS::CloudFront::Distribution", 3);
    template.hasResourceProperties("AWS::CloudFront::Distribution", {
      DistributionConfig: Match.objectLike({
        Aliases: ["console.test.example.com"],
        DefaultRootObject: "index.html",
        CustomErrorResponses: Match.arrayWith([
          Match.objectLike({
            ErrorCode: 403,
            ResponseCode: 200,
            ResponsePagePath: "/index.html",
            ErrorCachingMinTTL: 0,
          }),
          Match.objectLike({
            ErrorCode: 404,
            ResponseCode: 200,
            ResponsePagePath: "/index.html",
            ErrorCachingMinTTL: 0,
          }),
        ]),
      }),
    });
    template.resourceCountIs("AWS::CloudFront::ResponseHeadersPolicy", 3);
    // Match.stringLikeRegexp is an unanchored partial match: appending
    // " https://evil.example.com" to connect-src, or a stray '.' matching any
    // character, would still pass it. Assert the exact string instead, and
    // separately assert no directive is ever a wildcard.
    template.hasResourceProperties("AWS::CloudFront::ResponseHeadersPolicy", {
      ResponseHeadersPolicyConfig: Match.objectLike({
        Name: "hml-test-console",
        SecurityHeadersConfig: Match.objectLike({
          ContentSecurityPolicy: {
            ContentSecurityPolicy: defaultCsp,
            Override: true,
          },
          FrameOptions: { FrameOption: "DENY", Override: true },
          StrictTransportSecurity: {
            AccessControlMaxAgeSec: 63072000,
            IncludeSubdomains: true,
            Override: true,
            Preload: true,
          },
        }),
        CustomHeadersConfig: {
          Items: Match.arrayWith([
            { Header: "Cache-Control", Value: "no-store", Override: true },
            {
              Header: "Permissions-Policy",
              Value: "camera=(), microphone=(), geolocation=()",
              Override: true,
            },
          ]),
        },
      }),
    });
    template.hasResourceProperties("AWS::CloudFront::ResponseHeadersPolicy", {
      ResponseHeadersPolicyConfig: Match.objectLike({
        Name: "hml-test-console-silent-renew",
        SecurityHeadersConfig: Match.objectLike({
          ContentSecurityPolicy: {
            ContentSecurityPolicy: silentRenewCsp,
            Override: true,
          },
          FrameOptions: { FrameOption: "SAMEORIGIN", Override: true },
        }),
        CustomHeadersConfig: {
          Items: Match.arrayWith([
            { Header: "Cache-Control", Value: "no-store", Override: true },
          ]),
        },
      }),
    });
    template.hasResourceProperties("AWS::CloudFront::ResponseHeadersPolicy", {
      ResponseHeadersPolicyConfig: Match.objectLike({
        Name: "hml-test-console-assets",
        SecurityHeadersConfig: Match.objectLike({
          ContentSecurityPolicy: {
            ContentSecurityPolicy: defaultCsp,
            Override: true,
          },
        }),
        CustomHeadersConfig: {
          Items: Match.arrayWith([
            {
              Header: "Cache-Control",
              Value: "public, max-age=31536000, immutable",
              Override: true,
            },
          ]),
        },
      }),
    });

    const headersPolicies = template.findResources(
      "AWS::CloudFront::ResponseHeadersPolicy",
    );
    for (const [, policy] of Object.entries(headersPolicies)) {
      const csp = policy.Properties.ResponseHeadersPolicyConfig
        .SecurityHeadersConfig.ContentSecurityPolicy
        .ContentSecurityPolicy as string;
      // The only wildcard is the loopback port in form-action (hemlig login relay).
      expect(csp).toContain("form-action http://127.0.0.1:*;");
      expect(csp.replace("http://127.0.0.1:*", "")).not.toContain("*");
    }

    // Nothing else binds a response-headers policy to a behavior: swapping the
    // policy assigned to the default behavior vs. a path pattern would put
    // frame-ancestors 'self' on the whole site with every other assertion above
    // still passing, since they only check that *some* behavior uses each policy.
    const logicalIdForPolicyName = (name: string): string => {
      const entry = Object.entries(headersPolicies).find(
        ([, resource]) =>
          resource.Properties.ResponseHeadersPolicyConfig.Name === name,
      );
      if (entry === undefined) {
        throw new Error(`no ResponseHeadersPolicy named ${name}`);
      }
      return entry[0];
    };
    const consoleHeadersId = logicalIdForPolicyName("hml-test-console");
    const silentRenewHeadersId = logicalIdForPolicyName(
      "hml-test-console-silent-renew",
    );
    const assetHeadersId = logicalIdForPolicyName("hml-test-console-assets");

    const distributions = template.findResources(
      "AWS::CloudFront::Distribution",
    );
    const distributionConfig = Object.values(distributions).find(
      (distribution) =>
        JSON.stringify(distribution.Properties.DistributionConfig.Aliases) ===
        JSON.stringify(["console.test.example.com"]),
    )?.Properties.DistributionConfig as {
      DefaultCacheBehavior: {
        CachePolicyId: string;
        ResponseHeadersPolicyId: { Ref: string };
      };
      CacheBehaviors: Array<{
        PathPattern: string;
        CachePolicyId: string;
        ResponseHeadersPolicyId: { Ref: string };
      }>;
    };
    const behaviorFor = (pathPattern: string) => {
      const behavior = distributionConfig.CacheBehaviors.find(
        (candidate) => candidate.PathPattern === pathPattern,
      );
      if (behavior === undefined) {
        throw new Error(`no CacheBehaviors entry for ${pathPattern}`);
      }
      return behavior;
    };

    // CloudFront matches a behavior from the request URI before defaultRootObject
    // is applied, so "/" and every unmatched SPA route hit the default behavior:
    // it must be uncached (fix for the app shell getting pinned in the edge cache).
    expect(distributionConfig.DefaultCacheBehavior.CachePolicyId).toBe(
      cloudfront.CachePolicy.CACHING_DISABLED.cachePolicyId,
    );
    expect(
      distributionConfig.DefaultCacheBehavior.ResponseHeadersPolicyId,
    ).toEqual({
      Ref: consoleHeadersId,
    });

    expect(behaviorFor("/assets/*").CachePolicyId).toBe(
      cloudfront.CachePolicy.CACHING_OPTIMIZED.cachePolicyId,
    );
    expect(behaviorFor("/assets/*").ResponseHeadersPolicyId).toEqual({
      Ref: assetHeadersId,
    });
    expect(behaviorFor("/silent.html").CachePolicyId).toBe(
      cloudfront.CachePolicy.CACHING_DISABLED.cachePolicyId,
    );
    expect(behaviorFor("/silent.html").ResponseHeadersPolicyId).toEqual({
      Ref: silentRenewHeadersId,
    });
    expect(behaviorFor("/config.json").ResponseHeadersPolicyId).toEqual({
      Ref: consoleHeadersId,
    });
    expect(behaviorFor("/index.html").ResponseHeadersPolicyId).toEqual({
      Ref: consoleHeadersId,
    });

    const buckets = template.findResources("AWS::S3::Bucket");
    const consoleBucket = Object.entries(buckets).find(([id]) =>
      id.startsWith("ConsoleBucket"),
    )?.[1];
    expect(consoleBucket).toBeDefined();
    expect(consoleBucket?.Properties.PublicAccessBlockConfiguration).toEqual({
      BlockPublicAcls: true,
      BlockPublicPolicy: true,
      IgnorePublicAcls: true,
      RestrictPublicBuckets: true,
    });
    // Versioned with prune: false, so a superseded asset version is never deleted
    // by the deployment itself and would otherwise accumulate forever.
    expect(consoleBucket?.Properties.LifecycleConfiguration).toEqual({
      Rules: [
        {
          NoncurrentVersionExpiration: { NoncurrentDays: 30 },
          Status: "Enabled",
        },
      ],
    });
  });

  it("does not create a Secrets Manager secret for pagination", () => {
    const app = testApp();
    const stack = new HemligStack(app, "hml-no-cursor-secret", {
      environmentName: "prod",
      adminFqdn: "admin.example.com",
      apiFqdn: "api.example.com",
      zoneDomain: "example.com",
      ...edgeTestProps("example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
    });
    const template = Template.fromStack(stack);
    template.resourceCountIs("AWS::SecretsManager::Secret", 0);
    template.hasResourceProperties("AWS::IAM::Policy", {
      PolicyDocument: Match.objectLike({
        Statement: Match.arrayWith([
          Match.objectLike({
            Action: ["dynamodb:GetItem", "dynamodb:PutItem"],
            Condition: {
              "ForAllValues:StringLike": {
                "dynamodb:LeadingKeys": ["CURSOR#*"],
              },
            },
          }),
        ]),
      }),
    });
  });

  it("isolates agent identity rotation in a least-privilege Lambda", () => {
    const app = testApp();
    const stack = new HemligStack(app, "hml-test", {
      environmentName: "test",
      adminFqdn: "admin.test.example.com",
      apiFqdn: "api.test.example.com",
      zoneDomain: "test.example.com",
      ...edgeTestProps("test.example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
    });
    const template = Template.fromStack(stack);
    template.hasResourceProperties("AWS::ApiGatewayV2::Route", {
      RouteKey: "POST /v1/agent/identities/rotate",
      AuthorizationType: "NONE",
    });
    template.hasResourceProperties("AWS::Lambda::Permission", {
      FunctionName: Match.anyValue(),
      SourceArn: Match.objectLike({
        "Fn::Join": Match.arrayWith([
          Match.arrayWith([
            Match.stringLikeRegexp("/v1/agent/identities/rotate$"),
          ]),
        ]),
      }),
    });

    const { roleOf, statementsFor, actionsOf } = templateHelpers(template);

    const rotation = statementsFor(roleOf("hml-test-identity-rotation"));
    const rotationActions = actionsOf(rotation);
    expect(rotation).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          Action: "kms:Decrypt",
          Condition: {
            StringEquals: {
              "kms:EncryptionContext:service": "hemlig",
              "kms:EncryptionContext:purpose": "issuer-ca",
            },
          },
        }),
      ]),
    );
    expect(rotationActions).toEqual(
      expect.arrayContaining([
        "iot:AttachPolicy",
        "iot:AttachThingPrincipal",
        "iot:CreateThing",
        "iot:DescribeCertificate",
        "iot:RegisterCertificateWithoutCA",
        "iot:UpdateCertificate",
      ]),
    );
    expect(actionsOf(statementsFor(roleOf("hml-test-admin")))).toEqual(
      expect.arrayContaining([
        "iot:RegisterCertificateWithoutCA",
        "iot:UpdateCertificate",
      ]),
    );
    expect(
      rotationActions.some((action) =>
        action.startsWith("kms:GenerateDataKey"),
      ),
    ).toBe(false);
    expect(
      rotationActions.some((action) => action.startsWith("apigateway:")),
    ).toBe(false);
    // Only the audit prefix may be written to; no revision or truststore bucket access.
    const s3Resources = JSON.stringify(
      rotation.filter((statement) =>
        [statement.Action]
          .flat()
          .some((a) => typeof a === "string" && a.startsWith("s3:")),
      ),
    );
    expect(s3Resources).not.toContain("RevisionBucket");
    expect(s3Resources).not.toContain("Truststore");
    expect(JSON.stringify(rotation)).not.toContain("secret-payload");

    const consumerStatements = statementsFor(roleOf("hml-test-consumer"));
    expect(JSON.stringify(consumerStatements)).not.toContain("issuer-ca");
  });

  it("adopts an explicitly supplied application key while still creating its alias", () => {
    const app = testApp();
    const stack = new HemligStack(app, "hml-adopted-key", {
      environmentName: "prod",
      adminFqdn: "admin.example.com",
      apiFqdn: "api.example.com",
      zoneDomain: "example.com",
      ...edgeTestProps("example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
      existingApplicationKeyArn:
        "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
    });
    const template = Template.fromStack(stack);
    template.resourceCountIs("AWS::KMS::Key", 0);
    template.resourceCountIs("AWS::KMS::Alias", 1);
  });

  it("leaves X-Ray tracing off unless tracing is enabled", () => {
    const base = {
      environmentName: "test",
      adminFqdn: "admin.test.example.com",
      apiFqdn: "api.test.example.com",
      zoneDomain: "test.example.com",
      ...edgeTestProps("test.example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
    };
    const off = Template.fromStack(
      new HemligStack(testApp(), "hml-test-trace-off", base),
    );
    const offFunctions = Object.values(
      off.findResources("AWS::Lambda::Function"),
    ) as { Properties: { TracingConfig?: unknown } }[];
    expect(offFunctions.length).toBeGreaterThan(0);
    for (const fn of offFunctions) {
      expect(fn.Properties.TracingConfig).toBeUndefined();
    }
    expect(JSON.stringify(off.toJSON())).not.toContain("xray:PutTraceSegments");

    const on = Template.fromStack(
      new HemligStack(testApp(), "hml-test-trace-on", {
        ...base,
        tracing: true,
      }),
    );
    // Only Hemlig's own functions; CDK helper Lambdas are not affected.
    const onFunctions = (
      Object.values(on.findResources("AWS::Lambda::Function")) as {
        Properties: {
          Description?: unknown;
          TracingConfig?: { Mode?: string };
        };
      }[]
    ).filter((fn) =>
      JSON.stringify(fn.Properties.Description ?? "").includes("Hemlig "),
    );
    expect(onFunctions).toHaveLength(13);
    for (const fn of onFunctions) {
      expect(fn.Properties.TracingConfig).toEqual({ Mode: "Active" });
    }
  });

  it("skips console hosting entirely when consoleFqdn is not configured", () => {
    const app = testApp();
    const stack = new HemligStack(app, "hml-test-no-console", {
      environmentName: "test",
      adminFqdn: "admin.test.example.com",
      apiFqdn: "api.test.example.com",
      zoneDomain: "test.example.com",
      ...edgeTestProps("test.example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
    });
    const template = Template.fromStack(stack);
    // Only the two mandatory edge distributions; no console distribution.
    template.resourceCountIs("AWS::CloudFront::Distribution", 2);
    template.resourceCountIs("AWS::CloudFront::ResponseHeadersPolicy", 0);
    template.resourceCountIs("AWS::S3::Bucket", 4);
  });

  describe("console certificate resolution", () => {
    const baseProps = {
      environmentName: "test",
      adminFqdn: "admin.test.example.com",
      apiFqdn: "api.test.example.com",
      consoleFqdn: "console.test.example.com",
      zoneDomain: "test.example.com",
      ...edgeTestProps("test.example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
      oidcAdminScope: "hemlig.admin",
      oidcConsoleAccessScope: "api://hemlig-api/hemlig.admin",
      oidcClientId: "console-client",
    };

    it("throws the dependency-cycle guard when the stack creates its own hosted zone and supplies no consoleCertificateArn", () => {
      const app = testApp();
      expect(
        () =>
          new HemligStack(app, "hml-test", {
            ...baseProps,
            env: { account: "123456789012", region: "us-west-2" },
          }),
      ).toThrow(/hosted zone this stack also creates/);
    });

    it("throws the unresolved-region guard when the stack is region-agnostic and supplies no consoleCertificateArn", () => {
      const app = testApp();
      expect(() => new HemligStack(app, "hml-test", { ...baseProps })).toThrow(
        /concrete stack region/,
      );
    });

    it("creates a sibling us-east-1 certificate stack for an imported hosted zone, a concrete env, and no consoleCertificateArn", () => {
      const app = testApp();
      new HemligStack(app, "hml-test", {
        ...baseProps,
        existingHostedZoneId: "Z0123456789ABCDEF",
        env: { account: "123456789012", region: "us-west-2" },
      });
      const assembly = app.synth();
      expect(assembly.stacks).toHaveLength(2);
      const certificateStack = assembly.stacks.find(
        (candidate) => candidate.stackName !== "hml-test",
      );
      expect(certificateStack).toBeDefined();
      expect(certificateStack?.environment.region).toBe("us-east-1");
    });
  });
  describe("PKI", () => {
    const pkiProps = {
      environmentName: "test",
      adminFqdn: "admin.test.example.com",
      apiFqdn: "api.test.example.com",
      consoleFqdn: "console.test.example.com",
      consoleCertificateArn:
        "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
      zoneDomain: "test.example.com",
      ...edgeTestProps("test.example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
      oidcAdminScope: "hemlig.admin",
      oidcConsoleAccessScope: "api://hemlig-api/hemlig.admin",
      oidcClientId: "console-client",
    };
    const plainProps = {
      environmentName: "test",
      adminFqdn: "admin.test.example.com",
      apiFqdn: "api.test.example.com",
      zoneDomain: "test.example.com",
      ...edgeTestProps("test.example.com"),
      oidcIssuer: "https://login.example.com/tenant/v2.0",
      oidcAudience: "hemlig-api",
      oidcSubjectClaim: "sub",
    };
    let template: Template;
    let helpers: ReturnType<typeof templateHelpers>;
    let tableId: string;
    let keyId: string;
    let pkiBucketId: string;
    let tableArn: unknown;
    let indexArn: unknown;
    let keyArn: unknown;

    beforeAll(() => {
      template = Template.fromStack(
        new HemligStack(testApp(), "hml-test", {
          ...pkiProps,
          oidcPkiCaAdminRole: "hemlig-pki-ca-admin",
          oidcPkiOperatorRole: "hemlig-pki-operator",
          oidcPkiRootAdminRole: "hemlig-pki-root",
        }),
      );
      helpers = templateHelpers(template);
      tableId = helpers.logicalIdOf("AWS::DynamoDB::Table", {
        TableName: "hml-test-control",
      });
      keyId = Object.keys(template.findResources("AWS::KMS::Key"))[0] as string;
      pkiBucketId = helpers.logicalIdOf("AWS::S3::Bucket", {
        BucketNamePrefix: "hml-test-pki",
      });
      tableArn = { "Fn::GetAtt": [tableId, "Arn"] };
      indexArn = {
        "Fn::Join": ["", [tableArn, "/index/pki-directory"]],
      };
      keyArn = { "Fn::GetAtt": [keyId, "Arn"] };
    }, 120_000);

    const lambdaProps = (name: string): Record<string, any> => {
      const entry = Object.values(
        template.findResources("AWS::Lambda::Function"),
      ).find((resource) => resource.Properties.FunctionName === name);
      expect(entry).toBeDefined();
      return (entry as { Properties: Record<string, any> }).Properties;
    };
    const roleStatements = (name: string): Statement[] =>
      helpers.statementsFor(helpers.roleOf(name));
    const leading = (
      operator: "ForAllValues:StringLike" | "ForAnyValue:StringLike",
      keys: string[],
    ) => ({ [operator]: { "dynamodb:LeadingKeys": keys } });
    const allow = (
      actions: string[],
      resources: unknown[],
      keys: string[],
    ): Statement => ({
      Action: actions.length === 1 ? actions[0] : actions,
      Condition: leading("ForAllValues:StringLike", keys),
      Effect: "Allow",
      Resource: resources.length === 1 ? resources[0] : resources,
    });
    const identityDeny = (): Statement => ({
      Action: [
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:BatchWriteItem",
      ],
      Condition: leading("ForAnyValue:StringLike", [
        "IDENTITY#*",
        "CONSUMER#*",
        "AGENT_GRANT#*",
        "TRUSTSTORE#*",
        "SYSTEM#*",
        "ENROLLMENT#*",
        "BOOTSTRAP#*",
      ]),
      Effect: "Deny",
      Resource: tableArn,
    });
    const attributeDeny = (attributes: string[]): Statement => ({
      Action: [
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:BatchWriteItem",
      ],
      Condition: {
        "ForAnyValue:StringEquals": { "dynamodb:Attributes": attributes },
      },
      Effect: "Deny",
      Resource: tableArn,
    });
    const kmsStatement = (actions: string[]): Statement => ({
      Action: actions.length === 1 ? actions[0] : actions,
      Condition: {
        StringEquals: {
          "kms:EncryptionContext:service": "hemlig",
          "kms:EncryptionContext:purpose": "pki-ca",
        },
        "ForAllValues:StringEquals": {
          "kms:EncryptionContextKeys": [
            "service",
            "purpose",
            "caId",
            "environment",
          ],
        },
        Null: {
          "kms:EncryptionContext:caId": "false",
          "kms:EncryptionContext:environment": "false",
        },
      },
      Effect: "Allow",
      Resource: keyArn,
    });
    const crlObjects = () => ({
      "Fn::Join": ["", [{ "Fn::GetAtt": [pkiBucketId, "Arn"] }, "/crl/*"]],
    });
    const tableStatements = (
      reads: string[],
      pointReads: string[],
      writes: string[],
      checks: string[],
    ): Statement[] => [
      allow(
        ["dynamodb:GetItem", "dynamodb:Query"],
        [tableArn, indexArn],
        reads,
      ),
      ...(pointReads.length === 0
        ? []
        : [allow(["dynamodb:GetItem"], [tableArn], pointReads)]),
      allow(["dynamodb:PutItem", "dynamodb:UpdateItem"], [tableArn], writes),
      allow(["dynamodb:ConditionCheckItem"], [tableArn], checks),
      identityDeny(),
      attributeDeny(existingIndexKeyAttributes),
    ];
    const sorted = (statements: Statement[]): string[] =>
      statements.map((statement) => JSON.stringify(statement)).sort();

    it("adds the sparse pki-directory index", () => {
      template.hasResourceProperties("AWS::DynamoDB::Table", {
        TableName: "hml-test-control",
        GlobalSecondaryIndexes: Match.arrayWith([
          {
            IndexName: "pki-directory",
            KeySchema: [
              { AttributeName: "pkiDirectoryPk", KeyType: "HASH" },
              { AttributeName: "pkiDirectorySk", KeyType: "RANGE" },
            ],
            Projection: { ProjectionType: "ALL" },
          },
        ]),
        AttributeDefinitions: Match.arrayWith([
          { AttributeName: "pkiDirectoryPk", AttributeType: "S" },
          { AttributeName: "pkiDirectorySk", AttributeType: "S" },
        ]),
      });
    });

    it("denies PKI roles the key attributes of every existing index", () => {
      const table = template.toJSON().Resources[tableId] as {
        Properties: {
          GlobalSecondaryIndexes: {
            IndexName: string;
            KeySchema: { AttributeName: string }[];
          }[];
        };
      };
      const actual = table.Properties.GlobalSecondaryIndexes.filter(
        (index) => index.IndexName !== "pki-directory",
      ).flatMap((index) => index.KeySchema.map((key) => key.AttributeName));
      expect(actual).toHaveLength(12);
      expect([...existingIndexKeyAttributes].sort()).toEqual(actual.sort());
    });

    it("creates the three PKI Lambdas with PKI-only environment", () => {
      for (const kind of ["admin", "issuer", "maintenance"]) {
        const props = lambdaProps(`hml-test-pki-${kind}`);
        expect(props.Runtime).toBe("nodejs26.x");
        // CRL self-verification of up to 12,000 entries needs more than 512 MB.
        expect(props.MemorySize).toBe(1024);
        // Maintenance publishes CRLs and runs up to five minutes; the request Lambdas stay at 29 s.
        expect(props.Timeout).toBe(kind === "maintenance" ? 300 : 29);
        const variables = props.Environment.Variables;
        expect(variables.PKI_DIRECTORY_INDEX).toBe("pki-directory");
        expect(variables.PKI_BUCKET_NAME).toEqual({ Ref: pkiBucketId });
        if (kind === "admin") {
          expect(variables.ADMIN_PKI_CA_ROLE).toBe("hemlig-pki-ca-admin");
          expect(variables.ADMIN_PKI_OPERATOR_ROLE).toBe("hemlig-pki-operator");
          expect(variables.ADMIN_PKI_ROOT_ROLE).toBe("hemlig-pki-root");
        } else {
          expect(variables).not.toHaveProperty("ADMIN_PKI_ROOT_ROLE");
          expect(variables).not.toHaveProperty("ADMIN_PKI_CA_ROLE");
          expect(variables).not.toHaveProperty("ADMIN_PKI_OPERATOR_ROLE");
        }
      }
      for (const resource of Object.values(
        template.findResources("AWS::Lambda::Function"),
      )) {
        const name = resource.Properties.FunctionName as string | undefined;
        if (
          name !== undefined &&
          !/-pki-(admin|issuer|maintenance)$/.test(name)
        ) {
          expect(
            resource.Properties.Environment?.Variables ?? {},
          ).not.toHaveProperty("PKI_BUCKET_NAME");
          expect(
            resource.Properties.Environment?.Variables ?? {},
          ).not.toHaveProperty("PKI_DIRECTORY_INDEX");
        }
      }
    });

    it("omits the PKI role variables unless configured", () => {
      const plain = Template.fromStack(
        new HemligStack(testApp(), "hml-test-plain", plainProps),
      );
      const admin = Object.values(
        plain.findResources("AWS::Lambda::Function"),
      ).find(
        (resource) => resource.Properties.FunctionName === "hml-test-pki-admin",
      );
      expect(admin?.Properties.Environment.Variables).not.toHaveProperty(
        "ADMIN_PKI_CA_ROLE",
      );
    }, 120_000);

    it("routes PKI paths with explicit methods and never ANY", () => {
      const routes = Object.values(
        template.findResources("AWS::ApiGatewayV2::Route"),
      ).map(
        (route) =>
          route.Properties as {
            RouteKey: string;
            AuthorizationType: string;
            AuthorizationScopes?: string[];
          },
      );
      const adminKeys = ["GET", "POST", "PUT", "DELETE"].map(
        (method) => `${method} /v1/admin/pki/{proxy+}`,
      );
      for (const key of adminKeys) {
        const route = routes.find((candidate) => candidate.RouteKey === key);
        expect(route?.AuthorizationType).toBe("JWT");
        expect(route?.AuthorizationScopes).toEqual(["hemlig.admin"]);
        expect(helpers.targetFunctionOf(key)).toBe(
          helpers.logicalIdOf("AWS::Lambda::Function", {
            FunctionName: "hml-test-pki-admin",
          }),
        );
      }
      for (const key of ["GET /v1/pki/{proxy+}", "POST /v1/pki/{proxy+}"]) {
        const route = routes.find((candidate) => candidate.RouteKey === key);
        expect(route?.AuthorizationType).toBe("NONE");
        expect(helpers.targetFunctionOf(key)).toBe(
          helpers.logicalIdOf("AWS::Lambda::Function", {
            FunctionName: "hml-test-pki-issuer",
          }),
        );
      }
      expect(
        routes.filter((route) => route.RouteKey.includes("/pki/")),
      ).toHaveLength(6);
      expect(
        routes.find((route) => route.RouteKey === "OPTIONS /{proxy+}"),
      ).toBeDefined();
      expect(
        routes.filter((route) => route.RouteKey.startsWith("ANY ")),
      ).toEqual([]);
    });

    it("throttles issuance on the consumer stage", () => {
      const stages = Object.values(
        template.findResources("AWS::ApiGatewayV2::Stage"),
      ) as { Properties: Record<string, unknown>; DependsOn?: string[] }[];
      const withSettings = stages.filter(
        (stage) => stage.Properties.RouteSettings !== undefined,
      );
      expect(withSettings).toHaveLength(1);
      const [stage] = withSettings as [(typeof withSettings)[0]];
      expect(stage.Properties.RouteSettings).toEqual({
        "POST /v1/pki/{proxy+}": {
          ThrottlingRateLimit: 20,
          ThrottlingBurstLimit: 40,
        },
      });
      expect(stage.DependsOn ?? []).toEqual(
        expect.arrayContaining([
          expect.stringMatching(/^ConsumerApiPOSTv1pki/),
        ]),
      );
    });

    it("propagates a custom throttle and rejects invalid ones", () => {
      const custom = Template.fromStack(
        new HemligStack(testApp(), "hml-test-throttle", {
          ...plainProps,
          pkiIssuanceRateLimit: 5,
          pkiIssuanceBurstLimit: 10,
        }),
      );
      const stage = Object.values(
        custom.findResources("AWS::ApiGatewayV2::Stage"),
      ).find((candidate) => candidate.Properties.RouteSettings !== undefined);
      expect(stage?.Properties.RouteSettings).toEqual({
        "POST /v1/pki/{proxy+}": {
          ThrottlingRateLimit: 5,
          ThrottlingBurstLimit: 10,
        },
      });
      expect(
        () =>
          new HemligStack(testApp(), "hml-test-bad-rate", {
            ...plainProps,
            pkiIssuanceRateLimit: 0,
          }),
      ).toThrow("pkiIssuanceRateLimit must be an integer from 1 to 5000.");
      expect(
        () =>
          new HemligStack(testApp(), "hml-test-bad-burst", {
            ...plainProps,
            pkiIssuanceRateLimit: 50,
            pkiIssuanceBurstLimit: 10,
          }),
      ).toThrow("pkiIssuanceBurstLimit must be at least pkiIssuanceRateLimit.");
    }, 120_000);

    it("creates a private, versioned PKI bucket", () => {
      template.hasResourceProperties("AWS::S3::Bucket", {
        BucketNamePrefix: "hml-test-pki",
        BucketNamespace: "account-regional",
        PublicAccessBlockConfiguration: {
          BlockPublicAcls: true,
          BlockPublicPolicy: true,
          IgnorePublicAcls: true,
          RestrictPublicBuckets: true,
        },
        BucketEncryption: {
          ServerSideEncryptionConfiguration: [
            { ServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" } },
          ],
        },
        VersioningConfiguration: { Status: "Enabled" },
      });
      const bucket = template.toJSON().Resources[pkiBucketId] as {
        DeletionPolicy?: string;
        UpdateReplacePolicy?: string;
      };
      expect(bucket.DeletionPolicy).toBe("Delete");
      const policy = Object.values(
        template.findResources("AWS::S3::BucketPolicy", {
          Properties: { Bucket: { Ref: pkiBucketId } },
        }),
      )[0] as { Properties: { PolicyDocument: { Statement: Statement[] } } };
      expect(policy.Properties.PolicyDocument.Statement).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            Effect: "Deny",
            Condition: { Bool: { "aws:SecureTransport": "false" } },
          }),
        ]),
      );
      template.hasOutput("PkiBucketName", { Value: { Ref: pkiBucketId } });
    });

    it("runs maintenance every 15 minutes", () => {
      template.hasResourceProperties("AWS::Events::Rule", {
        Name: "hml-test-pki-maintenance",
        ScheduleExpression: "rate(15 minutes)",
        Targets: [
          Match.objectLike({
            Arn: {
              "Fn::GetAtt": [
                helpers.logicalIdOf("AWS::Lambda::Function", {
                  FunctionName: "hml-test-pki-maintenance",
                }),
                "Arn",
              ],
            },
          }),
        ],
      });
    });

    it("defines the PKI alarms", () => {
      const alarms = Object.values(
        template.findResources("AWS::CloudWatch::Alarm"),
      ).map((alarm) => alarm.Properties as Record<string, any>);
      expect(alarms).toHaveLength(13);
      const pki = alarms.filter((alarm) =>
        String(alarm.AlarmName).startsWith("hml-test-pki-"),
      );
      expect(pki).toHaveLength(10);
      const missed = pki.find(
        (alarm) => alarm.AlarmName === "hml-test-pki-maintenance-missed",
      );
      expect(missed).toMatchObject({
        MetricName: "Invocations",
        Namespace: "AWS/Lambda",
        Period: 900,
        EvaluationPeriods: 3,
        DatapointsToAlarm: 3,
        ComparisonOperator: "LessThanThreshold",
        TreatMissingData: "breaching",
        Threshold: 1,
      });
      for (const alarm of pki.filter((candidate) => candidate !== missed)) {
        expect(alarm).toMatchObject({
          Threshold: 1,
          ComparisonOperator: "GreaterThanOrEqualToThreshold",
          EvaluationPeriods: 1,
          TreatMissingData: "notBreaching",
        });
        expect(alarm.AlarmActions).toBeUndefined();
      }
      expect(
        pki.find((a) => a.AlarmName === "hml-test-pki-maintenance-errors"),
      ).toMatchObject({ MetricName: "Errors", Period: 900, Statistic: "Sum" });
      const custom = pki.filter((alarm) => alarm.Namespace === "Hemlig/PKI");
      expect(custom.map((alarm) => alarm.MetricName).sort()).toEqual(
        Object.values(PKI_METRICS).sort(),
      );
      for (const alarm of custom) {
        expect(alarm.Dimensions).toEqual([
          { Name: "Deployment", Value: "test" },
        ]);
      }
    });

    it("grants each PKI role exactly the explicit statements", () => {
      const auditPut = (statements: Statement[]): Statement[] =>
        statements.filter((statement) =>
          JSON.stringify(statement).includes("audit/*"),
        );
      const admin = roleStatements("hml-test-pki-admin");
      const issuer = roleStatements("hml-test-pki-issuer");
      const maintenance = roleStatements("hml-test-pki-maintenance");
      const withoutAudit = (statements: Statement[]): Statement[] =>
        statements.filter(
          (statement) =>
            !JSON.stringify(statement).includes("audit/*") &&
            !JSON.stringify(statement).includes("xray") &&
            !JSON.stringify(statement).includes("logs:"),
        );
      const objects = (write: boolean): Statement => ({
        Action: write
          ? ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"]
          : ["s3:GetObject", "s3:GetObjectVersion"],
        Effect: "Allow",
        Resource: crlObjects(),
      });
      expect(sorted(withoutAudit(admin))).toEqual(
        sorted([
          ...tableStatements(
            ["PKI_*", "IDEMPOTENCY#human#*"],
            [
              "CONSUMER#*",
              "AGENT_GRANT#*",
              "SYSTEM#ISSUER",
              "SYSTEM#ENVIRONMENTS",
            ],
            ["PKI_*", "IDEMPOTENCY#human#*"],
            ["PKI_*"],
          ),
          kmsStatement(["kms:GenerateDataKey", "kms:Decrypt"]),
          objects(true),
        ]),
      );
      expect(sorted(withoutAudit(issuer))).toEqual(
        sorted([
          ...tableStatements(
            ["PKI_*"],
            ["CONSUMER#*", "IDENTITY#*", "AGENT_GRANT#*", "SYSTEM#ISSUER"],
            ["PKI_*", "AUDIT_SUPPRESS#*"],
            ["PKI_*", "CONSUMER#*", "IDENTITY#*", "AGENT_GRANT#*"],
          ),
          kmsStatement(["kms:Decrypt"]),
          objects(false),
        ]),
      );
      expect(sorted(withoutAudit(maintenance))).toEqual(
        sorted([
          ...tableStatements(["PKI_*"], [], ["PKI_*"], ["PKI_*"]),
          kmsStatement(["kms:Decrypt"]),
          objects(true),
        ]),
      );
      for (const statements of [admin, issuer, maintenance]) {
        expect(auditPut(statements).length).toBeGreaterThan(0);
      }
    });

    it("keeps PKI roles inside their guardrails", () => {
      const forbidden = [
        "dynamodb:Scan",
        "dynamodb:BatchGetItem",
        "dynamodb:GetRecords",
        "dynamodb:DescribeTable",
        "dynamodb:DeleteItem",
        "dynamodb:BatchWriteItem",
        "dynamodb:*",
      ];
      for (const name of [
        "hml-test-pki-admin",
        "hml-test-pki-issuer",
        "hml-test-pki-maintenance",
      ]) {
        const statements = roleStatements(name);
        const allowed = statements.filter(
          (statement) => statement.Effect === "Allow",
        );
        const actions = helpers.actionsOf(allowed);
        for (const action of actions) {
          expect(forbidden).not.toContain(action);
          expect(action).not.toMatch(/^(iot|apigateway):/);
          expect(action).not.toMatch(/^dynamodb:PartiQL/);
        }
        for (const statement of allowed) {
          const dynamoActions = helpers
            .actionsOf([statement])
            .filter((action) => action.startsWith("dynamodb:"));
          if (dynamoActions.length > 0) {
            expect(statement.Condition).toHaveProperty([
              "ForAllValues:StringLike",
              "dynamodb:LeadingKeys",
            ]);
            for (const action of dynamoActions) {
              expect([
                "dynamodb:GetItem",
                "dynamodb:Query",
                "dynamodb:PutItem",
                "dynamodb:UpdateItem",
                "dynamodb:ConditionCheckItem",
              ]).toContain(action);
            }
          }
        }
        const json = JSON.stringify(statements);
        expect(json).not.toContain("issuer-ca");
        expect(json).not.toContain("secret-payload");
        for (const bucket of ["TruststoreBucket", "RevisionBucket"]) {
          expect(json).not.toContain(bucket);
        }
      }
      const kmsActions = (name: string): string[] =>
        helpers.actionsOf(
          roleStatements(name).filter((statement) =>
            helpers.actionsOf([statement]).some((a) => a.startsWith("kms:")),
          ),
        );
      expect(kmsActions("hml-test-pki-issuer")).toEqual(["kms:Decrypt"]);
      expect(kmsActions("hml-test-pki-maintenance")).toEqual(["kms:Decrypt"]);
      expect(
        JSON.stringify(roleStatements("hml-test-pki-issuer")).includes(
          "pki-ca",
        ),
      ).toBe(true);
      // The issuer holds no PKI bucket write: its only s3:PutObject is the audit put.
      expect(
        roleStatements("hml-test-pki-issuer").filter(
          (statement) =>
            JSON.stringify(statement).includes("/crl/*") &&
            helpers.actionsOf([statement]).includes("s3:PutObject"),
        ),
      ).toEqual([]);
    });

    it("denies every existing role PKI_* writes and never grants pki-ca", () => {
      for (const name of [
        "admin",
        "audit-query",
        "consumer",
        "bootstrap",
        "identity-rotation",
        "notification-publisher",
        "recovery",
        "retention",
      ]) {
        const statements = roleStatements(`hml-test-${name}`);
        expect(statements).toEqual(
          expect.arrayContaining([
            {
              Action: [
                "dynamodb:PutItem",
                "dynamodb:UpdateItem",
                "dynamodb:DeleteItem",
                "dynamodb:BatchWriteItem",
              ],
              Condition: leading("ForAnyValue:StringLike", ["PKI_*"]),
              Effect: "Deny",
              Resource: tableArn,
            },
            attributeDeny(["pkiDirectoryPk", "pkiDirectorySk"]),
          ]),
        );
        const json = JSON.stringify(statements);
        expect(json).not.toContain("pki-ca");
        expect(json).not.toContain(pkiBucketId);
        for (const statement of statements) {
          if (
            statement.Effect !== "Deny" &&
            helpers.actionsOf([statement]).some((a) => a.startsWith("kms:"))
          ) {
            expect(statement.Condition).toHaveProperty([
              "StringEquals",
              "kms:EncryptionContext:purpose",
            ]);
          }
        }
      }
      const everything = JSON.stringify(template.toJSON());
      const policies = Object.values(
        template.findResources("AWS::IAM::Policy"),
      );
      const carrying = policies.filter((policy) =>
        JSON.stringify(policy).includes("pki-ca"),
      );
      expect(carrying).toHaveLength(3);
      expect(everything).toContain("pki-ca");
    });
  });
});

describe("OIDC context defaults reach the synthesized template", () => {
  const base: Record<string, string> = {
    environment: "test",
    adminFqdn: "admin.test.example.com",
    apiFqdn: "api.test.example.com",
    consoleFqdn: "console.test.example.com",
    consoleCertificateArn:
      "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
    zoneDomain: "test.example.com",
    ...edgeTestProps("test.example.com"),
    oidcIssuer: "https://login.microsoftonline.com/tenant/v2.0",
    oidcSubjectClaim: "oid",
    oidcAdminScope: "hemlig.admin",
    oidcAdminRole: "Hemlig.Administrator",
  };
  const synth = (values: Record<string, string>): unknown => {
    const config = deploymentConfigFromContext({
      tryGetContext: (name: string) => values[name],
    });
    return Template.fromStack(
      new HemligStack(testApp(), "hml-test", config),
    ).toJSON();
  };

  it("one-app context minus the derivable fields is byte-identical to the explicit one", () => {
    const explicit = synth({
      ...base,
      oidcAudience: "app-id",
      oidcConsoleAccessScope: "api://app-id/hemlig.admin",
      oidcClientId: "app-id",
    });
    const derived = synth({ ...base, oidcClientId: "app-id" });
    expect(JSON.stringify(derived)).toBe(JSON.stringify(explicit));
  });

  it("two-app explicit context equals the template built from the literal props, as on main", () => {
    const explicit = synth({
      ...base,
      oidcAudience: "api-id",
      oidcConsoleAccessScope: "api://api-id/hemlig.admin",
      oidcClientId: "console-id",
    });
    const literal = Template.fromStack(
      new HemligStack(testApp(), "hml-test", {
        environmentName: "test",
        adminFqdn: "admin.test.example.com",
        apiFqdn: "api.test.example.com",
        consoleFqdn: "console.test.example.com",
        consoleCertificateArn: base.consoleCertificateArn as string,
        zoneDomain: "test.example.com",
        ...edgeTestProps("test.example.com"),
        oidcIssuer: "https://login.microsoftonline.com/tenant/v2.0",
        oidcAudience: "api-id",
        oidcSubjectClaim: "oid",
        oidcAdminScope: "hemlig.admin",
        oidcConsoleAccessScope: "api://api-id/hemlig.admin",
        oidcAdminRole: "Hemlig.Administrator",
        oidcClientId: "console-id",
      }),
    ).toJSON();
    expect(JSON.stringify(explicit)).toBe(JSON.stringify(literal));
  });

  it("an audience-only API deployment with no console still synthesizes", () => {
    const template = synth({
      environment: "test",
      adminFqdn: base.adminFqdn as string,
      apiFqdn: base.apiFqdn as string,
      zoneDomain: "test.example.com",
      ...edgeTestProps("test.example.com"),
      oidcIssuer: base.oidcIssuer as string,
      oidcAudience: "api-id",
    }) as { Outputs: Record<string, { Value: string }> };
    expect(template.Outputs.AdminOidcAudience?.Value).toBe("api-id");
  });
});

describe("OIDC defaults on the library path (HemligStack props)", () => {
  const props = {
    environmentName: "test",
    adminFqdn: "admin.test.example.com",
    apiFqdn: "api.test.example.com",
    consoleFqdn: "console.test.example.com",
    consoleCertificateArn:
      "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
    zoneDomain: "test.example.com",
    ...edgeTestProps("test.example.com"),
    oidcIssuer: "https://login.microsoftonline.com/tenant/v2.0",
    oidcSubjectClaim: "oid",
    oidcAdminScope: "hemlig.admin",
    oidcAdminRole: "Hemlig.Administrator",
  };
  const synth = (
    extra: Partial<ConstructorParameters<typeof HemligStack>[2]>,
  ): string =>
    JSON.stringify(
      Template.fromStack(
        new HemligStack(testApp(), "hml-test", { ...props, ...extra }),
      ).toJSON(),
    );

  it("one client ID gives the same template as the explicit one-app props", () => {
    const explicit = synth({
      oidcAudience: "app-id",
      oidcConsoleAccessScope: "api://app-id/hemlig.admin",
      oidcClientId: "app-id",
    });
    expect(synth({ oidcClientId: "app-id" })).toBe(explicit);
  });

  it("explicit two-app props are left as they are", () => {
    const template = JSON.parse(
      synth({
        oidcAudience: "api-id",
        oidcConsoleAccessScope: "api://api-id/hemlig.admin",
        oidcClientId: "console-id",
      }),
    ) as { Outputs: Record<string, { Value: string }> };
    expect(template.Outputs.AdminOidcAudience?.Value).toBe("api-id");
  });

  it("refuses a derived audience without an admin scope, and no client ID or audience", () => {
    const { consoleFqdn: _c, consoleCertificateArn: _a, oidcAdminScope: _s, ...apiOnly } = props;
    expect(
      () => new HemligStack(testApp(), "hml-test", { ...apiOnly, oidcClientId: "app-id" }),
    ).toThrow("oidcAdminScope is required when oidcAudience is omitted");
    expect(() => new HemligStack(testApp(), "hml-test", { ...apiOnly })).toThrow(
      "set oidcClientId (or oidcAudience",
    );
    expect(
      () =>
        new HemligStack(testApp(), "hml-test", {
          ...props,
          oidcAudience: "  ",
          oidcClientId: "console-id",
        }),
    ).toThrow("oidcAudience must not be blank");
  });
});

describe("provider-neutral OIDC config surface", () => {
  const legacy = {
    environmentName: "test",
    adminFqdn: "admin.test.example.com",
    apiFqdn: "api.test.example.com",
    consoleFqdn: "console.test.example.com",
    consoleCertificateArn:
      "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
    zoneDomain: "test.example.com",
    ...edgeTestProps("test.example.com"),
    oidcIssuer: "https://login.microsoftonline.com/tenant/v2.0",
    oidcAudience: "api-id",
    oidcSubjectClaim: "oid",
    oidcAdminScope: "hemlig.admin",
    oidcConsoleAccessScope: "api://api-id/hemlig.admin",
    oidcAdminRole: "Hemlig.Administrator",
    oidcClientId: "console-id",
  };
  const entraCsp = defaultCsp.replaceAll(
    "https://login.example.com",
    "https://login.microsoftonline.com",
  );
  type Props = ConstructorParameters<typeof HemligStack>[2];
  const stackFor = (extra: Partial<Props>) =>
    new HemligStack(testApp(), "hml-test", { ...legacy, ...extra });
  const templateFor = (extra: Partial<Props>) =>
    Template.fromStack(stackFor(extra));
  const lambdaEnv = (template: Template, name: string) => {
    const fn = Object.values(template.findResources("AWS::Lambda::Function")).find(
      (resource) => resource.Properties.FunctionName === name,
    );
    return fn?.Properties.Environment.Variables as Record<string, string>;
  };

  it("legacy props: list forms of the same values give a byte-identical template", () => {
    const base = JSON.stringify(templateFor({}).toJSON());
    expect(
      JSON.stringify(
        templateFor({
          oidcAudience: ["api-id"],
          oidcAdminRole: ["Hemlig.Administrator"],
          oidcProviderOrigins: [],
          oidcAuthorizeParams: {},
        }).toJSON(),
      ),
    ).toBe(base);
  });

  it("legacy context: the same values as context strings give that same template", () => {
    const values: Record<string, string> = {
      environment: "test",
      adminFqdn: legacy.adminFqdn,
      apiFqdn: legacy.apiFqdn,
      consoleFqdn: legacy.consoleFqdn,
      consoleCertificateArn: legacy.consoleCertificateArn,
      zoneDomain: legacy.zoneDomain,
      ...edgeTestProps(legacy.zoneDomain),
      oidcIssuer: legacy.oidcIssuer,
      oidcAudience: "api-id",
      oidcSubjectClaim: "oid",
      oidcAdminScope: "hemlig.admin",
      oidcConsoleAccessScope: "api://api-id/hemlig.admin",
      oidcAdminRole: "Hemlig.Administrator",
      oidcClientId: "console-id",
    };
    const config = deploymentConfigFromContext({
      tryGetContext: (name: string) => values[name],
    });
    const fromContext = Template.fromStack(
      new HemligStack(testApp(), "hml-test", config),
    );
    expect(JSON.stringify(fromContext.toJSON())).toBe(
      JSON.stringify(templateFor({}).toJSON()),
    );
  });

  it("legacy values keep today's literal env, authorizer audience and CSP", () => {
    const template = templateFor({
      oidcPkiCaAdminRole: "ca-admin",
      oidcPkiOperatorRole: "pki-op",
    });
    const env = lambdaEnv(template, "hml-test-admin");
    expect(env.ADMIN_JWT_AUDIENCE).toBe("api-id");
    expect(env.ADMIN_JWT_ROLE).toBe("Hemlig.Administrator");
    expect(env).not.toHaveProperty("ADMIN_ROLE_CLAIM");
    const pki = lambdaEnv(template, "hml-test-pki-admin");
    expect(pki.ADMIN_PKI_CA_ROLE).toBe("ca-admin");
    expect(pki.ADMIN_PKI_OPERATOR_ROLE).toBe("pki-op");
    expect(pki).not.toHaveProperty("ADMIN_PKI_ROOT_ROLE");
    template.hasResourceProperties("AWS::ApiGatewayV2::Authorizer", {
      JwtConfiguration: Match.objectLike({ Audience: ["api-id"] }),
    });
    template.hasResourceProperties("AWS::CloudFront::ResponseHeadersPolicy", {
      ResponseHeadersPolicyConfig: Match.objectLike({
        SecurityHeadersConfig: Match.objectLike({
          ContentSecurityPolicy: Match.objectLike({
            ContentSecurityPolicy: entraCsp,
          }),
        }),
      }),
    });
  });

  it("role lists, role claim and audience lists reach the gateway and every Lambda", () => {
    const template = templateFor({
      oidcAudience: ["api-a", "api-b"],
      oidcAdminRole: ["Hemlig Admins", "Hemlig.Administrator"],
      oidcPkiCaAdminRole: ["ca one", "ca-two"],
      oidcPkiOperatorRole: ["op one", "op-two"],
      oidcPkiRootAdminRole: ["root one", "root-two"],
      oidcRoleClaim: "/realm_access/roles",
    });
    template.hasResourceProperties("AWS::ApiGatewayV2::Authorizer", {
      JwtConfiguration: Match.objectLike({ Audience: ["api-a", "api-b"] }),
    });
    const lambdas = Object.values(
      template.findResources("AWS::Lambda::Function"),
    );
    const withAdminEnv = lambdas.filter(
      (fn) => fn.Properties.Environment?.Variables?.ADMIN_JWT_ISSUER !== undefined,
    );
    expect(withAdminEnv.length).toBeGreaterThan(3);
    for (const fn of withAdminEnv) {
      const vars = fn.Properties.Environment.Variables as Record<string, string>;
      expect(vars.ADMIN_JWT_AUDIENCE).toBe("api-a,api-b");
      expect(vars.ADMIN_JWT_ROLE).toBe("Hemlig Admins,Hemlig.Administrator");
      expect(vars.ADMIN_ROLE_CLAIM).toBe("/realm_access/roles");
    }
    const pki = lambdaEnv(template, "hml-test-pki-admin");
    expect(pki.ADMIN_PKI_CA_ROLE).toBe("ca one,ca-two");
    expect(pki.ADMIN_PKI_OPERATOR_ROLE).toBe("op one,op-two");
    expect(pki.ADMIN_PKI_ROOT_ROLE).toBe("root one,root-two");
    const outputs = template.toJSON().Outputs as Record<string, { Value: string }>;
    expect(outputs.AdminOidcAudience?.Value).toBe("api-a, api-b");
    expect(outputs.AdminOidcRole?.Value).toBe("Hemlig Admins, Hemlig.Administrator");
    expect(outputs.AdminOidcClientId?.Value).toBe("console-id");
  });

  it("oidcProviderOrigins extend connect-src and frame-src only", () => {
    const template = templateFor({
      oidcProviderOrigins: [
        "https://auth.example.org",
        "https://login.microsoftonline.com",
      ],
    });
    const csp = entraCsp
      .replace(
        "connect-src 'self' https://admin.test.example.com https://login.microsoftonline.com;",
        "connect-src 'self' https://admin.test.example.com https://login.microsoftonline.com https://auth.example.org;",
      )
      .replace(
        "frame-src 'self' https://login.microsoftonline.com;",
        "frame-src 'self' https://login.microsoftonline.com https://auth.example.org;",
      );
    template.hasResourceProperties("AWS::CloudFront::ResponseHeadersPolicy", {
      ResponseHeadersPolicyConfig: Match.objectLike({
        SecurityHeadersConfig: Match.objectLike({
          ContentSecurityPolicy: Match.objectLike({ ContentSecurityPolicy: csp }),
        }),
      }),
    });
  });

  it("warns, without failing, when the console is on and no admin role is set", () => {
    const { oidcAdminRole: _role, ...noRole } = legacy;
    const warned = new HemligStack(testApp(), "hml-test", noRole);
    expect(
      Annotations.fromStack(warned).findWarning(
        "*",
        Match.stringLikeRegexp("no oidcAdminRole"),
      ),
    ).toHaveLength(1);
    expect(
      Annotations.fromStack(stackFor({})).findWarning(
        "*",
        Match.stringLikeRegexp("no oidcAdminRole"),
      ),
    ).toHaveLength(0);
  });

  it("warns about a missing admin role on an API-only deployment too", () => {
    const { oidcAdminRole: _role, consoleFqdn: _fqdn, consoleCertificateArn: _arn, ...apiOnly } = legacy;
    const warned = new HemligStack(testApp(), "hml-test", apiOnly);
    expect(
      Annotations.fromStack(warned).findWarning(
        "*",
        Match.stringLikeRegexp("anyone the issuer will mint a token for"),
      ),
    ).toHaveLength(1);
  });

  it("refuses a role claim without an admin role, and bad new values, on the props path", () => {
    const { oidcAdminRole: _role, ...noRole } = legacy;
    const make = (extra: Record<string, unknown>) => () =>
      new HemligStack(testApp(), "hml-test", { ...noRole, ...extra } as Props);
    expect(make({ oidcRoleClaim: "roles" })).toThrow("oidcRoleClaim requires oidcAdminRole");
    expect(() => stackFor({ oidcRoleClaim: "/a/~2" })).toThrow("JSON Pointer");
    expect(() => stackFor({ oidcProviderOrigins: ["http://x.example.com"] })).toThrow(
      "bare HTTPS origin",
    );
    expect(() => stackFor({ oidcAuthorizeParams: { scope: "x" } })).toThrow(
      'must not set "scope"',
    );
  });
});

describe("PKI KMS custody", () => {
  const ACCOUNT = "123456789012";
  const REGION = "us-east-1";
  const ADOPTED_ID = "eb7df88a-a286-4c8e-8e78-da7a2faadf65";
  const ADOPTED_ARN = `arn:aws:kms:${REGION}:${ACCOUNT}:key/${ADOPTED_ID}`;
  const baseProps = {
    environmentName: "test",
    adminFqdn: "admin.test.example.com",
    apiFqdn: "api.test.example.com",
    zoneDomain: "test.example.com",
    ...edgeTestProps("test.example.com"),
    oidcIssuer: "https://login.example.com/tenant/v2.0",
    oidcAudience: "hemlig-api",
    oidcSubjectClaim: "sub",
  };
  const keys = [
    { name: "pq-int", keySpec: "ML_DSA_65" },
    { name: "ec-root", keySpec: "ECC_NIST_P256", use: "cas" },
    { name: "adopted", keySpec: "ML_DSA_44", keyArn: ADOPTED_ARN },
  ] as const;
  const build = (extra: Record<string, unknown>, env?: { account: string; region: string }) =>
    new HemligStack(testApp(), "hml-test", {
      ...baseProps,
      ...(env === undefined ? {} : { env }),
      ...extra,
    } as never);
  const FORBIDDEN = [
    "kms:CreateKey",
    "kms:ScheduleKeyDeletion",
    "kms:CancelKeyDeletion",
    "kms:DisableKey",
    "kms:EnableKey",
    "kms:PutKeyPolicy",
    "kms:CreateGrant",
    "kms:CreateAlias",
    "kms:UpdateAlias",
    "kms:DeleteAlias",
    "kms:TagResource",
    "kms:ImportKeyMaterial",
    "kms:*",
  ];

  let template: Template;
  let helpers: ReturnType<typeof templateHelpers>;
  let resources: Record<string, any>;
  beforeAll(() => {
    template = Template.fromStack(build({ pkiKmsCaKeys: keys }));
    helpers = templateHelpers(template);
    resources = template.toJSON().Resources;
  }, 120_000);

  const keyResources = (): [string, any][] =>
    Object.entries(template.findResources("AWS::KMS::Key")).filter(
      ([, resource]) => resource.Properties.KeySpec !== undefined,
    );
  const keyFor = (name: string): [string, any] => {
    const found = keyResources().filter(([, resource]) =>
      (resource.Properties.Tags as { Key: string; Value: string }[]).some(
        (tag) => tag.Key === "hemlig:pki-key" && tag.Value === name,
      ),
    );
    expect(found).toHaveLength(1);
    return found[0] as [string, any];
  };
  const roleStatements = (name: string): Statement[] =>
    helpers.statementsFor(helpers.roleOf(name));
  const signStatements = (name: string): Statement[] =>
    roleStatements(name).filter((statement) =>
      helpers.actionsOf([statement]).includes("kms:Sign"),
    );
  const variablesOf = (name: string): Record<string, unknown> => {
    const entry = Object.values(template.findResources("AWS::Lambda::Function")).find(
      (resource) => resource.Properties.FunctionName === name,
    );
    return entry?.Properties.Environment.Variables;
  };
  /** Resolve an environment value, mapping the key resources to their real-world UUIDs. */
  const render = (value: unknown, ids: Record<string, string> = {}): string => {
    if (typeof value === "string") {
      return value;
    }
    const node = value as Record<string, any>;
    if ("Ref" in node) {
      const ref = node.Ref as string;
      if (ref === "AWS::Partition") return "aws";
      if (ref === "AWS::Region") return REGION;
      if (ref === "AWS::AccountId") return ACCOUNT;
      return ids[ref] ?? "ref";
    }
    if ("Fn::Join" in node) {
      const [separator, parts] = node["Fn::Join"] as [string, unknown[]];
      return parts.map((part) => render(part, ids)).join(separator);
    }
    return "x";
  };
  const resolvedPolicyJson = (name: string): string =>
    JSON.stringify(roleStatements(name));

  it("leaves the template identical for unset and an empty list (I6)", () => {
    const unset = Template.fromStack(build({})).toJSON();
    const empty = Template.fromStack(build({ pkiKmsCaKeys: [] })).toJSON();
    expect(empty).toEqual(unset);
    expect(Object.keys(unset.Resources).join()).not.toContain("PkiKmsCaKey");
    const text = JSON.stringify(unset);
    expect(text).not.toContain("PKI_KMS_CA_KEYS");
    expect(text).not.toContain("kms:Sign");
    expect(text).not.toContain("kms:GetPublicKey");
    const deployed = deploymentConfigFromContext({
      tryGetContext: (name: string): unknown =>
        ({
          environment: "test",
          adminFqdn: "admin.test.example.com",
          apiFqdn: "api.test.example.com",
          zoneDomain: "test.example.com",
          ...edgeTestProps("test.example.com"),
          oidcIssuer: "https://login.example.com",
          oidcAudience: "hemlig-api",
          pkiKmsCaKeys: "[]",
        })[name],
    });
    expect(deployed).not.toHaveProperty("pkiKmsCaKeys");
  });

  it("creates retained, tagged, aliased keys for the stack's own entries only", () => {
    expect(keyResources()).toHaveLength(2);
    for (const [name, spec] of [
      ["pq-int", "ML_DSA_65"],
      ["ec-root", "ECC_NIST_P256"],
    ]) {
      const [id, key] = keyFor(name as string);
      expect(key.Properties.KeySpec).toBe(spec);
      expect(key.Properties.KeyUsage).toBe("SIGN_VERIFY");
      expect(key.DeletionPolicy).toBe("Retain");
      expect(key.UpdateReplacePolicy).toBe("Retain");
      expect(key.Properties.Tags).toEqual(
        expect.arrayContaining([
          { Key: "hemlig:deployment", Value: "hml-test" },
          { Key: "hemlig:purpose", Value: "pki-ca" },
          { Key: "hemlig:pki-key", Value: name },
        ]),
      );
      const alias = Object.values(template.findResources("AWS::KMS::Alias")).find(
        (resource) =>
          resource.Properties.AliasName === `alias/hml-test-pki-ca-${name}`,
      );
      expect(alias).toBeDefined();
      expect(JSON.stringify(alias?.Properties.TargetKeyId)).toContain(id);
    }
    // The adopted key has no resource, no alias and no policy of ours.
    expect(JSON.stringify(resources)).not.toContain("pki-ca-adopted");
  });

  it("keeps the default root statement and adds the two deny statements", () => {
    for (const [name, messageType, leaves] of [
      ["pq-int", "EXTERNAL_MU", true],
      ["ec-root", "DIGEST", false],
    ] as const) {
      const [, key] = keyFor(name);
      const statements = key.Properties.KeyPolicy.Statement as Statement[];
      expect(statements).toHaveLength(3);
      const root = statements.find(
        (statement) => statement.Effect === "Allow",
      ) as Record<string, any>;
      expect(root.Action).toBe("kms:*");
      expect(JSON.stringify(root.Principal)).toContain(":root");
      const denySign = statements.find(
        (statement) => statement.Sid === "DenySignExceptHemligPki",
      ) as Record<string, any>;
      expect(denySign).toMatchObject({
        Effect: "Deny",
        Principal: { AWS: "*" },
        Action: "kms:Sign",
        Resource: "*",
      });
      const principals = JSON.stringify(
        denySign.Condition.ArnNotEquals["aws:PrincipalArn"],
      );
      expect(principals).toContain(helpers.roleOf("hml-test-pki-admin"));
      expect(principals).toContain(helpers.roleOf("hml-test-pki-maintenance"));
      expect(principals.includes(helpers.roleOf("hml-test-pki-issuer"))).toBe(
        leaves,
      );
      const denyType = statements.find(
        (statement) => statement.Sid === "DenyOtherMessageTypes",
      ) as Record<string, any>;
      expect(denyType.Effect).toBe("Deny");
      expect(denyType.Condition).toEqual({
        StringNotEquals: { "kms:MessageType": messageType },
      });
    }
  });

  it("groups Sign by message type and algorithm per role, and keeps the issuer off cas keys", () => {
    const [popId] = keyFor("pq-int");
    const [ecId] = keyFor("ec-root");
    const mlDsa = {
      StringEquals: {
        "kms:MessageType": "EXTERNAL_MU",
        "kms:SigningAlgorithm": "ML_DSA_SHAKE_256",
      },
    };
    const ecdsa = {
      StringEquals: {
        "kms:MessageType": "DIGEST",
        "kms:SigningAlgorithm": "ECDSA_SHA_256",
      },
    };
    for (const role of ["hml-test-pki-admin", "hml-test-pki-maintenance"]) {
      const sign = signStatements(role);
      expect(sign.map((statement) => statement.Condition)).toEqual(
        expect.arrayContaining([mlDsa, ecdsa]),
      );
      expect(sign).toHaveLength(2);
      const text = JSON.stringify(sign);
      expect(text).toContain(popId);
      expect(text).toContain(ecId);
      expect(text).toContain(ADOPTED_ARN);
    }
    const issuer = signStatements("hml-test-pki-issuer");
    expect(issuer).toHaveLength(1);
    expect(issuer[0]?.Condition).toEqual(mlDsa);
    const issuerText = JSON.stringify(roleStatements("hml-test-pki-issuer"));
    expect(issuerText).toContain(popId);
    expect(issuerText).toContain(ADOPTED_ARN);
    expect(issuerText).not.toContain(ecId);
    expect(issuerText).not.toContain("kms:GetPublicKey");
    expect(issuerText).not.toContain("kms:DescribeKey");
    const inspect = roleStatements("hml-test-pki-admin").filter((statement) =>
      helpers.actionsOf([statement]).includes("kms:GetPublicKey"),
    );
    expect(inspect).toHaveLength(1);
    expect(helpers.actionsOf(inspect).sort()).toEqual([
      "kms:DescribeKey",
      "kms:GetPublicKey",
    ]);
    expect(JSON.stringify(inspect)).toContain(ADOPTED_ARN);
    // The adopted ARN is literal in IAM and has no Key resource.
    expect(JSON.stringify(resources).includes(ADOPTED_ID)).toBe(true);
  });

  it("holds no KMS management action anywhere and gives Sign to no other role (I2)", () => {
    const policies = Object.values(template.findResources("AWS::IAM::Policy"));
    const signRoles = new Set<string>();
    for (const policy of policies) {
      const statements = policy.Properties.PolicyDocument.Statement as Statement[];
      const actions = helpers.actionsOf(statements);
      for (const forbidden of FORBIDDEN) {
        expect(actions).not.toContain(forbidden);
      }
      expect(JSON.stringify(statements)).not.toMatch(/"kms:\*"/);
      if (actions.includes("kms:Sign")) {
        for (const role of policy.Properties.Roles as { Ref: string }[]) {
          signRoles.add(role.Ref);
        }
      }
    }
    expect([...signRoles].sort()).toEqual(
      ["hml-test-pki-admin", "hml-test-pki-issuer", "hml-test-pki-maintenance"]
        .map((name) => helpers.roleOf(name))
        .sort(),
    );
  });

  it("limits each role's environment to the keys its IAM can sign with", () => {
    const ids = {
      [keyFor("pq-int")[0]]: "11111111-1111-4111-8111-111111111111",
      [keyFor("ec-root")[0]]: "22222222-2222-4222-8222-222222222222",
    };
    const prefix = `arn:aws:kms:${REGION}:${ACCOUNT}:key/`;
    for (const [role, expected] of [
      ["hml-test-pki-admin", ["pq-int", "ec-root", "adopted"]],
      ["hml-test-pki-maintenance", ["pq-int", "ec-root", "adopted"]],
      ["hml-test-pki-issuer", ["pq-int", "adopted"]],
    ] as const) {
      const variables = variablesOf(role);
      expect(render(variables.PKI_KMS_KEY_ARN_PREFIX)).toBe(prefix);
      const entries = render(variables.PKI_KMS_CA_KEYS, ids).split(",");
      expect(entries.map((entry) => entry.split("=")[0])).toEqual([...expected]);
      // Every entry resolves to an ARN the role can Sign with.
      const policy = resolvedPolicyJson(role);
      for (const entry of entries) {
        const keyId = (entry.split("=")[1] as string).split(":")[0] as string;
        const name = entry.split("=")[0] as string;
        if (name === "adopted") {
          expect(policy).toContain(keyId);
        } else {
          expect(policy).toContain(keyFor(name)[0]);
        }
      }
    }
    for (const name of [
      "hml-test-admin",
      "hml-test-consumer",
      "hml-test-recovery",
      "hml-test-retention",
    ]) {
      expect(variablesOf(name)).not.toHaveProperty("PKI_KMS_CA_KEYS");
      expect(variablesOf(name)).not.toHaveProperty("PKI_KMS_KEY_ARN_PREFIX");
    }
  });

  it("renders an environment that loadPkiConfig parses back (round trip)", () => {
    const ids = {
      [keyFor("pq-int")[0]]: "11111111-1111-4111-8111-111111111111",
      [keyFor("ec-root")[0]]: "22222222-2222-4222-8222-222222222222",
    };
    for (const [role, expected] of [
      [
        "hml-test-pki-admin",
        [
          ["pq-int", "ML_DSA_65", "leaves", "stack"],
          ["ec-root", "ECC_NIST_P256", "cas", "stack"],
          ["adopted", "ML_DSA_44", "leaves", "adopted"],
        ],
      ],
      [
        "hml-test-pki-issuer",
        [
          ["pq-int", "ML_DSA_65", "leaves", "stack"],
          ["adopted", "ML_DSA_44", "leaves", "adopted"],
        ],
      ],
    ] as const) {
      const variables = Object.fromEntries(
        Object.entries(variablesOf(role)).map(([name, value]) => [
          name,
          render(value, ids),
        ]),
      );
      const config = loadPkiConfig(variables as never);
      expect(
        config.pkiKmsCaKeys.entries.map((entry) => [
          entry.name,
          entry.keySpec,
          entry.use,
          entry.managed,
        ]),
      ).toEqual(expected);
      expect(config.pkiKmsCaKeys.byName("adopted")?.keyArn).toBe(ADOPTED_ARN);
      expect(config.pkiKmsCaKeys.byName("pq-int")?.keyArn).toBe(
        `arn:aws:kms:${REGION}:${ACCOUNT}:key/${ids[keyFor("pq-int")[0]]}`,
      );
    }
  });

  it("covers RSA and P-384 profiles with the right Sign conditions", () => {
    const rsa = Template.fromStack(
      build({
        pkiKmsCaKeys: [
          { name: "rsa-key", keySpec: "RSA_3072" },
          { name: "p384-key", keySpec: "ECC_NIST_P384" },
        ],
      }),
    );
    const rsaHelpers = templateHelpers(rsa);
    const conditions = rsaHelpers
      .statementsFor(rsaHelpers.roleOf("hml-test-pki-issuer"))
      .filter((statement) =>
        rsaHelpers.actionsOf([statement]).includes("kms:Sign"),
      )
      .map((statement) => statement.Condition);
    expect(conditions).toEqual(
      expect.arrayContaining([
        {
          StringEquals: {
            "kms:MessageType": "DIGEST",
            "kms:SigningAlgorithm": "RSASSA_PKCS1_V1_5_SHA_256",
          },
        },
        {
          StringEquals: {
            "kms:MessageType": "DIGEST",
            "kms:SigningAlgorithm": "ECDSA_SHA_384",
          },
        },
      ]),
    );
  });

  it("adds an info annotation with the cost", () => {
    expect(
      Annotations.fromStack(build({ pkiKmsCaKeys: keys })).findInfo(
        "*",
        Match.stringLikeRegexp("declares 3 KMS keys \\(2 created by this stack, about \\$2/month\\)"),
      ),
    ).toHaveLength(1);
  });

  it("refuses a rate limit above the KMS quota unless the quota is raised", () => {
    expect(() =>
      build({ pkiKmsCaKeys: keys, pkiIssuanceRateLimit: 400, pkiIssuanceBurstLimit: 400 }),
    ).toThrow(/exceeds the KMS signing quota for ECC keys \(300\/s/);
    expect(() =>
      build({
        pkiKmsCaKeys: [{ name: "pq-only", keySpec: "ML_DSA_65" }],
        pkiIssuanceRateLimit: 400,
        pkiIssuanceBurstLimit: 400,
      }),
    ).not.toThrow();
    expect(() =>
      build({
        pkiKmsCaKeys: keys,
        pkiKmsSignRateQuota: 1000,
        pkiIssuanceRateLimit: 400,
        pkiIssuanceBurstLimit: 400,
      }),
    ).not.toThrow();
    expect(() =>
      build({
        pkiKmsCaKeys: keys,
        pkiKmsSignRateQuota: 100,
        pkiIssuanceRateLimit: 400,
        pkiIssuanceBurstLimit: 400,
      }),
    ).toThrow(/exceeds pkiKmsSignRateQuota \(100\/s\)/);
    // Without keys the limit is unchanged.
    expect(() =>
      build({ pkiIssuanceRateLimit: 4000, pkiIssuanceBurstLimit: 4000 }),
    ).not.toThrow();
  });

  it("refuses an adopted key from another account or Region when the stack's resolve", () => {
    const other = (arn: string) => () =>
      build(
        { pkiKmsCaKeys: [{ name: "adopted", keySpec: "ML_DSA_44", keyArn: arn }] },
        { account: ACCOUNT, region: REGION },
      );
    expect(other(ADOPTED_ARN)).not.toThrow();
    expect(other(`arn:aws:kms:eu-west-1:${ACCOUNT}:key/${ADOPTED_ID}`)).toThrow(
      "outside this stack's account and Region",
    );
    expect(other(`arn:aws:kms:${REGION}:999999999999:key/${ADOPTED_ID}`)).toThrow(
      "outside this stack's account and Region",
    );
  });

  describe("worst-case sizes", () => {
    const cert =
      "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012";
    // The S3 bucket name prefix (hml-<env>-truststore) is limited to 37 characters.
    const ENV_NAME_LENGTH = 22;
    const label = (n: number) => "a".repeat(n);
    // ACM domain names are limited to 64 characters.
    const zone = `${label(28)}.example.com`;
    // The OIDC audience, role and role-claim values at the 1,536-byte combined limit.
    const maxOidc = {
      oidcAudience: label(500),
      // Roles are at most 256 characters each: 250 + comma + 49 = 300 bytes.
      oidcAdminRole: ["b".repeat(250), "b".repeat(49)],
      oidcPkiCaAdminRole: ["c".repeat(250), "c".repeat(49)],
      oidcPkiOperatorRole: label(200),
      oidcPkiRootAdminRole: label(200),
      oidcRoleClaim: label(36),
    };
    const heavy = {
      environmentName: "e".repeat(ENV_NAME_LENGTH),
      adminFqdn: `admin.${zone}`,
      apiFqdn: `api.${zone}`,
      consoleFqdn: `console.${zone}`,
      consoleCertificateArn: cert,
      zoneDomain: zone,
      oidcIssuer: `https://login.example.com/${label(80)}/v2.0`,
      oidcSubjectClaim: "sub",
      oidcAdminScope: "hemlig.admin",
      oidcClientId: "console-client",
      adminEdge: "primary",
      edgeCertificateArn: cert,
      adminCanaryFqdn: `admin-canary.${zone}`,
      adminOriginFqdn: `admin-origin.${zone}`,
      apiEdge: "primary",
      apiEdgeCertificateArn: cert,
      apiCanaryFqdn: `api-canary.${zone}`,
      apiOriginFqdn: `api-origin.${zone}`,
      ...maxOidc,
    };
    const keysOf = (count: number) =>
      Array.from({ length: count }, (_, index) => ({
        name: `${"k".repeat(28)}-${String(index).padStart(2, "0")}`,
        keySpec: "RSA_4096",
        use: index % 2 === 0 ? "cas" : "leaves",
      }));
    const guardMessage = /Lambda environment would be about \d+ bytes/;
    const tryBuild = (count: number): Template | Error => {
      try {
        return Template.fromStack(
          build({ ...heavy, pkiKmsCaKeys: keysOf(count) }),
        );
      } catch (error) {
        return error as Error;
      }
    };
    /** A realistic resolved value: tokens at the lengths AWS really produces. */
    const realistic = (
      name: string,
      value: unknown,
      ids: Record<string, string>,
    ): string => {
      if (name.startsWith("PKI_KMS_")) {
        return render(value, ids);
      }
      if (typeof value === "string") {
        return value;
      }
      const lengths: Record<string, number> = {
        CONTROL_TABLE_NAME: 44,
        REVISION_BUCKET_NAME: 63,
        TRUSTSTORE_BUCKET_NAME: 63,
        AUDIT_BUCKET_NAME: 63,
        PKI_BUCKET_NAME: 63,
        PAYLOAD_KMS_KEY_ARN: 90,
        IOT_ENDPOINT: 60,
        EDGE_CLIENT_CERT_SHA256: 259,
      };
      return "x".repeat(lengths[name] ?? 100);
    };

    it("refuses a declaration whose environment would pass 4,096 bytes, and fits just below", () => {
      let fits = 0;
      let built: Template | undefined;
      for (let count = 10; count >= 1; count--) {
        const result = tryBuild(count);
        if (result instanceof Error) {
          expect(result.message).toMatch(guardMessage);
          continue;
        }
        fits = count;
        built = result;
        break;
      }
      expect(fits).toBeGreaterThanOrEqual(1);
      // Just above the allowed count the guard refuses with a clear message.
      if (fits < 10) {
        const above = tryBuild(fits + 1);
        expect(above).toBeInstanceOf(Error);
        expect((above as Error).message).toMatch(guardMessage);
        expect((above as Error).message).toContain("pkiKmsCaKeys");
      }
      // The maximum the guard allows really fits: every PKI function, real token lengths, JSON bytes.
      const template = built as Template;
      const ids: Record<string, string> = {};
      for (const [id] of Object.entries(template.findResources("AWS::KMS::Key"))) {
        ids[id] = "11111111-1111-4111-8111-111111111111";
      }
      for (const name of [
        "hml-" + "e".repeat(ENV_NAME_LENGTH) + "-pki-admin",
        "hml-" + "e".repeat(ENV_NAME_LENGTH) + "-pki-issuer",
        "hml-" + "e".repeat(ENV_NAME_LENGTH) + "-pki-maintenance",
      ]) {
        const entry = Object.values(
          template.findResources("AWS::Lambda::Function"),
        ).find((resource) => resource.Properties.FunctionName === name) as {
          Properties: { Environment: { Variables: Record<string, unknown> } };
        };
        const resolved = Object.fromEntries(
          Object.entries(entry.Properties.Environment.Variables).map(
            ([key, value]) => [key, realistic(key, value, ids)],
          ),
        );
        expect(Buffer.byteLength(JSON.stringify(resolved))).toBeLessThan(4096);
      }
    }, 240_000);

    it("keeps the inline policy of pki-admin under 10,240 characters with ten adopted keys", () => {
      const adopted = Array.from({ length: 10 }, (_, index) => ({
        name: `${"k".repeat(28)}-${String(index).padStart(2, "0")}`,
        keySpec: (
          ["RSA_4096", "ECC_NIST_P384", "ML_DSA_87", "ECC_NIST_P256", "RSA_3072"] as const
        )[index % 5],
        use: index % 2 === 0 ? "cas" : "leaves",
        keyArn: `arn:aws-us-gov:kms:us-gov-west-1:${ACCOUNT}:key/${ADOPTED_ID.replace(/^eb7df88a/, `0000000${index}`.slice(-8))}`,
      }));
      const big = Template.fromStack(
        build(
          { pkiKmsCaKeys: adopted },
          { account: ACCOUNT, region: "us-gov-west-1" },
        ),
      );
      const bigHelpers = templateHelpers(big);
      const inline = JSON.stringify(
        bigHelpers.statementsFor(bigHelpers.roleOf("hml-test-pki-admin")),
      ).replace(/\s/g, "");
      expect(inline.length).toBeLessThan(10240);
    }, 120_000);
  });
});
