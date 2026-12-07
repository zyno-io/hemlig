import { CfnOutput, CustomResource, Duration, Stack, Token } from "aws-cdk-lib";
import * as acm from "aws-cdk-lib/aws-certificatemanager";
import * as apigatewayv2 from "aws-cdk-lib/aws-apigatewayv2";
import * as cloudfront from "aws-cdk-lib/aws-cloudfront";
import * as origins from "aws-cdk-lib/aws-cloudfront-origins";
import * as cloudwatch from "aws-cdk-lib/aws-cloudwatch";
import * as iam from "aws-cdk-lib/aws-iam";
import type * as lambda from "aws-cdk-lib/aws-lambda";
import * as route53 from "aws-cdk-lib/aws-route53";
import * as route53Targets from "aws-cdk-lib/aws-route53-targets";
import * as s3 from "aws-cdk-lib/aws-s3";
import { Provider } from "aws-cdk-lib/custom-resources";
import { Construct } from "constructs";
import type { EdgeMode } from "./config";
import { relativeRecordName } from "./dns";

/** Key prefix of the edge CA objects in the truststore bucket. Distinct from the identity truststores. */
export const EDGE_TRUSTSTORE_KEY_PREFIX = "edge";

/**
 * CloudFront refuses `Authorization` in an origin request policy: it can reach
 * the origin only through the cache policy. The managed CachingDisabled policy
 * has no headers, so the admin edge uses its own policy that keeps the
 * Authorization header in the cache key (a response is never shared between
 * tokens) with a zero default TTL and a one-second ceiling. Handlers send
 * `Cache-Control: no-store`, so nothing is cached in practice.
 */
export const ADMIN_EDGE_CACHE_KEY_HEADERS: readonly string[] = ["Authorization"];

/**
 * The other headers CloudFront forwards to the admin origin. With
 * Authorization, an origin request policy and a cache policy together allow ten
 * headers at most, and `Host` is deliberately absent: CloudFront must send the
 * origin domain so API Gateway selects the edge-only domain. The last entry is
 * added by CloudFront itself; the normalizer is the only reader.
 */
export const ADMIN_EDGE_ORIGIN_HEADERS: readonly string[] = [
  "Content-Type",
  "Accept",
  "Idempotency-Key",
  "If-Match",
  "If-None-Match",
  "Origin",
  "Access-Control-Request-Method",
  "Access-Control-Request-Headers",
  "CloudFront-Viewer-Address",
];

/**
 * CloudFront would otherwise cache these status codes for ten seconds by
 * default. The cache key carries no Authorization, so a cached 401/403 could be
 * served to another caller.
 */
const UNCACHED_ERROR_STATUSES = [
  400, 403, 404, 405, 414, 416, 500, 501, 502, 503, 504,
] as const;

export interface EdgeClientCertificateProps {
  readonly environmentName: string;
  readonly generation: number;
  readonly truststoreBucket: s3.IBucket;
  /** The custom-resource Lambda (src/handlers/edge-certificate.ts). */
  readonly handler: lambda.IFunction;
}

/**
 * The one-shot edge client certificate: its ACM ARN (us-east-1), the truststore
 * object holding the edge CA, and the leaf fingerprints the Lambdas accept.
 */
export class EdgeClientCertificate extends Construct {
  public readonly certificateArn: string;
  public readonly truststoreKey: string;
  public readonly truststoreVersion: string;
  /** Comma-separated lowercase hex SHA-256 fingerprints: the current leaf, then the previous one. */
  public readonly clientCertSha256List: string;

  public constructor(
    scope: Construct,
    id: string,
    props: EdgeClientCertificateProps,
  ) {
    super(scope, id);
    const stack = Stack.of(this);
    // ImportCertificate has no resource ARN to scope for a new certificate.
    props.handler.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "acm:ImportCertificate",
          "acm:AddTagsToCertificate",
          "acm:DeleteCertificate",
        ],
        resources: [
          stack.formatArn({
            service: "acm",
            region: "us-east-1",
            resource: "certificate",
            resourceName: "*",
          }),
        ],
      }),
    );
    // The edge CA lives under edge/ and nowhere else. Identity truststores
    // (truststores/) and the PKI buckets are out of this role's reach.
    props.handler.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["s3:GetObject", "s3:PutObject"],
        resources: [
          props.truststoreBucket.arnForObjects(`${EDGE_TRUSTSTORE_KEY_PREFIX}/*`),
        ],
      }),
    );
    const provider = new Provider(this, "Provider", {
      onEventHandler: props.handler,
    });
    const resource = new CustomResource(this, "Resource", {
      serviceToken: provider.serviceToken,
      resourceType: "Custom::HemligEdgeCertificate",
      properties: {
        Generation: String(props.generation),
        TruststoreBucket: props.truststoreBucket.bucketName,
        TruststoreKeyPrefix: EDGE_TRUSTSTORE_KEY_PREFIX,
        EnvironmentName: props.environmentName,
      },
    });
    this.certificateArn = resource.getAttString("CertificateArn");
    this.truststoreKey = resource.getAttString("TruststoreKey");
    this.truststoreVersion = resource.getAttString("TruststoreVersion");
    this.clientCertSha256List = resource.getAttString("ClientCertSha256List");
  }
}

export interface AdminEdgeProps {
  readonly prefix: string;
  readonly mode: EdgeMode;
  readonly zone: route53.IHostedZone;
  readonly zoneDomain: string;
  readonly adminFqdn: string;
  readonly canaryFqdn?: string;
  readonly originFqdn: string;
  /** ACM certificate ARN in us-east-1 served to viewers. */
  readonly viewerCertificateArn: string;
  readonly truststoreBucket: s3.IBucket;
  readonly edgeCertificate: EdgeClientCertificate;
  readonly api: apigatewayv2.IHttpApi;
  readonly stage: apigatewayv2.IHttpStage;
}

/**
 * The admin plane's three layers: the CloudFront distribution viewers reach,
 * the edge-only API Gateway domain (mTLS truststore = the edge CA, nothing
 * else), and the existing HTTP API behind it. The legacy `adminFqdn` API
 * Gateway domain is untouched and stays as rollback.
 */
export class AdminEdge extends Construct {
  public readonly distribution: cloudfront.Distribution;
  public readonly originDomain: apigatewayv2.DomainName;

  public constructor(scope: Construct, id: string, props: AdminEdgeProps) {
    super(scope, id);
    const stack = Stack.of(this);

    const originCertificate = new acm.Certificate(this, "OriginCertificate", {
      domainName: props.originFqdn,
      validation: acm.CertificateValidation.fromDns(props.zone),
    });
    this.originDomain = new apigatewayv2.DomainName(this, "OriginDomain", {
      domainName: props.originFqdn,
      certificate: originCertificate,
      securityPolicy: apigatewayv2.SecurityPolicy.TLS_1_2,
      // The whole truststore is the one-shot edge CA (and, during a rotation
      // overlap, its predecessor). Pinned to the exact object version.
      mtls: {
        bucket: props.truststoreBucket,
        key: props.edgeCertificate.truststoreKey,
        version: props.edgeCertificate.truststoreVersion,
      },
    });
    new apigatewayv2.ApiMapping(this, "OriginMapping", {
      api: props.api,
      domainName: this.originDomain,
      stage: props.stage,
    });

    const aliases = [
      ...(props.mode === "primary" ? [props.adminFqdn] : []),
      ...(props.canaryFqdn === undefined ? [] : [props.canaryFqdn]),
    ];
    const originRequestPolicy = new cloudfront.OriginRequestPolicy(
      this,
      "OriginRequestPolicy",
      {
        originRequestPolicyName: `${props.prefix}-admin-edge`,
        headerBehavior: cloudfront.OriginRequestHeaderBehavior.allowList(
          ...ADMIN_EDGE_ORIGIN_HEADERS,
        ),
        queryStringBehavior: cloudfront.OriginRequestQueryStringBehavior.all(),
        cookieBehavior: cloudfront.OriginRequestCookieBehavior.none(),
      },
    );
    const cachePolicy = new cloudfront.CachePolicy(this, "CachePolicy", {
      cachePolicyName: `${props.prefix}-admin-edge`,
      comment: "No caching; Authorization is part of the cache key",
      minTtl: Duration.seconds(0),
      defaultTtl: Duration.seconds(0),
      maxTtl: Duration.seconds(1),
      headerBehavior: cloudfront.CacheHeaderBehavior.allowList(
        ...ADMIN_EDGE_CACHE_KEY_HEADERS,
      ),
      queryStringBehavior: cloudfront.CacheQueryStringBehavior.all(),
      cookieBehavior: cloudfront.CacheCookieBehavior.none(),
      enableAcceptEncodingGzip: false,
      enableAcceptEncodingBrotli: false,
    });
    this.distribution = new cloudfront.Distribution(this, "Distribution", {
      comment: `${props.prefix} admin API edge`,
      defaultBehavior: {
        origin: new origins.HttpOrigin(props.originFqdn, {
          protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY,
          originSslProtocols: [cloudfront.OriginSslPolicy.TLS_V1_2],
          readTimeout: Duration.seconds(30),
        }),
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.HTTPS_ONLY,
        allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
        cachePolicy,
        originRequestPolicy,
        compress: false,
      },
      domainNames: aliases,
      certificate: acm.Certificate.fromCertificateArn(
        this,
        "ViewerCertificate",
        props.viewerCertificateArn,
      ),
      minimumProtocolVersion: cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021,
      // HTTP/3 stays off until spike S1j shows it negotiates a hybrid group.
      httpVersion: cloudfront.HttpVersion.HTTP2,
      errorResponses: UNCACHED_ERROR_STATUSES.map((httpStatus) => ({
        httpStatus,
        ttl: Duration.seconds(0),
      })),
    });
    // Origin mTLS: the L2 construct has no field for it.
    (
      this.distribution.node.defaultChild as cloudfront.CfnDistribution
    ).addPropertyOverride(
      "DistributionConfig.Origins.0.CustomOriginConfig.OriginMtlsConfig",
      { ClientCertificateArn: props.edgeCertificate.certificateArn },
    );

    if (props.canaryFqdn !== undefined) {
      const target = route53.RecordTarget.fromAlias(
        new route53Targets.CloudFrontTarget(this.distribution),
      );
      const recordName = relativeRecordName(props.canaryFqdn, props.zoneDomain);
      new route53.ARecord(this, "CanaryAliasA", {
        zone: props.zone,
        recordName,
        target,
      });
      new route53.AaaaRecord(this, "CanaryAliasAAAA", {
        zone: props.zone,
        recordName,
        target,
      });
    }

    // DaysToExpiry is published in the certificate's region. A stack elsewhere
    // cannot alarm on it from here; the deploying guide covers that case.
    if (!Token.isUnresolved(stack.region) && stack.region === "us-east-1") {
      new cloudwatch.Alarm(this, "EdgeCertificateExpiry", {
        alarmName: `${props.prefix}-edge-certificate-expiry`,
        alarmDescription:
          "The edge client certificate expires soon. Bump edgeCertificateGeneration and redeploy.",
        metric: new cloudwatch.Metric({
          namespace: "AWS/CertificateManager",
          metricName: "DaysToExpiry",
          dimensionsMap: { CertificateArn: props.edgeCertificate.certificateArn },
          statistic: "Minimum",
          period: Duration.days(1),
        }),
        threshold: 90,
        evaluationPeriods: 1,
        comparisonOperator: cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD,
        treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
      });
    }

    new CfnOutput(this, "AdminEdgeDistributionDomain", {
      value: this.distribution.distributionDomainName,
    });
    if (props.canaryFqdn !== undefined) {
      new CfnOutput(this, "AdminEdgeCanaryUrl", {
        value: `https://${props.canaryFqdn}`,
      });
    }
    new CfnOutput(this, "AdminEdgeOriginUrl", {
      value: `https://${props.originFqdn}`,
    });
    new CfnOutput(this, "EdgeClientCertificateArn", {
      value: props.edgeCertificate.certificateArn,
    });
  }
}
