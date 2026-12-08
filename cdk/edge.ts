import {
  ArnFormat,
  Aws,
  CfnCondition,
  CustomResource,
  Duration,
  Fn,
  Stack,
} from "aws-cdk-lib";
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

/** Tag values and keys that mark an ACM certificate as this stack's edge client. */
export const EDGE_CERTIFICATE_TAGS = {
  purpose: "hemlig:purpose",
  environment: "hemlig:environment",
  generation: "hemlig:generation",
} as const;
export const EDGE_CERTIFICATE_PURPOSE = "edge-client";

/**
 * CloudFront refuses `Authorization` in an origin request policy: it can reach
 * the origin only through the cache policy. The managed CachingDisabled policy
 * has no headers, so the admin edge uses its own policy whose cache key carries
 * the Authorization header (a response is never shared between tokens), with a
 * zero default TTL and a one-second ceiling. Handlers send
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
 * CloudFront caches error statuses for ten seconds by default, regardless of
 * the cache policy's TTLs. Zero keeps even a transient 4xx or 5xx from being
 * replayed to the next request.
 */
const UNCACHED_ERROR_STATUSES = [
  400, 403, 404, 405, 414, 416, 500, 501, 502, 503, 504,
] as const;

export interface EdgeClientCertificateProps {
  readonly environmentName: string;
  /** The edge-only origin domain: the leaf's DNS SAN is `edge-client.<it>`. */
  readonly originFqdn: string;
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
  /** The custom-resource Lambda, for grants that belong to resources built from it. */
  public readonly handler: lambda.IFunction;
  /** The one Provider's token, shared by every custom resource this Lambda serves. */
  public readonly serviceToken: string;

  public constructor(
    scope: Construct,
    id: string,
    props: EdgeClientCertificateProps,
  ) {
    super(scope, id);
    this.handler = props.handler;
    const stack = Stack.of(this);
    const certificates = stack.formatArn({
      service: "acm",
      region: "us-east-1",
      resource: "certificate",
      resourceName: "*",
    });
    const tags = EDGE_CERTIFICATE_TAGS;
    // A new import has no ARN yet, so its scope is the tags it is created
    // with: exactly this purpose and environment, and no other tag keys.
    // (ImportCertificate of a new certificate also needs AddTagsToCertificate.)
    props.handler.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["acm:ImportCertificate", "acm:AddTagsToCertificate"],
        resources: [certificates],
        conditions: {
          StringEquals: {
            [`aws:RequestTag/${tags.purpose}`]: EDGE_CERTIFICATE_PURPOSE,
            [`aws:RequestTag/${tags.environment}`]: props.environmentName,
          },
          "ForAllValues:StringEquals": {
            "aws:TagKeys": [tags.purpose, tags.environment, tags.generation],
          },
        },
      }),
    );
    // Deleting reaches only certificates already carrying this stack's tags.
    props.handler.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["acm:DeleteCertificate"],
        resources: [certificates],
        conditions: {
          StringEquals: {
            [`aws:ResourceTag/${tags.purpose}`]: EDGE_CERTIFICATE_PURPOSE,
            [`aws:ResourceTag/${tags.environment}`]: props.environmentName,
          },
        },
      }),
    );
    // Read-only, and deliberately without the tag condition: under a
    // ResourceTag condition a certificate that no longer exists is answered
    // with AccessDenied, which hides "gone". The handler checks the tags
    // itself before it trusts or deletes anything.
    props.handler.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["acm:GetCertificate", "acm:ListTagsForCertificate"],
        resources: [certificates],
      }),
    );
    // The edge CA bundles live under edge/ and nowhere else. Identity
    // truststores (truststores/) and the PKI buckets are out of this role's
    // reach. Reads are HeadObject on a key the handler just derived; the role
    // needs no ListBucket.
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
    this.serviceToken = provider.serviceToken;
    const resource = new CustomResource(this, "Resource", {
      serviceToken: provider.serviceToken,
      resourceType: "Custom::HemligEdgeCertificate",
      properties: {
        Generation: String(props.generation),
        TruststoreBucket: props.truststoreBucket.bucketName,
        TruststoreKeyPrefix: EDGE_TRUSTSTORE_KEY_PREFIX,
        EnvironmentName: props.environmentName,
        OriginFqdn: props.originFqdn,
      },
    });
    // Bundles are written to the bucket, so the resource follows it on create
    // and goes before it on delete.
    resource.node.addDependency(props.truststoreBucket);
    // The ARN is the resource's physical ID (Ref). On a rollback of a replaced
    // resource CloudFormation restores the physical ID but leaves Fn::GetAtt on
    // the failed mint's response, so nothing may read this resource's
    // attributes: the key, version and fingerprints come from the reader below.
    this.certificateArn = resource.ref;
    // Updated in place under a constant physical ID, so CloudFormation rolls it
    // back with its old properties (the old ARN) and its attributes always
    // describe the certificate the stack actually holds.
    const reader = new CustomResource(this, "TruststoreReader", {
      serviceToken: provider.serviceToken,
      resourceType: "Custom::HemligEdgeTruststore",
      properties: {
        CertificateArn: resource.ref,
        TruststoreBucket: props.truststoreBucket.bucketName,
        TruststoreKeyPrefix: EDGE_TRUSTSTORE_KEY_PREFIX,
      },
    });
    reader.node.addDependency(props.truststoreBucket);
    this.truststoreKey = reader.getAttString("TruststoreKey");
    this.truststoreVersion = reader.getAttString("TruststoreVersion");
    this.clientCertSha256List = reader.getAttString("ClientCertSha256List");
  }
}

interface OriginDomainProps {
  readonly zone: route53.IHostedZone;
  readonly zoneDomain: string;
  readonly originFqdn: string;
  readonly truststoreBucket: s3.IBucket;
  readonly edgeCertificate: EdgeClientCertificate;
  readonly api: apigatewayv2.IHttpApi;
  readonly stage: apigatewayv2.IHttpStage;
  /**
   * Resources the origin mapping must follow. The consumer plane lists its
   * Lambdas here: the mapping is what lets edge traffic reach them, so they
   * must already hold the edge mode and certificate fingerprint. The admin
   * plane leaves this unset to keep its dependency graph as it was.
   */
  readonly mappingDependsOn?: readonly Construct[];
}

interface OriginDomainResources {
  readonly originDomain: apigatewayv2.DomainName;
  readonly originMapping: apigatewayv2.ApiMapping;
  readonly originReady: CustomResource;
  readonly originRecord: route53.ARecord;
}

/**
 * The edge-only API Gateway origin domain and everything that must surround it:
 * certificate, the two waiters, mapping and the IPv4 alias. Child IDs are part
 * of the logical IDs of the deployed admin edge: do not rename them.
 */
const addOriginDomain = (
  scope: Construct,
  props: OriginDomainProps,
): OriginDomainResources => {
  const stack = Stack.of(scope);
  const originCertificate = new acm.Certificate(scope, "OriginCertificate", {
    domainName: props.originFqdn,
    validation: acm.CertificateValidation.fromDns(props.zone),
  });
  // Both waiters are the same custom resource type with the same
  // properties, so each is updated exactly when the truststore changes.
  props.edgeCertificate.handler.addToRolePolicy(
    new iam.PolicyStatement({
      actions: ["apigateway:GET"],
      resources: [
        stack.formatArn({
          service: "apigateway",
          account: "",
          resource: "/domainnames",
          resourceName: props.originFqdn,
          arnFormat: ArnFormat.NO_RESOURCE_NAME,
        }),
      ],
    }),
  );
  const originWaiter = (
    waiterId: string,
    role: "before-domain" | "after-domain",
  ): CustomResource =>
    new CustomResource(scope, waiterId, {
      serviceToken: props.edgeCertificate.serviceToken,
      resourceType: "Custom::HemligEdgeOriginReady",
      properties: {
        DomainName: props.originFqdn,
        // Only here so the resource is updated whenever the truststore changes.
        TruststoreUri: `s3://${props.truststoreBucket.bucketName}/${props.edgeCertificate.truststoreKey}`,
        TruststoreVersion: props.edgeCertificate.truststoreVersion,
        // Selects the constant physical ID, so each updates in place.
        Role: role,
      },
    });
  // Before the domain: forward it finds the domain idle and returns at once;
  // on a rollback (which follows the forward dependency order) it is reverted
  // before the domain and waits out the forward truststore update. A fresh
  // stack has no domain yet, which the handler treats as ready.
  const originIdle = originWaiter("OriginIdle", "before-domain");
  const originDomain = new apigatewayv2.DomainName(scope, "OriginDomain", {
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
  originDomain.node.addDependency(originIdle);
  const originMapping = new apigatewayv2.ApiMapping(scope, "OriginMapping", {
    api: props.api,
    domainName: originDomain,
    stage: props.stage,
  });
  if (props.mappingDependsOn !== undefined) {
    originMapping.node.addDependency(...props.mappingDependsOn);
  }
  // The after-domain waiter: it holds the deployment until the domain is
  // AVAILABLE again, so CloudFront switches only then. See the comment at
  // addDependency for why a before-domain twin exists too.
  const originReady = originWaiter("OriginReady", "after-domain");
  originReady.node.addDependency(originDomain, originMapping);
  // Without this record CloudFront cannot resolve its origin and answers 502
  // to every request. IPv4 only: CloudFront reaches the origin over IPv4.
  const originRecord = new route53.ARecord(scope, "OriginAlias", {
    zone: props.zone,
    recordName: relativeRecordName(props.originFqdn, props.zoneDomain),
    target: route53.RecordTarget.fromAlias(
      new route53Targets.ApiGatewayv2DomainProperties(
        originDomain.regionalDomainName,
        originDomain.regionalHostedZoneId,
      ),
    ),
  });
  return { originDomain, originMapping, originReady, originRecord };
};

/** The canary name gets both A and AAAA records, unlike the plane's own FQDN. */
const addCanaryRecords = (
  scope: Construct,
  props: { readonly zone: route53.IHostedZone; readonly zoneDomain: string },
  distribution: cloudfront.IDistribution,
  canaryFqdn: string,
): void => {
  const target = route53.RecordTarget.fromAlias(
    new route53Targets.CloudFrontTarget(distribution),
  );
  const recordName = relativeRecordName(canaryFqdn, props.zoneDomain);
  new route53.ARecord(scope, "CanaryAliasA", {
    zone: props.zone,
    recordName,
    target,
  });
  new route53.AaaaRecord(scope, "CanaryAliasAAAA", {
    zone: props.zone,
    recordName,
    target,
  });
};

/**
 * DaysToExpiry is published in the certificate's region (us-east-1). A
 * CloudFormation condition, not a synth-time check, because the reference
 * app synthesizes with an unresolved region. In any other region the alarm
 * is not created; the deploying guide covers that case.
 */
const addCertificateExpiryAlarm = (
  scope: Construct,
  props: {
    readonly alarmName: string;
    readonly alarmDescription: string;
    readonly certificateArn: string;
  },
): void => {
  const inUsEast1 = new CfnCondition(scope, "EdgeCertificateInUsEast1", {
    expression: Fn.conditionEquals(Aws.REGION, "us-east-1"),
  });
  const expiry = new cloudwatch.Alarm(scope, "EdgeCertificateExpiry", {
    alarmName: props.alarmName,
    alarmDescription: props.alarmDescription,
    metric: new cloudwatch.Metric({
      namespace: "AWS/CertificateManager",
      metricName: "DaysToExpiry",
      dimensionsMap: { CertificateArn: props.certificateArn },
      statistic: "Minimum",
      period: Duration.days(1),
    }),
    threshold: 90,
    evaluationPeriods: 1,
    comparisonOperator: cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD,
    treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
  });
  (expiry.node.defaultChild as cloudwatch.CfnAlarm).cfnOptions.condition =
    inUsEast1;
};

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
  /**
   * The Lambdas that must already accept the edge leaf before CloudFront
   * presents it: the distribution is updated only after all of them.
   */
  readonly originConsumers: readonly lambda.IFunction[];
}

/**
 * Headers CloudFront forwards to the consumer origin: the seven the handlers
 * read. `Client-Cert` is the viewer's certificate, which CloudFront sets
 * itself under passthrough viewer mTLS (and overwrites a viewer-sent value).
 * Deliberately absent: `Host` (CloudFront must send the origin domain so API
 * Gateway selects the edge-only domain), `Client-Cert-Chain` (leaves are signed
 * directly by the root; dropping it keeps a client-chosen chain out of the
 * 10 KB header quota) and every other `CloudFront-Viewer-*` header.
 */
export const API_EDGE_ORIGIN_HEADERS: readonly string[] = [
  "Content-Type",
  "Accept",
  "Idempotency-Key",
  "If-Match",
  "If-None-Match",
  "Client-Cert",
  "CloudFront-Viewer-Address",
];

/** CloudFormation `ViewerMtlsConfig.Mode` literal (allowed values: required | optional | passthrough). */
export const API_EDGE_VIEWER_MTLS_MODE = "passthrough";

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

    const { originDomain, originMapping, originReady, originRecord } =
      addOriginDomain(this, props);
    this.originDomain = originDomain;

    // adminFqdn is an alias in every mode, so moving between parallel and
    // primary changes DNS only and never the distribution's alias list. The
    // viewer certificate must therefore cover adminFqdn (and the canary) from
    // parallel onward; CloudFront rejects the deployment otherwise. SANs are
    // not readable at synth, so the deploying guide has the check.
    const aliases = [
      props.adminFqdn,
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

    // CloudFront switches to a new client certificate only after the origin
    // domain trusts it and the record and mapping exist, and after every admin
    // Lambda accepts its fingerprint. A rotation is a CloudFormation
    // replacement: the new bundle trusts the new CA and the old one, the old
    // certificate is deleted only in cleanup after the whole update succeeded,
    // and a rollback deletes the new one while everything reverts. The reader
    // (not the certificate resource) supplies the trust values, so the revert
    // is complete: see EdgeClientCertificate.
    //
    // The origin domain is also UPDATING after a truststore change, and API
    // Gateway refuses every client certificate for about a minute while it is,
    // yet CloudFormation reports the domain updated at once. Two waiters cover
    // this. A CloudFormation UPDATE rollback walks the SAME dependency order as
    // the forward update (only cleanup deletes run in reverse), so:
    // - OriginIdle (before the domain) is reverted before the domain: it waits
    //   out the in-flight forward truststore update, so the domain's revert
    //   never fails with "There is already an update in progress".
    // - OriginReady (after the domain) is forward-updated after the domain, so
    //   CloudFront switches only once the domain is AVAILABLE again, and is
    //   reverted after the domain, so it waits out the revert before the
    //   distribution reverts.
    this.distribution.node.addDependency(
      this.originDomain,
      originMapping,
      originReady,
      originRecord,
      ...props.originConsumers,
    );

    if (props.canaryFqdn !== undefined) {
      addCanaryRecords(this, props, this.distribution, props.canaryFqdn);
    }
    addCertificateExpiryAlarm(this, {
      alarmName: `${props.prefix}-edge-certificate-expiry`,
      alarmDescription:
        "The edge client certificate expires soon. Bump edgeCertificateGeneration and redeploy.",
      certificateArn: props.edgeCertificate.certificateArn,
    });
  }
}

export interface ConsumerEdgeProps {
  readonly prefix: string;
  readonly mode: EdgeMode;
  readonly zone: route53.IHostedZone;
  readonly zoneDomain: string;
  readonly apiFqdn: string;
  readonly canaryFqdn?: string;
  readonly originFqdn: string;
  /** ACM certificate ARN in us-east-1 served to viewers. */
  readonly viewerCertificateArn: string;
  readonly truststoreBucket: s3.IBucket;
  /** The consumer plane's own edge client certificate, not the admin plane's. */
  readonly edgeCertificate: EdgeClientCertificate;
  readonly api: apigatewayv2.IHttpApi;
  readonly stage: apigatewayv2.IHttpStage;
  /**
   * The consumer, identity-rotation and pki-issuer Lambdas. They must hold the
   * edge mode and certificate fingerprint before the origin mapping exists and
   * before CloudFront presents the certificate: a Lambda still in "off" would
   * read the edge certificate as the caller's.
   */
  readonly originConsumers: readonly lambda.IFunction[];
}

/**
 * The consumer plane's layers: a CloudFront distribution with passthrough
 * viewer mTLS (the viewer certificate reaches the origin in `Client-Cert`),
 * the edge-only API Gateway domain (truststore = this plane's edge CA, nothing
 * else), and the existing consumer HTTP API behind it. The legacy `apiFqdn`
 * API Gateway domain is untouched and stays as rollback.
 */
export class ConsumerEdge extends Construct {
  public readonly distribution: cloudfront.Distribution;
  public readonly originDomain: apigatewayv2.DomainName;

  public constructor(scope: Construct, id: string, props: ConsumerEdgeProps) {
    super(scope, id);
    const { originDomain, originMapping, originReady, originRecord } =
      addOriginDomain(this, {
        ...props,
        mappingDependsOn: props.originConsumers,
      });
    this.originDomain = originDomain;

    // apiFqdn is an alias in every mode (and never has an AAAA record), so
    // moving between parallel and primary changes DNS only.
    const aliases = [
      props.apiFqdn,
      ...(props.canaryFqdn === undefined ? [] : [props.canaryFqdn]),
    ];
    const originRequestPolicy = new cloudfront.OriginRequestPolicy(
      this,
      "OriginRequestPolicy",
      {
        originRequestPolicyName: `${props.prefix}-api-edge`,
        headerBehavior: cloudfront.OriginRequestHeaderBehavior.allowList(
          ...API_EDGE_ORIGIN_HEADERS,
        ),
        queryStringBehavior: cloudfront.OriginRequestQueryStringBehavior.all(),
        cookieBehavior: cloudfront.OriginRequestCookieBehavior.none(),
      },
    );
    this.distribution = new cloudfront.Distribution(this, "Distribution", {
      comment: `${props.prefix} consumer API edge`,
      defaultBehavior: {
        origin: new origins.HttpOrigin(props.originFqdn, {
          protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY,
          originSslProtocols: [cloudfront.OriginSslPolicy.TLS_V1_2],
          readTimeout: Duration.seconds(30),
        }),
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.HTTPS_ONLY,
        allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
        // Never a custom policy with a nonzero TTL: the caller's identity is
        // not part of the cache key.
        cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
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
    const cfnDistribution = this.distribution.node
      .defaultChild as cloudfront.CfnDistribution;
    // Origin mTLS and viewer mTLS: the L2 construct has no field for either.
    // Passthrough asks the viewer for a certificate without validating it at
    // the edge, and CloudFront then sets Client-Cert from the handshake. The
    // origin request policy forwards that header, so it must never be
    // attached to a distribution without this override.
    cfnDistribution.addPropertyOverride(
      "DistributionConfig.Origins.0.CustomOriginConfig.OriginMtlsConfig",
      { ClientCertificateArn: props.edgeCertificate.certificateArn },
    );
    cfnDistribution.addPropertyOverride("DistributionConfig.ViewerMtlsConfig", {
      Mode: API_EDGE_VIEWER_MTLS_MODE,
    });

    // The same ordering as the admin edge (see AdminEdge), and the three
    // Lambdas first, so no request reaches one that is still in "off".
    this.distribution.node.addDependency(
      originDomain,
      originMapping,
      originReady,
      originRecord,
      ...props.originConsumers,
    );

    if (props.canaryFqdn !== undefined) {
      addCanaryRecords(this, props, this.distribution, props.canaryFqdn);
    }
    addCertificateExpiryAlarm(this, {
      alarmName: `${props.prefix}-api-edge-certificate-expiry`,
      alarmDescription:
        "The consumer API edge client certificate expires soon. Bump apiEdgeCertificateGeneration and redeploy.",
      certificateArn: props.edgeCertificate.certificateArn,
    });
  }
}
