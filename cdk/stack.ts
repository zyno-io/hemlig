import { existsSync, readFileSync } from "node:fs";
import * as path from "node:path";
import {
  Annotations,
  Arn,
  CfnOutput,
  Duration,
  Fn,
  RemovalPolicy,
  DefaultStackSynthesizer,
  Stack,
  type StackProps,
  Tags,
  Token,
} from "aws-cdk-lib";
import * as acm from "aws-cdk-lib/aws-certificatemanager";
import * as apigateway from "aws-cdk-lib/aws-apigateway";
import * as apigatewayv2 from "aws-cdk-lib/aws-apigatewayv2";
import { HttpJwtAuthorizer } from "aws-cdk-lib/aws-apigatewayv2-authorizers";
import { HttpLambdaIntegration } from "aws-cdk-lib/aws-apigatewayv2-integrations";
import * as cloudfront from "aws-cdk-lib/aws-cloudfront";
import * as cloudwatch from "aws-cdk-lib/aws-cloudwatch";
import * as origins from "aws-cdk-lib/aws-cloudfront-origins";
import * as dynamodb from "aws-cdk-lib/aws-dynamodb";
import * as events from "aws-cdk-lib/aws-events";
import * as eventTargets from "aws-cdk-lib/aws-events-targets";
import * as iam from "aws-cdk-lib/aws-iam";
import * as iot from "aws-cdk-lib/aws-iot";
import * as kms from "aws-cdk-lib/aws-kms";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as lambdaEventSources from "aws-cdk-lib/aws-lambda-event-sources";
import { NodejsFunction } from "aws-cdk-lib/aws-lambda-nodejs";
import * as logs from "aws-cdk-lib/aws-logs";
import * as route53 from "aws-cdk-lib/aws-route53";
import * as route53Targets from "aws-cdk-lib/aws-route53-targets";
import * as s3 from "aws-cdk-lib/aws-s3";
import * as s3deploy from "aws-cdk-lib/aws-s3-deployment";
import * as sqs from "aws-cdk-lib/aws-sqs";
import {
  AwsCustomResource,
  AwsCustomResourcePolicy,
  PhysicalResourceId,
} from "aws-cdk-lib/custom-resources";
import type { Construct } from "constructs";
import {
  assertApiThrottle,
  assertEdgeConfig,
  assertPkiIssuanceThrottle,
  assertPkiKmsCaKeys,
  assertPkiKmsSignRateQuota,
  kmsKeyUse,
  type PkiKmsCaKeySpec,
  DEFAULT_PKI_ISSUANCE_BURST_LIMIT,
  DEFAULT_PKI_ISSUANCE_RATE_LIMIT,
  isUsEast1CertificateArn,
  DEFAULT_API_BURST_LIMIT,
  DEFAULT_API_RATE_LIMIT,
  DEFAULT_EDGE_CERTIFICATE_GENERATION,
  resolveOidcDefaults,
  type DeploymentConfig,
} from "./config";
import { consoleRuntimeConfig } from "./console-runtime-config";
import { relativeRecordName } from "./dns";
import {
  AdminEdge,
  ConsumerEdge,
  EdgeClientCertificate,
} from "./edge";
import { asList, joinEnv } from "./oidc";

const workflowDueIndex = "workflow-due";
const retentionDueIndex = "retention-due";
const catalogPathIndex = "catalog-path";
const consumerDirectoryIndex = "consumer-directory";
const consumerIdentityIndex = "consumer-identity";
const secretRevisionIndex = "secret-revision";
const auditPrefix = "audit";
const truststoreKeyPrefix = "truststores";
const pkiDirectoryIndex = "pki-directory";
const pkiCrlKeyPrefix = "crl";
const pkiMetricNamespace = "Hemlig/PKI";

// PKI roles own PKI_* items and nothing in the identity plane. Item-level
// authorization is by dynamodb:LeadingKeys. ForAllValues is vacuously true when
// the key is absent from the request (Scan, PartiQL), so PKI roles are never
// granted those actions.
const pkiItemKeys = "PKI_*";
const identityWritePrefixes = [
  "IDENTITY#*",
  "CONSUMER#*",
  "AGENT_GRANT#*",
  "TRUSTSTORE#*",
  "SYSTEM#*",
  "ENROLLMENT#*",
  "BOOTSTRAP#*",
];
/**
 * Key attributes of every GSI on the control table except `pki-directory`. IAM restricts
 * `dynamodb:LeadingKeys` but not attributes, so without a deny on these a PKI role could write a `PKI_*` item that
 * joins an existing index (and break its consumer). The stack test asserts this list matches the table.
 */
export const existingIndexKeyAttributes = [
  "workflowDuePk",
  "workflowDueSk",
  "consumerDirectoryPk",
  "consumerDirectorySk",
  "identityConsumerPk",
  "identityConsumerSk",
  "revisionPk",
  "revisionSk",
  "catalogPk",
  "catalogSk",
  "retentionDuePk",
  "retentionDueSk",
];
// BatchWriteItem can put a row carrying index attributes too, so it is denied alongside Put and Update.
const attributeWriteActions = [
  "dynamodb:PutItem",
  "dynamodb:UpdateItem",
  "dynamodb:BatchWriteItem",
];
const pkiDirectoryAttributes = ["pkiDirectoryPk", "pkiDirectorySk"];
const itemWriteActions = [
  "dynamodb:PutItem",
  "dynamodb:UpdateItem",
  "dynamodb:DeleteItem",
  "dynamodb:BatchWriteItem",
];

export class HemligStack extends Stack {
  private readonly tracing: lambda.Tracing;

  public constructor(
    scope: Construct,
    id: string,
    input: DeploymentConfig & StackProps,
  ) {
    // One app, one client ID: the audience and console scope default from it.
    const props = resolveOidcDefaults(input);
    super(scope, id, {
      ...props,
      // resolveConsoleCertificate() may create a sibling us-east-1 stack to hold the
      // CloudFront certificate; consuming its certificate here requires both stacks to
      // opt in to cross-region references. A caller who already passed their own
      // crossRegionReferences wins over this default.
      crossRegionReferences:
        props.crossRegionReferences ?? props.consoleFqdn !== undefined,
    });

    this.tracing =
      props.tracing === true ? lambda.Tracing.ACTIVE : lambda.Tracing.DISABLED;

    if (props.consoleFqdn !== undefined && props.oidcAdminScope === undefined) {
      throw new Error(
        "oidcAdminScope is required when consoleFqdn enables browser access.",
      );
    }
    if (
      props.consoleFqdn !== undefined &&
      props.oidcConsoleAccessScope === undefined
    ) {
      throw new Error(
        "oidcConsoleAccessScope is required when consoleFqdn enables browser access.",
      );
    }
    if (props.consoleFqdn !== undefined && props.oidcClientId === undefined) {
      throw new Error(
        "oidcClientId is required when consoleFqdn enables browser access.",
      );
    }
    // deploymentConfigFromContext() already rejects a wrong-region ARN from the CDK
    // CLI path; an installer constructing HemligStack directly needs the same guard,
    // or a bad ARN surfaces only as a CloudFormation deployment failure.
    if (
      props.consoleCertificateArn !== undefined &&
      !isUsEast1CertificateArn(props.consoleCertificateArn)
    ) {
      throw new Error(
        "consoleCertificateArn must be an ACM certificate ARN in us-east-1, because CloudFront only accepts certificates from that region.",
      );
    }

    assertEdgeConfig(props);

    const pkiRate =
      props.pkiIssuanceRateLimit ?? DEFAULT_PKI_ISSUANCE_RATE_LIMIT;
    const pkiBurst =
      props.pkiIssuanceBurstLimit ?? DEFAULT_PKI_ISSUANCE_BURST_LIMIT;
    assertPkiKmsCaKeys(props.pkiKmsCaKeys);
    assertPkiKmsSignRateQuota(props.pkiKmsSignRateQuota);
    assertPkiIssuanceThrottle(pkiRate, pkiBurst, {
      keys: props.pkiKmsCaKeys,
      quota: props.pkiKmsSignRateQuota,
    });

    const prefix = `hml-${props.environmentName}`;
    const zone =
      props.existingHostedZoneId === undefined
        ? new route53.PublicHostedZone(this, "Zone", {
            zoneName: props.zoneDomain,
          })
        : route53.HostedZone.fromHostedZoneAttributes(this, "Zone", {
            hostedZoneId: props.existingHostedZoneId,
            zoneName: props.zoneDomain,
          });
    const revisionBucket = immutableBucket(
      this,
      "RevisionBucket",
      `${prefix}-revision`,
      Duration.days(90),
    );
    const auditBucket = immutableBucket(
      this,
      "AuditBucket",
      `${prefix}-audit`,
      Duration.days(365 * 7),
    );
    const truststoreBucket = new s3.Bucket(this, "TruststoreBucket", {
      bucketNamePrefix: `${prefix}-truststore`,
      bucketNamespace: s3.BucketNamespace.ACCOUNT_REGIONAL,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      enforceSSL: true,
      autoDeleteObjects: true,
      removalPolicy: RemovalPolicy.DESTROY,
      versioned: true,
    });
    const pkiBucket = new s3.Bucket(this, "PkiBucket", {
      bucketNamePrefix: `${prefix}-pki`,
      bucketNamespace: s3.BucketNamespace.ACCOUNT_REGIONAL,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      enforceSSL: true,
      autoDeleteObjects: true,
      removalPolicy: RemovalPolicy.DESTROY,
      // Required: ObjectStore.putImmutable throws without a VersionId.
      versioned: true,
    });
    const table = new dynamodb.Table(this, "ControlTable", {
      tableName: `${prefix}-control`,
      partitionKey: { name: "pk", type: dynamodb.AttributeType.STRING },
      sortKey: { name: "sk", type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      encryption: dynamodb.TableEncryption.AWS_MANAGED,
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      removalPolicy: RemovalPolicy.DESTROY,
      timeToLiveAttribute: "ttl",
      stream: dynamodb.StreamViewType.NEW_IMAGE,
    });
    table.addGlobalSecondaryIndex({
      indexName: workflowDueIndex,
      partitionKey: {
        name: "workflowDuePk",
        type: dynamodb.AttributeType.STRING,
      },
      sortKey: { name: "workflowDueSk", type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    table.addGlobalSecondaryIndex({
      indexName: consumerDirectoryIndex,
      partitionKey: {
        name: "consumerDirectoryPk",
        type: dynamodb.AttributeType.STRING,
      },
      sortKey: {
        name: "consumerDirectorySk",
        type: dynamodb.AttributeType.STRING,
      },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    table.addGlobalSecondaryIndex({
      indexName: consumerIdentityIndex,
      partitionKey: {
        name: "identityConsumerPk",
        type: dynamodb.AttributeType.STRING,
      },
      sortKey: {
        name: "identityConsumerSk",
        type: dynamodb.AttributeType.STRING,
      },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    table.addGlobalSecondaryIndex({
      indexName: secretRevisionIndex,
      partitionKey: {
        name: "revisionPk",
        type: dynamodb.AttributeType.STRING,
      },
      sortKey: {
        name: "revisionSk",
        type: dynamodb.AttributeType.STRING,
      },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    table.addGlobalSecondaryIndex({
      indexName: catalogPathIndex,
      partitionKey: { name: "catalogPk", type: dynamodb.AttributeType.STRING },
      sortKey: { name: "catalogSk", type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    table.addGlobalSecondaryIndex({
      indexName: retentionDueIndex,
      partitionKey: {
        name: "retentionDuePk",
        type: dynamodb.AttributeType.STRING,
      },
      sortKey: { name: "retentionDueSk", type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    table.addGlobalSecondaryIndex({
      indexName: pkiDirectoryIndex,
      partitionKey: {
        name: "pkiDirectoryPk",
        type: dynamodb.AttributeType.STRING,
      },
      sortKey: { name: "pkiDirectorySk", type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    // One customer-managed key for all Hemlig envelope material. Payloads and
    // the online issuer key remain cryptographically separated by their KMS
    // encryption contexts; this is intentionally not a second issuer CMK.
    const applicationKey =
      props.existingApplicationKeyArn === undefined
        ? new kms.Key(this, "ApplicationKey", {
            description: `Application envelope key for ${prefix}`,
            enableKeyRotation: true,
            removalPolicy: RemovalPolicy.DESTROY,
          })
        : kms.Key.fromKeyArn(
            this,
            "ApplicationKey",
            props.existingApplicationKeyArn,
          );
    const notificationTopicPrefix = `hemlig/${props.environmentName}/consumers`;
    const notificationPolicyName = `${prefix}-agent-notifications`;
    const iotEndpoint = new AwsCustomResource(this, "IotDataEndpoint", {
      onCreate: {
        service: "Iot",
        action: "describeEndpoint",
        parameters: { endpointType: "iot:Data-ATS" },
        physicalResourceId: PhysicalResourceId.of(`${prefix}-iot-data-ats`),
      },
      onUpdate: {
        service: "Iot",
        action: "describeEndpoint",
        parameters: { endpointType: "iot:Data-ATS" },
        physicalResourceId: PhysicalResourceId.of(`${prefix}-iot-data-ats`),
      },
      policy: AwsCustomResourcePolicy.fromSdkCalls({
        resources: AwsCustomResourcePolicy.ANY_RESOURCE,
      }),
    }).getResponseField("endpointAddress");
    const iotArnPrefix = `arn:${this.partition}:iot:${this.region}:${this.account}`;
    const attachedThingName = "${iot:Connection.Thing.ThingName}";
    const notificationPolicy = new iot.CfnPolicy(
      this,
      "AgentNotificationPolicy",
      {
        policyName: notificationPolicyName,
        policyDocument: {
          Version: "2012-10-17",
          Statement: [
            {
              Effect: "Allow",
              Action: ["iot:Connect"],
              Resource: [`${iotArnPrefix}:client/${attachedThingName}`],
              Condition: {
                Bool: { "iot:Connection.Thing.IsAttached": "true" },
              },
            },
            {
              Effect: "Allow",
              Action: ["iot:Subscribe"],
              Resource: [
                `${iotArnPrefix}:topicfilter/${notificationTopicPrefix}/${attachedThingName}`,
              ],
            },
            {
              Effect: "Allow",
              Action: ["iot:Receive"],
              Resource: [
                `${iotArnPrefix}:topic/${notificationTopicPrefix}/${attachedThingName}`,
              ],
            },
          ],
        },
      },
    );
    new kms.Alias(this, "ApplicationKeyAlias", {
      aliasName: `alias/${prefix}-application`,
      targetKey: applicationKey,
    });
    const certificate = new acm.Certificate(this, "ApiCertificate", {
      domainName: props.adminFqdn,
      subjectAlternativeNames: [props.apiFqdn],
      validation: acm.CertificateValidation.fromDnsMultiZone({
        [props.adminFqdn]: zone,
        [props.apiFqdn]: zone,
      }),
    });
    const adminDomain = new apigatewayv2.DomainName(this, "AdminDomain", {
      domainName: props.adminFqdn,
      certificate,
      securityPolicy: apigatewayv2.SecurityPolicy.TLS_1_2,
    });
    // The domain starts without mTLS. The enrollment flow publishes the first
    // versioned CA bundle, then atomically enables the domain truststore.
    const consumerDomain = new apigatewayv2.DomainName(this, "ConsumerDomain", {
      domainName: props.apiFqdn,
      certificate,
      securityPolicy: apigatewayv2.SecurityPolicy.TLS_1_2,
    });
    // Admin plane behind CloudFront. Unset adminEdge creates nothing and adds
    // no environment variable, so the template is exactly what it was.
    const adminEdgeMode =
      props.adminEdge === "off" ? undefined : props.adminEdge;
    const edgeCertificate =
      adminEdgeMode === undefined || props.adminOriginFqdn === undefined
        ? undefined
        : new EdgeClientCertificate(this, "EdgeClientCertificate", {
            environmentName: props.environmentName,
            originFqdn: props.adminOriginFqdn,
            generation:
              props.edgeCertificateGeneration ??
              DEFAULT_EDGE_CERTIFICATE_GENERATION,
            truststoreBucket,
            handler: this.function(
              "EdgeCertificateFunction",
              `${prefix}-edge-certificate`,
              "src/handlers/edge-certificate.ts",
              {},
              // Longer than the origin-ready waiter's 8-minute budget. The
              // Provider framework's onEvent Lambda runs for 15 minutes.
              { timeout: Duration.minutes(10) },
            ),
          });
    // Read only by the admin-plane Lambdas (admin, audit-query, bootstrap,
    // pki-admin) through the front-door normalizer.
    const adminEdgeEnvironment: Record<string, string> =
      adminEdgeMode === undefined ||
      edgeCertificate === undefined ||
      props.adminOriginFqdn === undefined
        ? {}
        : {
            ADMIN_EDGE_MODE: adminEdgeMode,
            ADMIN_LEGACY_FQDN: props.adminFqdn,
            ADMIN_ORIGIN_FQDN: props.adminOriginFqdn,
            EDGE_CLIENT_CERT_SHA256: edgeCertificate.clientCertSha256List,
          };
    // Consumer plane behind CloudFront, with its own edge client certificate
    // (own CA, own handler, own rotation counter). Unset apiEdge creates
    // nothing and adds no environment variable, so the template is unchanged.
    const apiEdgeMode = props.apiEdge === "off" ? undefined : props.apiEdge;
    const apiViewerCertificateArn =
      props.apiEdgeCertificateArn ?? props.edgeCertificateArn;
    const apiEdgeEnabled =
      apiEdgeMode !== undefined &&
      props.apiOriginFqdn !== undefined &&
      apiViewerCertificateArn !== undefined;
    if (apiEdgeEnabled) {
      assertApiThrottle(
        props.apiRateLimit ?? DEFAULT_API_RATE_LIMIT,
        props.apiBurstLimit ?? DEFAULT_API_BURST_LIMIT,
      );
    }
    const apiEdgeCertificate =
      apiEdgeEnabled && props.apiOriginFqdn !== undefined
        ? new EdgeClientCertificate(this, "ApiEdgeClientCertificate", {
            environmentName: props.environmentName,
            originFqdn: props.apiOriginFqdn,
            generation:
              props.apiEdgeCertificateGeneration ??
              DEFAULT_EDGE_CERTIFICATE_GENERATION,
            truststoreBucket,
            handler: this.function(
              "ApiEdgeCertificateFunction",
              `${prefix}-api-edge-certificate`,
              "src/handlers/edge-certificate.ts",
              {},
              { timeout: Duration.minutes(10) },
            ),
          })
        : undefined;
    // Read by the consumer-plane Lambdas (consumer, identity-rotation,
    // pki-issuer) through the front-door normalizer. The origin mapping depends
    // on all three, so it is created only after they leave "off". Removal is
    // not ordered: going back to "off" updates the Lambdas before cleanup
    // deletes the mapping and distribution, so reach "off" only from
    // "parallel" (see the apiEdge row in docs/reference/configuration.md).
    const apiEdgeEnvironment: Record<string, string> =
      apiEdgeMode === undefined ||
      apiEdgeCertificate === undefined ||
      props.apiOriginFqdn === undefined
        ? {}
        : {
            API_EDGE_MODE: apiEdgeMode,
            API_LEGACY_FQDN: props.apiFqdn,
            API_ORIGIN_FQDN: props.apiOriginFqdn,
            EDGE_CLIENT_CERT_SHA256: apiEdgeCertificate.clientCertSha256List,
          };
    // The admin Lambda only needs the mode, for the source IP allowlist guard.
    const apiEdgeModeEnvironment: Record<string, string> =
      apiEdgeEnvironment.API_EDGE_MODE === undefined
        ? {}
        : { API_EDGE_MODE: apiEdgeEnvironment.API_EDGE_MODE };
    const environment = {
      CONTROL_TABLE_NAME: table.tableName,
      WORKFLOW_DUE_INDEX: workflowDueIndex,
      RETENTION_DUE_INDEX: retentionDueIndex,
      CATALOG_PATH_INDEX: catalogPathIndex,
      CONSUMER_DIRECTORY_INDEX: consumerDirectoryIndex,
      CONSUMER_IDENTITY_INDEX: consumerIdentityIndex,
      SECRET_REVISION_INDEX: secretRevisionIndex,
      REVISION_BUCKET_NAME: revisionBucket.bucketName,
      TRUSTSTORE_BUCKET_NAME: truststoreBucket.bucketName,
      TRUSTSTORE_KEY_PREFIX: truststoreKeyPrefix,
      PAYLOAD_KMS_KEY_ARN: applicationKey.keyArn,
      HEMLIG_ENVIRONMENT: props.environmentName,
      AUDIT_BUCKET_NAME: auditBucket.bucketName,
      AUDIT_PREFIX: auditPrefix,
      DELIVERY_API_CUSTOM_DOMAIN_NAME: props.apiFqdn,
      DELIVERY_API_HOSTNAME: props.apiFqdn,
      IOT_ENDPOINT: iotEndpoint,
      IOT_NOTIFICATION_POLICY_NAME: notificationPolicyName,
      IOT_NOTIFICATION_TOPIC_PREFIX: notificationTopicPrefix,
      ADMIN_JWT_ISSUER: props.oidcIssuer,
      ADMIN_JWT_AUDIENCE: joinEnv(asList(props.oidcAudience)),
      ADMIN_ACTOR_SUBJECT_CLAIM: props.oidcSubjectClaim,
      ...(props.oidcAdminScope === undefined
        ? {}
        : { ADMIN_JWT_SCOPE: props.oidcAdminScope }),
      ...(props.oidcAdminRole === undefined
        ? {}
        : { ADMIN_JWT_ROLE: joinEnv(asList(props.oidcAdminRole)) }),
      ...(props.oidcRoleClaim === undefined
        ? {}
        : { ADMIN_ROLE_CLAIM: props.oidcRoleClaim }),
      MAX_PAYLOAD_BYTES: "256000",
    };
    const adminFunction = this.function(
      "AdminFunction",
      `${prefix}-admin`,
      "src/handlers/admin.ts",
      { ...environment, ...adminEdgeEnvironment, ...apiEdgeModeEnvironment },
    );
    // Archive reads are deliberately isolated from the normal write-capable
    // administrator handler. Both routes use the same administrator JWT.
    const auditQueryFunction = this.function(
      "AuditQueryFunction",
      `${prefix}-audit-query`,
      "src/handlers/audit-query.ts",
      { ...environment, ...adminEdgeEnvironment },
    );
    const consumerFunction = this.function(
      "ConsumerFunction",
      `${prefix}-consumer`,
      "src/handlers/consumer.ts",
      { ...environment, ...apiEdgeEnvironment },
    );
    const bootstrapFunction = this.function(
      "BootstrapFunction",
      `${prefix}-bootstrap`,
      "src/handlers/bootstrap.ts",
      { ...environment, ...adminEdgeEnvironment },
    );
    const identityRotationFunction = this.function(
      "IdentityRotationFunction",
      `${prefix}-identity-rotation`,
      "src/handlers/identity-rotation.ts",
      { ...environment, ...apiEdgeEnvironment },
    );
    const notificationPublisherFunction = this.function(
      "NotificationPublisherFunction",
      `${prefix}-notification-publisher`,
      "src/handlers/notifications.ts",
      environment,
    );
    const recoveryFunction = this.function(
      "RecoveryFunction",
      `${prefix}-recovery`,
      "src/handlers/recovery.ts",
      environment,
    );
    const retentionFunction = this.function(
      "RetentionFunction",
      `${prefix}-retention`,
      "src/handlers/retention.ts",
      environment,
    );

    // KMS CA keys: created here (RETAINed) or adopted by ARN. Hemlig only signs with them.
    const kmsCaKeys = (props.pkiKmsCaKeys ?? []).map((entry) =>
      this.pkiKmsCaKey(prefix, entry),
    );
    if (kmsCaKeys.length > 0) {
      const created = kmsCaKeys.filter((key) => key.managed === "stack").length;
      Annotations.of(this).addInfo(
        `pkiKmsCaKeys declares ${kmsCaKeys.length} KMS keys (${created} created by this stack, about $${created}/month).`,
      );
    }
    const kmsKeysEnvironment = (
      keys: readonly PkiKmsKeyRef[],
    ): Record<string, string> =>
      keys.length === 0
        ? {}
        : {
            PKI_KMS_KEY_ARN_PREFIX: `arn:${this.partition}:kms:${this.region}:${this.account}:key/`,
            PKI_KMS_CA_KEYS: keys
              .map(
                (key) =>
                  `${key.name}=${key.keyId}:${key.keySpec}:${key.use}:${key.managed}`,
              )
              .join(","),
          };
    const kmsLeafKeys = kmsCaKeys.filter((key) => key.use === "leaves");

    // The PKI functions share the full base environment (loadConfig requires
    // it) plus PKI-only variables the existing functions never see.
    const pkiEnvironment = {
      ...environment,
      PKI_DIRECTORY_INDEX: pkiDirectoryIndex,
      PKI_BUCKET_NAME: pkiBucket.bucketName,
    };
    const pkiAdminEnvironment: Record<string, string> = {
      ...pkiEnvironment,
      ...kmsKeysEnvironment(kmsCaKeys),
      ...adminEdgeEnvironment,
      ...(props.oidcPkiCaAdminRole === undefined
        ? {}
        : { ADMIN_PKI_CA_ROLE: joinEnv(asList(props.oidcPkiCaAdminRole)) }),
      ...(props.oidcPkiOperatorRole === undefined
        ? {}
        : {
            ADMIN_PKI_OPERATOR_ROLE: joinEnv(asList(props.oidcPkiOperatorRole)),
          }),
      ...(props.oidcPkiRootAdminRole === undefined
        ? {}
        : {
            ADMIN_PKI_ROOT_ROLE: joinEnv(asList(props.oidcPkiRootAdminRole)),
          }),
    };
    const pkiIssuerEnvironment: Record<string, string> = {
      ...pkiEnvironment,
      ...kmsKeysEnvironment(kmsLeafKeys),
      ...apiEdgeEnvironment,
    };
    const pkiMaintenanceEnvironment: Record<string, string> = {
      ...pkiEnvironment,
      ...kmsKeysEnvironment(kmsCaKeys),
    };
    // Lambda rejects an environment over 4 KiB at deploy time, after the retained KMS keys were already created.
    // Existing deployments (no KMS keys) are not re-checked here.
    if (kmsCaKeys.length > 0) {
      for (const [name, environment] of [
        ["pki-admin", pkiAdminEnvironment],
        ["pki-issuer", pkiIssuerEnvironment],
        ["pki-maintenance", pkiMaintenanceEnvironment],
      ] as const) {
        const bytes = estimateEnvironmentBytes(environment, kmsCaKeys);
        if (bytes > LAMBDA_ENVIRONMENT_LIMIT_BYTES) {
          throw new Error(
            `The ${name} Lambda environment would be about ${bytes} bytes, over the ${LAMBDA_ENVIRONMENT_LIMIT_BYTES}-byte Lambda limit (the pkiKmsCaKeys variables take ${kmsEnvironmentBytes(kmsCaKeys)} bytes). Declare fewer pkiKmsCaKeys, use shorter names, or shorten the OIDC audience, role and role-claim values.`,
          );
        }
      }
    }
    const pkiAdminFunction = this.function(
      "PkiAdminFunction",
      `${prefix}-pki-admin`,
      "src/handlers/pki-admin.ts",
      pkiAdminEnvironment,
      // CRL self-verification parses up to 12,000 entries: 512 MB leaves too little headroom.
      { memorySize: 1024 },
    );
    const pkiIssuerFunction = this.function(
      "PkiIssuerFunction",
      `${prefix}-pki-issuer`,
      "src/handlers/pki-issuer.ts",
      pkiIssuerEnvironment,
      { memorySize: 1024 },
    );
    const pkiMaintenanceFunction = this.function(
      "PkiMaintenanceFunction",
      `${prefix}-pki-maintenance`,
      "src/handlers/pki-maintenance.ts",
      pkiMaintenanceEnvironment,
      // A full pass publishes CRLs through KMS and S3; the pass keeps its own time budget below this.
      { timeout: Duration.minutes(5), memorySize: 1024 },
    );

    table.grantReadWriteData(adminFunction);
    table.grantReadWriteData(consumerFunction);
    table.grantReadWriteData(bootstrapFunction);
    table.grantReadWriteData(identityRotationFunction);
    table.grantReadWriteData(notificationPublisherFunction);
    table.grantReadWriteData(recoveryFunction);
    table.grantReadWriteData(retentionFunction);
    for (const function_ of [
      adminFunction,
      auditQueryFunction,
      consumerFunction,
      bootstrapFunction,
      identityRotationFunction,
      notificationPublisherFunction,
      recoveryFunction,
      retentionFunction,
    ]) {
      denyPkiWrites(function_, table);
    }
    // The audit-query Lambda otherwise reads only the immutable audit bucket.
    // It receives the minimum table access required for its own opaque
    // pagination state and cannot read or write the rest of Hemlig's control
    // plane.
    auditQueryFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["dynamodb:GetItem", "dynamodb:PutItem"],
        resources: [table.tableArn],
        conditions: {
          "ForAllValues:StringLike": {
            "dynamodb:LeadingKeys": ["CURSOR#*"],
          },
        },
      }),
    );
    grantRevisionMutation(adminFunction, revisionBucket);
    grantRevisionMutation(consumerFunction, revisionBucket);
    // Bootstrap redemption reconciles an AgentGrant's derived ACL, which is
    // persisted as a normal immutable control revision.
    grantRevisionMutation(bootstrapFunction, revisionBucket);
    revisionBucket.grantRead(consumerFunction);
    grantRevisionMutation(recoveryFunction, revisionBucket);
    grantTruststorePublisher(recoveryFunction, truststoreBucket, props.apiFqdn);
    retentionFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["s3:DeleteObjectVersion", "s3:GetObjectRetention"],
        resources: [revisionBucket.arnForObjects("*")],
      }),
    );
    // Do not use Key.grant() here: it would allow a function to mint data
    // keys for any encryption context.  The one shared CMK is safe only if
    // each caller is still constrained to its explicit application purpose.
    grantEnvelopeDataKey(adminFunction, applicationKey, [
      "issuer-ca",
      "secret-payload",
    ]);
    grantEnvelopeDataKey(consumerFunction, applicationKey, ["secret-payload"]);
    grantEnvelopeDataKey(bootstrapFunction, applicationKey, ["issuer-ca"]);
    // The admin Lambda uses this same application CMK to unwrap only the
    // issuing-root envelope. Consumer functions remain decrypt-only for
    // payload envelopes and cannot use the issuer encryption context.
    adminFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["kms:Decrypt"],
        resources: [applicationKey.keyArn],
        conditions: {
          StringEquals: {
            "kms:EncryptionContext:service": "hemlig",
            "kms:EncryptionContext:purpose": "issuer-ca",
          },
        },
      }),
    );
    bootstrapFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["kms:Decrypt"],
        resources: [applicationKey.keyArn],
        conditions: {
          StringEquals: {
            "kms:EncryptionContext:service": "hemlig",
            "kms:EncryptionContext:purpose": "issuer-ca",
          },
        },
      }),
    );
    // Self-rotation only unwraps the existing issuing root. It intentionally
    // has no GenerateDataKey: a missing issuer must fail instead of minting a
    // new root.
    identityRotationFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["kms:Decrypt"],
        resources: [applicationKey.keyArn],
        conditions: {
          StringEquals: {
            "kms:EncryptionContext:service": "hemlig",
            "kms:EncryptionContext:purpose": "issuer-ca",
          },
        },
      }),
    );
    // Administrators may read the current plaintext payload through the
    // administrator API. Keep that decryption limited to payload envelopes;
    // it does not broaden access to the issuer's private-key envelope.
    adminFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["kms:Decrypt"],
        resources: [applicationKey.keyArn],
        conditions: {
          StringEquals: {
            "kms:EncryptionContext:service": "hemlig",
            "kms:EncryptionContext:purpose": "secret-payload",
          },
        },
      }),
    );
    consumerFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["kms:Decrypt"],
        resources: [applicationKey.keyArn],
        conditions: {
          StringEquals: {
            "kms:EncryptionContext:service": "hemlig",
            "kms:EncryptionContext:purpose": "secret-payload",
          },
        },
      }),
    );
    auditBucket.grantPut(adminFunction, `${auditPrefix}/*`);
    // Bucket.grantRead() also grants broad s3:List* and s3:GetBucket* access
    // to the entire bucket. The audit query needs only one prefix, so keep
    // its IAM role aligned with the handler's date-derived prefix.
    auditQueryFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["s3:ListBucket"],
        resources: [auditBucket.bucketArn],
        conditions: { StringLike: { "s3:prefix": [`${auditPrefix}/*`] } },
      }),
    );
    auditQueryFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["s3:GetObject"],
        resources: [auditBucket.arnForObjects(`${auditPrefix}/*`)],
      }),
    );
    auditQueryFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["s3:PutObject"],
        resources: [auditBucket.arnForObjects(`${auditPrefix}/*`)],
      }),
    );
    auditBucket.grantPut(consumerFunction, `${auditPrefix}/*`);
    auditBucket.grantPut(bootstrapFunction, `${auditPrefix}/*`);
    auditBucket.grantPut(identityRotationFunction, `${auditPrefix}/*`);
    auditBucket.grantPut(recoveryFunction, `${auditPrefix}/*`);
    auditBucket.grantPut(retentionFunction, `${auditPrefix}/*`);
    grantTruststorePublisher(adminFunction, truststoreBucket, props.apiFqdn);
    grantTruststorePublisher(
      bootstrapFunction,
      truststoreBucket,
      props.apiFqdn,
    );
    const agentIotProvisioningActions = [
      "iot:AttachPolicy",
      "iot:AttachThingPrincipal",
      "iot:CreateThing",
      "iot:DescribeCertificate",
      "iot:RegisterCertificateWithoutCA",
      "iot:UpdateCertificate",
    ];
    for (const function_ of [
      bootstrapFunction,
      identityRotationFunction,
      adminFunction,
    ]) {
      function_.addToRolePolicy(
        new iam.PolicyStatement({
          actions: agentIotProvisioningActions,
          resources: ["*"],
        }),
      );
    }
    // PKI roles: explicit statements only, no grantReadWriteData, no Scan, no
    // IoT or API Gateway.
    grantPkiTableAccess(pkiAdminFunction, table, {
      reads: [pkiItemKeys, "IDEMPOTENCY#human#*"],
      pointReads: [
        "CONSUMER#*",
        "AGENT_GRANT#*",
        "SYSTEM#ISSUER",
        "SYSTEM#ENVIRONMENTS",
      ],
      writes: [pkiItemKeys, "IDEMPOTENCY#human#*"],
      conditionChecks: [pkiItemKeys],
    });
    grantPkiCaKey(pkiAdminFunction, applicationKey, [
      "kms:GenerateDataKey",
      "kms:Decrypt",
    ]);
    grantPkiObjects(pkiAdminFunction, pkiBucket, true);
    grantPkiKmsSign(pkiAdminFunction, kmsCaKeys);
    grantPkiKmsInspect(pkiAdminFunction, kmsCaKeys);
    auditBucket.grantPut(pkiAdminFunction, `${auditPrefix}/*`);
    grantPkiTableAccess(pkiIssuerFunction, table, {
      reads: [pkiItemKeys],
      pointReads: [
        "CONSUMER#*",
        "IDENTITY#*",
        "AGENT_GRANT#*",
        // The front door loads the identity root as its trust anchor. The item
        // also holds the encrypted issuer key, which this role cannot decrypt
        // (grantPkiCaKey requires purpose=pki-ca). Only with apiEdge, so the
        // off template is unchanged.
        ...(apiEdgeEnabled ? ["SYSTEM#ISSUER"] : []),
      ],
      writes: [pkiItemKeys, "AUDIT_SUPPRESS#*"],
      // CONSUMER#: the commit refuses a consumer retired since the request
      // was read (src/repositories/pki.ts, the "consumer" slot).
      conditionChecks: [
        pkiItemKeys,
        "CONSUMER#*",
        "IDENTITY#*",
        "AGENT_GRANT#*",
      ],
    });
    grantPkiCaKey(pkiIssuerFunction, applicationKey, ["kms:Decrypt"]);
    grantPkiObjects(pkiIssuerFunction, pkiBucket, false);
    // The consumer-facing issuer can sign only with keys declared for leaves.
    grantPkiKmsSign(pkiIssuerFunction, kmsLeafKeys);
    auditBucket.grantPut(pkiIssuerFunction, `${auditPrefix}/*`);
    grantPkiTableAccess(pkiMaintenanceFunction, table, {
      reads: [pkiItemKeys],
      pointReads: [],
      writes: [pkiItemKeys],
      conditionChecks: [pkiItemKeys],
    });
    grantPkiCaKey(pkiMaintenanceFunction, applicationKey, ["kms:Decrypt"]);
    grantPkiObjects(pkiMaintenanceFunction, pkiBucket, true);
    grantPkiKmsSign(pkiMaintenanceFunction, kmsCaKeys);
    // Key policies for the keys this stack created: only the PKI roles may Sign, and only with the right message type.
    // Added with addToResourcePolicy so CDK's default root statement stays (no lockout).
    for (const key of kmsCaKeys) {
      if (key.construct === undefined) {
        continue;
      }
      const principals = [pkiAdminFunction, pkiMaintenanceFunction];
      if (key.use === "leaves") {
        principals.push(pkiIssuerFunction);
      }
      key.construct.addToResourcePolicy(
        new iam.PolicyStatement({
          sid: "DenySignExceptHemligPki",
          effect: iam.Effect.DENY,
          principals: [new iam.AnyPrincipal()],
          actions: ["kms:Sign"],
          resources: ["*"],
          conditions: {
            ArnNotEquals: {
              "aws:PrincipalArn": principals.map((fn) => (fn.role as iam.IRole).roleArn),
            },
          },
        }),
      );
      key.construct.addToResourcePolicy(
        new iam.PolicyStatement({
          sid: "DenyOtherMessageTypes",
          effect: iam.Effect.DENY,
          principals: [new iam.AnyPrincipal()],
          actions: ["kms:Sign"],
          resources: ["*"],
          conditions: {
            StringNotEquals: {
              "kms:MessageType": kmsSigningProfile(key.keySpec).messageType,
            },
          },
        }),
      );
    }
    auditBucket.grantPut(pkiMaintenanceFunction, `${auditPrefix}/*`);
    const notificationDeadLetterQueue = new sqs.Queue(
      this,
      "NotificationDeadLetterQueue",
      {
        queueName: `${prefix}-notification-dlq`,
        encryption: sqs.QueueEncryption.SQS_MANAGED,
        retentionPeriod: Duration.days(14),
        removalPolicy: RemovalPolicy.DESTROY,
      },
    );
    new cloudwatch.Alarm(this, "NotificationDeadLetterAlarm", {
      alarmName: `${prefix}-notification-dlq-not-empty`,
      metric:
        notificationDeadLetterQueue.metricApproximateNumberOfMessagesVisible({
          period: Duration.minutes(5),
        }),
      threshold: 1,
      evaluationPeriods: 1,
      comparisonOperator:
        cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    notificationPublisherFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["iot:Publish"],
        resources: [`${iotArnPrefix}:topic/${notificationTopicPrefix}/*`],
      }),
    );
    notificationPublisherFunction.addEventSource(
      new lambdaEventSources.DynamoEventSource(table, {
        startingPosition: lambda.StartingPosition.TRIM_HORIZON,
        batchSize: 10,
        bisectBatchOnError: true,
        retryAttempts: 5,
        onFailure: new lambdaEventSources.SqsDlq(notificationDeadLetterQueue),
        filters: [
          lambda.FilterCriteria.filter({
            eventName: ["INSERT"],
            dynamodb: {
              NewImage: {
                pk: { S: [{ prefix: "NOTIFICATION#" }] },
                status: { S: ["PENDING"] },
              },
            },
          }),
        ],
      }),
    );
    truststoreBucket.addToResourcePolicy(
      new iam.PolicyStatement({
        principals: [new iam.ServicePrincipal("apigateway.amazonaws.com")],
        actions: ["s3:GetObject", "s3:GetObjectVersion"],
        resources: [truststoreBucket.arnForObjects(`${truststoreKeyPrefix}/*`)],
        // API Gateway's mTLS truststore retrieval does not propagate
        // aws:SourceAccount to S3. The service principal and exact immutable
        // truststore prefix therefore provide the effective least-privilege
        // boundary here.
      }),
    );

    const authorizer = new HttpJwtAuthorizer(
      "AdminAuthorizer",
      props.oidcIssuer,
      {
        authorizerName: `${prefix}-admin`,
        jwtAudience: [...asList(props.oidcAudience)],
        // The Lambda reads claims from this header's bearer and binds them to
        // the authorizer's claims, so the identity source must never change.
        // This is also the construct's default: the template is unchanged.
        identitySource: ["$request.header.Authorization"],
      },
    );
    const adminIntegration = new HttpLambdaIntegration(
      "AdminIntegration",
      adminFunction,
    );
    const auditQueryIntegration = new HttpLambdaIntegration(
      "AuditQueryIntegration",
      auditQueryFunction,
    );
    const bootstrapIntegration = new HttpLambdaIntegration(
      "BootstrapIntegration",
      bootstrapFunction,
    );
    const identityRotationIntegration = new HttpLambdaIntegration(
      "IdentityRotationIntegration",
      identityRotationFunction,
    );
    const adminApi = new apigatewayv2.HttpApi(this, "AdminApi", {
      apiName: `${prefix}-admin`,
      defaultAuthorizer: authorizer,
      defaultAuthorizationScopes:
        props.oidcAdminScope === undefined ? undefined : [props.oidcAdminScope],
      defaultIntegration: adminIntegration,
      createDefaultStage: false,
      disableExecuteApiEndpoint: true,
      corsPreflight:
        props.consoleFqdn === undefined
          ? undefined
          : {
              allowOrigins: [`https://${props.consoleFqdn}`],
              allowMethods: [
                apigatewayv2.CorsHttpMethod.GET,
                apigatewayv2.CorsHttpMethod.POST,
                apigatewayv2.CorsHttpMethod.PUT,
                apigatewayv2.CorsHttpMethod.DELETE,
              ],
              allowHeaders: [
                "authorization",
                "content-type",
                "idempotency-key",
                "if-match",
                "if-none-match",
              ],
              exposeHeaders: ["etag", "retry-after"],
              allowCredentials: false,
              maxAge: Duration.minutes(10),
            },
    });
    if (props.consoleFqdn !== undefined) {
      adminApi.addRoutes({
        path: "/{proxy+}",
        methods: [apigatewayv2.HttpMethod.OPTIONS],
        integration: adminIntegration,
        authorizer: new apigatewayv2.HttpNoneAuthorizer(),
        // addRoutes inherits defaultAuthorizationScopes unless this is given
        // explicitly, which would attach the administrator scope to the
        // unauthenticated preflight route.
        authorizationScopes: [],
      });
    }
    adminApi.addRoutes({
      path: "/v1/admin/audit",
      methods: [apigatewayv2.HttpMethod.GET],
      integration: auditQueryIntegration,
    });
    // Explicit methods, never ANY: ANY would also match OPTIONS and shadow the
    // unauthenticated preflight route. Inherits the JWT authorizer and default
    // scopes, like GET /v1/admin/audit.
    adminApi.addRoutes({
      path: "/v1/admin/pki/{proxy+}",
      methods: [
        apigatewayv2.HttpMethod.GET,
        apigatewayv2.HttpMethod.POST,
        apigatewayv2.HttpMethod.PUT,
        apigatewayv2.HttpMethod.DELETE,
      ],
      integration: new HttpLambdaIntegration(
        "PkiAdminIntegration",
        pkiAdminFunction,
      ),
    });
    adminApi.addRoutes({
      path: "/v1/bootstrap/redeem",
      methods: [apigatewayv2.HttpMethod.POST],
      integration: bootstrapIntegration,
      authorizer: new apigatewayv2.HttpNoneAuthorizer(),
      authorizationScopes: [],
    });
    const consumerApi = new apigatewayv2.HttpApi(this, "ConsumerApi", {
      apiName: `${prefix}-consumer`,
      defaultIntegration: new HttpLambdaIntegration(
        "ConsumerIntegration",
        consumerFunction,
      ),
      createDefaultStage: false,
      disableExecuteApiEndpoint: true,
    });
    // Identity rotation holds issuer-CA decrypt and IoT registration, so it is
    // a dedicated function rather than a branch of the generic consumer handler.
    consumerApi.addRoutes({
      path: "/v1/agent/identities/rotate",
      methods: [apigatewayv2.HttpMethod.POST],
      integration: identityRotationIntegration,
    });
    // No authorizer: mTLS at the domain, like every other consumer route.
    const pkiConsumerRoutes = consumerApi.addRoutes({
      path: "/v1/pki/{proxy+}",
      methods: [apigatewayv2.HttpMethod.GET, apigatewayv2.HttpMethod.POST],
      integration: new HttpLambdaIntegration(
        "PkiIssuerIntegration",
        pkiIssuerFunction,
      ),
    });
    const adminAccessLogs = accessLogGroup(
      this,
      "AdminAccessLogs",
      `${prefix}-admin-access`,
    );
    const consumerAccessLogs = accessLogGroup(
      this,
      "ConsumerAccessLogs",
      `${prefix}-consumer-access`,
    );
    const adminStage = new apigatewayv2.HttpStage(this, "AdminStage", {
      httpApi: adminApi,
      // HttpStage does not auto-deploy unless explicitly requested. Without
      // this, API Gateway retains the routes in its control plane but the
      // custom domain serves only 404s from an empty stage.
      autoDeploy: true,
      accessLogSettings: accessLogSettings(adminAccessLogs),
    });
    // Includes the bootstrap route. Its capability is already high entropy and
    // short lived, but a modest stage limit also bounds unauthenticated Lambda
    // work without giving the bootstrap endpoint a less protected path.
    const adminCfnStage = adminStage.node.defaultChild as apigatewayv2.CfnStage;
    adminCfnStage.defaultRouteSettings = {
      throttlingBurstLimit: 100,
      throttlingRateLimit: 50,
    };
    const consumerStage = new apigatewayv2.HttpStage(this, "ConsumerStage", {
      httpApi: consumerApi,
      autoDeploy: true,
      accessLogSettings: accessLogSettings(consumerAccessLogs),
    });
    // routeSettings is raw CloudFormation JSON (PascalCase keys) and names a
    // route key, so the stage must be created after the routes.
    const consumerCfnStage = consumerStage.node
      .defaultChild as apigatewayv2.CfnStage;
    consumerCfnStage.routeSettings = {
      "POST /v1/pki/{proxy+}": {
        ThrottlingRateLimit: pkiRate,
        ThrottlingBurstLimit: pkiBurst,
      },
    };
    for (const route of pkiConsumerRoutes) {
      consumerStage.node.addDependency(route);
    }
    if (apiEdgeEnabled) {
      // Passthrough lets unauthenticated internet traffic reach the Lambdas,
      // which the legacy door dropped at the TLS layer. Also applies to the
      // legacy door. The PKI route's own, lower limit still wins.
      consumerCfnStage.defaultRouteSettings = {
        throttlingBurstLimit: props.apiBurstLimit ?? DEFAULT_API_BURST_LIMIT,
        throttlingRateLimit: props.apiRateLimit ?? DEFAULT_API_RATE_LIMIT,
      };
    }
    new apigatewayv2.ApiMapping(this, "AdminMapping", {
      api: adminApi,
      domainName: adminDomain,
      stage: adminStage,
    });
    new apigatewayv2.ApiMapping(this, "ConsumerMapping", {
      api: consumerApi,
      domainName: consumerDomain,
      stage: consumerStage,
    });
    if (
      adminEdgeMode !== undefined &&
      edgeCertificate !== undefined &&
      props.edgeCertificateArn !== undefined &&
      props.adminOriginFqdn !== undefined
    ) {
      const adminEdge = new AdminEdge(this, "AdminEdge", {
        prefix,
        mode: adminEdgeMode,
        zone,
        zoneDomain: props.zoneDomain,
        adminFqdn: props.adminFqdn,
        ...(props.adminCanaryFqdn === undefined
          ? {}
          : { canaryFqdn: props.adminCanaryFqdn }),
        originFqdn: props.adminOriginFqdn,
        viewerCertificateArn: props.edgeCertificateArn,
        truststoreBucket,
        edgeCertificate,
        api: adminApi,
        stage: adminStage,
        originConsumers: [
          adminFunction,
          auditQueryFunction,
          bootstrapFunction,
          pkiAdminFunction,
        ],
      });
      // Stable output IDs, as docs/reference/aws-resources.md lists them.
      new CfnOutput(this, "AdminEdgeDistributionDomain", {
        value: adminEdge.distribution.distributionDomainName,
      });
      if (props.adminCanaryFqdn !== undefined) {
        new CfnOutput(this, "AdminEdgeCanaryUrl", {
          value: `https://${props.adminCanaryFqdn}`,
        });
      }
      new CfnOutput(this, "AdminEdgeOriginUrl", {
        value: `https://${props.adminOriginFqdn}`,
      });
      new CfnOutput(this, "EdgeClientCertificateArn", {
        value: edgeCertificate.certificateArn,
      });
      if (adminEdgeMode === "primary") {
        // The same logical ID as the API Gateway alias below, so the existing
        // record is UPSERTed in place: atomic, and rolled back by the mode.
        // adminFqdn never gets an AAAA record, in any mode: the legacy name
        // has none, and moving between parallel and primary must not create
        // or delete a record (IPv6 clients keep using the A record).
        new route53.ARecord(this, "AdminAlias", {
          zone,
          recordName: relativeRecordName(props.adminFqdn, props.zoneDomain),
          target: route53.RecordTarget.fromAlias(
            new route53Targets.CloudFrontTarget(adminEdge.distribution),
          ),
        });
      }
    }
    if (
      apiEdgeMode !== undefined &&
      apiEdgeCertificate !== undefined &&
      apiViewerCertificateArn !== undefined &&
      props.apiOriginFqdn !== undefined
    ) {
      const apiEdge = new ConsumerEdge(this, "ApiEdge", {
        prefix,
        mode: apiEdgeMode,
        zone,
        zoneDomain: props.zoneDomain,
        apiFqdn: props.apiFqdn,
        ...(props.apiCanaryFqdn === undefined
          ? {}
          : { canaryFqdn: props.apiCanaryFqdn }),
        originFqdn: props.apiOriginFqdn,
        viewerCertificateArn: apiViewerCertificateArn,
        truststoreBucket,
        edgeCertificate: apiEdgeCertificate,
        api: consumerApi,
        stage: consumerStage,
        originConsumers: [
          consumerFunction,
          identityRotationFunction,
          pkiIssuerFunction,
        ],
      });
      new CfnOutput(this, "ApiEdgeDistributionDomain", {
        value: apiEdge.distribution.distributionDomainName,
      });
      if (props.apiCanaryFqdn !== undefined) {
        new CfnOutput(this, "ApiEdgeCanaryUrl", {
          value: `https://${props.apiCanaryFqdn}`,
        });
      }
      new CfnOutput(this, "ApiEdgeOriginUrl", {
        value: `https://${props.apiOriginFqdn}`,
      });
      new CfnOutput(this, "ApiEdgeClientCertificateArn", {
        value: apiEdgeCertificate.certificateArn,
      });
      if (apiEdgeMode === "primary") {
        // The same logical ID as the API Gateway alias below: an in-place
        // UPSERT, rolled back by the mode. No AAAA record, in any mode.
        new route53.ARecord(this, "ConsumerAlias", {
          zone,
          recordName: relativeRecordName(props.apiFqdn, props.zoneDomain),
          target: route53.RecordTarget.fromAlias(
            new route53Targets.CloudFrontTarget(apiEdge.distribution),
          ),
        });
      }
    }
    if (adminEdgeMode !== "primary") {
      aliasRecord(
        this,
        "AdminAlias",
        zone,
        props.adminFqdn,
        props.zoneDomain,
        adminDomain,
      );
    }
    if (apiEdgeMode !== "primary" || !apiEdgeEnabled) {
      aliasRecord(
        this,
        "ConsumerAlias",
        zone,
        props.apiFqdn,
        props.zoneDomain,
        consumerDomain,
      );
    }
    new events.Rule(this, "RecoverySchedule", {
      ruleName: `${prefix}-recovery`,
      schedule: events.Schedule.rate(Duration.minutes(5)),
      targets: [new eventTargets.LambdaFunction(recoveryFunction)],
    });
    new events.Rule(this, "RetentionSchedule", {
      ruleName: `${prefix}-retention`,
      schedule: events.Schedule.rate(Duration.days(1)),
      targets: [new eventTargets.LambdaFunction(retentionFunction)],
    });
    new events.Rule(this, "PkiMaintenanceSchedule", {
      ruleName: `${prefix}-pki-maintenance`,
      schedule: events.Schedule.rate(Duration.minutes(15)),
      targets: [new eventTargets.LambdaFunction(pkiMaintenanceFunction)],
    });
    this.pkiAlarms(prefix, props.environmentName, pkiMaintenanceFunction);

    new CfnOutput(this, "AdminUrl", { value: `https://${props.adminFqdn}` });
    new CfnOutput(this, "ApiUrl", {
      value: `https://${props.apiFqdn}`,
    });
    new CfnOutput(this, "IotEndpoint", { value: iotEndpoint });
    new CfnOutput(this, "AdminOidcIssuer", { value: props.oidcIssuer });
    new CfnOutput(this, "AdminOidcAudience", {
      value: asList(props.oidcAudience).join(", "),
    });
    if (props.oidcAdminScope !== undefined) {
      new CfnOutput(this, "AdminOidcScope", { value: props.oidcAdminScope });
    }
    if (props.oidcAdminRole !== undefined) {
      new CfnOutput(this, "AdminOidcRole", {
        value: asList(props.oidcAdminRole).join(", "),
      });
    }
    if (props.oidcClientId !== undefined) {
      new CfnOutput(this, "AdminOidcClientId", { value: props.oidcClientId });
    }
    if (props.oidcAdminRole === undefined) {
      Annotations.of(this).addWarning(
        "no oidcAdminRole is configured: anyone the issuer will mint a token for, with the configured audience (and the admin scope, when set), is a Hemlig administrator. Set oidcAdminRole (and oidcRoleClaim where the provider does not use roles/role) to restrict access.",
      );
    }
    new CfnOutput(this, "RevisionBucketName", {
      value: revisionBucket.bucketName,
    });
    new CfnOutput(this, "AuditBucketName", { value: auditBucket.bucketName });
    new CfnOutput(this, "PkiBucketName", { value: pkiBucket.bucketName });
    if (props.existingHostedZoneId === undefined) {
      new CfnOutput(this, "CreatedHostedZoneNameServers", {
        value: Fn.join(
          ",",
          (zone as route53.PublicHostedZone).hostedZoneNameServers ?? [],
        ),
      });
    }

    if (props.consoleFqdn !== undefined) {
      this.configureConsole(zone, prefix, props);
    }
  }

  // Static hosting for the browser console: S3 origin behind CloudFront, with the
  // response headers and cache behaviors an SPA served cross-origin from the admin
  // API needs. Created only when consoleFqdn opts a deployment into browser access.
  private configureConsole(
    zone: route53.IHostedZone,
    prefix: string,
    props: DeploymentConfig,
  ): void {
    const consoleFqdn = props.consoleFqdn;
    if (consoleFqdn === undefined) {
      return;
    }
    // These OIDC console values are already required by the constructor whenever
    // consoleFqdn is set; narrow them here once so every read below (in particular
    // the config.json payload) is compiler-checked as a string rather than relying
    // on a runtime guard deep in Source.jsonData.
    const { oidcAdminScope, oidcConsoleAccessScope, oidcClientId } = props;
    if (
      oidcAdminScope === undefined ||
      oidcConsoleAccessScope === undefined ||
      oidcClientId === undefined
    ) {
      throw new Error(
        "oidcAdminScope, oidcConsoleAccessScope, and oidcClientId are required when consoleFqdn is configured.",
      );
    }
    const consoleProps: DeploymentConfig & {
      consoleFqdn: string;
      oidcAdminScope: string;
      oidcConsoleAccessScope: string;
      oidcClientId: string;
    } = {
      ...props,
      consoleFqdn,
      oidcAdminScope,
      oidcConsoleAccessScope,
      oidcClientId,
    };

    const certificate = this.resolveConsoleCertificate(
      zone,
      consoleFqdn,
      consoleProps.consoleCertificateArn,
      consoleProps.existingHostedZoneId !== undefined,
      consoleProps.bootstrapQualifier,
    );
    const consoleBucket = new s3.Bucket(this, "ConsoleBucket", {
      bucketNamePrefix: `${prefix}-console`,
      bucketNamespace: s3.BucketNamespace.ACCOUNT_REGIONAL,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      enforceSSL: true,
      versioned: true,
      // Static assets, not evidence: unlike the revision/audit buckets, no Object Lock.
      autoDeleteObjects: true,
      removalPolicy: RemovalPolicy.DESTROY,
      // Versioned with prune: false, so a superseded asset version is never deleted
      // by the deployment itself; without this it accumulates forever.
      lifecycleRules: [{ noncurrentVersionExpiration: Duration.days(30) }],
    });

    const api = `https://${consoleProps.adminFqdn}`;
    // The issuer origin, plus any extra provider origins (a token endpoint on
    // another host), as one CSP source list for connect-src and frame-src.
    const issuerOrigin = new URL(consoleProps.oidcIssuer).origin;
    const idp = [
      issuerOrigin,
      ...(consoleProps.oidcProviderOrigins ?? []).filter(
        (origin) => origin !== issuerOrigin,
      ),
    ].join(" ");
    const sharedSecurityHeadersBehavior: cloudfront.ResponseSecurityHeadersBehavior =
      {
        strictTransportSecurity: {
          accessControlMaxAge: Duration.days(730),
          includeSubdomains: true,
          preload: true,
          override: true,
        },
        contentTypeOptions: { override: true },
        referrerPolicy: {
          referrerPolicy: cloudfront.HeadersReferrerPolicy.NO_REFERRER,
          override: true,
        },
      };
    // Factored so the three response-headers policies below cannot drift apart:
    // each supplies only the axis that legitimately differs (frame-ancestors/
    // X-Frame-Options for the silent-renew document, Cache-Control for assets).
    const securityHeadersFor = (
      frameAncestors: string,
      frameOption: cloudfront.HeadersFrameOption,
    ): cloudfront.ResponseSecurityHeadersBehavior => ({
      ...sharedSecurityHeadersBehavior,
      contentSecurityPolicy: {
        contentSecurityPolicy: consoleContentSecurityPolicy(
          frameAncestors,
          api,
          idp,
        ),
        override: true,
      },
      frameOptions: { frameOption, override: true },
    });
    const customHeadersFor = (
      cacheControl: string,
    ): cloudfront.ResponseCustomHeadersBehavior => ({
      customHeaders: [
        // Browsers cache heuristically with no Cache-Control at all; CACHING_DISABLED
        // below governs only the CloudFront edge, not the viewer.
        { header: "Cache-Control", value: cacheControl, override: true },
        {
          header: "Permissions-Policy",
          value: "camera=(), microphone=(), geolocation=()",
          override: true,
        },
      ],
    });
    const consoleHeaders = new cloudfront.ResponseHeadersPolicy(
      this,
      "ConsoleHeaders",
      {
        responseHeadersPolicyName: `${prefix}-console`,
        securityHeadersBehavior: securityHeadersFor(
          "'none'",
          cloudfront.HeadersFrameOption.DENY,
        ),
        customHeadersBehavior: customHeadersFor("no-store"),
      },
    );
    // The identity provider's silent-renew redirect lands back on the console's own
    // /silent.html, so that document is framed by the console itself. `frame-ancestors
    // 'none'` (Policy A, above) would block every token renewal and silently degrade
    // each session to a full redirect, so only this document gets a same-origin
    // framing allowance.
    const consoleSilentRenewHeaders = new cloudfront.ResponseHeadersPolicy(
      this,
      "ConsoleSilentRenewHeaders",
      {
        responseHeadersPolicyName: `${prefix}-console-silent-renew`,
        securityHeadersBehavior: securityHeadersFor(
          "'self'",
          cloudfront.HeadersFrameOption.SAMEORIGIN,
        ),
        customHeadersBehavior: customHeadersFor("no-store"),
      },
    );
    // Vite content-hashes every filename under /assets/, so this is the only path
    // safe to cache for a year; otherwise identical security headers to ConsoleHeaders.
    const consoleAssetHeaders = new cloudfront.ResponseHeadersPolicy(
      this,
      "ConsoleAssetHeaders",
      {
        responseHeadersPolicyName: `${prefix}-console-assets`,
        securityHeadersBehavior: securityHeadersFor(
          "'none'",
          cloudfront.HeadersFrameOption.DENY,
        ),
        customHeadersBehavior: customHeadersFor(
          "public, max-age=31536000, immutable",
        ),
      },
    );

    const origin =
      origins.S3BucketOrigin.withOriginAccessControl(consoleBucket);
    const noCacheBehavior = (
      responseHeadersPolicy: cloudfront.ResponseHeadersPolicy,
    ): cloudfront.BehaviorOptions => ({
      origin,
      viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
      cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
      responseHeadersPolicy,
    });
    const consoleDistribution = new cloudfront.Distribution(
      this,
      "ConsoleDistribution",
      {
        // CloudFront selects a cache behavior from the viewer request URI *before*
        // defaultRootObject is applied, so "/" -- and every unmatched SPA deep link --
        // matches this default behavior, not the "/index.html" one below. It must stay
        // uncached or the app shell gets pinned in the edge cache for 24h.
        defaultBehavior: noCacheBehavior(consoleHeaders),
        additionalBehaviors: {
          "/assets/*": {
            origin,
            viewerProtocolPolicy:
              cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
            cachePolicy: cloudfront.CachePolicy.CACHING_OPTIMIZED,
            responseHeadersPolicy: consoleAssetHeaders,
          },
          "/silent.html": noCacheBehavior(consoleSilentRenewHeaders),
          "/config.json": noCacheBehavior(consoleHeaders),
          "/index.html": noCacheBehavior(consoleHeaders),
        },
        domainNames: [consoleFqdn],
        certificate,
        defaultRootObject: "index.html",
        httpVersion: cloudfront.HttpVersion.HTTP2_AND_3,
        minimumProtocolVersion: cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021,
        // SPA client-side routing: an unknown path is neither a real S3 key (404) nor
        // accessible via OAC before the bucket policy propagates (403); both should
        // still render the app shell so the router can take over. ttl: 0 keeps this
        // rewrite itself from being edge-cached on top of the CACHING_DISABLED behaviors
        // above (CloudFront's error-response cache is a separate, additive TTL).
        errorResponses: [
          {
            httpStatus: 403,
            responseHttpStatus: 200,
            responsePagePath: "/index.html",
            ttl: Duration.seconds(0),
          },
          {
            httpStatus: 404,
            responseHttpStatus: 200,
            responsePagePath: "/index.html",
            ttl: Duration.seconds(0),
          },
        ],
      },
    );

    const consoleTarget = route53.RecordTarget.fromAlias(
      new route53Targets.CloudFrontTarget(consoleDistribution),
    );
    new route53.ARecord(this, "ConsoleAliasA", {
      zone,
      recordName: relativeRecordName(consoleFqdn, consoleProps.zoneDomain),
      target: consoleTarget,
    });
    new route53.AaaaRecord(this, "ConsoleAliasAAAA", {
      zone,
      recordName: relativeRecordName(consoleFqdn, consoleProps.zoneDomain),
      target: consoleTarget,
    });

    const consoleDistSourceEntry = path.resolve(
      __dirname,
      "..",
      "packages/console/dist",
    );
    const consoleDistPackagedEntry = path.resolve(
      __dirname,
      "..",
      "console-dist",
    );
    const consoleDist = existsSync(consoleDistSourceEntry)
      ? consoleDistSourceEntry
      : existsSync(consoleDistPackagedEntry)
        ? consoleDistPackagedEntry
        : undefined;
    const runtimeConfig = consoleRuntimeConfig({
      deploymentName: prefix,
      adminFqdn: consoleProps.adminFqdn,
      oidcIssuer: consoleProps.oidcIssuer,
      oidcClientId: consoleProps.oidcClientId,
      oidcConsoleAccessScope: consoleProps.oidcConsoleAccessScope,
      ...(consoleProps.oidcAuthorizeParams === undefined
        ? {}
        : { oidcAuthorizeParams: consoleProps.oidcAuthorizeParams }),
    });
    if (consoleDist === undefined) {
      // An installer may build and publish the console output as a separate pipeline
      // step; an absent build output at synth time isn't a failure.
      new CfnOutput(this, "ConsoleAssetsPending", {
        value:
          "packages/console/dist was not found at synth time; publish it to ConsoleBucketName separately.",
      });
    } else {
      new s3deploy.BucketDeployment(this, "ConsoleAssets", {
        destinationBucket: consoleBucket,
        distribution: consoleDistribution,
        distributionPaths: ["/index.html", "/config.json", "/silent.html"],
        sources: [
          // The build output could ship its own config.json; excluding it here means
          // the generated one below always wins regardless of source array order.
          s3deploy.Source.asset(consoleDist, { exclude: ["config.json"] }),
          s3deploy.Source.jsonData("config.json", runtimeConfig),
        ],
        prune: false,
      });
    }

    new CfnOutput(this, "ConsoleUrl", { value: `https://${consoleFqdn}` });
    new CfnOutput(this, "ConsoleBucketName", {
      value: consoleBucket.bucketName,
    });
    new CfnOutput(this, "ConsoleDistributionId", {
      value: consoleDistribution.distributionId,
    });
  }

  private resolveConsoleCertificate(
    zone: route53.IHostedZone,
    consoleFqdn: string,
    certificateArn: string | undefined,
    hostedZoneIsImported: boolean,
    bootstrapQualifier: string | undefined,
  ): acm.ICertificate {
    if (certificateArn !== undefined) {
      return acm.Certificate.fromCertificateArn(
        this,
        "ConsoleCertificate",
        certificateArn,
      );
    }
    // CloudFront requires the certificate in us-east-1. This stack's own region is
    // whatever the caller deploys to, and the existing ApiCertificate is regional and
    // covers only adminFqdn/apiFqdn, so neither can be reused. A NestedStack would
    // inherit this stack's region rather than hosting the certificate where CloudFront
    // needs it, so the certificate lives in a sibling top-level stack instead. That
    // requires crossRegionReferences, which in turn requires a concrete environment to
    // synthesize the cross-stack reference against.
    if (Token.isUnresolved(this.region)) {
      throw new Error(
        "consoleFqdn requires either consoleCertificateArn or a concrete stack region: " +
          "cross-region references cannot resolve against an unspecified environment. " +
          "Set env on the stack, or supply consoleCertificateArn directly.",
      );
    }
    // The sibling stack validates the certificate by importing this stack's hosted
    // zone by id. If this stack also created that zone, its id is a token tied to a
    // resource in this stack, so the sibling would depend on this stack for the zone
    // while this stack depends on the sibling for the certificate -- an unresolvable
    // cycle across stacks. An imported zone's id is a plain string, which breaks the
    // cycle.
    if (!hostedZoneIsImported) {
      throw new Error(
        "consoleFqdn cannot create a cross-region certificate stack against a hosted " +
          "zone this stack also creates: set existingHostedZoneId (create the zone in " +
          "a prior deploy), or supply consoleCertificateArn directly.",
      );
    }
    const certificateStack = new Stack(
      this.node.scope as Construct,
      `${this.node.id}-console-certificate`,
      {
        env: { account: this.account, region: "us-east-1" },
        crossRegionReferences: true,
        // Synthesizers cannot be shared by two Stack instances. Make a new
        // instance with the supplied qualifier so this sibling publishes to
        // the same deliberately scoped bootstrap roles and asset bucket.
        ...(bootstrapQualifier === undefined
          ? {}
          : {
              synthesizer: new DefaultStackSynthesizer({
                qualifier: bootstrapQualifier,
              }),
            }),
      },
    );
    const certificateZone = route53.HostedZone.fromHostedZoneAttributes(
      certificateStack,
      "Zone",
      { hostedZoneId: zone.hostedZoneId, zoneName: zone.zoneName },
    );
    return new acm.Certificate(certificateStack, "ConsoleCertificate", {
      domainName: consoleFqdn,
      validation: acm.CertificateValidation.fromDns(certificateZone),
    });
  }

  // Alarms have no actions. Nothing emits the custom metrics until the PKI
  // maintenance and issuance phases land; missing data is not breaching.
  private pkiAlarms(
    prefix: string,
    deployment: string,
    maintenance: lambda.IFunction,
  ): void {
    const alarm = (
      id: string,
      alarmName: string,
      metric: cloudwatch.IMetric,
      extra: Partial<cloudwatch.AlarmProps> = {},
    ): void => {
      new cloudwatch.Alarm(this, id, {
        alarmName,
        metric,
        threshold: 1,
        evaluationPeriods: 1,
        comparisonOperator:
          cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
        treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
        ...extra,
      });
    };
    alarm(
      "PkiMaintenanceErrorsAlarm",
      `${prefix}-pki-maintenance-errors`,
      maintenance.metricErrors({
        period: Duration.minutes(15),
        statistic: "Sum",
      }),
    );
    alarm(
      "PkiMaintenanceMissedAlarm",
      `${prefix}-pki-maintenance-missed`,
      maintenance.metricInvocations({
        period: Duration.minutes(15),
        statistic: "Sum",
      }),
      {
        comparisonOperator: cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD,
        evaluationPeriods: 3,
        datapointsToAlarm: 3,
        treatMissingData: cloudwatch.TreatMissingData.BREACHING,
      },
    );
    const custom = (
      id: string,
      suffix: string,
      metricName: string,
      statistic: "Max" | "Sum",
      minutes: number,
    ): void =>
      alarm(
        id,
        `${prefix}-${suffix}`,
        new cloudwatch.Metric({
          namespace: pkiMetricNamespace,
          metricName,
          dimensionsMap: { Deployment: deployment },
          statistic,
          period: Duration.minutes(minutes),
        }),
      );
    custom(
      "PkiGeneratedCrlStaleAlarm",
      "pki-generated-crl-stale",
      "GeneratedCrlStale",
      "Max",
      15,
    );
    custom(
      "PkiExternalCrlStaleAlarm",
      "pki-external-crl-stale",
      "ExternalCrlStale",
      "Max",
      15,
    );
    custom(
      "PkiExternalCrlMissingAlarm",
      "pki-external-crl-missing",
      "ExternalCrlMissing",
      "Max",
      15,
    );
    custom("PkiCaExpiringAlarm", "pki-ca-expiring", "CaExpiring", "Max", 15);
    custom(
      "PkiCapacityHighAlarm",
      "pki-capacity-high",
      "CaCapacityHigh",
      "Max",
      15,
    );
    custom(
      "PkiCrlOverCapacityAlarm",
      "pki-crl-over-capacity",
      "CrlOverCapacity",
      "Max",
      15,
    );
    custom(
      "PkiCaKeyUnavailableAlarm",
      "pki-ca-key-unavailable",
      "CaKeyUnavailable",
      "Sum",
      5,
    );
    custom(
      "PkiKmsAccessDeniedAlarm",
      "pki-kms-access-denied",
      "KmsAccessDenied",
      "Sum",
      5,
    );
  }

  private pkiKmsCaKey(
    prefix: string,
    entry: {
      readonly name: string;
      readonly keySpec: PkiKmsCaKeySpec;
      readonly use?: "leaves" | "cas";
      readonly keyArn?: string;
    },
  ): PkiKmsKeyRef {
    const use = kmsKeyUse(entry);
    if (entry.keyArn !== undefined) {
      const [, , , region, account] = entry.keyArn.split(":");
      if (
        (!Token.isUnresolved(this.region) && region !== this.region) ||
        (!Token.isUnresolved(this.account) && account !== this.account)
      ) {
        throw new Error(
          `pkiKmsCaKeys entry "${entry.name}" adopts a key outside this stack's account and Region.`,
        );
      }
      return {
        name: entry.name,
        keySpec: entry.keySpec,
        use,
        managed: "adopted",
        keyArn: entry.keyArn,
        keyId: entry.keyArn.slice(entry.keyArn.lastIndexOf("/") + 1),
      };
    }
    const key = new kms.Key(this, `PkiKmsCaKey-${entry.name}`, {
      alias: `alias/${prefix}-pki-ca-${entry.name}`,
      description: `Hemlig PKI CA key ${entry.name} (${entry.keySpec}) for ${prefix}`,
      keySpec: kms.KeySpec[entry.keySpec],
      keyUsage: kms.KeyUsage.SIGN_VERIFY,
      // Never destroy a CA key with the stack or an entry: deletion is a deliberate human step.
      removalPolicy: RemovalPolicy.RETAIN,
    });
    Tags.of(key).add("hemlig:deployment", prefix);
    Tags.of(key).add("hemlig:purpose", "pki-ca");
    Tags.of(key).add("hemlig:pki-key", entry.name);
    return {
      name: entry.name,
      keySpec: entry.keySpec,
      use,
      managed: "stack",
      keyArn: key.keyArn,
      keyId: key.keyId,
      construct: key,
    };
  }

  private function(
    id: string,
    functionName: string,
    entry: string,
    environment: Record<string, string>,
    options: { timeout?: Duration; memorySize?: number } = {},
  ): NodejsFunction {
    const sourceEntry = path.resolve(__dirname, "..", entry);
    const packagedEntry = path.resolve(__dirname, "..", "..", entry);
    const serviceLicense = readFileSync(
      path.resolve(__dirname, "..", "LICENSE"),
      "utf8",
    );
    return new NodejsFunction(this, id, {
      functionName,
      description: `Hemlig ${id}`,
      entry: existsSync(sourceEntry) ? sourceEntry : packagedEntry,
      runtime: lambda.Runtime.NODEJS_26_X,
      handler: "handler",
      memorySize: options.memorySize ?? 512,
      timeout: options.timeout ?? Duration.seconds(29),
      tracing: this.tracing,
      environment,
      bundling: {
        minify: true,
        sourceMap: true,
        target: "node26",
        commandHooks: {
          beforeBundling: () => [],
          beforeInstall: () => [],
          // Embed our license text rather than reading the consumer's LICENSE
          // from inputDir: installed CDK packages may bundle from a different
          // project root, and Docker bundling uses a container-local outputDir.
          afterBundling: (_inputDir, outputDir) => [
            `printf '%s' ${shellArgument(serviceLicense)} > ${shellArgument(path.join(outputDir, "LICENSE"))}`,
          ],
        },
      },
    });
  }
}

const shellArgument = (value: string): string =>
  `'${value.replaceAll("'", "'\"'\"'")}'`;

const immutableBucket = (
  scope: Construct,
  id: string,
  prefix: string,
  retention: Duration,
): s3.Bucket =>
  new s3.Bucket(scope, id, {
    bucketNamePrefix: prefix,
    bucketNamespace: s3.BucketNamespace.ACCOUNT_REGIONAL,
    blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
    encryption: s3.BucketEncryption.S3_MANAGED,
    enforceSSL: true,
    objectLockDefaultRetention: s3.ObjectLockRetention.compliance(retention),
    objectLockEnabled: true,
    // Object Lock still prevents deletion until every compliance retention
    // period has elapsed; that service guardrail cannot be bypassed by CDK.
    removalPolicy: RemovalPolicy.DESTROY,
    versioned: true,
  });

const grantRevisionMutation = (
  function_: lambda.Function,
  bucket: s3.IBucket,
): void => {
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      actions: [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectRetention",
        "s3:PutObject",
        "s3:PutObjectRetention",
      ],
      resources: [bucket.arnForObjects("*")],
    }),
  );
};

interface PkiTableAccess {
  /** GetItem + Query on the table and the pki-directory index. */
  readonly reads: readonly string[];
  /** GetItem only, base table. */
  readonly pointReads: readonly string[];
  /** PutItem + UpdateItem. */
  readonly writes: readonly string[];
  readonly conditionChecks: readonly string[];
}

const leadingKeys = (
  operator: "ForAllValues:StringLike" | "ForAnyValue:StringLike",
  keys: readonly string[],
) => ({ [operator]: { "dynamodb:LeadingKeys": [...keys] } });

// TransactWriteItems has no IAM action of its own: each item is authorized as
// PutItem, UpdateItem or ConditionCheckItem against its own key, so one key
// outside these lists cancels the whole transaction.
const grantPkiTableAccess = (
  function_: lambda.Function,
  table: dynamodb.ITable,
  access: PkiTableAccess,
): void => {
  const indexArn = `${table.tableArn}/index/${pkiDirectoryIndex}`;
  const allow = (
    actions: string[],
    resources: string[],
    keys: readonly string[],
  ): void =>
    function_.addToRolePolicy(
      new iam.PolicyStatement({
        actions,
        resources,
        conditions: leadingKeys("ForAllValues:StringLike", keys),
      }),
    );
  allow(
    ["dynamodb:GetItem", "dynamodb:Query"],
    [table.tableArn, indexArn],
    access.reads,
  );
  if (access.pointReads.length > 0) {
    allow(["dynamodb:GetItem"], [table.tableArn], access.pointReads);
  }
  allow(
    ["dynamodb:PutItem", "dynamodb:UpdateItem"],
    [table.tableArn],
    access.writes,
  );
  allow(
    ["dynamodb:ConditionCheckItem"],
    [table.tableArn],
    access.conditionChecks,
  );
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      effect: iam.Effect.DENY,
      actions: itemWriteActions,
      resources: [table.tableArn],
      conditions: leadingKeys("ForAnyValue:StringLike", identityWritePrefixes),
    }),
  );
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      effect: iam.Effect.DENY,
      actions: attributeWriteActions,
      resources: [table.tableArn],
      conditions: {
        "ForAnyValue:StringEquals": {
          "dynamodb:Attributes": existingIndexKeyAttributes,
        },
      },
    }),
  );
};

const denyPkiWrites = (
  function_: lambda.Function,
  table: dynamodb.ITable,
): void => {
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      effect: iam.Effect.DENY,
      actions: itemWriteActions,
      resources: [table.tableArn],
      conditions: leadingKeys("ForAnyValue:StringLike", [pkiItemKeys]),
    }),
  );
  // Existing roles must not write items into the PKI directory index either.
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      effect: iam.Effect.DENY,
      actions: attributeWriteActions,
      resources: [table.tableArn],
      conditions: {
        "ForAnyValue:StringEquals": {
          "dynamodb:Attributes": pkiDirectoryAttributes,
        },
      },
    }),
  );
};

const grantPkiCaKey = (
  function_: lambda.Function,
  key: kms.IKey,
  actions: readonly ("kms:GenerateDataKey" | "kms:Decrypt")[],
): void => {
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      actions: [...actions],
      resources: [key.keyArn],
      conditions: {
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
    }),
  );
};

/** Lambda rejects a function whose environment (names and values) exceeds this. */
export const LAMBDA_ENVIRONMENT_LIMIT_BYTES = 4096;

/**
 * Upper bound, in bytes, of what a CloudFormation token resolves to in a Lambda environment. Used only when a value
 * is still a token at synth time. Anything not listed is assumed to be at most 128 bytes.
 */
const TOKEN_VALUE_BYTES: Readonly<Record<string, number>> = {
  CONTROL_TABLE_NAME: 64,
  // ACCOUNT_REGIONAL bucket names: at most 63 characters.
  REVISION_BUCKET_NAME: 63,
  TRUSTSTORE_BUCKET_NAME: 63,
  AUDIT_BUCKET_NAME: 63,
  PKI_BUCKET_NAME: 63,
  // arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/<uuid>
  PAYLOAD_KMS_KEY_ARN: 96,
  IOT_ENDPOINT: 80,
  // Up to four SHA-256 fingerprints (64 hex each) and three commas.
  EDGE_CLIENT_CERT_SHA256: 259,
};
const DEFAULT_TOKEN_VALUE_BYTES = 128;
const KMS_ENVIRONMENT_NAMES = ["PKI_KMS_KEY_ARN_PREFIX", "PKI_KMS_CA_KEYS"];
// arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/
const KMS_ARN_PREFIX_MAX_BYTES = 51;

const kmsEnvironmentValueBytes = (
  keys: readonly PkiKmsKeyRef[],
): Record<string, number> => ({
  PKI_KMS_KEY_ARN_PREFIX: KMS_ARN_PREFIX_MAX_BYTES,
  // <name>=<36-character key ID>:<keySpec>:<use>:<managed>, comma-separated
  PKI_KMS_CA_KEYS:
    keys.reduce(
      (sum, key) =>
        sum +
        Buffer.byteLength(
          `${key.name}=${"0".repeat(36)}:${key.keySpec}:${key.use}:${key.managed}`,
        ),
      0,
    ) +
    Math.max(0, keys.length - 1),
});

/** The bytes the two KMS variables take (names, values and JSON punctuation) in the fullest function. */
const kmsEnvironmentBytes = (keys: readonly PkiKmsKeyRef[]): number => {
  const values = kmsEnvironmentValueBytes(keys);
  return KMS_ENVIRONMENT_NAMES.reduce(
    (sum, name) =>
      sum + Buffer.byteLength(JSON.stringify(name)) + 1 + (values[name] as number) + 3,
    0,
  );
};

/**
 * A conservative size of a Lambda environment as JSON (`{"NAME":"value",...}`). Literal values are measured; values
 * that are still tokens use TOKEN_VALUE_BYTES; the KMS variables are computed from the declared keys.
 */
const estimateEnvironmentBytes = (
  environment: Readonly<Record<string, string>>,
  keys: readonly PkiKmsKeyRef[],
): number => {
  const kmsValues = kmsEnvironmentValueBytes(keys);
  let total = 2;
  for (const [name, value] of Object.entries(environment)) {
    const valueBytes =
      kmsValues[name] ??
      (Token.isUnresolved(value)
        ? (TOKEN_VALUE_BYTES[name] ?? DEFAULT_TOKEN_VALUE_BYTES)
        : Buffer.byteLength(value));
    // "NAME":"value",
    total += Buffer.byteLength(JSON.stringify(name)) + 1 + valueBytes + 3;
  }
  return total;
};

interface PkiKmsKeyRef {
  readonly name: string;
  readonly keySpec: PkiKmsCaKeySpec;
  readonly use: "leaves" | "cas";
  readonly managed: "stack" | "adopted";
  readonly keyArn: string;
  readonly keyId: string;
  /** Present only for keys this stack creates. */
  readonly construct?: kms.Key;
}

/** How a CA key is signed: ML-DSA over the external mu, classical keys over a digest. */
const kmsSigningProfile = (
  spec: PkiKmsCaKeySpec,
): { messageType: "DIGEST" | "EXTERNAL_MU"; signingAlgorithm: string } => {
  switch (spec) {
    case "ECC_NIST_P256":
      return { messageType: "DIGEST", signingAlgorithm: "ECDSA_SHA_256" };
    case "ECC_NIST_P384":
      return { messageType: "DIGEST", signingAlgorithm: "ECDSA_SHA_384" };
    case "RSA_3072":
    case "RSA_4096":
      return {
        messageType: "DIGEST",
        signingAlgorithm: "RSASSA_PKCS1_V1_5_SHA_256",
      };
    default:
      return {
        messageType: "EXTERNAL_MU",
        signingAlgorithm: "ML_DSA_SHAKE_256",
      };
  }
};

/** kms:Sign on the given keys, one statement per (MessageType, SigningAlgorithm) so a key is only usable its own way. */
const grantPkiKmsSign = (
  function_: lambda.Function,
  keys: readonly PkiKmsKeyRef[],
): void => {
  const groups = new Map<
    string,
    { messageType: string; signingAlgorithm: string; arns: string[] }
  >();
  for (const key of keys) {
    const profile = kmsSigningProfile(key.keySpec);
    const id = `${profile.messageType}/${profile.signingAlgorithm}`;
    const group = groups.get(id) ?? { ...profile, arns: [] };
    group.arns.push(key.keyArn);
    groups.set(id, group);
  }
  for (const group of groups.values()) {
    function_.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["kms:Sign"],
        resources: group.arns,
        conditions: {
          StringEquals: {
            "kms:MessageType": group.messageType,
            "kms:SigningAlgorithm": group.signingAlgorithm,
          },
        },
      }),
    );
  }
};

/** Read-only key inspection used when binding a CA to a key. */
const grantPkiKmsInspect = (
  function_: lambda.Function,
  keys: readonly PkiKmsKeyRef[],
): void => {
  if (keys.length === 0) {
    return;
  }
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      actions: ["kms:GetPublicKey", "kms:DescribeKey"],
      resources: keys.map((key) => key.keyArn),
    }),
  );
};

const grantPkiObjects = (
  function_: lambda.Function,
  bucket: s3.IBucket,
  write: boolean,
): void => {
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      actions: write
        ? ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"]
        : ["s3:GetObject", "s3:GetObjectVersion"],
      resources: [bucket.arnForObjects(`${pkiCrlKeyPrefix}/*`)],
    }),
  );
};

const grantEnvelopeDataKey = (
  function_: lambda.Function,
  key: kms.IKey,
  purposes: readonly string[],
): void => {
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      actions: ["kms:GenerateDataKey"],
      resources: [key.keyArn],
      conditions: {
        StringEquals: {
          "kms:EncryptionContext:service": "hemlig",
          "kms:EncryptionContext:purpose": purposes,
        },
      },
    }),
  );
};

const grantTruststorePublisher = (
  function_: lambda.Function,
  bucket: s3.IBucket,
  domainName: string,
): void => {
  // UpdateDomainName pins TruststoreVersion, and API Gateway checks that the
  // caller can read that exact object version; without GetObjectVersion every
  // publish fails with BadRequestException and mTLS is never attached.
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      actions: ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"],
      resources: [bucket.arnForObjects(`${truststoreKeyPrefix}/*`)],
    }),
  );
  function_.addToRolePolicy(
    new iam.PolicyStatement({
      actions: [
        "apigateway:GET",
        "apigateway:PATCH",
        "apigateway:AddCertificateToDomain",
        "apigateway:RemoveCertificateFromDomain",
      ],
      resources: [
        Arn.format(
          {
            service: "apigateway",
            resource: `/domainnames/${domainName}`,
            account: "",
          },
          function_.stack,
        ),
      ],
    }),
  );
};

const aliasRecord = (
  scope: Construct,
  id: string,
  zone: route53.IHostedZone,
  fqdn: string,
  zoneDomain: string,
  domain: apigatewayv2.IDomainName,
): void => {
  new route53.ARecord(scope, id, {
    zone,
    recordName: relativeRecordName(fqdn, zoneDomain),
    target: route53.RecordTarget.fromAlias(
      new route53Targets.ApiGatewayv2DomainProperties(
        domain.regionalDomainName,
        domain.regionalHostedZoneId,
      ),
    ),
  });
};

const accessLogGroup = (
  scope: Construct,
  id: string,
  logGroupName: string,
): logs.LogGroup =>
  new logs.LogGroup(scope, id, {
    logGroupName,
    retention: logs.RetentionDays.ONE_YEAR,
    removalPolicy: RemovalPolicy.DESTROY,
  });

const accessLogSettings = (
  logGroup: logs.ILogGroup,
): apigatewayv2.IAccessLogSettings => ({
  destination: {
    bind: () => ({ destinationArn: logGroup.logGroupArn }),
  },
  format: apigateway.AccessLogFormat.custom(
    JSON.stringify({
      requestId: "$context.requestId",
      status: "$context.status",
      error: "$context.error.message",
      authorizerError: "$context.authorizer.error",
    }),
  ),
});

// The console and the admin API are deliberately cross-origin, so connect-src must
// name the admin API explicitly. frame-src must allow 'self' in addition to the
// identity provider: oidc-client-ts's silent renew points a hidden iframe at the
// IdP, which then redirects that same iframe back to the console's own
// /silent.html -- CSP re-checks frame-src against that redirect target, so
// omitting 'self' here blocks every token renewal even though frame-ancestors
// 'self' (below) separately permits the document to be framed. frameAncestors is
// the one axis that differs between the default (`'none'`) and silent-renew
// (`'self'`) response headers policies. form-action allows loopback HTTP only,
// solely so /cli-login can POST an access token to `hemlig login`'s 127.0.0.1
// listener; the CLI checks the Origin header and a one-time state value.
const consoleContentSecurityPolicy = (
  frameAncestors: string,
  api: string,
  idp: string,
): string =>
  [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src 'self' ${api} ${idp}`,
    `frame-src 'self' ${idp}`,
    "form-action http://127.0.0.1:*",
    "base-uri 'none'",
    "object-src 'none'",
    `frame-ancestors ${frameAncestors}`,
  ].join("; ");
