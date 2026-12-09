import { CreateTableCommand, DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { CreateKeyCommand, KMSClient } from "@aws-sdk/client-kms";
import {
  CreateBucketCommand,
  DeleteObjectCommand,
  PutObjectCommand,
  PutObjectLockConfigurationCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import {
  DynamoDBDocumentClient,
  TransactWriteCommand,
} from "@aws-sdk/lib-dynamodb";
import { EnvelopeCrypto } from "../crypto/envelope";
import type { PkiConfig } from "../aws/config";
import { ObjectStore } from "../repositories/object-store";
import { DynamoRepository } from "../repositories/dynamo";
import { stableJson } from "../util/encoding";
import { AgentSyncService } from "../services/agent-sync";
import { CursorService } from "../services/cursor";
import type { AgentGrantRecord } from "../domain/types";
import { EMPTY_KMS_CA_KEYS } from "../pki/kms-keys-config";
import { verifyPkiOnMiniStack } from "./verify-ministack-pki";
import { verifyPkiHierarchyOnMiniStack } from "./verify-ministack-pki-hierarchy";
import { verifyPkiKmsOnMiniStack } from "./verify-ministack-pki-kms";
import { verifyPkiIssuanceOnMiniStack } from "./verify-ministack-pki-issuance";
import { verifyPkiLifecycleOnMiniStack } from "./verify-ministack-pki-lifecycle";

const endpoint = process.env.AWS_ENDPOINT_URL ?? "http://localhost:4566";
const region = process.env.AWS_REGION ?? "us-east-1";
const credentials = { accessKeyId: "test", secretAccessKey: "test" };
const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
const bucket = `secrets-manager-${suffix}`;
const table = `secrets-manager-${suffix}`;
const secretUid = "sec-ministack-local";
const secretId = "testing/ministack/sec-local";

const run = async (): Promise<void> => {
  const s3 = new S3Client({
    endpoint,
    region,
    credentials,
    forcePathStyle: true,
  });
  const kms = new KMSClient({ endpoint, region, credentials });
  const dynamo = new DynamoDBClient({ endpoint, region, credentials });
  const document = DynamoDBDocumentClient.from(dynamo);
  const createBucket = new CreateBucketCommand({
    Bucket: bucket,
    ObjectLockEnabledForBucket: true,
  });
  await s3.send(createBucket);
  const lock = new PutObjectLockConfigurationCommand({
    Bucket: bucket,
    ObjectLockConfiguration: {
      ObjectLockEnabled: "Enabled",
      Rule: { DefaultRetention: { Mode: "COMPLIANCE", Days: 1 } },
    },
  });
  await s3.send(lock);
  const keyResponse = await kms.send(
    new CreateKeyCommand({ Description: "MiniStack test key" }),
  );
  const keyId = keyResponse.KeyMetadata?.Arn;
  if (keyId === undefined) {
    throw new Error("MiniStack KMS did not return a key ARN.");
  }
  const createTable = new CreateTableCommand({
    TableName: table,
    BillingMode: "PAY_PER_REQUEST",
    AttributeDefinitions: [
      { AttributeName: "pk", AttributeType: "S" },
      { AttributeName: "sk", AttributeType: "S" },
      { AttributeName: "catalogPk", AttributeType: "S" },
      { AttributeName: "catalogSk", AttributeType: "S" },
      { AttributeName: "consumerDirectoryPk", AttributeType: "S" },
      { AttributeName: "consumerDirectorySk", AttributeType: "S" },
      { AttributeName: "identityConsumerPk", AttributeType: "S" },
      { AttributeName: "identityConsumerSk", AttributeType: "S" },
      { AttributeName: "revisionPk", AttributeType: "S" },
      { AttributeName: "revisionSk", AttributeType: "S" },
      { AttributeName: "pkiDirectoryPk", AttributeType: "S" },
      { AttributeName: "pkiDirectorySk", AttributeType: "S" },
    ],
    KeySchema: [
      { AttributeName: "pk", KeyType: "HASH" },
      { AttributeName: "sk", KeyType: "RANGE" },
    ],
    GlobalSecondaryIndexes: [
      {
        IndexName: "catalog-path",
        KeySchema: [
          { AttributeName: "catalogPk", KeyType: "HASH" },
          { AttributeName: "catalogSk", KeyType: "RANGE" },
        ],
        Projection: { ProjectionType: "ALL" },
      },
      {
        IndexName: "consumer-directory",
        KeySchema: [
          { AttributeName: "consumerDirectoryPk", KeyType: "HASH" },
          { AttributeName: "consumerDirectorySk", KeyType: "RANGE" },
        ],
        Projection: { ProjectionType: "ALL" },
      },
      {
        IndexName: "consumer-identity",
        KeySchema: [
          { AttributeName: "identityConsumerPk", KeyType: "HASH" },
          { AttributeName: "identityConsumerSk", KeyType: "RANGE" },
        ],
        Projection: { ProjectionType: "ALL" },
      },
      {
        IndexName: "secret-revision",
        KeySchema: [
          { AttributeName: "revisionPk", KeyType: "HASH" },
          { AttributeName: "revisionSk", KeyType: "RANGE" },
        ],
        Projection: { ProjectionType: "ALL" },
      },
      {
        IndexName: "pki-directory",
        KeySchema: [
          { AttributeName: "pkiDirectoryPk", KeyType: "HASH" },
          { AttributeName: "pkiDirectorySk", KeyType: "RANGE" },
        ],
        Projection: { ProjectionType: "ALL" },
      },
    ],
  });
  await dynamo.send(createTable);
  const config = testConfig(keyId);
  const crypto = new EnvelopeCrypto(kms, config);
  const revision = await crypto.encrypt(
    { API_TOKEN: { encoding: "utf8", value: "not-logged" } },
    {
      environment: "local",
      secretId,
      secretUid,
      payloadVersionId: "pay-local",
    },
    { type: "system", id: "ministack-verify" },
    "2026-08-22T00:00:00.000Z",
  );
  const objects = new ObjectStore(s3);
  const bytes = Buffer.from(stableJson(revision), "utf8");
  const object = await objects.putImmutable(
    bucket,
    `secrets/${secretUid}/payload/pay-local.json`,
    bytes,
  );
  const existingObject = await objects.putImmutableOrGet(
    bucket,
    object.key,
    bytes,
  );
  if (existingObject.versionId !== object.versionId) {
    throw new Error(
      "Immutable object retry did not return the existing version.",
    );
  }
  const stored = await objects.getJson<typeof revision>(
    bucket,
    object.key,
    object.versionId,
  );
  const decrypted = await crypto.decrypt(stored);
  if (decrypted.API_TOKEN?.value !== "not-logged") {
    throw new Error("Envelope decryption did not preserve the payload.");
  }
  const transaction = new TransactWriteCommand({
    TransactItems: [
      {
        Put: {
          TableName: table,
          Item: {
            pk: `SECRET#${secretUid}`,
            sk: "HEAD",
            secretUid,
            secretId,
            environment: "local",
            controlVersionId: "ctl-local",
            state: "ACTIVE",
            workflowState: "READY",
            metadata: {
              description: "Local MiniStack secret",
              tags: { owner: "platform" },
            },
            catalogPk: "CATALOG#local",
            catalogSk:
              "PATH#testing/ministack/SECRET#testing/ministack/sec-local",
            catalogTags: { owner: "platform" },
          },
          ConditionExpression: "attribute_not_exists(pk)",
        },
      },
      {
        Put: {
          TableName: table,
          Item: {
            pk: `SECRET_NAME#local#${secretId}`,
            sk: "LOOKUP",
            secretUid,
            secretId,
            environment: "local",
          },
          ConditionExpression: "attribute_not_exists(pk)",
        },
      },
      {
        Put: {
          TableName: table,
          Item: {
            pk: "CONSUMER#local-east",
            sk: "PROFILE",
            consumerId: "local-east",
            environment: "local",
            subjectUri: "spiffe://hemlig/consumer/local-east",
            status: "ACTIVE",
            createdAt: "2026-08-22T00:00:00.000Z",
            createdBy: { type: "human", id: "ministack-verify" },
            consumerDirectoryPk: "CONSUMERS#local",
            consumerDirectorySk: "local-east",
          },
        },
      },
      {
        Put: {
          TableName: table,
          Item: {
            pk: "IDENTITY#local-fingerprint",
            sk: "PROFILE",
            fingerprint: "local-fingerprint",
            consumerId: "local-east",
            environment: "local",
            kind: "api",
            status: "ACTIVE",
            notBefore: "2026-08-22T00:00:00.000Z",
            notAfter: "2027-08-22T00:00:00.000Z",
            identityConsumerPk: "CONSUMER#local-east",
            identityConsumerSk: "2027-08-22T00:00:00.000Z#local-fingerprint",
          },
        },
      },
      {
        Put: {
          TableName: table,
          Item: {
            pk: `SECRET#${secretUid}`,
            sk: "CONTROL#ctl-local",
            secretUid,
            workflowState: "READY",
            revisionPk: `SECRET#${secretUid}`,
            revisionSk: "2026-08-22T00:00:00.000Z#ctl-local",
            serialized: {
              schemaVersion: 1,
              secretUid,
              secretId,
              controlVersionId: "ctl-local",
              payloadKeyCount: 1,
              environment: "local",
              state: "ACTIVE",
              createdAt: "2026-08-22T00:00:00.000Z",
              createdBy: { type: "system", id: "ministack-verify" },
              metadata: { description: "Local MiniStack secret" },
              acl: [],
            },
          },
        },
      },
    ],
  });
  await document.send(transaction);
  const repository = new DynamoRepository(document, config);
  const catalog = await repository.listSecrets("local", "testing", {
    owner: "platform",
  });
  if (
    catalog.secrets.length !== 1 ||
    catalog.secrets[0]?.secretId !== secretId
  ) {
    throw new Error(
      "Catalog path/tag query did not return the expected secret.",
    );
  }
  const consumers = await repository.listConsumers("local");
  if (consumers.consumers[0]?.consumerId !== "local-east") {
    throw new Error(
      "Consumer directory index did not return the expected consumer.",
    );
  }
  const identities = await repository.listConsumerApiIdentities("local-east");
  if (identities.identities[0]?.fingerprint !== "local-fingerprint") {
    throw new Error(
      "Consumer identity index did not return the expected API leaf.",
    );
  }
  const revisions = await repository.listRecentControlRevisions(
    "local",
    secretId,
  );
  if (revisions.revisions[0]?.serialized.controlVersionId !== "ctl-local") {
    throw new Error(
      "Secret revision index did not return the expected control revision.",
    );
  }
  // Exercise the real transaction/query/cursor expressions against MiniStack,
  // including a late update, coalescing, and opaque checkpoint reuse.
  const head = await repository.requireHead("local", secretId);
  await repository.agentSync.backfillHead(head);
  await repository.agentSync.markReady("local");
  const sync = new AgentSyncService(
    repository,
    new CursorService(repository),
    config,
  );
  const agentGrant: AgentGrantRecord = {
    pk: "AGENT_GRANT#local",
    sk: "PROFILE",
    grantId: "local",
    consumerId: "local-east",
    environment: "local",
    status: "ACTIVE",
    capabilities: ["write"],
    secretGrants: [{ secretId, secretUid, permissions: ["write"] }],
    createdAt: "2026-10-07T00:00:00Z",
    createdBy: { type: "system", id: "ministack-verify" },
  };
  const initial = await sync.sync("local-east", "local", {}, agentGrant);
  if (
    initial.changes[0]?.controlVersionId !== "ctl-local" ||
    initial.syncCursor === undefined
  )
    throw new Error("Agent sync initial projection failed.");
  await repository.agentSync.backfillHead(head);
  const delta = await sync.sync(
    "local-east",
    "local",
    { syncCursor: initial.syncCursor },
    agentGrant,
  );
  if (
    delta.snapshot ||
    delta.changes.length !== 1 ||
    delta.syncCursor === undefined
  )
    throw new Error("Agent sync delta projection failed.");
  const state = await repository.agentSync.state("local");
  const latest = await repository.agentSync.page(
    "local",
    0,
    state?.sequence ?? 0,
  );
  if (latest.records.length !== 1)
    throw new Error("Agent sync failed to coalesce old projections.");
  const unchanged = await sync.sync(
    "local-east",
    "local",
    { syncCursor: delta.syncCursor },
    agentGrant,
  );
  if (
    unchanged.changes.length !== 0 ||
    unchanged.syncCursor !== delta.syncCursor
  )
    throw new Error("Agent sync changed an idle checkpoint.");
  let deleteDenied = false;
  try {
    const deleteObject = new DeleteObjectCommand({
      Bucket: bucket,
      Key: object.key,
      VersionId: object.versionId,
    });
    await s3.send(deleteObject);
  } catch {
    deleteDenied = true;
  }
  if (!deleteDenied) {
    throw new Error(
      "MiniStack allowed deletion of a Compliance-retained object.",
    );
  }
  // The lifecycle suite runs first: the older suite seeds partial CA items that a maintenance pass would reject.
  await verifyPkiLifecycleOnMiniStack({
    dynamo,
    kms,
    s3,
    keyArn: keyId,
    table,
    bucket,
    config,
  });
  await verifyPkiIssuanceOnMiniStack({
    dynamo,
    kms,
    s3,
    keyArn: keyId,
    table,
    bucket,
    config,
  });
  // The hierarchy suite runs before the last one, which seeds partial CA items; it keeps its own environment.
  await verifyPkiHierarchyOnMiniStack({
    dynamo,
    kms,
    s3,
    keyArn: keyId,
    table,
    bucket,
    config,
  });
  // KMS custody probes MiniStack's asymmetric KMS first and skips with a notice when it is unsupported.
  await verifyPkiKmsOnMiniStack({
    dynamo,
    kms,
    s3,
    keyArn: keyId,
    table,
    bucket,
    config,
  });
  await verifyPkiOnMiniStack({
    dynamo,
    kms,
    keyArn: keyId,
    table,
    config,
  });
  process.stdout.write(`MiniStack verification passed for ${bucket}.\n`);
};

const testConfig = (payloadKmsKeyArn: string): PkiConfig => ({
  region,
  environmentName: "ministack",
  controlTableName: table,
  workflowDueIndex: "workflow-due",
  retentionDueIndex: "retention-due",
  catalogPathIndex: "catalog-path",
  consumerDirectoryIndex: "consumer-directory",
  consumerIdentityIndex: "consumer-identity",
  secretRevisionIndex: "secret-revision",
  pkiDirectoryIndex: "pki-directory",
  pkiBucketName: bucket,
  pkiKmsCaKeys: EMPTY_KMS_CA_KEYS,
  revisionBucketName: bucket,
  truststoreBucketName: bucket,
  truststoreKeyPrefix: "truststores",
  payloadKmsKeyArn,
  auditBucketName: bucket,
  auditPrefix: "audit",
  deliveryApiCustomDomainName: "api.local.test",
  deliveryApiHostname: "api.local.test",
  iotEndpoint: "localhost",
  iotNotificationPolicyName: "ministack-notifications",
  iotNotificationTopicPrefix: "hemlig/ministack/consumers",
  adminJwtIssuer: "https://issuer.local.test",
  adminJwtAudience: "local-audience",
  adminActorSubjectClaim: "sub",
  maxPayloadBytes: 256000,
  awsEndpointUrl: endpoint,
});

void run();
