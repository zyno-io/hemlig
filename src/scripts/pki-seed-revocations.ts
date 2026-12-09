import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  BatchWriteCommand,
  DynamoDBDocumentClient,
  GetCommand,
  QueryCommand,
  UpdateCommand,
} from "@aws-sdk/lib-dynamodb";

/**
 * Seeds (or removes) synthetic CRL revocation entries on one acceptance-test CA, for Gate PKI-KMS (a 10,000-entry CRL).
 * It writes `PKI_CA#<caId> / REVOKED#<serial>` items that the maintenance pass and `ca crl publish` carry into the next
 * CRL, then bumps the CA's CRL `revision` and sets `dirtySince` so a publish is due.
 *
 * Guards, all enforced before any write:
 * - `--confirm-deployment` must equal the table prefix (`CONTROL_TABLE_NAME` is `<prefix>-control`), so the script
 *   cannot touch a deployment you did not name.
 * - The CA's name must start with `acc-` (the acceptance-gate naming), so a real CA is never seeded.
 * - Every item carries `seededBy: "gate-pki-kms"`; `--cleanup` deletes only items with that marker.
 * Serials are deterministic (`5eed` plus the index), so a rerun overwrites rather than duplicates.
 */
export const SEEDED_BY = "gate-pki-kms";
export const CA_NAME_PREFIX = "acc-";
export const MAX_SEED_COUNT = 20_000;
const SERIAL_PREFIX = "5eed";
const BATCH = 25;
const MAX_BATCH_ATTEMPTS = 8;

export interface SeedOptions {
  readonly caId: string;
  readonly cleanup: boolean;
  readonly count: number;
  /** ISO timestamp the seeded entries expire at (the CRL drops them after it). */
  readonly notAfter: string;
}

export interface SeedSummary {
  readonly mode: "seed" | "cleanup";
  readonly caId: string;
  readonly caName: string;
  readonly items: number;
}

export class SeedGuardError extends Error {}

const guardFail = (message: string): never => {
  throw new SeedGuardError(message);
};

/** `<prefix>-control` gives `<prefix>`; any other table name is refused. */
export const deploymentPrefix = (tableName: string | undefined): string => {
  const match = /^(.+)-control$/.exec(tableName ?? "");
  if (match === null) {
    return guardFail(
      "CONTROL_TABLE_NAME must be set and end with -control; it names the deployment.",
    );
  }
  return match[1] as string;
};

/** `+3h`, `+90m`, `+2d` or an ISO timestamp (which must be in the future). */
export const parseNotAfter = (value: string, now: Date): string => {
  const relative = /^\+(\d{1,4})([mhd])$/.exec(value);
  const at =
    relative === null
      ? Date.parse(value)
      : now.getTime() +
        Number(relative[1]) *
          { m: 60_000, h: 3_600_000, d: 86_400_000 }[
            relative[2] as "m" | "h" | "d"
          ];
  if (Number.isNaN(at) || at <= now.getTime()) {
    return guardFail("--not-after must be +<n>m|h|d or a future ISO time.");
  }
  return new Date(at).toISOString();
};

const flagValue = (
  argv: readonly string[],
  flag: string,
): string | undefined => {
  const at = argv.indexOf(flag);
  if (at < 0) {
    return undefined;
  }
  const value = argv[at + 1];
  if (value === undefined || value.startsWith("--")) {
    return guardFail(`${flag} needs a value.`);
  }
  return value;
};

/**
 * Parses and guards the command line. `--confirm-deployment` is checked against `tableName` here, before any
 * connection is made.
 */
export const parseSeedArgs = (
  argv: readonly string[],
  tableName: string | undefined,
  now: Date,
): SeedOptions => {
  const prefix = deploymentPrefix(tableName);
  const confirmed = flagValue(argv, "--confirm-deployment");
  if (confirmed !== prefix) {
    return guardFail(
      `--confirm-deployment must equal the deployment (${prefix}) for this table.`,
    );
  }
  const caId = flagValue(argv, "--ca");
  if (caId === undefined || !/^ca-[a-z0-9-]{3,80}$/.test(caId)) {
    return guardFail("--ca <caId> is required (ca-...).");
  }
  const cleanup = argv.includes("--cleanup");
  const countText = flagValue(argv, "--count");
  const count = countText === undefined ? 10_000 : Number(countText);
  if (
    !cleanup &&
    (!Number.isInteger(count) || count < 1 || count > MAX_SEED_COUNT)
  ) {
    return guardFail(`--count must be an integer from 1 to ${MAX_SEED_COUNT}.`);
  }
  const notAfterText = flagValue(argv, "--not-after");
  if (!cleanup && notAfterText === undefined) {
    return guardFail("--not-after is required when seeding (for example +3h).");
  }
  return {
    caId,
    cleanup,
    count,
    notAfter: cleanup ? "" : parseNotAfter(notAfterText as string, now),
  };
};

export const seededSerial = (index: number): string =>
  `${SERIAL_PREFIX}${index.toString(16).padStart(16, "0")}`;

type Doc = Pick<DynamoDBDocumentClient, "send">;

const writeBatches = async (
  doc: Doc,
  tableName: string,
  requests: Record<string, unknown>[],
  sleep: (ms: number) => Promise<void>,
): Promise<void> => {
  for (let start = 0; start < requests.length; start += BATCH) {
    let pending = requests.slice(start, start + BATCH);
    for (let attempt = 0; pending.length > 0; attempt += 1) {
      if (attempt >= MAX_BATCH_ATTEMPTS) {
        throw new Error("DynamoDB kept returning unprocessed items.");
      }
      if (attempt > 0) {
        await sleep(50 * 2 ** attempt);
      }
      const out = (await doc.send(
        new BatchWriteCommand({
          RequestItems: { [tableName]: pending as never },
        }),
      )) as { UnprocessedItems?: Record<string, Record<string, unknown>[]> };
      pending = out.UnprocessedItems?.[tableName] ?? [];
    }
  }
};

/** Makes the next CRL publish due, the way a revocation does: `revision` + 1, `dirtySince` kept if already set. */
const markDirty = async (
  doc: Doc,
  tableName: string,
  caId: string,
  now: Date,
): Promise<void> => {
  await doc.send(
    new UpdateCommand({
      TableName: tableName,
      Key: { pk: `PKI_CA#${caId}`, sk: "CRL" },
      UpdateExpression:
        "SET #revision = #revision + :one, #dirtySince = if_not_exists(#dirtySince, :now)",
      ConditionExpression: "attribute_exists(pk)",
      ExpressionAttributeNames: {
        "#revision": "revision",
        "#dirtySince": "dirtySince",
      },
      ExpressionAttributeValues: { ":one": 1, ":now": now.toISOString() },
    }),
  );
};

/** The CA must exist, carry the acceptance-gate name and have a CRL item. Returns the name. */
const requireAcceptanceCa = async (
  doc: Doc,
  tableName: string,
  caId: string,
): Promise<string> => {
  const profile = (
    await doc.send(
      new GetCommand({
        TableName: tableName,
        Key: { pk: `PKI_CA#${caId}`, sk: "PROFILE" },
        ConsistentRead: true,
      }),
    )
  ).Item as { name?: unknown } | undefined;
  if (profile === undefined || typeof profile.name !== "string") {
    return guardFail(`CA ${caId} was not found.`);
  }
  if (!profile.name.startsWith(CA_NAME_PREFIX)) {
    return guardFail(
      `CA ${caId} is named ${profile.name}; only CAs named ${CA_NAME_PREFIX}* can be seeded.`,
    );
  }
  // A CA with no CRL item (for example PENDING_CERTIFICATE) can't take revocations: refuse before any write.
  const crl = (
    await doc.send(
      new GetCommand({
        TableName: tableName,
        Key: { pk: `PKI_CA#${caId}`, sk: "CRL" },
        ConsistentRead: true,
      }),
    )
  ).Item;
  if (crl === undefined) {
    return guardFail(`CA ${caId} has no CRL yet (not activated?).`);
  }
  return profile.name;
};

export const seedRevocations = async (
  doc: Doc,
  tableName: string,
  options: SeedOptions,
  now: Date,
  sleep: (ms: number) => Promise<void> = (ms) =>
    new Promise((resolve) => setTimeout(resolve, ms)),
): Promise<SeedSummary> => {
  const caName = await requireAcceptanceCa(doc, tableName, options.caId);
  const requests = Array.from({ length: options.count }, (_, index) => ({
    PutRequest: {
      Item: {
        pk: `PKI_CA#${options.caId}`,
        sk: `REVOKED#${seededSerial(index)}`,
        caId: options.caId,
        serial: seededSerial(index),
        revokedAt: now.toISOString(),
        reason: "unspecified",
        notAfter: options.notAfter,
        seededBy: SEEDED_BY,
      },
    },
  }));
  await writeBatches(doc, tableName, requests, sleep);
  await markDirty(doc, tableName, options.caId, now);
  return { mode: "seed", caId: options.caId, caName, items: options.count };
};

/** Deletes only the items this script seeded (`seededBy` marker), then bumps the revision so the CRL is republished. */
export const cleanupRevocations = async (
  doc: Doc,
  tableName: string,
  options: SeedOptions,
  now: Date,
  sleep: (ms: number) => Promise<void> = (ms) =>
    new Promise((resolve) => setTimeout(resolve, ms)),
): Promise<SeedSummary> => {
  const caName = await requireAcceptanceCa(doc, tableName, options.caId);
  const keys: { pk: string; sk: string }[] = [];
  let start: Record<string, unknown> | undefined;
  do {
    const page = (await doc.send(
      new QueryCommand({
        TableName: tableName,
        KeyConditionExpression: "pk = :pk AND begins_with(sk, :prefix)",
        FilterExpression: "#seededBy = :seeded",
        ExpressionAttributeNames: { "#seededBy": "seededBy" },
        ExpressionAttributeValues: {
          ":pk": `PKI_CA#${options.caId}`,
          ":prefix": "REVOKED#",
          ":seeded": SEEDED_BY,
        },
        ConsistentRead: true,
        ProjectionExpression: "pk, sk",
        ...(start === undefined ? {} : { ExclusiveStartKey: start }),
      }),
    )) as {
      Items?: { pk: string; sk: string }[];
      LastEvaluatedKey?: Record<string, unknown>;
    };
    keys.push(...(page.Items ?? []));
    start = page.LastEvaluatedKey;
  } while (start !== undefined);
  if (keys.length > 0) {
    await writeBatches(
      doc,
      tableName,
      keys.map((key) => ({
        DeleteRequest: { Key: { pk: key.pk, sk: key.sk } },
      })),
      sleep,
    );
    await markDirty(doc, tableName, options.caId, now);
  }
  return { mode: "cleanup", caId: options.caId, caName, items: keys.length };
};

export const formatSeedSummary = (summary: SeedSummary): string =>
  summary.mode === "seed"
    ? `Seeded ${summary.items} revocation item(s) on ${summary.caName} (${summary.caId}) and marked its CRL dirty. Run "ca crl publish" or wait for maintenance.\n`
    : `Removed ${summary.items} seeded revocation item(s) from ${summary.caName} (${summary.caId}).\n`;

if (require.main === module) {
  const run = async (): Promise<void> => {
    const tableName = process.env.CONTROL_TABLE_NAME;
    const now = new Date();
    const options = parseSeedArgs(process.argv.slice(2), tableName, now);
    const doc = DynamoDBDocumentClient.from(new DynamoDBClient({}));
    const summary = options.cleanup
      ? await cleanupRevocations(doc, tableName as string, options, now)
      : await seedRevocations(doc, tableName as string, options, now);
    process.stdout.write(formatSeedSummary(summary));
  };
  run().catch((error: unknown) => {
    process.stderr.write(
      `${error instanceof SeedGuardError ? `Refused: ${error.message}` : `Seeding did not complete: ${error instanceof Error ? error.name : "error"}. It is safe to rerun.`}\n`,
    );
    process.exitCode = 1;
  });
}
