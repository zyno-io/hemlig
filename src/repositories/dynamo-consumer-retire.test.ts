import {
  QueryCommand,
  TransactWriteCommand,
  UpdateCommand,
  type DynamoDBDocumentClient,
} from "@aws-sdk/lib-dynamodb";
import type { AppConfig } from "../aws/config";
import type { Actor, ConsumerRecord, ConsumerStatus } from "../domain/types";
import { DynamoRepository } from "./dynamo";

const config = {
  controlTableName: "control",
  consumerDirectoryIndex: "consumer-directory",
  consumerIdentityIndex: "consumer-identity",
} as AppConfig;

const actor: Actor = { type: "human", id: "admin-1" };

const consumerItem = (
  index: number,
  status: ConsumerStatus,
  extra: Partial<ConsumerRecord> = {},
): ConsumerRecord => {
  const consumerId = `svc-${String(index).padStart(4, "0")}`;
  return {
    pk: `CONSUMER#${consumerId}`,
    sk: "PROFILE",
    consumerId,
    environment: "prod",
    subjectUri: `spiffe://hemlig/prod/${consumerId}`,
    status,
    createdAt: "2026-01-01T00:00:00.000Z",
    createdBy: actor,
    consumerDirectoryPk: "CONSUMERS#prod",
    consumerDirectorySk: consumerId,
    ...extra,
  } as ConsumerRecord;
};

/**
 * Imitates a DynamoDB directory-index Query: `Limit` bounds the items read
 * BEFORE the filter, `LastEvaluatedKey` is returned whenever the limit was
 * reached (even at the very end), and the filter is a status IN list.
 */
const fakeDirectory = (items: readonly ConsumerRecord[]) => {
  const sorted = [...items].sort((a, b) =>
    (a.consumerDirectorySk as string).localeCompare(
      b.consumerDirectorySk as string,
    ),
  );
  const send = jest.fn(async (command: QueryCommand) => {
    const input = command.input;
    const start = input.ExclusiveStartKey as
      | { consumerDirectorySk: string }
      | undefined;
    const remaining = sorted.filter(
      (item) =>
        start === undefined ||
        (item.consumerDirectorySk as string) > start.consumerDirectorySk,
    );
    const evaluated = remaining.slice(0, input.Limit);
    const values = input.ExpressionAttributeValues ?? {};
    const allowed = Object.entries(values)
      .filter(([name]) => name.startsWith(":s"))
      .map(([, value]) => value);
    const matched =
      input.FilterExpression === undefined
        ? evaluated
        : evaluated.filter((item) => allowed.includes(item.status));
    const last = evaluated[evaluated.length - 1];
    return {
      Items: matched,
      LastEvaluatedKey:
        evaluated.length === input.Limit && last !== undefined
          ? {
              pk: last.pk,
              sk: last.sk,
              consumerDirectoryPk: last.consumerDirectoryPk,
              consumerDirectorySk: last.consumerDirectorySk,
            }
          : undefined,
    };
  });
  return {
    send,
    repository: new DynamoRepository(
      { send } as unknown as DynamoDBDocumentClient,
      config,
    ),
  };
};

const walk = async (
  repository: DynamoRepository,
  statuses?: readonly ConsumerStatus[],
) => {
  const pages: string[][] = [];
  let cursor: Record<string, string> | undefined;
  do {
    const page = await repository.listConsumers("prod", cursor, statuses);
    pages.push(page.consumers.map((consumer) => consumer.consumerId));
    cursor =
      page.nextCursor === undefined
        ? undefined
        : (JSON.parse(page.nextCursor) as Record<string, string>);
  } while (cursor !== undefined);
  return pages;
};

describe("listConsumers status filter", () => {
  // 250 consumers; every 17th is RETIRED, every 11th (not 17th) FAILED, 1 in 5 PENDING.
  const items = Array.from({ length: 250 }, (_, index) =>
    consumerItem(
      index,
      index % 17 === 0
        ? "RETIRED"
        : index % 11 === 0
          ? "FAILED"
          : index % 5 === 0
            ? "PENDING"
            : "ACTIVE",
    ),
  );
  const idsWhere = (...statuses: ConsumerStatus[]): string[] =>
    items
      .filter((item) => statuses.includes(item.status))
      .map((item) => item.consumerId);

  it("without a filter sends no FilterExpression and reads one page", async () => {
    const { send, repository } = fakeDirectory(items);

    const page = await repository.listConsumers("prod");

    expect(page.consumers).toHaveLength(100);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0]?.[0].input.FilterExpression).toBeUndefined();
  });

  it("pages every matching consumer exactly once, in order, for each filter", async () => {
    for (const statuses of [
      ["RETIRED"],
      ["FAILED"],
      ["ACTIVE", "PENDING"],
      ["ACTIVE", "PENDING", "FAILED", "RETIRED"],
    ] as ConsumerStatus[][]) {
      const { repository } = fakeDirectory(items);
      const pages = await walk(repository, statuses);
      expect(pages.flat()).toEqual(idsWhere(...statuses));
      // No page exceeds the page size.
      expect(Math.max(...pages.map((p) => p.length))).toBeLessThanOrEqual(100);
    }
  });

  it("keeps reading past empty filtered batches instead of returning an empty page with a cursor", async () => {
    const sparse = [
      ...Array.from({ length: 300 }, (_, i) => consumerItem(i, "ACTIVE")),
      consumerItem(300, "RETIRED"),
    ];
    const { repository } = fakeDirectory(sparse);

    const page = await repository.listConsumers("prod", undefined, ["RETIRED"]);

    expect(page.consumers.map((c) => c.consumerId)).toEqual(["svc-0300"]);
  });

  it("stops after a bounded number of reads and hands back a continuation cursor", async () => {
    const mostlyActive = Array.from({ length: 1500 }, (_, i) =>
      consumerItem(i, i === 1400 ? "RETIRED" : "ACTIVE"),
    );
    const { send, repository } = fakeDirectory(mostlyActive);

    const first = await repository.listConsumers("prod", undefined, ["RETIRED"]);

    expect(send.mock.calls.length).toBeLessThanOrEqual(10);
    expect(first.consumers).toEqual([]);
    expect(first.nextCursor).toBeDefined();
    const second = await repository.listConsumers(
      "prod",
      JSON.parse(first.nextCursor as string) as Record<string, string>,
      ["RETIRED"],
    );
    expect(second.consumers.map((c) => c.consumerId)).toEqual(["svc-1400"]);
  });

  it("builds an IN filter over the requested statuses", async () => {
    const { send, repository } = fakeDirectory([]);

    await repository.listConsumers("prod", undefined, ["ACTIVE", "PENDING"]);

    expect(send.mock.calls[0]?.[0].input).toMatchObject({
      FilterExpression: "#status IN (:s0, :s1)",
      ExpressionAttributeNames: { "#status": "status" },
      ExpressionAttributeValues: {
        ":directory": "CONSUMERS#prod",
        ":s0": "ACTIVE",
        ":s1": "PENDING",
      },
      Limit: 100,
    });
  });
});

describe("DynamoRepository.retireConsumer", () => {
  const input = (consumer: ConsumerRecord) => ({
    actor,
    idempotencyKey: "retire-key-1",
    requestDigest: "digest",
    consumer,
    reason: "decommissioned",
    retiredAt: "2026-02-01T00:00:00.000Z",
  });

  const repositoryWith = (
    handler: (command: unknown) => unknown = () => ({}),
  ) => {
    const send = jest.fn(async (command: unknown) => handler(command));
    return {
      send,
      repository: new DynamoRepository(
        { send } as unknown as DynamoDBDocumentClient,
        config,
      ),
    };
  };

  const transactionOf = (send: jest.Mock): Record<string, any>[] =>
    (
      send.mock.calls
        .map(([command]) => command)
        .find((command) => command instanceof TransactWriteCommand) as
        TransactWriteCommand
    ).input.TransactItems as Record<string, any>[];

  it("records the request and flips an ACTIVE consumer under a status condition", async () => {
    const { send, repository } = repositoryWith();

    await repository.retireConsumer(input(consumerItem(1, "ACTIVE")));

    const items = transactionOf(send);
    expect(items).toHaveLength(2);
    expect(items[0]?.Put).toMatchObject({
      Item: {
        pk: "IDEMPOTENCY#human#admin-1",
        sk: "REQUEST#retire-key-1",
        operationType: "consumer.retire",
        consumerId: "svc-0001",
        status: "READY",
      },
      ConditionExpression: "attribute_not_exists(pk)",
    });
    expect(items[1]?.Update).toMatchObject({
      Key: { pk: "CONSUMER#svc-0001", sk: "PROFILE" },
      ConditionExpression: "#status = :observed",
      ExpressionAttributeValues: {
        ":retired": "RETIRED",
        ":observed": "ACTIVE",
        ":retiredAt": "2026-02-01T00:00:00.000Z",
        ":retiredBy": actor,
        ":reason": "decommissioned",
        ":retiredKey": "retire-key-1",
      },
    });
    expect(items[1]?.Update?.UpdateExpression).toContain(
      "REMOVE pendingEnrollmentOperationId",
    );
  });

  it("only records the request for an already retired consumer", async () => {
    const { send, repository } = repositoryWith();

    await repository.retireConsumer(input(consumerItem(1, "RETIRED")));

    const items = transactionOf(send);
    expect(items).toHaveLength(1);
    expect(items[0]?.Put).toBeDefined();
  });

  it("cancels a pending enrollment together with the retirement", async () => {
    const pendingConsumer = consumerItem(1, "PENDING", {
      pendingEnrollmentOperationId: "op-1",
    });
    const { send, repository } = repositoryWith((command) => {
      if ((command as { constructor: { name: string } }).constructor.name === "GetCommand") {
        return {
          Item: {
            pk: "ENROLLMENT#op-1",
            sk: "STATE",
            operationId: "op-1",
            apiFingerprint: "f".repeat(64),
            workflowState: "PREPARED",
          },
        };
      }
      return {};
    });

    await repository.retireConsumer(input(pendingConsumer));

    const items = transactionOf(send);
    expect(items).toHaveLength(4);
    expect(items[2]?.Update).toMatchObject({
      Key: { pk: "ENROLLMENT#op-1", sk: "STATE" },
      ConditionExpression: "workflowState = :prepared",
      ExpressionAttributeValues: { ":failed": "FAILED", ":prepared": "PREPARED" },
    });
    expect(items[2]?.Update?.UpdateExpression).toContain(
      "REMOVE workflowDuePk, workflowDueSk",
    );
    expect(items[3]?.Update).toMatchObject({
      Key: { pk: `IDENTITY#${"f".repeat(64)}`, sk: "PROFILE" },
      ExpressionAttributeValues: { ":failed": "FAILED", ":pending": "PENDING" },
    });
    // The enrollment's truststore lease is released only if it owns it.
    const lease = send.mock.calls
      .map(([command]) => command)
      .find(
        (command) =>
          command instanceof UpdateCommand &&
          command.input.Key?.pk === "SYSTEM#TRUSTSTORE",
      ) as UpdateCommand;
    expect(lease.input.ConditionExpression).toBe("leaseOwner = :owner");
    expect(lease.input.ExpressionAttributeValues).toEqual({ ":owner": "op-1" });
  });

  it("raises a retryable conflict when the transaction is cancelled", async () => {
    const { repository } = repositoryWith((command) => {
      if (command instanceof TransactWriteCommand) {
        throw Object.assign(new Error("cancelled"), {
          name: "TransactionCanceledException",
        });
      }
      return {};
    });

    await expect(
      repository.retireConsumer(input(consumerItem(1, "ACTIVE"))),
    ).rejects.toMatchObject({ statusCode: 409, code: "conflict" });
  });

  it("does not fail the retirement when the lease release is refused", async () => {
    const pendingConsumer = consumerItem(1, "PENDING", {
      pendingEnrollmentOperationId: "op-1",
    });
    const { repository } = repositoryWith((command) => {
      if (command instanceof UpdateCommand) {
        throw Object.assign(new Error("not the owner"), {
          name: "ConditionalCheckFailedException",
        });
      }
      return {};
    });

    await expect(
      repository.retireConsumer(input(pendingConsumer)),
    ).resolves.toBeUndefined();
  });
});

describe("setConsumerSourceIps on a retired consumer", () => {
  const conditionFailed = Object.assign(new Error("failed"), {
    name: "ConditionalCheckFailedException",
  });

  it("conditions the write on the consumer not being retired", async () => {
    const send = jest.fn().mockResolvedValue({});
    const repository = new DynamoRepository(
      { send } as unknown as DynamoDBDocumentClient,
      config,
    );

    await repository.setConsumerSourceIps("svc-0001", []);

    const command = send.mock.calls[0]?.[0] as UpdateCommand;
    expect(command.input.ConditionExpression).toBe(
      "attribute_exists(pk) AND #status <> :retired",
    );
  });

  it("reports consumer_retired when the condition fails on a retired consumer", async () => {
    const send = jest
      .fn()
      .mockRejectedValueOnce(conditionFailed)
      .mockResolvedValueOnce({ Item: consumerItem(1, "RETIRED") });
    const repository = new DynamoRepository(
      { send } as unknown as DynamoDBDocumentClient,
      config,
    );

    await expect(
      repository.setConsumerSourceIps("svc-0001", []),
    ).rejects.toMatchObject({
      statusCode: 409,
      details: { reason: "consumer_retired" },
    });
  });

  it("still reports not_found for a missing consumer", async () => {
    const send = jest
      .fn()
      .mockRejectedValueOnce(conditionFailed)
      .mockResolvedValueOnce({});
    const repository = new DynamoRepository(
      { send } as unknown as DynamoDBDocumentClient,
      config,
    );

    await expect(
      repository.setConsumerSourceIps("svc-0001", []),
    ).rejects.toMatchObject({ statusCode: 404 });
  });
});

describe("createApiIdentity and retirement", () => {
  const identity = {
    fingerprint: "new",
    consumerId: "svc-0001",
    environment: "prod",
    kind: "api" as const,
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2027-01-01T00:00:00.000Z",
    certificatePem: "pem",
  };
  const cancelled = (...codes: string[]): Error =>
    Object.assign(new Error("cancelled"), {
      name: "TransactionCanceledException",
      CancellationReasons: codes.map((Code) => ({ Code })),
    });

  it("ends the transaction with a check that the consumer is still ACTIVE", async () => {
    const send = jest.fn().mockResolvedValue({});
    const repository = new DynamoRepository(
      { send } as unknown as DynamoDBDocumentClient,
      config,
    );

    await repository.createApiIdentity(actor, "key-12345", "digest", identity, "root");

    const items = (send.mock.calls[0]?.[0] as TransactWriteCommand).input
      .TransactItems as Record<string, any>[];
    expect(items).toHaveLength(3);
    expect(items[2]?.ConditionCheck).toMatchObject({
      Key: { pk: "CONSUMER#svc-0001", sk: "PROFILE" },
      ConditionExpression: "#status = :active",
    });
  });

  it("maps a failed check on a retired consumer to 409 consumer_retired", async () => {
    const send = jest
      .fn()
      .mockRejectedValueOnce(cancelled("None", "None", "ConditionalCheckFailed"))
      .mockResolvedValueOnce({ Item: consumerItem(1, "RETIRED") });
    const repository = new DynamoRepository(
      { send } as unknown as DynamoDBDocumentClient,
      config,
    );

    await expect(
      repository.createApiIdentity(actor, "key-12345", "digest", identity, "root"),
    ).rejects.toMatchObject({
      statusCode: 409,
      details: { reason: "consumer_retired" },
    });
  });

  it("keeps the generic conflict when the consumer is merely not active", async () => {
    const send = jest
      .fn()
      .mockRejectedValueOnce(cancelled("None", "None", "ConditionalCheckFailed"))
      .mockResolvedValueOnce({ Item: consumerItem(1, "PENDING") });
    const repository = new DynamoRepository(
      { send } as unknown as DynamoDBDocumentClient,
      config,
    );

    await expect(
      repository.createApiIdentity(actor, "key-12345", "digest", identity, "root"),
    ).rejects.toMatchObject({ statusCode: 409, code: "conflict" });
  });
});

describe("createApiIdentity with an administrator lock", () => {
  const identity = {
    fingerprint: "new",
    consumerId: "svc-0001",
    environment: "prod",
    kind: "api" as const,
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2027-01-01T00:00:00.000Z",
    certificatePem: "pem",
  };
  const cancelled = (...codes: string[]): Error =>
    Object.assign(new Error("cancelled"), {
      name: "TransactionCanceledException",
      CancellationReasons: codes.map((Code) => ({ Code })),
    });
  const repositoryOver = (send: jest.Mock) =>
    new DynamoRepository({ send } as unknown as DynamoDBDocumentClient, config);

  it("records the fingerprint on the profile under the sequence lock", async () => {
    const send = jest.fn().mockResolvedValue({});
    await repositoryOver(send).createApiIdentity(
      actor,
      "key-12345",
      "digest",
      identity,
      "root",
      undefined,
      { expectedSeq: 4, recent: ["a", "b", "c"] },
    );
    const items = (send.mock.calls[0]?.[0] as TransactWriteCommand).input
      .TransactItems as Record<string, any>[];
    expect(items).toHaveLength(3);
    expect(items[2]?.ConditionCheck).toBeUndefined();
    expect(items[2]?.Update).toMatchObject({
      Key: { pk: "CONSUMER#svc-0001", sk: "PROFILE" },
      ExpressionAttributeValues: {
        ":next": 5,
        ":recent": ["new", "a", "b"],
        ":seq": 4,
        ":active": "ACTIVE",
      },
    });
  });

  it("reports a retired consumer, or otherwise a retryable rotation conflict", async () => {
    const retired = jest
      .fn()
      .mockRejectedValueOnce(cancelled("None", "None", "ConditionalCheckFailed"))
      .mockResolvedValueOnce({ Item: consumerItem(1, "RETIRED") });
    await expect(
      repositoryOver(retired).createApiIdentity(actor, "key-12345", "digest", identity, "root", undefined, {
        expectedSeq: 0,
        recent: [],
      }),
    ).rejects.toMatchObject({ details: { reason: "consumer_retired" } });

    const raced = jest
      .fn()
      .mockRejectedValueOnce(cancelled("None", "None", "ConditionalCheckFailed"))
      .mockResolvedValueOnce({ Item: consumerItem(1, "ACTIVE") });
    await expect(
      repositoryOver(raced).createApiIdentity(actor, "key-12345", "digest", identity, "root", undefined, {
        expectedSeq: 0,
        recent: [],
      }),
    ).rejects.toMatchObject({ statusCode: 409, code: "identity_rotation_conflict" });
  });
});
