import {
  TransactWriteCommand,
  type DynamoDBDocumentClient,
} from "@aws-sdk/lib-dynamodb";
import type { AppConfig } from "../aws/config";
import type { EnrollmentRecord } from "../domain/types";
import { DynamoRepository } from "./dynamo";

const config = { controlTableName: "control" } as AppConfig;

const operation = {
  pk: "ENROLLMENT#op-1",
  sk: "STATE",
  operationId: "op-1",
  operationType: "consumer.enroll",
  consumerId: "svc-one",
  environment: "prod",
  rootFingerprint: "root",
  apiFingerprint: "f".repeat(64),
  apiCertificatePem: "pem",
  workflowState: "PREPARED",
} as unknown as EnrollmentRecord;

type Item = {
  Update?: Record<string, any>;
  Delete?: Record<string, any>;
};

const capture = async (
  run: (repository: DynamoRepository) => Promise<unknown>,
): Promise<Item[]> => {
  const send = jest.fn(async () => ({}));
  const repository = new DynamoRepository(
    { send } as unknown as DynamoDBDocumentClient,
    config,
  );
  await run(repository);
  const commands = send.mock.calls.map(
    ([command]) => command as unknown as TransactWriteCommand,
  );
  const transactions = commands.filter(
    (command) => command instanceof TransactWriteCommand,
  );
  expect(transactions).toHaveLength(1);
  return transactions[0]?.input.TransactItems as Item[];
};

const keysOf = (items: Item[]): string[] =>
  items.map((item) => {
    const key = (item.Update ?? item.Delete)?.Key as { pk: string };
    return key.pk;
  });

const find = (items: Item[], pk: string): Item => {
  const item = items.find(
    (entry) => ((entry.Update ?? entry.Delete)?.Key as { pk: string }).pk === pk,
  );
  expect(item).toBeDefined();
  return item as Item;
};

describe("enrollment transactions", () => {
  it("completeEnrollment activates the identity, enrollment and consumer, with no truststore item", async () => {
    const items = await capture((repository) =>
      repository.completeEnrollment(operation),
    );

    expect(keysOf(items)).toEqual([
      `IDENTITY#${"f".repeat(64)}`,
      "ENROLLMENT#op-1",
      "CONSUMER#svc-one",
    ]);
    expect(find(items, `IDENTITY#${"f".repeat(64)}`).Update).toMatchObject({
      ConditionExpression: "#status = :pending AND consumerId = :consumerId",
      ExpressionAttributeValues: {
        ":active": "ACTIVE",
        ":pending": "PENDING",
        ":consumerId": "svc-one",
      },
    });
    expect(find(items, "ENROLLMENT#op-1").Update).toMatchObject({
      ConditionExpression: "workflowState = :prepared",
      ExpressionAttributeValues: { ":ready": "READY", ":prepared": "PREPARED" },
    });
    expect(find(items, "CONSUMER#svc-one").Update).toMatchObject({
      ConditionExpression: "#status = :pending AND #environment = :environment",
      ExpressionAttributeValues: {
        ":active": "ACTIVE",
        ":pending": "PENDING",
        ":environment": "prod",
      },
    });
    expect(JSON.stringify(items)).not.toContain("SYSTEM#TRUSTSTORE");
  });

  it("failEnrollment requires a PENDING identity and PREPARED enrollment, with no truststore item", async () => {
    const items = await capture((repository) =>
      repository.failEnrollment(operation),
    );

    expect(find(items, `IDENTITY#${"f".repeat(64)}`).Update).toMatchObject({
      ConditionExpression: "#status = :pending AND consumerId = :consumerId",
      ExpressionAttributeValues: {
        ":failed": "FAILED",
        ":pending": "PENDING",
        ":consumerId": "svc-one",
      },
    });
    expect(find(items, "ENROLLMENT#op-1").Update).toMatchObject({
      ConditionExpression: "workflowState = :prepared",
      ExpressionAttributeValues: { ":failed": "FAILED", ":prepared": "PREPARED" },
    });
    expect(find(items, "CONSUMER#svc-one").Delete).toMatchObject({
      ConditionExpression: "#status = :pending",
    });
    expect(JSON.stringify(items)).not.toContain("SYSTEM#TRUSTSTORE");
  });
});
