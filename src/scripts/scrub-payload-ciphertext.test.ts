import {
  ConditionalCheckFailedException,
  TransactionConflictException,
} from "@aws-sdk/client-dynamodb";
import {
  ScanCommand,
  UpdateCommand,
  type DynamoDBDocumentClient,
} from "@aws-sdk/lib-dynamodb";
import {
  formatScrubSummary,
  scrubPayloadCiphertext,
} from "./scrub-payload-ciphertext";

const payload = { ciphertext: "A".repeat(100), encryptedDataKey: "k", iv: "i", tag: "t" };
const row = (sk: string, workflowState: string) => ({
  pk: "SECRET#uid",
  sk,
  workflowState,
  serialized: { payload },
});
const payloadBytes = Buffer.byteLength(JSON.stringify(payload), "utf8");

const build = (
  pages: Record<string, unknown>[][],
  failOn?: string,
  failWith: "condition" | "conflict" = "condition",
) => {
  const updates: UpdateCommand[] = [];
  let page = 0;
  const send = jest.fn(async (command: unknown) => {
    if (command instanceof ScanCommand) {
      const items = pages[page] ?? [];
      page += 1;
      return {
        Items: items,
        ScannedCount: items.length,
        LastEvaluatedKey: page < pages.length ? { pk: "x", sk: "y" } : undefined,
      };
    }
    if (command instanceof UpdateCommand) {
      if (command.input.Key?.sk === failOn) {
        throw failWith === "conflict"
          ? new TransactionConflictException({ message: "locked", $metadata: {} })
          : new ConditionalCheckFailedException({ message: "raced", $metadata: {} });
      }
      updates.push(command);
      return {};
    }
    throw new Error("unexpected command");
  });
  return { dynamo: { send } as unknown as DynamoDBDocumentClient, send, updates };
};

describe("scrubPayloadCiphertext", () => {
  const pages = [
    [row("PAYLOAD#a", "READY"), row("PAYLOAD#b", "PREPARED")],
    [row("PAYLOAD#c", "DELETED")],
  ];

  it("dry run counts bytes and writes nothing", async () => {
    const { dynamo, updates } = build(pages);
    const lines: string[] = [];
    const result = await scrubPayloadCiphertext(dynamo, "t", false, (l) => lines.push(l));
    expect(updates).toHaveLength(0);
    expect(result).toEqual({
      found: 3,
      skippedInFlight: 1,
      scrubbed: 2,
      raced: 0,
      bytesSaved: payloadBytes * 2,
    });
    expect(lines).toHaveLength(2);
    expect(formatScrubSummary(false, result)).toContain("Dry run: 2 payload workflow item(s)");
  });

  it("apply removes the payload with a state-conditional update and skips PREPARED rows", async () => {
    const { dynamo, updates } = build(pages);
    const result = await scrubPayloadCiphertext(dynamo, "t", true);
    expect(updates.map((u) => u.input.Key?.sk)).toEqual(["PAYLOAD#a", "PAYLOAD#c"]);
    for (const update of updates) {
      expect(update.input.UpdateExpression).toBe("REMOVE serialized.payload");
      expect(update.input.ConditionExpression).toContain("workflowState IN");
      expect(Object.values(update.input.ExpressionAttributeValues ?? {})).not.toContain("PREPARED");
    }
    expect(result.scrubbed).toBe(2);
    expect(result.skippedInFlight).toBe(1);
    expect(formatScrubSummary(true, result)).toContain("Scrubbed 2");
  });

  it("counts a row that changed state mid-run instead of failing", async () => {
    const { dynamo } = build(pages, "PAYLOAD#a");
    const result = await scrubPayloadCiphertext(dynamo, "t", true);
    expect(result.raced).toBe(1);
    expect(result.scrubbed).toBe(1);
  });

  it("counts a transaction conflict as raced and continues", async () => {
    const { dynamo } = build(pages, "PAYLOAD#a", "conflict");
    const result = await scrubPayloadCiphertext(dynamo, "t", true);
    expect(result.raced).toBe(1);
    expect(result.scrubbed).toBe(1);
    expect(formatScrubSummary(true, result)).toContain("rerun to pick them up");
  });

  it("scans only PAYLOAD# rows that still carry ciphertext", async () => {
    const { dynamo, send } = build([[]]);
    await scrubPayloadCiphertext(dynamo, "t", false);
    const scan = send.mock.calls[0]?.[0] as ScanCommand;
    expect(scan.input.FilterExpression).toContain("begins_with(sk, :payloadPrefix)");
    expect(scan.input.FilterExpression).toContain("attribute_exists(serialized.payload)");
  });

  it("is a no-op on an already scrubbed table", async () => {
    const { dynamo, updates } = build([[]]);
    const result = await scrubPayloadCiphertext(dynamo, "t", true);
    expect(result.found).toBe(0);
    expect(updates).toHaveLength(0);
  });
});
