import {
  BatchWriteCommand,
  GetCommand,
  QueryCommand,
  UpdateCommand,
} from "@aws-sdk/lib-dynamodb";
import {
  cleanupRevocations,
  deploymentPrefix,
  parseNotAfter,
  parseSeedArgs,
  SEEDED_BY,
  seedRevocations,
  seededSerial,
  SeedGuardError,
} from "./pki-seed-revocations";

const NOW = new Date("2026-12-09T12:00:00.000Z");
const TABLE = "hml-stg-control";
const CA = "ca-acc-kms-int-1234";
const args = (extra: string[] = []): string[] => [
  "--ca",
  CA,
  "--count",
  "60",
  "--not-after",
  "+3h",
  "--confirm-deployment",
  "hml-stg",
  ...extra,
];

describe("pki-seed-revocations guards", () => {
  it("derives the deployment from the table name and refuses anything else", () => {
    expect(deploymentPrefix(TABLE)).toBe("hml-stg");
    expect(() => deploymentPrefix(undefined)).toThrow(SeedGuardError);
    expect(() => deploymentPrefix("hml-stg")).toThrow(SeedGuardError);
  });

  it("refuses unless --confirm-deployment matches the table prefix", () => {
    expect(parseSeedArgs(args(), TABLE, NOW).caId).toBe(CA);
    expect(() => parseSeedArgs(args(), "hml-prod-control", NOW)).toThrow(
      /--confirm-deployment must equal the deployment \(hml-prod\)/,
    );
    const without = args().slice(0, -2);
    expect(() => parseSeedArgs(without, TABLE, NOW)).toThrow(SeedGuardError);
    expect(() =>
      parseSeedArgs([...without, "--confirm-deployment"], TABLE, NOW),
    ).toThrow(/needs a value/);
  });

  it("validates --ca, --count and --not-after when seeding", () => {
    const base = ["--confirm-deployment", "hml-stg"];
    expect(() =>
      parseSeedArgs(
        [...base, "--count", "5", "--not-after", "+1h"],
        TABLE,
        NOW,
      ),
    ).toThrow(/--ca/);
    expect(() =>
      parseSeedArgs(
        [...base, "--ca", "nope", "--not-after", "+1h"],
        TABLE,
        NOW,
      ),
    ).toThrow(/--ca/);
    for (const count of ["0", "1.5", "20001", "abc"]) {
      expect(() =>
        parseSeedArgs(
          [...base, "--ca", CA, "--count", count, "--not-after", "+1h"],
          TABLE,
          NOW,
        ),
      ).toThrow(/--count/);
    }
    expect(() => parseSeedArgs([...base, "--ca", CA], TABLE, NOW)).toThrow(
      /--not-after is required/,
    );
    expect(parseSeedArgs(args(), TABLE, NOW)).toEqual({
      caId: CA,
      cleanup: false,
      count: 60,
      notAfter: "2026-12-09T15:00:00.000Z",
    });
  });

  it("needs neither --count nor --not-after to clean up, but still the deployment", () => {
    const cleanup = [
      "--cleanup",
      "--ca",
      CA,
      "--confirm-deployment",
      "hml-stg",
    ];
    expect(parseSeedArgs(cleanup, TABLE, NOW)).toMatchObject({
      cleanup: true,
      caId: CA,
    });
    expect(() => parseSeedArgs(["--cleanup", "--ca", CA], TABLE, NOW)).toThrow(
      SeedGuardError,
    );
    expect(() => parseSeedArgs(cleanup, "hml-prod-control", NOW)).toThrow(
      SeedGuardError,
    );
  });

  it("parses relative and ISO expiry and refuses past or malformed ones", () => {
    expect(parseNotAfter("+90m", NOW)).toBe("2026-12-09T13:30:00.000Z");
    expect(parseNotAfter("+2d", NOW)).toBe("2026-12-11T12:00:00.000Z");
    expect(parseNotAfter("2027-01-01T00:00:00Z", NOW)).toBe(
      "2027-01-01T00:00:00.000Z",
    );
    for (const bad of ["+3", "3h", "2020-01-01T00:00:00Z", "soon", "+0h"]) {
      expect(() => parseNotAfter(bad, NOW)).toThrow(SeedGuardError);
    }
  });
});

const fakeDoc = (
  profile: Record<string, unknown> | undefined,
  seededKeys: { pk: string; sk: string }[] = [],
  crl: Record<string, unknown> | null = { revision: 1 },
) => {
  const sent: unknown[] = [];
  let unprocessedOnce = true;
  const send = jest.fn(async (command: unknown) => {
    sent.push(command);
    if (command instanceof GetCommand) {
      return {
        Item: command.input.Key?.sk === "CRL" ? (crl ?? undefined) : profile,
      };
    }
    if (command instanceof QueryCommand) {
      return { Items: seededKeys };
    }
    if (command instanceof BatchWriteCommand && unprocessedOnce) {
      unprocessedOnce = false;
      const requests = (
        command.input.RequestItems as Record<string, unknown[]>
      )[TABLE]!;
      return { UnprocessedItems: { [TABLE]: [requests[0]] } };
    }
    return {};
  });
  return { doc: { send } as never, send, sent };
};

describe("pki-seed-revocations", () => {
  const options = {
    caId: CA,
    cleanup: false,
    count: 60,
    notAfter: "2026-12-09T15:00:00.000Z",
  };

  it("refuses a CA that does not start with acc- or does not exist, writing nothing", async () => {
    const real = fakeDoc({ name: "production-issuing" });
    await expect(
      seedRevocations(real.doc, TABLE, options, NOW),
    ).rejects.toThrow(/only CAs named acc-/);
    expect(
      real.sent.some(
        (c) => c instanceof BatchWriteCommand || c instanceof UpdateCommand,
      ),
    ).toBe(false);
    const missing = fakeDoc(undefined);
    await expect(
      seedRevocations(missing.doc, TABLE, options, NOW),
    ).rejects.toThrow(/not found/);
    const cleaning = fakeDoc({ name: "production-issuing" });
    await expect(
      cleanupRevocations(
        cleaning.doc,
        TABLE,
        { ...options, cleanup: true },
        NOW,
      ),
    ).rejects.toThrow(SeedGuardError);
    expect(cleaning.sent.some((c) => c instanceof QueryCommand)).toBe(false);
  });

  it("refuses a CA without a CRL item before any write", async () => {
    const pending = fakeDoc({ name: "acc-kms-ext" }, [], null);
    await expect(
      seedRevocations(pending.doc, TABLE, options, NOW),
    ).rejects.toThrow(/no CRL yet/);
    await expect(
      cleanupRevocations(
        pending.doc,
        TABLE,
        { ...options, cleanup: true },
        NOW,
      ),
    ).rejects.toThrow(/no CRL yet/);
    expect(
      pending.sent.some(
        (c) =>
          c instanceof BatchWriteCommand ||
          c instanceof UpdateCommand ||
          c instanceof QueryCommand,
      ),
    ).toBe(false);
  });

  it("writes marked items in batches, retries unprocessed ones, then bumps revision and dirtySince", async () => {
    const { doc, sent } = fakeDoc({ name: "acc-kms-int" });
    const summary = await seedRevocations(
      doc,
      TABLE,
      options,
      NOW,
      async () => undefined,
    );
    expect(summary).toEqual({
      mode: "seed",
      caId: CA,
      caName: "acc-kms-int",
      items: 60,
    });
    const batches = sent.filter(
      (c): c is BatchWriteCommand => c instanceof BatchWriteCommand,
    );
    // 60 items = 25 + 25 + 10, plus one retry of the unprocessed first request.
    expect(batches).toHaveLength(4);
    const put = (
      batches[0]!.input.RequestItems as Record<
        string,
        { PutRequest: { Item: Record<string, unknown> } }[]
      >
    )[TABLE]![0]!.PutRequest.Item;
    expect(put).toMatchObject({
      pk: `PKI_CA#${CA}`,
      sk: `REVOKED#${seededSerial(0)}`,
      seededBy: SEEDED_BY,
      notAfter: options.notAfter,
      reason: "unspecified",
    });
    const update = sent.at(-1) as UpdateCommand;
    expect(update).toBeInstanceOf(UpdateCommand);
    expect(update.input.Key).toEqual({ pk: `PKI_CA#${CA}`, sk: "CRL" });
    expect(update.input.UpdateExpression).toContain(
      "#revision = #revision + :one",
    );
    expect(update.input.UpdateExpression).toContain(
      "#dirtySince = if_not_exists(#dirtySince, :now)",
    );
    expect(update.input.ConditionExpression).toBe("attribute_exists(pk)");
  });

  it("cleans up only items carrying the seededBy marker", async () => {
    const keys = [
      { pk: `PKI_CA#${CA}`, sk: `REVOKED#${seededSerial(0)}` },
      { pk: `PKI_CA#${CA}`, sk: `REVOKED#${seededSerial(1)}` },
    ];
    const { doc, sent } = fakeDoc({ name: "acc-kms-int" }, keys);
    const summary = await cleanupRevocations(
      doc,
      TABLE,
      { ...options, cleanup: true },
      NOW,
      async () => undefined,
    );
    expect(summary).toMatchObject({ mode: "cleanup", items: 2 });
    const query = sent.find(
      (c): c is QueryCommand => c instanceof QueryCommand,
    )!;
    expect(query.input.FilterExpression).toBe("#seededBy = :seeded");
    expect(query.input.ExpressionAttributeValues).toMatchObject({
      ":seeded": SEEDED_BY,
      ":prefix": "REVOKED#",
    });
    const deleted = sent.filter(
      (c): c is BatchWriteCommand => c instanceof BatchWriteCommand,
    );
    expect(JSON.stringify(deleted[0]!.input)).toContain("DeleteRequest");
    expect(sent.at(-1)).toBeInstanceOf(UpdateCommand);
  });

  it("leaves the CRL alone when there is nothing to clean up", async () => {
    const { doc, sent } = fakeDoc({ name: "acc-kms-int" }, []);
    const summary = await cleanupRevocations(
      doc,
      TABLE,
      { ...options, cleanup: true },
      NOW,
    );
    expect(summary.items).toBe(0);
    expect(
      sent.some(
        (c) => c instanceof UpdateCommand || c instanceof BatchWriteCommand,
      ),
    ).toBe(false);
  });
});
