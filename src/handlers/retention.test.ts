const getApplication = jest.fn();

jest.mock("./shared", () => ({ getApplication }));

import { handler } from "./retention";

const run = async (serialized: object | undefined) => {
  const workflow = {
    pk: "SECRET#sec-1",
    sk: "PAYLOAD#pay-1",
    workflowState: "READY",
    operationId: "op-1",
    objectKey: "payloads/pay-1.json",
    checksumSha256: "c".repeat(64),
    s3VersionId: "v1",
    ...(serialized === undefined ? {} : { serialized }),
  };
  const repository = {
    listReadyWorkflows: jest.fn(async () => [workflow]),
    getHeadBySecretUid: jest.fn(async () => undefined),
    markRetentionDeleted: jest.fn(async () => undefined),
  };
  const objects = {
    canDeleteVersion: jest.fn(async () => true),
    deleteVersion: jest.fn(async () => undefined),
  };
  const audit = { write: jest.fn(async () => ({ eventId: "e" })) };
  getApplication.mockReturnValue({
    repository,
    objects,
    audit,
    config: { revisionBucketName: "bucket" },
  });
  await handler({} as never, {} as never, () => undefined);
  return { repository, objects, audit, workflow };
};

describe("retention handler", () => {
  const base = { environment: "prod", secretId: "team/db" };

  it("reads only the identity from a current-shape payload row", async () => {
    const { repository, objects, audit, workflow } = await run(base);
    expect(objects.deleteVersion).toHaveBeenCalledTimes(1);
    expect(repository.markRetentionDeleted).toHaveBeenCalledWith(workflow);
    expect(audit.write).toHaveBeenCalledWith(
      expect.objectContaining({
        target: expect.objectContaining({ secretId: "team/db" }),
      }),
    );
  });

  it("tolerates an old-shape payload row that still has ciphertext", async () => {
    const { repository, objects } = await run({
      ...base,
      payload: { ciphertext: "AAAA", encryptedDataKey: "k", iv: "i", tag: "t" },
    });
    expect(objects.deleteVersion).toHaveBeenCalledTimes(1);
    expect(repository.markRetentionDeleted).toHaveBeenCalledTimes(1);
  });

  it("skips a row with no serialized map and no head instead of failing", async () => {
    const { repository, objects } = await run(undefined);
    expect(objects.deleteVersion).not.toHaveBeenCalled();
    expect(repository.markRetentionDeleted).not.toHaveBeenCalled();
  });
});
