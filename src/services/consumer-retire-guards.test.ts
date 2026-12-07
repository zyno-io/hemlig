import type { Actor, AgentGrantRecord } from "../domain/types";
import type { DynamoRepository } from "../repositories/dynamo";
import { AgentGrantService } from "./agent-grants";
import type { AgentNotificationService } from "./agent-notifications";
import type { ConsumerService } from "./consumers";
import type { EnvironmentService } from "./environments";
import { SecretService } from "./secrets";

const actor: Actor = { type: "human", id: "admin" };
const retiredReason = { statusCode: 409, code: "conflict", details: { reason: "consumer_retired" } };

const grant = {
  grantId: "grant-1",
  consumerId: "svc-one",
  environment: "prod",
  capabilities: ["read"],
  secretGrants: [],
  status: "ACTIVE",
} as unknown as AgentGrantRecord;

describe("AgentGrantService on a retired consumer", () => {
  const service = (consumer: { status: string } | undefined) => {
    const repository = {
      getConsumer: jest.fn(async () => consumer),
      getAgentGrant: jest.fn(async () => grant),
      createAgentGrant: jest.fn(async () => undefined),
      updateAgentGrant: jest.fn(async () => undefined),
      createBootstrapCapability: jest.fn(async () => undefined),
    };
    return {
      repository,
      service: new AgentGrantService(
        repository as unknown as DynamoRepository,
        {} as ConsumerService,
        { require: jest.fn(async () => undefined) } as unknown as EnvironmentService,
        {} as AgentNotificationService,
        {} as SecretService,
      ),
    };
  };

  it("refuses to attach a new AgentGrant to the reserved consumer ID", async () => {
    const { service: s, repository } = service({ status: "RETIRED" });
    await expect(
      s.create({
        consumerId: "svc-one",
        environment: "prod",
        capabilities: ["read"],
        secretGrants: [],
        actor,
      }),
    ).rejects.toMatchObject(retiredReason);
    expect(repository.createAgentGrant).not.toHaveBeenCalled();
  });

  it("keeps the generic conflict for a live consumer", async () => {
    const { service: s } = service({ status: "ACTIVE" });
    await expect(
      s.create({
        consumerId: "svc-one",
        environment: "prod",
        capabilities: ["read"],
        secretGrants: [],
        actor,
      }),
    ).rejects.toMatchObject({ statusCode: 409, code: "conflict", details: undefined });
  });

  it("refuses to update the kept AgentGrant", async () => {
    const { service: s, repository } = service({ status: "RETIRED" });
    await expect(
      s.update("grant-1", { capabilities: [], secretGrants: [], actor }),
    ).rejects.toMatchObject(retiredReason);
    expect(repository.updateAgentGrant).not.toHaveBeenCalled();
  });

  it("refuses to issue a bootstrap capability", async () => {
    const { service: s, repository } = service({ status: "RETIRED" });
    await expect(s.issueBootstrapCapability("grant-1", actor)).rejects.toMatchObject(
      retiredReason,
    );
    expect(repository.createBootstrapCapability).not.toHaveBeenCalled();
  });
});

describe("SecretService on a retired consumer", () => {
  const secrets = (statuses: Record<string, string>) => {
    const repository = {
      getConsumer: jest.fn(async (consumerId: string) => ({
        consumerId,
        environment: "prod",
        status: statuses[consumerId] ?? "ACTIVE",
      })),
      getAgentGrantForConsumer: jest.fn(async () => undefined),
      requireHead: jest.fn(),
    };
    return {
      repository,
      service: new SecretService(
        repository as never,
        {} as never,
        {} as never,
        {} as never,
        {} as never,
      ),
    };
  };
  const assertAcl = (
    service: SecretService,
    acl: unknown[],
    prior: unknown[] = [],
  ): Promise<void> =>
    (
      service as unknown as {
        assertAclEnvironment: (
          acl: unknown[],
          environment: string,
          allowAgentAcl: boolean,
          prior: unknown[],
        ) => Promise<void>;
      }
    ).assertAclEnvironment(acl, "prod", false, prior);

  it("refuses to remove a grant of a retired consumer", async () => {
    const { service, repository } = secrets({ "svc-one": "RETIRED" });
    await expect(
      service.revokeConsumerSecretGrant({
        consumerId: "svc-one",
        secretId: "payments/api",
        actor,
        idempotencyKey: "key-12345678",
      }),
    ).rejects.toMatchObject(retiredReason);
    expect(repository.requireHead).not.toHaveBeenCalled();
  });

  it("refuses to add a grant for a retired consumer", async () => {
    const { service } = secrets({ "svc-one": "RETIRED" });
    await expect(
      assertAcl(service, [{ consumerId: "svc-one", permissions: ["read"] }]),
    ).rejects.toMatchObject(retiredReason);
  });

  it("refuses to change an existing grant of a retired consumer", async () => {
    const { service } = secrets({ "svc-one": "RETIRED" });
    await expect(
      assertAcl(
        service,
        [{ consumerId: "svc-one", permissions: ["read", "write"] }],
        [{ consumerId: "svc-one", permissions: ["read"] }],
      ),
    ).rejects.toMatchObject(retiredReason);
  });

  it("lets a secret keep an unchanged inert grant, so other edits still work", async () => {
    const { service } = secrets({ "svc-one": "RETIRED" });
    await expect(
      assertAcl(
        service,
        [
          { consumerId: "svc-one", permissions: ["read"] },
          { consumerId: "svc-two", permissions: ["read"] },
        ],
        [{ consumerId: "svc-one", permissions: ["read"] }],
      ),
    ).resolves.toBeUndefined();
  });

  it("still refuses a non-active, non-retired consumer as before", async () => {
    const { service } = secrets({ "svc-one": "PENDING" });
    await expect(
      assertAcl(service, [{ consumerId: "svc-one", permissions: ["read"] }]),
    ).rejects.toMatchObject({ statusCode: 403 });
  });
});
