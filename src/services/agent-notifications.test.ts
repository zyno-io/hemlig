import {
  DescribeCertificateCommand,
  UpdateCertificateCommand,
  type IoTClient,
} from "@aws-sdk/client-iot";
import { AgentNotificationService, provisionAndVerify } from "./agent-notifications";

describe("AgentNotificationService.revoke", () => {
  const build = (send: jest.Mock) =>
    new AgentNotificationService({ send } as unknown as IoTClient, "policy");

  it("sets the certificate status to REVOKED", async () => {
    const send = jest.fn(async () => ({}));
    await build(send).revoke("fp");
    const command = (send.mock.calls as unknown[][])[0]?.[0] as UpdateCertificateCommand;
    expect(command).toBeInstanceOf(UpdateCertificateCommand);
    expect(command.input).toEqual({ certificateId: "fp", newStatus: "REVOKED" });
  });

  it("treats an unregistered certificate as success", async () => {
    const send = jest.fn(async () => {
      throw Object.assign(new Error("missing"), {
        name: "ResourceNotFoundException",
      });
    });
    await expect(build(send).revoke("fp")).resolves.toBeUndefined();
  });

  it("treats a certificate already revoked in IoT as success", async () => {
    const failure = Object.assign(new Error("state change rejected"), {
      name: "CertificateStateException",
    });
    const send = jest
      .fn()
      .mockRejectedValueOnce(failure)
      .mockResolvedValueOnce({ certificateDescription: { status: "REVOKED" } });

    await expect(build(send).revoke("fp")).resolves.toBeUndefined();
    const command = send.mock.calls[1]?.[0] as DescribeCertificateCommand;
    expect(command).toBeInstanceOf(DescribeCertificateCommand);
    expect(command.input).toEqual({ certificateId: "fp" });
  });

  it("propagates a state exception when IoT still shows the certificate as active", async () => {
    const failure = Object.assign(new Error("state change rejected"), {
      name: "CertificateStateException",
    });
    const send = jest
      .fn()
      .mockRejectedValueOnce(failure)
      .mockResolvedValueOnce({ certificateDescription: { status: "ACTIVE" } });

    await expect(build(send).revoke("fp")).rejects.toBe(failure);
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("propagates other IoT failures", async () => {
    const send = jest.fn(async () => {
      throw Object.assign(new Error("slow down"), {
        name: "ThrottlingException",
      });
    });
    await expect(build(send).revoke("fp")).rejects.toThrow("slow down");
  });
});

describe("provisionAndVerify", () => {
  const identity = {
    consumerId: "agent",
    certificateFingerprint: "fp",
    certificatePem: "pem",
  };
  const repositoryWith = (
    status: string | undefined,
    consumerStatus = "ACTIVE",
  ) => ({
    getIdentity: jest.fn(async () =>
      status === undefined ? undefined : ({ status } as never),
    ),
    getConsumer: jest.fn(async () => ({ status: consumerStatus }) as never),
  });

  it("revokes and refuses when the consumer was retired, even if the identity is ACTIVE", async () => {
    const notifications = { provision: jest.fn(async () => {}), revoke: jest.fn(async () => {}) };
    await expect(
      provisionAndVerify(notifications, repositoryWith("ACTIVE", "RETIRED"), identity),
    ).rejects.toMatchObject({ statusCode: 409, details: { reason: "consumer_retired" } });
    expect(notifications.revoke).toHaveBeenCalledWith("fp");
  });

  it("leaves an identity that is still active registered", async () => {
    const notifications = { provision: jest.fn(async () => {}), revoke: jest.fn(async () => {}) };
    await provisionAndVerify(notifications, repositoryWith("ACTIVE"), identity);
    expect(notifications.revoke).not.toHaveBeenCalled();
  });

  it("revokes when the identity was revoked during provisioning", async () => {
    const notifications = { provision: jest.fn(async () => {}), revoke: jest.fn(async () => {}) };
    await provisionAndVerify(notifications, repositoryWith("REVOKED"), identity);
    expect(notifications.revoke).toHaveBeenCalledWith("fp");
  });

  it("still verifies, then rethrows, when provisioning fails part-way", async () => {
    const failure = new Error("attach failed");
    const notifications = {
      provision: jest.fn(async () => {
        throw failure;
      }),
      revoke: jest.fn(async () => {}),
    };
    await expect(
      provisionAndVerify(notifications, repositoryWith("REVOKED"), identity),
    ).rejects.toBe(failure);
    expect(notifications.revoke).toHaveBeenCalledWith("fp");
  });
});
