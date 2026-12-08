import {
  AttachPolicyCommand,
  AttachThingPrincipalCommand,
  CreateThingCommand,
  DescribeCertificateCommand,
  IoTClient,
  RegisterCertificateWithoutCACommand,
  UpdateCertificateCommand,
} from "@aws-sdk/client-iot";
import type { DynamoRepository } from "../repositories/dynamo";
import {
  conflict,
  consumerRetired,
  serviceUnavailable,
} from "../domain/errors";

export interface AgentMqttIdentity {
  readonly consumerId: string;
  readonly certificateFingerprint: string;
  readonly certificatePem: string;
}

/**
 * Registers the same mTLS leaf used by the delivery API with AWS IoT Core.
 * Hemlig never asks AWS IoT to create a private key: the agent retains the
 * key it generated locally for its CSR.
 */
export class AgentNotificationService {
  public constructor(
    private readonly iot: IoTClient,
    private readonly policyName: string,
  ) {}

  public async provision(identity: AgentMqttIdentity): Promise<void> {
    const certificate = await this.ensureCertificate(identity);
    await this.ensureThing(identity.consumerId);
    await this.attachPrincipal(identity.consumerId, certificate.certificateArn);
    await this.attachPolicy(certificate.certificateArn);
  }

  /**
   * Revokes the identity's AWS IoT certificate so it can no longer connect.
   * A certificate that was never registered counts as success, and revoking an
   * already revoked certificate is a no-op.
   */
  public async revoke(certificateFingerprint: string): Promise<void> {
    try {
      await this.iot.send(
        new UpdateCertificateCommand({
          certificateId: certificateFingerprint,
          newStatus: "REVOKED",
        }),
      );
    } catch (error) {
      if (isNotFound(error)) {
        return;
      }
      if (
        !(error instanceof Error) ||
        error.name !== "CertificateStateException"
      ) {
        throw error;
      }
      // IoT can reject a second revoke even though the certificate is already revoked.
      const current = await this.iot.send(
        new DescribeCertificateCommand({ certificateId: certificateFingerprint }),
      );
      if (current.certificateDescription?.status !== "REVOKED") {
        throw error;
      }
    }
  }

  private async ensureCertificate(
    identity: AgentMqttIdentity,
  ): Promise<{ readonly certificateArn: string }> {
    try {
      const current = await this.iot.send(
        new DescribeCertificateCommand({ certificateId: identity.certificateFingerprint }),
      );
      const certificateArn = current.certificateDescription?.certificateArn;
      if (certificateArn === undefined) {
        throw serviceUnavailable("AWS IoT returned an incomplete certificate record.");
      }
      if (current.certificateDescription?.status === "REVOKED") {
        throw conflict("The AWS IoT certificate for this agent identity is revoked.");
      }
      if (current.certificateDescription?.status !== "ACTIVE") {
        await this.iot.send(
          new UpdateCertificateCommand({
            certificateId: identity.certificateFingerprint,
            newStatus: "ACTIVE",
          }),
        );
      }
      return { certificateArn };
    } catch (error) {
      if (!isNotFound(error)) {
        throw error;
      }
    }
    try {
      const registered = await this.iot.send(
        new RegisterCertificateWithoutCACommand({
          certificatePem: identity.certificatePem,
          status: "ACTIVE",
        }),
      );
      if (registered.certificateArn === undefined) {
        throw serviceUnavailable("AWS IoT did not return the registered certificate ARN.");
      }
      return { certificateArn: registered.certificateArn };
    } catch (error) {
      if (!isAlreadyExists(error)) {
        throw error;
      }
      const current = await this.iot.send(
        new DescribeCertificateCommand({ certificateId: identity.certificateFingerprint }),
      );
      const certificateArn = current.certificateDescription?.certificateArn;
      if (certificateArn === undefined) {
        throw serviceUnavailable("AWS IoT could not recover the registered certificate.");
      }
      return { certificateArn };
    }
  }

  private async ensureThing(consumerId: string): Promise<void> {
    try {
      await this.iot.send(new CreateThingCommand({ thingName: consumerId }));
    } catch (error) {
      if (!isAlreadyExists(error)) {
        throw error;
      }
    }
  }

  private async attachPrincipal(thingName: string, principal: string): Promise<void> {
    try {
      await this.iot.send(
        new AttachThingPrincipalCommand({ thingName, principal }),
      );
    } catch (error) {
      if (!isAlreadyExists(error)) {
        throw error;
      }
    }
  }

  private async attachPolicy(target: string): Promise<void> {
    try {
      await this.iot.send(
        new AttachPolicyCommand({ policyName: this.policyName, target }),
      );
    } catch (error) {
      if (!isAlreadyExists(error)) {
        throw error;
      }
    }
  }
}

/**
 * Provisions the leaf, then re-reads the identity (consistent read). A revoke
 * that raced the registration may have seen "not found" and counted as a
 * success just before the certificate was registered ACTIVE; revoking again
 * here closes that window. The check also runs when provisioning fails
 * part-way, then the provisioning error is rethrown.
 */
export const provisionAndVerify = async (
  notifications: Pick<AgentNotificationService, "provision" | "revoke">,
  repository: Pick<DynamoRepository, "getIdentity" | "getConsumer">,
  identity: AgentMqttIdentity,
): Promise<void> => {
  let provisionFailure: { readonly error: unknown } | undefined;
  try {
    await notifications.provision(identity);
  } catch (error) {
    // Provisioning may fail after the certificate was registered ACTIVE, and
    // a replay skips identities that are no longer ACTIVE, so verify anyway.
    provisionFailure = { error };
  }
  const current = await repository.getIdentity(identity.certificateFingerprint);
  // A consumer retired meanwhile (for example by a retirement that raced this
  // registration and missed the new identity) must not keep a live
  // certificate: both reads are strongly consistent.
  const retired =
    (await repository.getConsumer(identity.consumerId))?.status === "RETIRED";
  if (retired || current === undefined || current.status !== "ACTIVE") {
    await notifications.revoke(identity.certificateFingerprint);
  }
  if (retired) {
    throw consumerRetired();
  }
  if (provisionFailure !== undefined) {
    throw provisionFailure.error;
  }
};

const isNotFound = (error: unknown): boolean =>
  error instanceof Error && error.name === "ResourceNotFoundException";

const isAlreadyExists = (error: unknown): boolean =>
  error instanceof Error && error.name === "ResourceAlreadyExistsException";
