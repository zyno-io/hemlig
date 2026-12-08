import {
  DecryptCommand,
  GenerateDataKeyCommand,
  type KMSClient,
} from "@aws-sdk/client-kms";
import { generateKeyPairSync } from "node:crypto";
import forge from "node-forge";
import type { AppConfig } from "../aws/config";
import type { IssuerRecord } from "../domain/types";
import type { DynamoRepository } from "../repositories/dynamo";
import { IssuerService } from "../services/issuer";

/** Test-only helpers: the production `IssuerService` with an in-memory repository and a fake KMS. */

const config = {
  environmentName: "test",
} as unknown as AppConfig;

/** A forge CSR over a Node-generated RSA key, so large keys do not need forge's slow pure-JS key generation. */
export const rsaCsrPem = (bits: number): string => {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: bits });
  const key = forge.pki.privateKeyFromPem(
    privateKey.export({ type: "pkcs8", format: "pem" }) as string,
  );
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = forge.pki.setRsaPublicKey(key.n, key.e);
  csr.setSubject([{ name: "commonName", value: "test" }]);
  csr.sign(key, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
};

export interface RealIssuer {
  readonly service: IssuerService;
  readonly record: () => IssuerRecord;
  /** A leaf issued by the real service for a fresh key of `bits`. */
  readonly issueLeaf: (bits: number, consumerId?: string) => Promise<string>;
}

export const createRealIssuer = (): RealIssuer => {
  let issuer: IssuerRecord | undefined;
  const repository = {
    getIssuer: async () => issuer,
    createIssuer: async (created: IssuerRecord) => {
      issuer = created;
      return created;
    },
    ensureIssuerTruststoreRoot: async () => undefined,
  } as unknown as DynamoRepository;
  const dataKey = Buffer.alloc(32, 9);
  const kms = {
    send: async (command: unknown) => {
      if (command instanceof GenerateDataKeyCommand) {
        return { Plaintext: dataKey, CiphertextBlob: Buffer.from("wrapped") };
      }
      if (command instanceof DecryptCommand) {
        return { Plaintext: dataKey };
      }
      throw new Error("Unexpected KMS command");
    },
  } as unknown as KMSClient;
  const service = new IssuerService(repository, kms, config);
  return {
    service,
    record: () => {
      if (issuer === undefined) {
        throw new Error("No issuer has been created yet.");
      }
      return issuer;
    },
    issueLeaf: async (bits, consumerId = "prod-east") => {
      const issued = await service.issueApiIdentity(
        consumerId,
        "prod",
        rsaCsrPem(bits),
      );
      return issued.apiIdentity.certificatePem as string;
    },
  };
};
