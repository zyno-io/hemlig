import { createPkiAwsClients } from "./pki-clients";
import type { AppConfig } from "./config";

describe("createPkiAwsClients", () => {
  it("bounds every KMS call (WRAPPED Decrypt included) and keeps the SDK's three attempts", async () => {
    const { kms } = createPkiAwsClients({ region: "us-east-1" } as AppConfig);
    const handler = kms.config.requestHandler as unknown as {
      configProvider: Promise<{
        requestTimeout?: number;
        connectionTimeout?: number;
        throwOnRequestTimeout?: boolean;
      }>;
    };
    expect(await handler.configProvider).toMatchObject({
      requestTimeout: 5000,
      connectionTimeout: 2000,
      throwOnRequestTimeout: true,
    });
    expect(await kms.config.maxAttempts()).toBe(3);
  });
});
