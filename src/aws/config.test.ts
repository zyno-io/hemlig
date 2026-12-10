import { loadConfig, loadPkiConfig, maxPayloadBytesCeiling } from "./config";

const base: NodeJS.ProcessEnv = {
  HEMLIG_ENVIRONMENT: "test",
  CONTROL_TABLE_NAME: "control",
  WORKFLOW_DUE_INDEX: "workflow-due",
  RETENTION_DUE_INDEX: "retention-due",
  CATALOG_PATH_INDEX: "catalog-path",
  CONSUMER_DIRECTORY_INDEX: "consumer-directory",
  CONSUMER_IDENTITY_INDEX: "consumer-identity",
  SECRET_REVISION_INDEX: "secret-revision",
  REVISION_BUCKET_NAME: "revisions",
  TRUSTSTORE_BUCKET_NAME: "truststores",
  TRUSTSTORE_KEY_PREFIX: "truststores",
  PAYLOAD_KMS_KEY_ARN: "arn:aws:kms:us-east-1:111122223333:key/test",
  AUDIT_BUCKET_NAME: "audit",
  AUDIT_PREFIX: "audit",
  DELIVERY_API_CUSTOM_DOMAIN_NAME: "api.example.test",
  DELIVERY_API_HOSTNAME: "api.example.test",
  IOT_ENDPOINT: "iot.example.test",
  IOT_NOTIFICATION_POLICY_NAME: "policy",
  IOT_NOTIFICATION_TOPIC_PREFIX: "prefix",
  ADMIN_JWT_ISSUER: "https://issuer.example.test",
  ADMIN_JWT_AUDIENCE: "hemlig",
  ADMIN_ACTOR_SUBJECT_CLAIM: "sub",
};

describe("retired truststore variables", () => {
  it("loads without TRUSTSTORE_* and DELIVERY_API_* (the stack still passes them until a later release)", () => {
    const {
      TRUSTSTORE_BUCKET_NAME: _bucket,
      TRUSTSTORE_KEY_PREFIX: _prefix,
      DELIVERY_API_CUSTOM_DOMAIN_NAME: _domain,
      DELIVERY_API_HOSTNAME: _hostname,
      ...rest
    } = base;
    expect(() => loadConfig(rest)).not.toThrow();
    expect(loadConfig(base)).not.toHaveProperty("truststoreBucketName");
  });
});

describe("PKI configuration", () => {
  it("leaves the PKI fields undefined for the existing Lambdas", () => {
    const config = loadConfig(base);
    expect(config.pkiDirectoryIndex).toBeUndefined();
    expect(config.pkiBucketName).toBeUndefined();
    expect(config.adminPkiCaRole).toBeUndefined();
    expect(config.adminPkiOperatorRole).toBeUndefined();
    expect(config.adminPkiRootRole).toBeUndefined();
  });

  it("reads the optional PKI variables", () => {
    const config = loadConfig({
      ...base,
      PKI_DIRECTORY_INDEX: "pki-directory",
      PKI_BUCKET_NAME: "pki",
      ADMIN_PKI_CA_ROLE: "ca-admin",
      ADMIN_PKI_OPERATOR_ROLE: "operator",
      ADMIN_PKI_ROOT_ROLE: "root-admin",
    });
    expect(config).toMatchObject({
      pkiDirectoryIndex: "pki-directory",
      pkiBucketName: "pki",
      adminPkiCaRole: "ca-admin",
      adminPkiOperatorRole: "operator",
      adminPkiRootRole: "root-admin",
    });
  });

  it("requires the index and bucket for the PKI Lambdas", () => {
    expect(() => loadPkiConfig(base)).toThrow(
      "PKI_DIRECTORY_INDEX is required.",
    );
    expect(() =>
      loadPkiConfig({ ...base, PKI_DIRECTORY_INDEX: "pki-directory" }),
    ).toThrow("PKI_BUCKET_NAME is required.");
    expect(
      loadPkiConfig({
        ...base,
        PKI_DIRECTORY_INDEX: "pki-directory",
        PKI_BUCKET_NAME: "pki",
      }),
    ).toMatchObject({
      pkiDirectoryIndex: "pki-directory",
      pkiBucketName: "pki",
    });
  });
});

describe("administrator role claim configuration", () => {
  it("is unset by default, keeping the legacy roles claim", () => {
    expect(loadConfig(base).adminRoleClaim).toBeUndefined();
    expect(loadConfig({ ...base, ADMIN_ROLE_CLAIM: "  " }).adminRoleClaim).toBeUndefined();
  });

  it("accepts a claim name or a JSON Pointer", () => {
    expect(loadConfig({ ...base, ADMIN_ROLE_CLAIM: "groups", ADMIN_JWT_ROLE: "g" }).adminRoleClaim).toBe("groups");
    expect(loadConfig({ ...base, ADMIN_ROLE_CLAIM: "/realm_access/roles", ADMIN_JWT_ROLE: "g" }).adminRoleClaim).toBe(
      "/realm_access/roles",
    );
  });

  it("rejects a malformed JSON Pointer at load time", () => {
    expect(() => loadConfig({ ...base, ADMIN_ROLE_CLAIM: "/a~2", ADMIN_JWT_ROLE: "g" })).toThrow("JSON Pointer");
  });

  it("refuses a role claim with no role to enforce", () => {
    expect(() => loadConfig({ ...base, ADMIN_ROLE_CLAIM: "groups" })).toThrow(
      "ADMIN_ROLE_CLAIM requires ADMIN_JWT_ROLE.",
    );
  });
});

describe("payload size ceiling", () => {
  it("defaults to the ceiling", () => {
    expect(loadConfig(base).maxPayloadBytes).toBe(maxPayloadBytesCeiling);
  });

  it("accepts a lower value", () => {
    expect(
      loadConfig({ ...base, MAX_PAYLOAD_BYTES: "1000" }).maxPayloadBytes,
    ).toBe(1000);
  });

  it("clamps a pre-cap value to the ceiling so mixed deploys still start", () => {
    expect(
      loadConfig({ ...base, MAX_PAYLOAD_BYTES: "768000" }).maxPayloadBytes,
    ).toBe(maxPayloadBytesCeiling);
    expect(
      loadConfig({
        ...base,
        MAX_PAYLOAD_BYTES: String(maxPayloadBytesCeiling + 1),
      }).maxPayloadBytes,
    ).toBe(maxPayloadBytesCeiling);
  });

  it("refuses values outside 1 to 768000", () => {
    for (const value of ["0", "-1", "768001", "abc"]) {
      expect(() => loadConfig({ ...base, MAX_PAYLOAD_BYTES: value })).toThrow(
        /MAX_PAYLOAD_BYTES/,
      );
    }
  });
});

describe("PKI KMS CA key configuration", () => {
  const pki: NodeJS.ProcessEnv = {
    ...base,
    PKI_DIRECTORY_INDEX: "pki-directory",
    PKI_BUCKET_NAME: "pki",
  };
  const prefix = "arn:aws:kms:us-east-1:111122223333:key/";
  const keyId = "11111111-2222-4333-8444-555555555555";

  it("has no KMS keys when both variables are absent", () => {
    expect(loadPkiConfig(pki).pkiKmsCaKeys.entries).toEqual([]);
  });

  it("parses both variables", () => {
    const config = loadPkiConfig({
      ...pki,
      PKI_KMS_KEY_ARN_PREFIX: prefix,
      PKI_KMS_CA_KEYS: `pq-int=${keyId}:ML_DSA_65:leaves:stack`,
    });
    expect(config.pkiKmsCaKeys.byName("pq-int")?.keyArn).toBe(`${prefix}${keyId}`);
  });

  it("fails at cold start when only one variable is set or a value is malformed", () => {
    expect(() => loadPkiConfig({ ...pki, PKI_KMS_KEY_ARN_PREFIX: prefix })).toThrow();
    expect(() =>
      loadPkiConfig({ ...pki, PKI_KMS_CA_KEYS: `pq-int=${keyId}:ML_DSA_65:leaves:stack` }),
    ).toThrow();
    expect(() =>
      loadPkiConfig({ ...pki, PKI_KMS_KEY_ARN_PREFIX: prefix, PKI_KMS_CA_KEYS: "garbage" }),
    ).toThrow();
  });
});
