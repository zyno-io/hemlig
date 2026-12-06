import { randomUUID } from "node:crypto";
import * as pulumi from "@pulumi/pulumi";
import {
  HemligClient,
  HemligError,
  type AgentGrant,
  type BootstrapCapability,
  type ControlRevision,
  type Grant,
  type SecretMetadata,
  type SecretPayload,
} from "@zyno-io/hemlig-client";
import {
  NodeHttpsTransport,
  postQuantumModeFromEnvironment,
} from "@zyno-io/hemlig-client/node";
import {
  HemligCertificateAuthority,
  HemligIssuanceGrant,
  type HemligCertificateAuthorityArgs,
  type HemligIssuanceGrantArgs,
} from "./pki";

export * from "./pki";

export interface HemligProviderArgs {
  /** Admin custom-domain URL, for example https://admin.example.com. */
  readonly adminUrl: pulumi.Input<string>;
}

export class Provider extends pulumi.ComponentResource {
  private readonly adminUrl: pulumi.Output<string>;

  public constructor(
    name: string,
    args: HemligProviderArgs,
    opts?: pulumi.ComponentResourceOptions,
  ) {
    super("hemlig:index:Provider", name, {}, opts);
    this.adminUrl = pulumi.output(args.adminUrl);
    this.registerOutputs({});
  }

  public secret(
    name: string,
    args: HemligSecretArgs,
    opts?: pulumi.CustomResourceOptions,
  ): HemligSecret {
    return new HemligSecret(name, args, this.adminUrl, opts);
  }

  /**
   * Creates the remote policy and one-use enrollment capability for a
   * constrained non-administrator agent, such as the Kubernetes controller.
   */
  public agentGrant(
    name: string,
    args: HemligAgentGrantArgs,
    opts?: pulumi.CustomResourceOptions,
  ): HemligAgentGrant {
    return new HemligAgentGrant(name, args, this.adminUrl, opts);
  }

  /**
   * Declares a PKI certificate authority. A CA is never replaced: immutable
   * changes fail at preview with the rollover procedure, and destroying the
   * resource retires an ACTIVE CA but never destroys its key.
   */
  public certificateAuthority(
    name: string,
    args: HemligCertificateAuthorityArgs,
    opts?: pulumi.CustomResourceOptions,
  ): HemligCertificateAuthority {
    return new HemligCertificateAuthority(name, args, this.adminUrl, opts);
  }

  /** Declares a PKI issuance grant for one consumer and CA. */
  public issuanceGrant(
    name: string,
    args: HemligIssuanceGrantArgs,
    opts?: pulumi.CustomResourceOptions,
  ): HemligIssuanceGrant {
    return new HemligIssuanceGrant(name, args, this.adminUrl, opts);
  }
}

export interface HemligSecretArgs {
  readonly secretId: pulumi.Input<string>;
  readonly environment: pulumi.Input<string>;
  readonly metadata: pulumi.Input<SecretMetadata>;
  readonly acl: pulumi.Input<readonly Grant[]>;
  /** Store as `pulumi.secret(...)`; plaintext appears in encrypted Pulumi state. */
  readonly payload: pulumi.Input<SecretPayload>;
}

export interface ResolvedSecretInputs {
  readonly adminUrl: string;
  readonly providerSchemaVersion: string;
  readonly secretId: string;
  readonly environment: string;
  readonly metadata: SecretMetadata;
  readonly acl: readonly Grant[];
  readonly payload: SecretPayload;
}

export interface HemligAgentGrantArgs {
  readonly consumerId: pulumi.Input<string>;
  readonly environment: pulumi.Input<string>;
  readonly capabilities: pulumi.Input<readonly ("read" | "write")[]>;
  readonly secretGrants: pulumi.Input<readonly AgentSecretGrantInput[]>;
  readonly displayName: pulumi.Input<string>;
  /** Bump only before enrollment to replace an expired bootstrap capability. */
  readonly bootstrapGeneration: pulumi.Input<string>;
}

export interface ResolvedAgentGrantInputs {
  readonly adminUrl: string;
  readonly providerSchemaVersion: string;
  readonly consumerId: string;
  readonly environment: string;
  readonly capabilities: readonly ("read" | "write")[];
  readonly secretGrants: readonly AgentSecretGrantInput[];
  readonly displayName: string;
  readonly bootstrapGeneration: string;
}

/** Exact permissions for one secret; the service resolves its immutable UID. */
export interface AgentSecretGrantInput {
  readonly secretId: string;
  readonly permissions: readonly ("read" | "write")[];
}

interface ResolvedAgentGrantState extends ResolvedAgentGrantInputs {
  readonly grantId: string;
  readonly bootstrapToken: string;
  readonly bootstrapExpiresAt: string;
}

type HemligSecretClient = Pick<
  HemligClient,
  | "createAdminSecret"
  | "getAdminSecret"
  | "putAdminPayload"
  | "updateAdminSecret"
>;

type HemligSecretClientFactory = (
  inputs: ResolvedSecretInputs,
) => HemligSecretClient;
type HemligAgentGrantClient = Pick<
  HemligClient,
  "createAgentGrant" | "issueBootstrapCapability" | "updateAgentGrant"
>;
type HemligAgentGrantClientFactory = (
  inputs: ResolvedAgentGrantInputs,
) => HemligAgentGrantClient;
type AdminTokenSource = () => string;

function normalizeAcl(acl: readonly Grant[]): string {
  return JSON.stringify(
    acl
      .map((grant) => ({
        consumerId: grant.consumerId,
        permissions: [...grant.permissions].sort(),
      }))
      .sort((a, b) =>
        a.consumerId < b.consumerId ? -1 : a.consumerId > b.consumerId ? 1 : 0,
      ),
  );
}

/**
 * Agent-enrolled consumers' ACL rows are server-managed: an admin write that
 * omits them keeps them. Compare the declared ACL with the server ACL minus
 * the agent rows the declaration does not mention. Older servers omit
 * `agentManagedConsumerIds`; they get the exact historical comparison.
 */
/** Only a server that reports agentManagedConsumerIds understands the flag. */
function preserveField(control: ControlRevision): {
  preserveAgentAcl?: true;
} {
  return control.agentManagedConsumerIds === undefined
    ? {}
    : { preserveAgentAcl: true };
}

function aclMatches(
  declared: readonly Grant[],
  control: ControlRevision,
): boolean {
  const serverAcl = control.acl ?? [];
  if (control.agentManagedConsumerIds === undefined) {
    return JSON.stringify(serverAcl) === JSON.stringify(declared);
  }
  const mentioned = new Set(declared.map((grant) => grant.consumerId));
  const managed = new Set(control.agentManagedConsumerIds);
  const visible = serverAcl.filter(
    (grant) =>
      !managed.has(grant.consumerId) || mentioned.has(grant.consumerId),
  );
  return normalizeAcl(visible) === normalizeAcl(declared);
}

export class HemligSecretProvider implements pulumi.dynamic.ResourceProvider {
  public constructor(
    private readonly createClient: HemligSecretClientFactory = clientFor,
    private readonly adminTokenFor: AdminTokenSource = adminTokenFromEnvironment,
  ) {}

  public async create(
    inputs: ResolvedSecretInputs,
  ): Promise<pulumi.dynamic.CreateResult> {
    const client = this.createClient(inputs);
    const adminToken = this.adminTokenFor();
    let control;
    try {
      control = await client.createAdminSecret(
        adminToken,
        {
          secretId: inputs.secretId,
          environment: inputs.environment,
          metadata: inputs.metadata,
          acl: inputs.acl,
        },
        randomUUID(),
      );
    } catch (error) {
      if (!(error instanceof HemligError) || error.status !== 409) {
        throw error;
      }
      control = await client.getAdminSecret(
        adminToken,
        inputs.environment,
        inputs.secretId,
      );
    }
    if (control.environment !== inputs.environment) {
      throw new Error(
        "The existing Hemlig secret belongs to a different environment.",
      );
    }
    if (
      JSON.stringify(control.metadata) !== JSON.stringify(inputs.metadata) ||
      !aclMatches(inputs.acl, control)
    ) {
      control = await client.updateAdminSecret(
        adminToken,
        inputs.environment,
        inputs.secretId,
        control.controlVersionId,
        {
          metadata: inputs.metadata,
          acl: inputs.acl,
          ...preserveField(control),
        },
        randomUUID(),
      );
    }
    const written = await client.putAdminPayload(
      adminToken,
      inputs.environment,
      inputs.secretId,
      control.controlVersionId,
      inputs.payload,
      randomUUID(),
    );
    return {
      id: `${inputs.environment}:${inputs.secretId}`,
      outs: withVersions(
        inputs,
        written.controlVersionId,
        written.payloadVersionId,
      ),
    };
  }

  public async diff(
    _id: string,
    olds: ResolvedSecretInputs,
    news: ResolvedSecretInputs,
  ): Promise<pulumi.dynamic.DiffResult> {
    const changes =
      JSON.stringify(desiredInputs(olds)) !==
      JSON.stringify(desiredInputs(news));
    return {
      changes,
      replaces: ["secretId", "environment"].filter(
        (property) =>
          olds[property as keyof ResolvedSecretInputs] !==
          news[property as keyof ResolvedSecretInputs],
      ),
    };
  }

  public async update(
    _id: string,
    olds: ResolvedSecretInputs,
    news: ResolvedSecretInputs,
  ): Promise<pulumi.dynamic.UpdateResult> {
    const client = this.createClient(news);
    const adminToken = this.adminTokenFor();
    const current = await client.getAdminSecret(
      adminToken,
      news.environment,
      news.secretId,
    );
    if (current.environment !== news.environment) {
      throw new Error(
        "The existing Hemlig secret belongs to a different environment.",
      );
    }
    let control = current;
    if (
      JSON.stringify(current.metadata) !== JSON.stringify(news.metadata) ||
      !aclMatches(news.acl, current)
    ) {
      control = await client.updateAdminSecret(
        adminToken,
        news.environment,
        news.secretId,
        current.controlVersionId,
        {
          metadata: news.metadata,
          acl: news.acl,
          ...preserveField(current),
        },
        randomUUID(),
      );
    }
    const payloadChanged =
      JSON.stringify(olds.payload) !== JSON.stringify(news.payload);
    if (!payloadChanged && control.payloadVersionId !== undefined) {
      return {
        outs: withVersions(
          news,
          control.controlVersionId,
          control.payloadVersionId,
        ),
      };
    }

    const written = await client.putAdminPayload(
      adminToken,
      news.environment,
      news.secretId,
      control.controlVersionId,
      news.payload,
      randomUUID(),
    );
    return {
      outs: withVersions(
        news,
        written.controlVersionId,
        written.payloadVersionId,
      ),
    };
  }

  /** Hemlig intentionally has no delete endpoint; dropping Pulumi state retains the secret. */
  public async delete(): Promise<void> {}
}

export class HemligAgentGrantProvider
  implements pulumi.dynamic.ResourceProvider
{
  public constructor(
    private readonly createClient: HemligAgentGrantClientFactory = agentGrantClientFor,
    private readonly adminTokenFor: AdminTokenSource = adminTokenFromEnvironment,
  ) {}

  public async create(
    inputs: ResolvedAgentGrantInputs,
  ): Promise<pulumi.dynamic.CreateResult> {
    const client = this.createClient(inputs);
    const adminToken = this.adminTokenFor();
    const grant = await client.createAgentGrant(adminToken, {
      consumerId: inputs.consumerId,
      environment: inputs.environment,
      capabilities: inputs.capabilities,
      secretGrants: inputs.secretGrants,
      displayName: inputs.displayName,
    });
    const capability = await client.issueBootstrapCapability(
      adminToken,
      grant.grantId,
    );
    return {
      id: grant.grantId,
      outs: withAgentGrantState(inputs, grant, capability),
    };
  }

  public async diff(
    _id: string,
    olds: ResolvedAgentGrantState,
    news: ResolvedAgentGrantInputs,
  ): Promise<pulumi.dynamic.DiffResult> {
    const changes =
      JSON.stringify(agentGrantInputs(olds)) !== JSON.stringify(news);
    const immutableProperties = ["consumerId", "environment"].filter(
      (property) =>
        JSON.stringify(olds[property as keyof ResolvedAgentGrantInputs]) !==
        JSON.stringify(news[property as keyof ResolvedAgentGrantInputs]),
    );
    return { changes, replaces: immutableProperties };
  }

  public async update(
    _id: string,
    olds: ResolvedAgentGrantState,
    news: ResolvedAgentGrantInputs,
  ): Promise<pulumi.dynamic.UpdateResult> {
    const client = this.createClient(news);
    const adminToken = this.adminTokenFor();
    const policyChanged = ["capabilities", "secretGrants", "displayName"].some(
      (property) =>
        JSON.stringify(olds[property as keyof ResolvedAgentGrantInputs]) !==
        JSON.stringify(news[property as keyof ResolvedAgentGrantInputs]),
    );
    if (policyChanged) {
      const updatedGrant = await client.updateAgentGrant(
        adminToken,
        olds.grantId,
        {
          capabilities: news.capabilities,
          secretGrants: news.secretGrants,
          displayName: news.displayName,
        },
      );
      if (updatedGrant.grantId !== olds.grantId) {
        throw new Error(
          "Hemlig returned a different AgentGrant ID after a policy update.",
        );
      }
    }
    if (olds.bootstrapGeneration === news.bootstrapGeneration) {
      return {
        outs: {
          ...news,
          grantId: olds.grantId,
          bootstrapToken: olds.bootstrapToken,
          bootstrapExpiresAt: olds.bootstrapExpiresAt,
        },
      };
    }

    const capability = await client.issueBootstrapCapability(
      adminToken,
      olds.grantId,
    );
    return {
      outs: {
        ...news,
        grantId: olds.grantId,
        bootstrapToken: capability.token,
        bootstrapExpiresAt: capability.expiresAt,
      },
    };
  }

  /** Agent grants are retained remotely so an accidental state destroy cannot widen access. */
  public async delete(): Promise<void> {}
}

export class HemligSecret extends pulumi.dynamic.Resource {
  declare public readonly controlVersionId: pulumi.Output<string>;
  declare public readonly payloadVersionId: pulumi.Output<string>;

  public constructor(
    name: string,
    args: HemligSecretArgs,
    adminUrl: pulumi.Input<string>,
    opts?: pulumi.CustomResourceOptions,
  ) {
    super(
      new HemligSecretProvider(),
      name,
      {
        ...args,
        adminUrl,
        providerSchemaVersion: "2",
        // Dynamic-provider outputs need placeholders so Pulumi transfers them
        // onto the resource instance after registration.
        controlVersionId: undefined,
        payloadVersionId: undefined,
      },
      {
        ...opts,
        additionalSecretOutputs: ["payload"],
      },
    );
  }
}

export class HemligAgentGrant extends pulumi.dynamic.Resource {
  declare public readonly grantId: pulumi.Output<string>;
  declare public readonly bootstrapToken: pulumi.Output<string>;
  declare public readonly bootstrapExpiresAt: pulumi.Output<string>;

  public constructor(
    name: string,
    args: HemligAgentGrantArgs,
    adminUrl: pulumi.Input<string>,
    opts?: pulumi.CustomResourceOptions,
  ) {
    super(
      new HemligAgentGrantProvider(),
      name,
      {
        ...args,
        adminUrl,
        providerSchemaVersion: "2",
        // Dynamic-provider outputs need placeholders so Pulumi transfers them
        // onto the resource instance after registration.
        grantId: undefined,
        bootstrapToken: undefined,
        bootstrapExpiresAt: undefined,
      },
      {
        ...opts,
        additionalSecretOutputs: ["bootstrapToken"],
      },
    );
  }
}

const clientFor = (inputs: ResolvedSecretInputs): HemligClient =>
  new HemligClient(new URL(inputs.adminUrl), new NodeHttpsTransport({
      postQuantum: postQuantumModeFromEnvironment(
        process.env.HEMLIG_TLS_POST_QUANTUM,
      ),
    }));

const agentGrantClientFor = (inputs: ResolvedAgentGrantInputs): HemligClient =>
  new HemligClient(new URL(inputs.adminUrl), new NodeHttpsTransport({
      postQuantum: postQuantumModeFromEnvironment(
        process.env.HEMLIG_TLS_POST_QUANTUM,
      ),
    }));

const adminTokenFromEnvironment = (): string => {
  const token = process.env.HEMLIG_ADMIN_TOKEN;
  if (!token) {
    throw new Error(
      "HEMLIG_ADMIN_TOKEN is required for Hemlig control-plane mutations.",
    );
  }
  return token;
};

const withVersions = (
  inputs: ResolvedSecretInputs,
  controlVersionId: string,
  payloadVersionId: string | undefined,
): Record<string, unknown> => ({
  ...inputs,
  controlVersionId,
  payloadVersionId,
});

const stripVersions = (value: ResolvedSecretInputs): ResolvedSecretInputs => {
  const withVersions = value as ResolvedSecretInputs & {
    readonly adminToken?: string;
    readonly controlVersionId?: string;
    readonly payloadVersionId?: string;
  };
  const {
    adminToken: _adminToken,
    controlVersionId: _controlVersionId,
    payloadVersionId: _payloadVersionId,
    ...inputs
  } = withVersions;
  return inputs;
};

/**
 * The bearer token was never desired state and is no longer an input. This
 * compatibility filter ignores it in stacks created by provider schema v1.
 */
const desiredInputs = (value: ResolvedSecretInputs): ResolvedSecretInputs =>
  stripVersions(value);

const withAgentGrantState = (
  inputs: ResolvedAgentGrantInputs,
  grant: AgentGrant,
  capability: BootstrapCapability,
): ResolvedAgentGrantState => ({
  ...inputs,
  grantId: grant.grantId,
  bootstrapToken: capability.token,
  bootstrapExpiresAt: capability.expiresAt,
});

const agentGrantInputs = (
  value: ResolvedAgentGrantState,
): ResolvedAgentGrantInputs => {
  const legacyValue = value as ResolvedAgentGrantState & {
    readonly readSecretIds?: readonly string[];
    readonly writeSecretIds?: readonly string[];
  };
  const {
    grantId: _grantId,
    bootstrapToken: _bootstrapToken,
    bootstrapExpiresAt: _bootstrapExpiresAt,
    readSecretIds,
    writeSecretIds,
    ...inputs
  } = legacyValue;
  return {
    ...inputs,
    secretGrants:
      inputs.secretGrants ?? legacySecretGrants(readSecretIds, writeSecretIds),
  };
};

/** Converts v1 Pulumi state to the v2 canonical request shape exactly once. */
const legacySecretGrants = (
  readSecretIds: readonly string[] | undefined,
  writeSecretIds: readonly string[] | undefined,
): readonly AgentSecretGrantInput[] => {
  const permissionsBySecretId = new Map<string, Set<"read" | "write">>();
  for (const secretId of readSecretIds ?? []) {
    permissionsBySecretId.set(secretId, new Set(["read"]));
  }
  for (const secretId of writeSecretIds ?? []) {
    const permissions =
      permissionsBySecretId.get(secretId) ?? new Set<"read" | "write">();
    permissions.add("write");
    permissionsBySecretId.set(secretId, permissions);
  }
  return [...permissionsBySecretId.entries()]
    .map(([secretId, permissions]) => ({
      secretId,
      permissions: [...permissions].sort(),
    }))
    .sort((left, right) => left.secretId.localeCompare(right.secretId));
};
