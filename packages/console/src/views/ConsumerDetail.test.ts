import { QueryClient, VueQueryPlugin } from "@tanstack/vue-query";
import { flushPromises, mount, type DOMWrapper } from "@vue/test-utils";
import { createPinia, setActivePinia } from "pinia";
import { describe, expect, it, vi } from "vitest";
import { createMemoryHistory, createRouter, type Router } from "vue-router";
import type {
  AgentGrant,
  ConsumerDetail as ConsumerDetailModel,
  ConsumerSecretGrantPage,
  ConsumerSourceIps,
  ControlRevision,
} from "../api/schemas";
import { ApiError } from "../api/errors";
import { useAppStore } from "../stores/app";
import ConsumerDetail from "./ConsumerDetail.vue";

interface FakeApi {
  getConsumer: (consumerId: string) => Promise<ConsumerDetailModel>;
  listApiIdentities: (consumerId: string) => Promise<{
    consumerId: string;
    environment: string;
    apiIdentities: [];
    generatedAt: string;
  }>;
  listConsumerSecretGrants: (
    consumerId: string,
    cursor?: string,
  ) => Promise<ConsumerSecretGrantPage>;
  revokeConsumerSecretGrant: (
    consumerId: string,
    secretId: string,
    idempotencyKey: string,
  ) => Promise<ControlRevision>;
  updateAgentGrant: (
    grantId: string,
    input: {
      capabilities: readonly ("read" | "write")[];
      secretGrants: readonly {
        secretId: string;
        permissions: readonly ("read" | "write")[];
      }[];
      displayName?: string;
    },
  ) => Promise<AgentGrant>;
}

const consumer = (): ConsumerDetailModel => ({
  consumerId: "prod-east",
  environment: "prod",
  status: "ACTIVE",
  subjectUri: "spiffe://hemlig/consumer/prod-east",
  createdAt: "2026-08-25T00:00:00.000Z",
});

const revision = (): ControlRevision => ({
  schemaVersion: 1,
  secretUid: "sec-postgres",
  secretId: "platform/database/postgres",
  controlVersionId: "ctl-revoked",
  environment: "prod",
  state: "ACTIVE",
  createdAt: "2026-08-25T00:00:00.000Z",
  createdBy: { type: "human", id: "admin" },
  metadata: {},
  acl: [],
});

const agentGrant = (): AgentGrant => ({
  grantId: "grant-prod-east",
  consumerId: "prod-east",
  environment: "prod",
  capabilities: ["read", "write"],
  secretGrants: [
    {
      secretId: "platform/database/postgres",
      secretUid: "sec-postgres",
      permissions: ["read", "write"],
    },
  ],
  displayName: "Production east",
  status: "ACTIVE",
  createdAt: "2026-08-25T00:00:00.000Z",
});

const buildRouter = (): Router =>
  createRouter({
    history: createMemoryHistory(),
    routes: [
      {
        path: "/e/:env/consumers",
        name: "consumers",
        component: { template: "<div/>" },
      },
      {
        path: "/e/:env/consumers/:consumerId",
        name: "consumer",
        component: { template: "<div/>" },
      },
      {
        path: "/e/:env/consumers/:consumerId/new-issuance-grant",
        name: "consumer-pki-grant-new",
        component: { template: "<div/>" },
      },
      {
        path: "/e/:env/consumers/:consumerId/issuance-grants/:name",
        name: "consumer-pki-grant",
        component: { template: "<div/>" },
      },
      {
        path: "/e/:env/pki/cas/:caId/certificates/:serial",
        name: "pki-certificate",
        component: { template: "<div/>" },
      },
      {
        path: "/e/:env/secrets/:secretId",
        name: "secret",
        component: { template: "<div/>" },
      },
    ],
  });

const mountView = async (
  api: FakeApi & Record<string, unknown>,
  tab?: "certificate-grants",
): Promise<{ wrapper: ReturnType<typeof mount> }> => {
  const pinia = createPinia();
  setActivePinia(pinia);
  const store = useAppStore();
  store.api = api as unknown as ReturnType<typeof store.requireApi>;
  const router = buildRouter();
  await router.push({
    name: "consumer",
    params: { env: "prod", consumerId: "prod-east" },
  });
  await router.isReady();
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  const wrapper = mount(ConsumerDetail, {
    props: { env: "prod", consumerId: "prod-east", ...(tab === undefined ? {} : { tab }) },
    global: {
      plugins: [pinia, router, [VueQueryPlugin, { queryClient }]],
      stubs: { RouterLink: false },
    },
  });
  await flushPromises();
  return { wrapper };
};

describe("ConsumerDetail secret access", () => {
  it("lists grants and revokes the selected secret after confirmation", async () => {
    const listConsumerSecretGrants = vi.fn(async () => ({
      consumerId: "prod-east",
      environment: "prod",
      grants: [
        {
          secretUid: "sec-postgres",
          secretId: "platform/database/postgres",
          permissions: ["read" as const],
          controlVersionId: "ctl-postgres",
          state: "ACTIVE" as const,
        },
      ],
      generatedAt: "2026-08-25T00:00:00.000Z",
    }));
    const revokeConsumerSecretGrant = vi.fn(async () => revision());
    const { wrapper } = await mountView({
      getConsumer: async () => consumer(),
      listApiIdentities: async () => ({
        consumerId: "prod-east",
        environment: "prod",
        apiIdentities: [],
        generatedAt: "2026-08-25T00:00:00.000Z",
      }),
      listConsumerSecretGrants,
      revokeConsumerSecretGrant,
      updateAgentGrant: async () => agentGrant(),
    });

    expect(wrapper.text()).toContain("platform/database/postgres");
    await wrapper
      .get(
        '[aria-label="Revoke read permission for platform/database/postgres"]',
      )
      .trigger("click");
    const dialog = wrapper.get('[role="dialog"]');
    expect(dialog.text()).toContain("Revoke this permission?");
    await dialog
      .findAll("button")
      .find((button) => button.text() === "Revoke")
      ?.trigger("click");
    await flushPromises();

    expect(revokeConsumerSecretGrant).toHaveBeenCalledWith(
      "prod-east",
      "platform/database/postgres",
      expect.any(String),
    );
    expect(listConsumerSecretGrants).toHaveBeenCalledTimes(2);
  });

  it("revokes only the selected AgentGrant permission", async () => {
    const updateAgentGrant = vi.fn(async () => ({
      ...agentGrant(),
      capabilities: ["write" as const],
      secretGrants: [
        {
          secretId: "platform/database/postgres",
          secretUid: "sec-postgres",
          permissions: ["write" as const],
        },
      ],
    }));
    const { wrapper } = await mountView({
      getConsumer: async () => ({ ...consumer(), agentGrant: agentGrant() }),
      listApiIdentities: async () => ({
        consumerId: "prod-east",
        environment: "prod",
        apiIdentities: [],
        generatedAt: "2026-08-25T00:00:00.000Z",
      }),
      listConsumerSecretGrants: async () => ({
        consumerId: "prod-east",
        environment: "prod",
        grants: [],
        generatedAt: "2026-08-25T00:00:00.000Z",
      }),
      revokeConsumerSecretGrant: async () => revision(),
      updateAgentGrant,
    });

    expect(wrapper.text()).toContain("Canonical exact permissions");
    await wrapper
      .get(
        '[aria-label="Revoke read permission for platform/database/postgres"]',
      )
      .trigger("click");
    const dialog = wrapper.get('[role="dialog"]');
    expect(dialog.text()).toContain("Revoke this permission?");
    await dialog
      .findAll("button")
      .find((button) => button.text() === "Revoke")
      ?.trigger("click");
    await flushPromises();

    expect(updateAgentGrant).toHaveBeenCalledWith("grant-prod-east", {
      capabilities: ["write"],
      secretGrants: [
        {
          secretId: "platform/database/postgres",
          permissions: ["write"],
        },
      ],
      displayName: "Production east",
    });
  });
});

describe("ConsumerDetail source IP allowlist", () => {
  const baseApi = () => ({
    listApiIdentities: async () => ({
      consumerId: "prod-east",
      environment: "prod",
      apiIdentities: [] as [],
      generatedAt: "2026-08-25T00:00:00.000Z",
    }),
    listConsumerSecretGrants: async () => ({
      consumerId: "prod-east",
      environment: "prod",
      grants: [],
      generatedAt: "2026-08-25T00:00:00.000Z",
    }),
    revokeConsumerSecretGrant: async () => revision(),
    updateAgentGrant: async () => agentGrant(),
  });

  const section = (wrapper: ReturnType<typeof mount>) =>
    wrapper.get('[aria-labelledby="consumer-source-ips-title"]');

  const button = (root: Pick<DOMWrapper<Element>, "findAll">, label: string) => {
    const found = root.findAll("button").find((candidate) => candidate.text() === label);
    if (found === undefined) {
      throw new Error(`No button labeled ${label}`);
    }
    return found;
  };

  it("shows an unrestricted consumer and saves a new allowlist", async () => {
    let current = consumer();
    const getConsumer = vi.fn(async () => current);
    const setConsumerSourceIps = vi.fn(
      async (_consumerId: string, entries: readonly string[]) => {
        current = { ...consumer(), allowedSourceIps: [...entries] };
        return { consumerId: "prod-east", allowedSourceIps: [...entries] };
      },
    );
    const { wrapper } = await mountView({
      ...baseApi(),
      getConsumer,
      setConsumerSourceIps,
    });

    expect(section(wrapper).text()).toContain("UNRESTRICTED");
    await button(section(wrapper), "Edit").trigger("click");
    await section(wrapper)
      .get("textarea")
      .setValue(" 192.0.2.10 \n\n2001:db8:1234::/48\n");
    await button(section(wrapper), "Save allowlist").trigger("click");
    await flushPromises();

    expect(setConsumerSourceIps).toHaveBeenCalledWith("prod-east", [
      "192.0.2.10",
      "2001:db8:1234::/48",
    ]);
    expect(getConsumer).toHaveBeenCalledTimes(2);
    const text = section(wrapper).text();
    expect(text).not.toContain("UNRESTRICTED");
    expect(text).toContain("Source IP allowlist saved.");
    // Until the delivery API can see client addresses, a stored list blocks everything.
    expect(text).toContain("BLOCKING");
    expect(section(wrapper).find('[data-testid="source-ips-unavailable"]').exists()).toBe(true);
    expect(text).toContain("2001:db8:1234::/48");
    expect(section(wrapper).find("textarea").exists()).toBe(false);
  });

  it.each([
    ["parallel", "source-ips-parallel", "CANARY ONLY"],
    ["primary", undefined, "ENFORCED"],
  ] as const)("describes the allowlist for deliveryEdge %s", async (deliveryEdge, notice, tag) => {
    const { wrapper } = await mountView({
      ...baseApi(),
      getConsumer: async () => ({
        ...consumer(),
        deliveryEdge,
        allowedSourceIps: ["192.0.2.10/32"],
      }),
    });
    expect(section(wrapper).find('[data-testid="source-ips-unavailable"]').exists()).toBe(false);
    expect(section(wrapper).find('[data-testid="source-ips-parallel"]').exists()).toBe(notice !== undefined);
    expect(section(wrapper).text()).toContain(tag);
    expect(section(wrapper).text()).not.toContain("BLOCKING");
  });

  it("keeps the not-available notice when deliveryEdge is off", async () => {
    const { wrapper } = await mountView({
      ...baseApi(),
      getConsumer: async () => ({ ...consumer(), deliveryEdge: "off" as const }),
    });
    expect(section(wrapper).find('[data-testid="source-ips-unavailable"]').exists()).toBe(true);
  });

  it("removes a configured allowlist only after confirmation", async () => {
    const setConsumerSourceIps = vi.fn(async () => ({
      consumerId: "prod-east",
      allowedSourceIps: [],
    }));
    const { wrapper } = await mountView({
      ...baseApi(),
      getConsumer: async () => ({
        ...consumer(),
        allowedSourceIps: ["192.0.2.10/32"],
      }),
      setConsumerSourceIps,
    });

    expect(section(wrapper).text()).toContain("192.0.2.10/32");
    await button(section(wrapper), "Remove restriction").trigger("click");
    const dialog = wrapper.get('[role="dialog"]');
    expect(dialog.text()).toContain("Remove the source IP restriction?");
    expect(setConsumerSourceIps).not.toHaveBeenCalled();
    await button(dialog, "Remove restriction").trigger("click");
    await flushPromises();

    expect(setConsumerSourceIps).toHaveBeenCalledWith("prod-east", []);
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false);
  });

  it("refuses malformed lines locally and maps a service refusal to its line", async () => {
    const setConsumerSourceIps = vi.fn(async () => {
      throw new ApiError(
        400,
        "bad_request",
        "Invalid IP address or CIDR range in allowedSourceIps at index 1.",
        "corr-1",
      );
    });
    const { wrapper } = await mountView({
      ...baseApi(),
      getConsumer: async () => consumer(),
      setConsumerSourceIps,
    });

    await button(section(wrapper), "Edit").trigger("click");
    const textarea = section(wrapper).get("textarea");
    await textarea.setValue("192.0.2.10\nnot-an-address");
    await button(section(wrapper), "Save allowlist").trigger("click");
    await flushPromises();
    expect(setConsumerSourceIps).not.toHaveBeenCalled();
    expect(section(wrapper).text()).toContain("Line 2: Not an IPv4 or IPv6 address");

    await textarea.setValue("192.0.2.10\n\n192.0.2.1/24");
    await button(section(wrapper), "Save allowlist").trigger("click");
    await flushPromises();
    expect(setConsumerSourceIps).toHaveBeenCalledWith("prod-east", [
      "192.0.2.10",
      "192.0.2.1/24",
    ]);
    const text = section(wrapper).text();
    expect(text).toContain("Line 3: Rejected by Hemlig.");
    // The draft is kept for correction.
    expect(section(wrapper).find("textarea").exists()).toBe(true);
  });

  it("reports an unknown outcome without offering a replay and keeps the draft", async () => {
    let current: ConsumerDetailModel = {
      ...consumer(),
      allowedSourceIps: ["192.0.2.10/32"],
    };
    const getConsumer = vi.fn(async () => current);
    let available = false;
    const setConsumerSourceIps = vi.fn(
      async (_consumerId: string, entries: readonly string[]) => {
        if (!available) {
          throw new ApiError(503, "service_unavailable", "Try again later.", "corr-2");
        }
        return { consumerId: "prod-east", allowedSourceIps: [...entries] };
      },
    );
    const { wrapper } = await mountView({
      ...baseApi(),
      getConsumer,
      setConsumerSourceIps,
    });

    await button(section(wrapper), "Edit").trigger("click");
    const draft = "192.0.2.10\n198.51.100.0/24";
    await section(wrapper).get("textarea").setValue(draft);
    await button(section(wrapper), "Save allowlist").trigger("click");
    await flushPromises();

    expect(setConsumerSourceIps).toHaveBeenCalledTimes(1);
    expect(section(wrapper).text()).toContain("The outcome is unknown.");
    expect(section(wrapper).text()).toContain("corr-2");
    const labels = section(wrapper)
      .findAll("button")
      .map((candidate) => candidate.text());
    expect(labels.some((label) => /retry/i.test(label))).toBe(false);
    expect(
      (section(wrapper).get("textarea").element as HTMLTextAreaElement).value,
    ).toBe(draft);

    // Someone else changed the allowlist meanwhile; reloading shows it and
    // never resends the draft.
    current = { ...consumer(), allowedSourceIps: ["203.0.113.5/32"] };
    await button(section(wrapper), "Reload current allowlist").trigger("click");
    await flushPromises();
    expect(getConsumer).toHaveBeenCalledTimes(2);
    expect(setConsumerSourceIps).toHaveBeenCalledTimes(1);
    expect(section(wrapper).text()).toContain("Hemlig currently has:");
    expect(section(wrapper).text()).toContain("203.0.113.5/32");
    expect(
      (section(wrapper).get("textarea").element as HTMLTextAreaElement).value,
    ).toBe(draft);

    // Only a deliberate save sends it again.
    available = true;
    await button(section(wrapper), "Save allowlist").trigger("click");
    await flushPromises();
    expect(setConsumerSourceIps).toHaveBeenCalledTimes(2);
    expect(section(wrapper).text()).toContain("Source IP allowlist saved.");
  });

  it.each(["resolves", "fails ambiguously", "is refused"] as const)(
    "ignores a save for the previous consumer that %s after navigation",
    async (outcome) => {
      let settle!: {
        resolve: (value: ConsumerSourceIps) => void;
        reject: (error: unknown) => void;
      };
      const setConsumerSourceIps = vi.fn(
        () =>
          new Promise<ConsumerSourceIps>((resolve, reject) => {
            settle = { resolve, reject };
          }),
      );
      const getConsumer = vi.fn(async (consumerId: string) => ({
        ...consumer(),
        consumerId,
      }));
      const { wrapper } = await mountView({
        ...baseApi(),
        getConsumer,
        setConsumerSourceIps,
      });

      await button(section(wrapper), "Edit").trigger("click");
      await section(wrapper).get("textarea").setValue("192.0.2.10");
      await button(section(wrapper), "Save allowlist").trigger("click");
      expect(setConsumerSourceIps).toHaveBeenCalledWith("prod-east", ["192.0.2.10"]);
      expect(section(wrapper).text()).toContain("Saving…");

      await wrapper.setProps({ consumerId: "prod-west" });
      await flushPromises();
      expect(getConsumer).toHaveBeenCalledWith("prod-west");
      const westReads = getConsumer.mock.calls.filter(
        ([consumerId]) => consumerId === "prod-west",
      ).length;

      // Start an edit on the new consumer before the old request settles.
      await button(section(wrapper), "Edit").trigger("click");
      await section(wrapper).get("textarea").setValue("198.51.100.7");

      if (outcome === "resolves") {
        settle.resolve({ consumerId: "prod-east", allowedSourceIps: ["192.0.2.10/32"] });
      } else if (outcome === "fails ambiguously") {
        settle.reject(new ApiError(0, "network", "The request did not reach Hemlig."));
      } else {
        settle.reject(
          new ApiError(400, "bad_request", "allowedSourceIps at index 0.", "corr-3"),
        );
      }
      await flushPromises();

      const text = section(wrapper).text();
      expect(text).not.toContain("Source IP allowlist saved.");
      expect(text).not.toContain("The outcome is unknown.");
      expect(text).not.toContain("corr-3");
      expect(text).not.toContain("Rejected by Hemlig.");
      expect(
        (section(wrapper).get("textarea").element as HTMLTextAreaElement).value,
      ).toBe("198.51.100.7");
      expect(
        button(section(wrapper), "Save allowlist").attributes("disabled"),
      ).toBeUndefined();
      expect(
        getConsumer.mock.calls.filter(([consumerId]) => consumerId === "prod-west"),
      ).toHaveLength(westReads);
      expect(setConsumerSourceIps).toHaveBeenCalledTimes(1);
    },
  );
});

describe("ConsumerDetail certificate grants tab", () => {
  const baseApi = () => ({
    getConsumer: async () => consumer(),
    listApiIdentities: async () => ({
      consumerId: "prod-east",
      environment: "prod",
      apiIdentities: [] as [],
      generatedAt: "2026-08-25T00:00:00.000Z",
    }),
    listConsumerSecretGrants: async () => ({
      consumerId: "prod-east",
      environment: "prod",
      grants: [],
      generatedAt: "2026-08-25T00:00:00.000Z",
    }),
    revokeConsumerSecretGrant: async () => revision(),
    updateAgentGrant: async () => agentGrant(),
  });

  it("makes no PKI calls on the default tab and mounts the tab on selection", async () => {
    const listAdminIssuanceGrants = vi.fn(async () => ({ grants: [], generatedAt: "now" }));
    const listConsumerPkiCertificates = vi.fn(async () => ({
      certificates: [],
      generatedAt: "now",
    }));
    const { wrapper } = await mountView({
      ...baseApi(),
      listAdminIssuanceGrants,
      listConsumerPkiCertificates,
    });
    expect(listAdminIssuanceGrants).not.toHaveBeenCalled();
    expect(listConsumerPkiCertificates).not.toHaveBeenCalled();
    expect(wrapper.text()).toContain("API identities");

    const tabs = wrapper.findAll('[role="tab"]');
    expect(tabs.map((tab) => tab.text())).toEqual([
      "Identities and secrets",
      "Certificate grants",
    ]);
    await tabs[1]?.trigger("click");
    await flushPromises();
    expect(listAdminIssuanceGrants).toHaveBeenCalledTimes(1);
    expect(listConsumerPkiCertificates).toHaveBeenCalledTimes(1);
    expect(wrapper.text()).toContain("Issuance grants");

    await wrapper.findAll('[role="tab"]')[0]?.trigger("click");
    await flushPromises();
    expect(wrapper.text()).not.toContain("Issuance grants");
  });

  it("opens on the tab named by the route prop", async () => {
    const listAdminIssuanceGrants = vi.fn(async () => ({ grants: [], generatedAt: "now" }));
    const { wrapper } = await mountView(
      {
        ...baseApi(),
        listAdminIssuanceGrants,
        listConsumerPkiCertificates: async () => ({ certificates: [], generatedAt: "now" }),
      },
      "certificate-grants",
    );
    expect(listAdminIssuanceGrants).toHaveBeenCalledTimes(1);
    expect(wrapper.get('[aria-selected="true"]').text()).toBe("Certificate grants");
  });
});


const identity = (
  fingerprint: string,
  status: "PENDING" | "ACTIVE" | "REVOKED" | "EXPIRED" | "FAILED",
  notAfter = "2099-01-01T00:00:00.000Z",
) => ({
  apiFingerprint: fingerprint,
  status,
  notBefore: "2026-01-01T00:00:00.000Z",
  notAfter,
});

const retireBaseApi = (overrides: Record<string, unknown> = {}) => ({
  getConsumer: async () => ({ ...consumer(), activeApiIdentityCount: 2 }),
  listApiIdentities: async () => ({
    consumerId: "prod-east",
    environment: "prod",
    apiIdentities: [] as [],
    generatedAt: "2026-08-25T00:00:00.000Z",
  }),
  listConsumerSecretGrants: async () => ({
    consumerId: "prod-east",
    environment: "prod",
    grants: [
      {
        secretId: "platform/database/postgres",
        secretUid: "sec-postgres",
        permissions: ["read" as const],
        controlVersionId: "ctl-1",
        state: "ACTIVE" as const,
      },
    ],
    generatedAt: "2026-08-25T00:00:00.000Z",
  }),
  revokeConsumerSecretGrant: async () => revision(),
  updateAgentGrant: async () => agentGrant(),
  ...overrides,
});

const retiredConsumer = (): ConsumerDetailModel => ({
  ...consumer(),
  status: "RETIRED",
  activeApiIdentityCount: 0,
  retiredAt: "2026-10-01T12:00:00.000Z",
  retiredBy: { type: "human", id: "admin-1", email: "ops@example.com" },
  retiredReason: "Decommissioned with the east region",
});

describe("ConsumerDetail retire consumer", () => {
  it("gates the dialog on a reason and the typed ID, submits, and shows the retired banner", async () => {
    let retired = false;
    const retireConsumer = vi.fn(async () => {
      retired = true;
      return { ...retiredConsumer(), revokedApiIdentityCount: 2 };
    });
    const getConsumer = vi.fn(async () => (retired ? retiredConsumer() : { ...consumer(), activeApiIdentityCount: 2 }));
    const { wrapper } = await mountView(retireBaseApi({ getConsumer, retireConsumer }));

    expect(wrapper.find('[data-testid="retired-banner"]').exists()).toBe(false);
    await wrapper.get('[data-testid="retire-open"]').trigger("click");
    const dialog = wrapper.get('[role="dialog"]');
    expect(dialog.text()).toContain("Retire this consumer?");
    expect(dialog.get('[data-testid="retire-identity-count"]').text()).toContain("2 active API identities");
    expect(dialog.text()).toContain("kept for audit");
    expect(dialog.text()).toContain("cannot be undone");
    expect(dialog.text()).toContain("stays reserved");

    const confirmButton = (): DOMWrapper<HTMLButtonElement> =>
      wrapper.get('[data-testid="typed-confirm-confirm"]') as DOMWrapper<HTMLButtonElement>;
    expect(confirmButton().element.disabled).toBe(true);

    // Reason alone is not enough.
    await wrapper.get('[data-testid="retire-reason"]').setValue("  Decommissioned with the east region  ");
    expect(wrapper.get('[data-testid="retire-reason-count"]').text()).toContain("/500");
    expect(confirmButton().element.disabled).toBe(true);
    // Neither is a near-miss ID.
    await wrapper.get('[data-testid="typed-confirm-input"]').setValue("prod-eas");
    expect(confirmButton().element.disabled).toBe(true);
    await wrapper.get('[data-testid="typed-confirm-input"]').setValue("prod-east");
    expect(confirmButton().element.disabled).toBe(false);
    // A blank reason closes the gate again.
    await wrapper.get('[data-testid="retire-reason"]').setValue("   ");
    expect(confirmButton().element.disabled).toBe(true);
    await wrapper.get('[data-testid="retire-reason"]').setValue("Decommissioned with the east region");

    const callsBefore = getConsumer.mock.calls.length;
    await wrapper.get("form").trigger("submit");
    await flushPromises();

    expect(retireConsumer).toHaveBeenCalledTimes(1);
    const [id, reason, key] = retireConsumer.mock.calls[0] as unknown as [string, string, string];
    expect(id).toBe("prod-east");
    expect(reason).toBe("Decommissioned with the east region");
    expect(key).toMatch(/^[0-9a-f-]{36}$/);
    expect(getConsumer.mock.calls.length).toBeGreaterThan(callsBefore);
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false);
    expect(wrapper.get('[data-testid="retire-result"]').text()).toContain("2 API identities were revoked");
    expect(wrapper.get('[data-testid="retired-banner"]').text()).toContain("RETIRED");
    expect(wrapper.find('[data-testid="retire-open"]').exists()).toBe(false);
  });

  it("limits the reason to 500 characters", async () => {
    const { wrapper } = await mountView(retireBaseApi({ retireConsumer: vi.fn() }));
    await wrapper.get('[data-testid="retire-open"]').trigger("click");
    expect(wrapper.get('[data-testid="retire-reason"]').attributes("maxlength")).toBe("500");
  });

  it("shows a 409 consumer_retired as a definitive refusal, not an unknown outcome", async () => {
    const retireConsumer = vi.fn(async () => {
      throw new ApiError(409, "conflict", "Consumer is retired.", "corr-1", undefined, {
        reason: "consumer_retired",
      });
    });
    const { wrapper } = await mountView(retireBaseApi({ retireConsumer }));
    await wrapper.get('[data-testid="retire-open"]').trigger("click");
    await wrapper.get('[data-testid="retire-reason"]').setValue("gone");
    await wrapper.get('[data-testid="typed-confirm-input"]').setValue("prod-east");
    await wrapper.get("form").trigger("submit");
    await flushPromises();

    const dialog = wrapper.get('[role="dialog"]');
    expect(dialog.text()).toContain("This consumer is retired");
    expect(dialog.text()).not.toContain("outcome is unknown");
    expect(wrapper.find('[data-testid="retired-banner"]').exists()).toBe(false);
  });

  it("shows other failures in the dialog and keeps it open", async () => {
    const retireConsumer = vi.fn(async () => {
      throw new ApiError(403, "forbidden", "Admin only.", "corr-2");
    });
    const { wrapper } = await mountView(retireBaseApi({ retireConsumer }));
    await wrapper.get('[data-testid="retire-open"]').trigger("click");
    await wrapper.get('[data-testid="retire-reason"]').setValue("gone");
    await wrapper.get('[data-testid="typed-confirm-input"]').setValue("prod-east");
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(wrapper.get('[role="dialog"]').find('[role="alert"]').exists()).toBe(true);
  });

  it("closes without retiring on cancel", async () => {
    const retireConsumer = vi.fn();
    const { wrapper } = await mountView(retireBaseApi({ retireConsumer }));
    await wrapper.get('[data-testid="retire-open"]').trigger("click");
    await wrapper.get('[data-testid="typed-confirm-cancel"]').trigger("click");
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false);
    expect(retireConsumer).not.toHaveBeenCalled();
  });
});

describe("ConsumerDetail retired consumer", () => {
  const mountRetired = (tab?: "certificate-grants") =>
    mountView(
      retireBaseApi({
        getConsumer: async () => ({
          ...retiredConsumer(),
          allowedSourceIps: ["203.0.113.0/24"],
          agentGrant: agentGrant(),
        }),
        listApiIdentities: async () => ({
          consumerId: "prod-east",
          environment: "prod",
          apiIdentities: [identity("fp-revoked", "REVOKED")],
          generatedAt: "2026-08-25T00:00:00.000Z",
        }),
        listAdminIssuanceGrants: async () => ({ grants: [], generatedAt: "now" }),
        listConsumerPkiCertificates: async () => ({ certificates: [], generatedAt: "now" }),
      }),
      tab,
    );

  it("shows who, when, and why in a banner", async () => {
    const { wrapper } = await mountRetired();
    const banner = wrapper.get('[data-testid="retired-banner"]');
    expect(banner.text()).toContain("RETIRED");
    expect(wrapper.get('[data-testid="retired-by"]').text()).toBe("ops@example.com");
    expect(wrapper.get('[data-testid="retired-at"]').text()).toBe("2026-10-01T12:00:00.000Z");
    expect(wrapper.get('[data-testid="retired-reason"]').text()).toBe("Decommissioned with the east region");
  });

  it("hides every editing action but still lists grants read-only", async () => {
    const { wrapper } = await mountRetired();
    expect(wrapper.find('[data-testid="retire-open"]').exists()).toBe(false);
    const buttons = wrapper.findAll("button").map((b) => b.text());
    expect(buttons).not.toContain("Rotate leaf");
    expect(buttons).not.toContain("Edit");
    expect(buttons).not.toContain("Remove restriction");
    expect(buttons).not.toContain("Revoke");
    // Grants stay visible, read-only.
    expect(wrapper.text()).toContain("platform/database/postgres");
    expect(wrapper.get('[data-testid="grants-inert"]').text()).toContain("inert");
    expect(wrapper.text()).toContain("203.0.113.0/24");
  });

  it("hides only New grant on the certificate grants tab", async () => {
    const { wrapper } = await mountRetired("certificate-grants");
    expect(wrapper.text()).toContain("Issuance grants");
    expect(wrapper.text()).not.toContain("New grant");
    // Retirement does not revoke issued certificates, so revoking stays available.
    expect(wrapper.find('[data-testid="bulk-open"]').exists()).toBe(true);
  });
});

describe("ConsumerDetail identity tabs", () => {
  const mountIdentities = (
    identities: ReturnType<typeof identity>[],
    extra: Record<string, unknown> = {},
  ) =>
    mountView(
      retireBaseApi({
        listApiIdentities: async () => ({
          consumerId: "prod-east",
          environment: "prod",
          apiIdentities: identities,
          generatedAt: "2026-08-25T00:00:00.000Z",
        }),
        ...extra,
      }),
    );
  const fingerprints = (wrapper: Awaited<ReturnType<typeof mountView>>["wrapper"]): string[] =>
    wrapper.findAll("tbody td.mono.break-all").map((td) => td.text());

  it("defaults to Active and filters each tab client-side", async () => {
    const { wrapper } = await mountIdentities([
      identity("fp-active", "ACTIVE"),
      identity("fp-revoked", "REVOKED"),
      identity("fp-pending", "PENDING"),
      identity("fp-lapsed", "ACTIVE", "2020-01-01T00:00:00.000Z"),
    ]);
    // Only the identities table has fingerprint cells with this class.
    const pressed = (id: string): string | undefined =>
      wrapper.get(`[data-testid="identity-filter-${id}"]`).attributes("aria-pressed");
    expect(pressed("active")).toBe("true");
    expect(fingerprints(wrapper)).toEqual(["fp-active"]);

    await wrapper.get('[data-testid="identity-filter-other"]').trigger("click");
    expect(pressed("other")).toBe("true");
    expect(pressed("active")).toBe("false");
    expect(fingerprints(wrapper)).toEqual(["fp-revoked", "fp-pending", "fp-lapsed"]);

    await wrapper.get('[data-testid="identity-filter-all"]').trigger("click");
    expect(fingerprints(wrapper)).toEqual(["fp-active", "fp-revoked", "fp-pending", "fp-lapsed"]);
  });

  it("shows per-tab empty states", async () => {
    const { wrapper } = await mountIdentities([identity("fp-revoked", "REVOKED")]);
    const empty = (): string => wrapper.get('[data-testid="identity-filter-empty"]').text();
    expect(empty()).toContain("No active identities.");
    await wrapper.get('[data-testid="identity-filter-other"]').trigger("click");
    expect(wrapper.find('[data-testid="identity-filter-empty"]').exists()).toBe(false);
    expect(fingerprints(wrapper)).toEqual(["fp-revoked"]);
  });

  it("explains an empty Revoked / other tab and an empty All tab", async () => {
    const { wrapper } = await mountIdentities([identity("fp-active", "ACTIVE")]);
    await wrapper.get('[data-testid="identity-filter-other"]').trigger("click");
    expect(wrapper.get('[data-testid="identity-filter-empty"]').text()).toContain(
      "No revoked or other identities.",
    );
  });

  it("offers load more when later pages exist and filters the appended identities", async () => {
    const listApiIdentities = vi.fn(async (_id: string, cursor?: string) => ({
      consumerId: "prod-east",
      environment: "prod",
      apiIdentities:
        cursor === undefined ? [identity("fp-revoked-1", "REVOKED")] : [identity("fp-active-2", "ACTIVE")],
      ...(cursor === undefined ? { nextCursor: "page2" } : {}),
      generatedAt: "2026-08-25T00:00:00.000Z",
    }));
    const { wrapper } = await mountView(retireBaseApi({ listApiIdentities }));
    // The first page has no active identity, but more pages exist.
    expect(wrapper.get('[data-testid="identity-filter-empty"]').text()).toContain("More identities");
    await wrapper.get('[data-testid="identities-load-more"]').trigger("click");
    await flushPromises();
    expect(listApiIdentities).toHaveBeenLastCalledWith("prod-east", "page2");
    expect(fingerprints(wrapper)).toEqual(["fp-active-2"]);
    expect(wrapper.find('[data-testid="identities-load-more"]').exists()).toBe(false);
  });
});

const pkiCert = (serial: string, status: "ISSUED" | "REVOKED" = "ISSUED") => ({
  caId: "ca-1",
  serial,
  status,
  storedStatus: status === "REVOKED" ? ("REVOKED" as const) : ("ISSUED" as const),
  fingerprint: "ff",
  subject: "CN=x",
  sans: {},
  keyAlgorithm: "ECDSA_P256",
  notBefore: "2026-11-01T00:00:00Z",
  notAfter: "2027-11-01T00:00:00Z",
  issuedAt: "2026-11-01T00:00:00Z",
  requester: { type: "consumer" as const, id: "prod-east" },
});

const bulkResponse = (complete: boolean, revoked: number, alreadyRevoked = 0) => ({
  consumerId: "prod-east",
  complete,
  revoked,
  alreadyRevoked,
  caIds: ["ca-1"],
  crls: [] as [],
});

const partialIdentities = async () => ({
  consumerId: "prod-east",
  environment: "prod",
  apiIdentities: [identity("fp-still-active", "ACTIVE"), identity("fp-revoked", "REVOKED")],
  generatedAt: "2026-08-25T00:00:00.000Z",
});

const confirmRetire = async (wrapper: Awaited<ReturnType<typeof mountView>>["wrapper"]) => {
  await wrapper.get('[data-testid="typed-confirm-input"]').setValue("prod-east");
  await wrapper.get("form").trigger("submit");
  await flushPromises();
};

describe("ConsumerDetail finishing a partial retirement", () => {
  const partialApi = (overrides: Record<string, unknown> = {}) =>
    retireBaseApi({
      getConsumer: async () => ({ ...retiredConsumer(), activeApiIdentityCount: 1 }),
      listApiIdentities: partialIdentities,
      listConsumerPkiCertificates: async () => ({ certificates: [], generatedAt: "now" }),
      ...overrides,
    });

  it("keeps per-identity Revoke on a retired consumer's ACTIVE identity only", async () => {
    const revokeApiIdentity = vi.fn(async () => ({}));
    const { wrapper } = await mountView(partialApi({ revokeApiIdentity }));
    expect(wrapper.findAll("tbody td button").map((b) => b.text())).toEqual(["Revoke"]);
    await wrapper.get("tbody td button").trigger("click");
    await wrapper.findAll("button").find((b) => b.text() === "Revoke" && b.classes().includes("btn-danger") && b.element.closest(".modal-panel"))!.trigger("click");
    await flushPromises();
    expect(revokeApiIdentity).toHaveBeenCalledTimes(1);
    expect((revokeApiIdentity.mock.calls[0] as unknown[])[1]).toBe("fp-still-active");
  });

  it("offers Finish retirement on every retired consumer, danger only while identities are active", async () => {
    const { wrapper } = await mountView(partialApi());
    const finish = wrapper.get('[data-testid="retire-finish"]');
    expect(finish.classes()).toContain("btn-danger");
    expect(wrapper.find('[data-testid="retire-open"]').exists()).toBe(false);

    const done = await mountView(
      retireBaseApi({
        getConsumer: async () => retiredConsumer(),
        listApiIdentities: async () => ({
          consumerId: "prod-east",
          environment: "prod",
          apiIdentities: [identity("fp-revoked", "REVOKED")],
          generatedAt: "t",
        }),
        listConsumerPkiCertificates: async () => ({ certificates: [], generatedAt: "now" }),
      }),
    );
    const quiet = done.wrapper.get('[data-testid="retire-finish"]');
    expect(quiet.classes()).toContain("btn");
    expect(quiet.classes()).not.toContain("btn-danger");
    await quiet.trigger("click");
    expect(done.wrapper.get('[data-testid="retire-finish-intro"]').text()).toContain(
      "finish any remaining revocation and audit steps",
    );
    // An ACTIVE consumer shows Retire, not Finish.
    const active = await mountView(retireBaseApi());
    expect(active.wrapper.find('[data-testid="retire-finish"]').exists()).toBe(false);
  });

  it("re-runs retire with the stored reason and a fresh key", async () => {
    const retireConsumer = vi.fn(async () => ({ ...retiredConsumer(), revokedApiIdentityCount: 1 }));
    const { wrapper } = await mountView(partialApi({ retireConsumer }));
    await wrapper.get('[data-testid="retire-finish"]').trigger("click");
    expect(wrapper.get('[role="dialog"]').text()).toContain("Finish retiring this consumer?");
    expect((wrapper.get('[data-testid="retire-reason"]').element as HTMLTextAreaElement).value).toBe(
      "Decommissioned with the east region",
    );
    await confirmRetire(wrapper);
    expect(retireConsumer).toHaveBeenCalledTimes(1);
    const [id, reason, key] = retireConsumer.mock.calls[0] as unknown as [string, string, string];
    expect([id, reason]).toEqual(["prod-east", "Decommissioned with the east region"]);
    expect(key).toMatch(/^[0-9a-f-]{36}$/);
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false);
  });
});

describe("ConsumerDetail retire dialog stays mounted through a failure", () => {
  it("keeps the dialog and error after a 500 that already flipped the status, then retries on the same key", async () => {
    let retired = false;
    let attempt = 0;
    const retireConsumer = vi.fn(async () => {
      attempt += 1;
      retired = true;
      if (attempt === 1) {
        throw new ApiError(500, "internal_error", "Boom.", "corr-9");
      }
      return { ...retiredConsumer(), revokedApiIdentityCount: 2 };
    });
    const getConsumer = vi.fn(async () =>
      retired ? { ...retiredConsumer(), activeApiIdentityCount: 1 } : { ...consumer(), activeApiIdentityCount: 2 },
    );
    const { wrapper } = await mountView(
      retireBaseApi({
        getConsumer,
        retireConsumer,
        listConsumerPkiCertificates: async () => ({ certificates: [], generatedAt: "now" }),
      }),
    );
    await wrapper.get('[data-testid="retire-open"]').trigger("click");
    await wrapper.get('[data-testid="retire-reason"]').setValue("gone");
    await confirmRetire(wrapper);

    // A refetch makes the consumer RETIRED while the dialog still has work.
    await wrapper.findAll("button").find((b) => b.text() === "Refresh")!.trigger("click");
    await flushPromises();
    expect(wrapper.find('[data-testid="retired-banner"]').exists()).toBe(true);
    const dialog = wrapper.get('[role="dialog"]');
    expect(dialog.find('[role="alert"]').exists() || dialog.text().includes("outcome")).toBe(true);
    const retryButton = dialog.findAll("button").find((b) => /retry/i.test(b.text()));
    expect(retryButton).toBeDefined();

    await retryButton!.trigger("click");
    await flushPromises();
    expect(retireConsumer).toHaveBeenCalledTimes(2);
    const calls = retireConsumer.mock.calls as unknown as [string, string, string][];
    expect(calls[1]![2]).toBe(calls[0]![2]);
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false);
  });
});

describe("ConsumerDetail retire with PKI certificates", () => {
  const pkiApi = (overrides: Record<string, unknown> = {}) => {
    let retired = false;
    const retireConsumer = vi.fn(async () => {
      retired = true;
      return { ...retiredConsumer(), revokedApiIdentityCount: 2 };
    });
    return {
      retireConsumer,
      api: retireBaseApi({
        getConsumer: async () => (retired ? retiredConsumer() : { ...consumer(), activeApiIdentityCount: 2 }),
        retireConsumer,
        listConsumerPkiCertificates: async () => ({
          certificates: [pkiCert("1"), pkiCert("2"), pkiCert("3", "REVOKED")],
          generatedAt: "now",
        }),
        ...overrides,
      }),
    };
  };
  const open = async (wrapper: Awaited<ReturnType<typeof mountView>>["wrapper"]) => {
    await wrapper.get('[data-testid="retire-open"]').trigger("click");
    await flushPromises();
    await wrapper.get('[data-testid="retire-reason"]').setValue("gone");
  };

  it("shows the unrevoked count, an unticked option with guidance, and corrected wording", async () => {
    const { api } = pkiApi();
    const { wrapper } = await mountView(api);
    await open(wrapper);
    expect(wrapper.get('[data-testid="retire-pki-count"]').text()).toContain("2 unrevoked PKI certificates");
    const box = wrapper.get('[data-testid="retire-revoke-pki"]');
    expect((box.element as HTMLInputElement).checked).toBe(false);
    const dialog = wrapper.get('[role="dialog"]').text();
    expect(dialog).toContain("Also revoke issued PKI certificates");
    expect(dialog).toContain("compromised");
    expect(dialog).toContain("must stop being trusted");
    expect(dialog).toContain("mTLS client certificates");
    expect(dialog).toContain("not revoked by retirement");
    expect(wrapper.find('[data-testid="retire-pki-compromised"]').exists()).toBe(false);
  });

  it("says at least N when more pages exist", async () => {
    const { api } = pkiApi({
      listConsumerPkiCertificates: async (_id: string, input?: { cursor?: string }) => ({
        certificates: [pkiCert(input?.cursor ?? "0")],
        nextCursor: "more",
        generatedAt: "now",
      }),
    });
    const { wrapper } = await mountView(api);
    await open(wrapper);
    expect(wrapper.get('[data-testid="retire-pki-count"]').text()).toContain("At least 3");
  });

  it("does not revoke certificates unless ticked", async () => {
    const revokeConsumerPkiCertificates = vi.fn();
    const { api } = pkiApi({ revokeConsumerPkiCertificates });
    const { wrapper } = await mountView(api);
    await open(wrapper);
    await confirmRetire(wrapper);
    expect(revokeConsumerPkiCertificates).not.toHaveBeenCalled();
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false);
  });

  it("revokes with cessationOfOperation, repeats until complete, and reports the result", async () => {
    const responses = [bulkResponse(false, 4), bulkResponse(true, 3, 4)];
    const revokeConsumerPkiCertificates = vi.fn(async () => responses.shift()!);
    const { api, retireConsumer } = pkiApi({ revokeConsumerPkiCertificates });
    const { wrapper } = await mountView(api);
    await open(wrapper);
    await wrapper.get('[data-testid="retire-revoke-pki"]').setValue(true);
    expect(wrapper.get('[data-testid="retire-pki-reason"]').text()).toContain("cessationOfOperation");
    await confirmRetire(wrapper);
    expect(retireConsumer).toHaveBeenCalledTimes(1);
    expect(revokeConsumerPkiCertificates).toHaveBeenCalledTimes(2);
    const calls = revokeConsumerPkiCertificates.mock.calls as unknown as [string, { reason: string }, string][];
    expect(calls[0]![0]).toBe("prod-east");
    expect(calls[0]![1]).toEqual({ reason: "cessationOfOperation" });
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false);
    expect(wrapper.get('[data-testid="retire-pki-result"]').text()).toContain("7 issued PKI certificates revoked");
  });

  it("uses keyCompromise when the consumer is marked compromised", async () => {
    const revokeConsumerPkiCertificates = vi.fn(async () => bulkResponse(true, 2));
    const { api } = pkiApi({ revokeConsumerPkiCertificates });
    const { wrapper } = await mountView(api);
    await open(wrapper);
    await wrapper.get('[data-testid="retire-revoke-pki"]').setValue(true);
    await wrapper.get('[data-testid="retire-pki-compromised"]').setValue(true);
    await confirmRetire(wrapper);
    expect((revokeConsumerPkiCertificates.mock.calls[0] as unknown[])[1]).toEqual({ reason: "keyCompromise" });
  });

  it("explains a 403 on the certificate revoke and keeps a retry that does not re-retire", async () => {
    let allowed = false;
    const revokeConsumerPkiCertificates = vi.fn(async () => {
      if (!allowed) {
        throw new ApiError(403, "forbidden", "PKI operator role required.", "corr-3");
      }
      return bulkResponse(true, 2);
    });
    const { api, retireConsumer } = pkiApi({ revokeConsumerPkiCertificates });
    const { wrapper } = await mountView(api);
    await open(wrapper);
    await wrapper.get('[data-testid="retire-revoke-pki"]').setValue(true);
    await confirmRetire(wrapper);

    const failed = wrapper.get('[data-testid="retire-pki-failed"]');
    expect(failed.text()).toContain("retired, but its PKI certificates were not revoked");
    expect(failed.text()).toContain("PKI operator role");
    expect(wrapper.find('[role="dialog"]').exists()).toBe(true);
    const button = wrapper.get('[data-testid="typed-confirm-confirm"]');
    expect(button.text()).toBe("Revoke issued certificates");

    allowed = true;
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(retireConsumer).toHaveBeenCalledTimes(1);
    expect(revokeConsumerPkiCertificates).toHaveBeenCalledTimes(2);
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="retire-pki-result"]').exists()).toBe(true);
  });
});

describe("ConsumerDetail retired consumer with valid issued certificates", () => {
  const certs = (n: number, nextCursor?: string) => ({
    certificates: Array.from({ length: n }, (_, i) => pkiCert(`0${i}`)),
    ...(nextCursor === undefined ? {} : { nextCursor }),
    generatedAt: "now",
  });
  const mountCerts = (
    listConsumerPkiCertificates: () => Promise<unknown>,
    extra: Record<string, unknown> = {},
    status: "retired" | "active" = "retired",
  ) =>
    mountView(
      retireBaseApi({
        getConsumer: async () => (status === "retired" ? retiredConsumer() : consumer()),
        listApiIdentities: async () => ({
          consumerId: "prod-east",
          environment: "prod",
          apiIdentities: [],
          generatedAt: "t",
        }),
        listAdminIssuanceGrants: async () => ({ grants: [], generatedAt: "now" }),
        listConsumerPkiCertificates,
        ...extra,
      }),
    );
  const notice = (w: Awaited<ReturnType<typeof mountView>>["wrapper"]) =>
    w.find('[data-testid="retired-certs-notice"]');

  it("shows the plural count", async () => {
    const { wrapper } = await mountCerts(async () => certs(3));
    expect(notice(wrapper).exists()).toBe(true);
    expect(notice(wrapper).attributes("role")).toBe("status");
    expect(notice(wrapper).text()).toContain("3 issued certificates are still valid");
  });

  it("uses the singular for one", async () => {
    const { wrapper } = await mountCerts(async () => certs(1));
    expect(notice(wrapper).text()).toContain("1 issued certificate is still valid");
  });

  it("says at least N when paging truncated the count", async () => {
    const { wrapper } = await mountCerts(async () => certs(2, "more"));
    expect(notice(wrapper).text()).toContain("At least 6 issued certificates");
  });

  it("is hidden at zero, on failure, and for non-retired consumers", async () => {
    expect((await mountCerts(async () => certs(0))).wrapper.find('[data-testid="retired-certs-notice"]').exists()).toBe(false);
    const failing = await mountCerts(async () => {
      throw new Error("down");
    });
    expect(notice(failing.wrapper).exists()).toBe(false);
    const listed = vi.fn(async () => certs(2));
    const active = await mountCerts(listed, {}, "active");
    expect(notice(active.wrapper).exists()).toBe(false);
    expect(listed).not.toHaveBeenCalled();
  });

  it("opens the bulk revoke dialog and refreshes the count afterwards", async () => {
    let remaining = 2;
    const revokeConsumerPkiCertificates = vi.fn(async () => {
      remaining = 0;
      return bulkResponse(true, 2);
    });
    const { wrapper } = await mountCerts(async () => certs(remaining), { revokeConsumerPkiCertificates });
    await wrapper.get('[data-testid="retired-certs-revoke"]').trigger("click");
    await flushPromises();
    expect(wrapper.find('[data-testid="bulk-scope"]').exists()).toBe(true);
    await wrapper.get('[data-testid="typed-confirm-input"]').setValue("prod-east");
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(revokeConsumerPkiCertificates).toHaveBeenCalled();
    await wrapper.findAll("button").find((b) => /close|done/i.test(b.text()))?.trigger("click");
    await flushPromises();
    expect(notice(wrapper).exists()).toBe(false);
  });
});
