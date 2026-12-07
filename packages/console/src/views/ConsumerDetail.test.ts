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

