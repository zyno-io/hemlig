import { QueryClient, VueQueryPlugin } from "@tanstack/vue-query";
import { flushPromises, mount } from "@vue/test-utils";
import { createPinia, setActivePinia } from "pinia";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMemoryHistory, createRouter } from "vue-router";
import { ApiError } from "../api/errors";
import { KMS_RELEASE_NOTE } from "../api/pki-format";
import { pkiKeys } from "../api/pki-query";
import type { PkiCaDetail, PkiCaSummary } from "../api/pki-schemas";
import { useAppStore } from "../stores/app";
import CaDetail from "./CaDetail.vue";

const actor = { type: "human" as const, id: "admin-1" };
const pem = (label: string, body = "AAAA"): string =>
  `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;

const ca = (over: Partial<PkiCaDetail> = {}): PkiCaDetail => ({
  caId: "ca-1",
  environment: "prod",
  name: "prod-issuing-1",
  kind: "EXTERNAL_INTERMEDIATE",
  status: "ACTIVE",
  version: "v7",
  keyAlgorithm: "ECDSA_P256",
  keyState: "ACTIVE",
  createdAt: "2026-11-01T00:00:00Z",
  key: { custody: "WRAPPED", algorithm: "ECDSA_P256", spkiSha256: "ab", state: "ACTIVE" },
  subject: { commonName: "Prod Issuing CA 1" },
  subjectDn: "CN=Prod Issuing CA 1",
  requestedConstraints: {},
  crlIssuers: [],
  policy: {
    issueLeaves: true,
    issueSubordinates: false,
    maxLeafLifetimeSeconds: 7_776_000,
    leafKeyAlgorithms: ["ECDSA_P256"],
    capacity: 1_000,
    issuancePerHour: 100,
    crlValiditySeconds: 604_800,
  },
  maxIssueLifetimeEverSeconds: 0,
  createdBy: actor,
  drained: false,
  crl: {
    number: 12,
    thisUpdate: "2026-11-01T00:00:00Z",
    nextUpdate: "2026-11-08T00:00:00Z",
    entryCount: 1,
    sha256: "aa",
    revision: 1,
    pendingRevocations: 0,
    state: "CURRENT",
  },
  ...over,
});

const grantPage = (count: number) => ({
  grants: Array.from({ length: count }, (_, index) => ({
    consumerId: "payments",
    environment: "prod",
    name: `web-${index}`,
    uid: `g-${index}`,
    caId: "ca-1",
    status: "ACTIVE" as const,
    expired: false,
    policy: {},
    policyDigest: "d",
    quotas: { perHour: 1, perDay: 1 },
    version: "v1",
    createdAt: "2026-11-01T00:00:00Z",
    createdBy: actor,
    updatedAt: "2026-11-01T00:00:00Z",
    updatedBy: actor,
  })),
  generatedAt: "2026-11-01T00:00:00Z",
});

const certPage = { certificates: [], generatedAt: "2026-11-01T00:00:00Z" };

type Api = Record<string, ReturnType<typeof vi.fn>>;

const mountView = async (
  api: Api,
  props: { tab?: "overview" | "certificates" | "grants" } = {},
  cachedList?: PkiCaSummary[],
) => {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  if (cachedList !== undefined) {
    queryClient.setQueryData(pkiKeys.cas("prod"), cachedList);
  }
  const pinia = createPinia();
  setActivePinia(pinia);
  useAppStore().api = api as unknown as ReturnType<ReturnType<typeof useAppStore>["requireApi"]>;
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: "/e/:env/pki", name: "pki", component: { template: "<div/>" } },
      { path: "/e/:env/pki/cas/new", name: "pki-ca-new", component: { template: "<div/>" } },
      { path: "/e/:env/pki/cas/:caId", name: "pki-ca", component: { template: "<div/>" } },
      {
        path: "/e/:env/pki/cas/:caId/certificates/:serial",
        name: "pki-certificate",
        component: { template: "<div/>" },
      },
      {
        path: "/e/:env/consumers/:consumerId/issuance-grants/:name",
        name: "consumer-pki-grant",
        component: { template: "<div/>" },
      },
    ],
  });
  await router.push({ name: "pki-ca", params: { env: "prod", caId: "ca-1" } });
  await router.isReady();
  const wrapper = mount(CaDetail, {
    props: { env: "prod", caId: "ca-1", ...props },
    global: {
      plugins: [
        pinia,
        router,
        [
          VueQueryPlugin,
          { queryClient },
        ],
      ],
      stubs: { RouterLink: false },
    },
  });
  await flushPromises();
  return wrapper;
};
type W = Awaited<ReturnType<typeof mountView>>;

const click = async (wrapper: W, testId: string): Promise<void> => {
  await wrapper.get(`[data-testid="${testId}"]`).trigger("click");
  await flushPromises();
};
const typeName = async (wrapper: W, text: string): Promise<void> => {
  await wrapper.get('[data-testid="typed-confirm-input"]').setValue(text);
};
const confirmButton = (wrapper: W) => wrapper.get('[data-testid="typed-confirm-confirm"]');

beforeEach(() => {
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("CaDetail pending activation", () => {
  const pending = (): PkiCaDetail =>
    ca({
      status: "PENDING_CERTIFICATE",
      csrPem: pem("CERTIFICATE REQUEST"),
      crl: undefined,
    });

  it("activates with exact PEMs and reveals the broader-constraints box on refusal", async () => {
    const activatePkiCa = vi
      .fn()
      .mockRejectedValueOnce(
        new ApiError(400, "chain_invalid", "m", "c", undefined, { reason: "constraints_broader" }),
      )
      .mockResolvedValueOnce(ca());
    const wrapper = await mountView({ getPkiCa: vi.fn(async () => pending()), activatePkiCa });
    const cert = pem("CERTIFICATE", "CCCC");
    const chain = pem("CERTIFICATE", "RRRR");
    const [certArea, chainArea] = wrapper.findAll("textarea");
    await certArea?.setValue(cert);
    await chainArea?.setValue(chain);
    expect(wrapper.find('[data-testid="accept-broader"]').exists()).toBe(false);

    const form = wrapper.get('[data-testid="activation-panel"] form');
    await form.trigger("submit");
    await flushPromises();
    expect(activatePkiCa).toHaveBeenCalledWith(
      "ca-1",
      { certificatePem: cert, chainPem: chain },
      expect.any(String),
    );

    await wrapper.get('[data-testid="accept-broader"]').setValue(true);
    await form.trigger("submit");
    await flushPromises();
    expect(activatePkiCa).toHaveBeenCalledTimes(2);
    expect(activatePkiCa.mock.calls[1]?.[1]).toEqual({
      certificatePem: cert,
      chainPem: chain,
      acceptBroaderConstraints: true,
    });
    expect(activatePkiCa.mock.calls[1]?.[2]).not.toBe(activatePkiCa.mock.calls[0]?.[2]);
    expect(wrapper.find('[data-testid="activation-panel"]').exists()).toBe(false);
  });

  it("shows the weak_pq_chain warning returned by activation", async () => {
    const warning = { code: "weak_pq_chain", message: "Chain has a classical root." };
    const activatePkiCa = vi.fn().mockResolvedValueOnce({ ...ca(), warnings: [warning] });
    const wrapper = await mountView({ getPkiCa: vi.fn(async () => pending()), activatePkiCa });
    const [certArea, chainArea] = wrapper.findAll("textarea");
    await certArea?.setValue(pem("CERTIFICATE", "CCCC"));
    await chainArea?.setValue(pem("CERTIFICATE", "RRRR"));
    await wrapper.get('[data-testid="activation-panel"] form').trigger("submit");
    await flushPromises();
    expect(wrapper.get('[data-testid="activation-warning"]').text()).toBe(warning.message);
  });

  it("offers the CSR download and typed abandon", async () => {
    const deletePkiCa = vi.fn(async () => ca({ status: "FAILED" }));
    const wrapper = await mountView({ getPkiCa: vi.fn(async () => pending()), deletePkiCa });
    await click(wrapper, "abandon");
    await typeName(wrapper, "Prod-Issuing-1");
    expect(confirmButton(wrapper).attributes("disabled")).toBeDefined();
    await typeName(wrapper, "prod-issuing-1");
    await wrapper.get('[role="dialog"] form').trigger("submit");
    await flushPromises();
    expect(deletePkiCa).toHaveBeenCalledTimes(1);
    expect(deletePkiCa).toHaveBeenCalledWith("ca-1", "v7", expect.any(String));
  });
});

describe("CaDetail publish CRL retry", () => {
  it("retries an ambiguous publish with the same key", async () => {
    const publishPkiCrl = vi
      .fn()
      .mockRejectedValueOnce(new ApiError(503, "service_unavailable", "busy"))
      .mockResolvedValue({ crl: ca().crl });
    const wrapper = await mountView({ getPkiCa: vi.fn(async () => ca()), publishPkiCrl });
    await click(wrapper, "publish-crl");
    expect(publishPkiCrl).toHaveBeenCalledTimes(1);
    await click(wrapper, "publish-crl");
    expect(publishPkiCrl).toHaveBeenCalledTimes(2);
    expect(publishPkiCrl.mock.calls[1]?.[1]).toBe(publishPkiCrl.mock.calls[0]?.[1]);
  });
});

describe("CaDetail abandon stale", () => {
  it("reloads the current revision after a 412 and confirms with the new version", async () => {
    const getPkiCa = vi
      .fn()
      .mockResolvedValueOnce(
        ca({ status: "PENDING_CERTIFICATE", csrPem: pem("CERTIFICATE REQUEST"), crl: undefined }),
      );
    getPkiCa.mockResolvedValue(
      ca({ status: "PENDING_CERTIFICATE", csrPem: pem("CERTIFICATE REQUEST"), crl: undefined, version: "v8" }),
    );
    const deletePkiCa = vi
      .fn()
      .mockRejectedValueOnce(new ApiError(412, "precondition_failed", "stale"))
      .mockResolvedValue(ca({ status: "FAILED" }));
    const wrapper = await mountView({ getPkiCa, deletePkiCa });
    await click(wrapper, "abandon");
    await typeName(wrapper, "prod-issuing-1");
    await wrapper.get('[role="dialog"] form').trigger("submit");
    await flushPromises();
    expect(deletePkiCa.mock.calls[0]?.[1]).toBe("v7");

    const reload = wrapper.findAll("button").find((b) => b.text().includes("Reload current revision"));
    await reload?.trigger("click");
    await flushPromises();
    expect(getPkiCa).toHaveBeenCalledTimes(2);

    await wrapper.get('[role="dialog"] form').trigger("submit");
    await flushPromises();
    expect(deletePkiCa).toHaveBeenCalledTimes(2);
    expect(deletePkiCa.mock.calls[1]?.[1]).toBe("v8");
  });
});

describe("CaDetail certificates filter", () => {
  it("offers only the statuses the server accepts", async () => {
    const wrapper = await mountView(
      { getPkiCa: vi.fn(async () => ca()), listPkiCaCertificates: vi.fn(async () => ({ certificates: [] })) },
      { tab: "certificates" },
    );
    const options = wrapper.findAll('select[aria-label="Status filter"] option').map((o) => o.text());
    expect(options).toEqual(["Any", "ISSUED", "REVOKED", "EXPIRED"]);
  });
});

describe("CaDetail destroy key", () => {
  it("has no destroy button while the key is ACTIVE", async () => {
    const wrapper = await mountView({
      getPkiCa: vi.fn(async () =>
        ca({ status: "RETIRED", drainAt: "2026-12-01T00:00:00Z" }),
      ),
    });
    expect(wrapper.find('[data-testid="destroy-key"]').exists()).toBe(false);
    expect(wrapper.get('[data-testid="drain-notice"]').text()).toContain("2026-12-01T00:00:00Z");
  });

  it("requires the exact name, destroys once, and cancel calls nothing", async () => {
    const destroyPkiCaKey = vi.fn(async () =>
      ca({ status: "RETIRED", key: { custody: "WRAPPED", algorithm: "x", spkiSha256: "a", state: "DESTROYED" } }),
    );
    const wrapper = await mountView({
      getPkiCa: vi.fn(async () =>
        ca({
          status: "RETIRED",
          keyState: "DISABLED",
          key: { custody: "WRAPPED", algorithm: "x", spkiSha256: "a", state: "DISABLED" },
        }),
      ),
      destroyPkiCaKey,
    });

    await click(wrapper, "destroy-key");
    await typeName(wrapper, "PROD-ISSUING-1");
    expect(confirmButton(wrapper).attributes("disabled")).toBeDefined();
    await wrapper.get('[data-testid="typed-confirm-cancel"]').trigger("click");
    expect(destroyPkiCaKey).not.toHaveBeenCalled();
    expect(wrapper.find('[data-testid="typed-confirm-input"]').exists()).toBe(false);

    await click(wrapper, "destroy-key");
    await typeName(wrapper, "prod-issuing-1");
    expect(confirmButton(wrapper).attributes("disabled")).toBeUndefined();
    await wrapper.get('[role="dialog"] form').trigger("submit");
    await flushPromises();
    expect(destroyPkiCaKey).toHaveBeenCalledTimes(1);
    expect(destroyPkiCaKey).toHaveBeenCalledWith("ca-1", expect.any(String));
  });
});

describe("CaDetail retire", () => {
  const retired = (): PkiCaDetail =>
    ca({
      status: "RETIRED",
      warnings: [{ code: "issuance_grants_reference_ca", message: "Grants still reference this CA." }],
    });

  it("uses a typed dialog when grants are listed and shows the warning", async () => {
    const retirePkiCa = vi.fn(async () => retired());
    const destroyPkiCaKey = vi.fn();
    const deletePkiCa = vi.fn();
    const wrapper = await mountView({
      getPkiCa: vi.fn(async () => ca()),
      listCaIssuanceGrants: vi.fn(async () => grantPage(2)),
      retirePkiCa,
      destroyPkiCaKey,
      deletePkiCa,
    });
    await click(wrapper, "retire");
    expect(wrapper.get('[data-testid="retire-grant-count"]').text()).toContain("2");
    await typeName(wrapper, "prod-issuing-1");
    await wrapper.get('[role="dialog"] form').trigger("submit");
    await flushPromises();

    expect(retirePkiCa).toHaveBeenCalledTimes(1);
    expect(wrapper.get('[data-testid="retire-warning"]').text()).toBe(
      "Grants still reference this CA.",
    );
    expect(destroyPkiCaKey).not.toHaveBeenCalled();
    expect(deletePkiCa).not.toHaveBeenCalled();
  });

  it("uses a plain confirm when no grants reference the CA", async () => {
    const retirePkiCa = vi.fn(async () => ca({ status: "RETIRED" }));
    const wrapper = await mountView({
      getPkiCa: vi.fn(async () => ca()),
      listCaIssuanceGrants: vi.fn(async () => grantPage(0)),
      retirePkiCa,
    });
    await click(wrapper, "retire");
    expect(wrapper.find('[data-testid="typed-confirm-input"]').exists()).toBe(false);
    await click(wrapper, "retire-confirm");
    expect(retirePkiCa).toHaveBeenCalledTimes(1);
  });

  it("uses a typed dialog when the grants could not be loaded", async () => {
    const wrapper = await mountView({
      getPkiCa: vi.fn(async () => ca()),
      listCaIssuanceGrants: vi.fn(async () => {
        throw new ApiError(500, "internal_error", "boom");
      }),
      retirePkiCa: vi.fn(),
    });
    await click(wrapper, "retire");
    expect(wrapper.find('[data-testid="typed-confirm-input"]').exists()).toBe(true);
  });
});

describe("CaDetail downloads, tabs and refetching", () => {
  it("downloads the CRL as a Blob of the exact bytes", async () => {
    const bytes = new Uint8Array([0x30, 0xff, 0x00]);
    const createObjectURL = vi.fn(() => "blob:crl");
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() }));
    const names: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      names.push(this.download);
    });
    const wrapper = await mountView({
      getPkiCa: vi.fn(async () => ca()),
      getAdminCrl: vi.fn(async () => ({ bytes })),
    });
    await click(wrapper, "download-crl");

    const blob = (createObjectURL.mock.calls[0] as unknown[])[0] as Blob;
    const read = await new Promise<number[]>((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve([...new Uint8Array(reader.result as ArrayBuffer)]);
      reader.readAsArrayBuffer(blob);
    });
    expect(read).toEqual([0x30, 0xff, 0x00]);
    expect(names).toEqual(["prod-issuing-1-crl-12.crl"]);
    vi.unstubAllGlobals();
  });

  it("passes the status filter on the certificates tab", async () => {
    const listPkiCertificates = vi.fn(async () => certPage);
    const wrapper = await mountView({ getPkiCa: vi.fn(async () => ca()), listPkiCertificates });
    expect(listPkiCertificates).not.toHaveBeenCalled();
    await click(wrapper, "tab-certificates");
    expect(listPkiCertificates).toHaveBeenCalledTimes(1);
    await wrapper.get('select[aria-label="Status filter"]').setValue("REVOKED");
    await wrapper.get('[data-testid="certificates-tab"] form').trigger("submit");
    await flushPromises();
    expect(listPkiCertificates).toHaveBeenLastCalledWith("ca-1", { status: "REVOKED" });
  });

  it("loads grants only when the grants tab is selected", async () => {
    const listCaIssuanceGrants = vi.fn(async () => grantPage(1));
    const wrapper = await mountView({ getPkiCa: vi.fn(async () => ca()), listCaIssuanceGrants });
    expect(listCaIssuanceGrants).not.toHaveBeenCalled();
    await click(wrapper, "tab-grants");
    expect(listCaIssuanceGrants).toHaveBeenCalledTimes(1);
    const link = wrapper.findAll("a").find((a) => a.text() === "web-0");
    expect(link?.attributes("href")).toContain("/consumers/payments/issuance-grants/web-0");
  });

  it("does not refetch the CA on window focus", async () => {
    const getPkiCa = vi.fn(async () => ca());
    await mountView({ getPkiCa });
    window.dispatchEvent(new Event("focus"));
    document.dispatchEvent(new Event("visibilitychange"));
    await flushPromises();
    expect(getPkiCa).toHaveBeenCalledTimes(1);
  });
});

describe("CaDetail parent", () => {
  const detail = (parent: PkiCaDetail["parent"]): PkiCaDetail => ca({ parent });
  const api = (value: PkiCaDetail) => ({
    getPkiCa: vi.fn().mockResolvedValue(value),
    listPkiCas: vi.fn(),
  });

  it("links a Hemlig parent, named from the cached list, without a read", async () => {
    const calls = api(detail({ type: "ca", id: "ca-root-1" }));
    const wrapper = await mountView(calls, {}, [
      { ...ca({}), caId: "ca-root-1", name: "prod-root", displayName: "Prod Root" },
    ]);
    const link = wrapper.get('[data-testid="parent-link"]');
    expect(link.text()).toBe("Prod Root");
    expect(link.attributes("href")).toBe("/e/prod/pki/cas/ca-root-1");
    expect(calls.getPkiCa).toHaveBeenCalledTimes(1);
    expect(calls.listPkiCas).not.toHaveBeenCalled();
  });

  it("falls back to the ID when the list is not cached", async () => {
    const wrapper = await mountView(api(detail({ type: "ca", id: "ca-root-1" })));
    expect(wrapper.get('[data-testid="parent-link"]').text()).toBe("ca-root-1");
  });

  it("labels an external parent as an offline root", async () => {
    const wrapper = await mountView(api(detail({ type: "external", id: "ext-9" })));
    expect(wrapper.get('[data-testid="parent-external"]').text()).toBe("Offline root ext-9");
  });
});

describe("CaDetail CA tiers", () => {
  const api = (value: PkiCaDetail) => ({
    getPkiCa: vi.fn().mockResolvedValue(value),
    listPkiCas: vi.fn(),
  });
  const issues = (wrapper: W): string => wrapper.get('[data-testid="issues"]').text();
  const mid = (over: Partial<PkiCaDetail> = {}): PkiCaDetail =>
    ca({
      kind: "INTERMEDIATE",
      pathLen: 1,
      parentCaId: "ca-mid-2",
      parent: { type: "ca", id: "ca-mid-2" },
      ancestorCaIds: ["ca-mid-2", "ca-root-1"],
      policy: { ...ca().policy, issueLeaves: false, issueSubordinates: true },
      ...over,
    });

  it("says what the CA issues, from its path length", async () => {
    expect(issues(await mountView(api(ca({ pathLen: 0 }))))).toBe("Leaf certificates");
    expect(issues(await mountView(api(mid())))).toBe("CAs, 1 tier below");
    expect(issues(await mountView(api(mid({ pathLen: 3 }))))).toBe("CAs, 3 tiers below");
    expect(issues(await mountView(api(mid({ pathLen: undefined }))))).toBe("CAs (no path length limit)");
  });

  it("links the ancestors, nearest first, named from the cached list", async () => {
    const wrapper = await mountView(api(mid()), {}, [
      { ...ca({}), caId: "ca-mid-2", name: "mid-two" },
      { ...ca({}), caId: "ca-root-1", name: "prod-root", displayName: "Prod Root" },
    ]);
    const links = wrapper.get('[data-testid="ancestors"]').findAll("a");
    expect(links.map((link) => link.text())).toEqual(["mid-two", "Prod Root"]);
    expect(links.map((link) => link.attributes("href"))).toEqual([
      "/e/prod/pki/cas/ca-mid-2",
      "/e/prod/pki/cas/ca-root-1",
    ]);
  });

  it("shows no ancestors row for a CA without any", async () => {
    const wrapper = await mountView(api(ca({})));
    expect(wrapper.find('[data-testid="ancestors"]').exists()).toBe(false);
  });
});

describe("CaDetail KMS custody", () => {
  const ARN = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111";
  const kmsCa = (state: "ACTIVE" | "DISABLED" = "ACTIVE"): PkiCaDetail =>
    ca({
      custody: "KMS",
      status: state === "ACTIVE" ? "ACTIVE" : "RETIRED",
      keyState: state,
      key: {
        custody: "KMS",
        algorithm: "ECDSA_P256",
        spkiSha256: "ab",
        state,
        kms: { keyName: "leaf-p256", keyArn: ARN, keySpec: "ECC_NIST_P256", use: "leaves" },
      },
    });

  it("shows the key name and ARN for a KMS CA, and nothing extra for a wrapped one", async () => {
    const wrapper = await mountView({ getPkiCa: vi.fn(async () => kmsCa()) });
    const row = wrapper.get('[data-testid="kms-key"]');
    expect(row.text()).toContain("leaf-p256");
    expect(row.text()).toContain(ARN);
    expect(wrapper.text()).toContain("ECDSA_P256 · KMS");

    const wrapped = await mountView({ getPkiCa: vi.fn(async () => ca()) });
    expect(wrapped.find('[data-testid="kms-key"]').exists()).toBe(false);
    expect(wrapped.text()).toContain("ECDSA_P256 · WRAPPED");
  });

  it("words the destroy dialog as releasing the KMS key, with the release note", async () => {
    const destroyPkiCaKey = vi.fn(async () => kmsCa("DISABLED"));
    const wrapper = await mountView({ getPkiCa: vi.fn(async () => kmsCa("DISABLED")), destroyPkiCaKey });
    await click(wrapper, "destroy-key");
    const dialog = wrapper.get('[role="dialog"]');
    expect(dialog.text()).toContain("Release the KMS key");
    expect(dialog.text()).toContain(KMS_RELEASE_NOTE);
    expect(dialog.text()).toContain(ARN);
    expect(dialog.text()).not.toContain("permanently destroys the signing key");

    await typeName(wrapper, "prod-issuing-1");
    await wrapper.get('[role="dialog"] form').trigger("submit");
    await flushPromises();
    expect(destroyPkiCaKey).toHaveBeenCalledWith("ca-1", expect.any(String));
  });

  it("keeps the destroy wording for a wrapped key", async () => {
    const wrapper = await mountView({
      getPkiCa: vi.fn(async () =>
        ca({ status: "RETIRED", keyState: "DISABLED", key: { custody: "WRAPPED", algorithm: "x", spkiSha256: "a", state: "DISABLED" } }),
      ),
    });
    await click(wrapper, "destroy-key");
    const dialog = wrapper.get('[role="dialog"]');
    expect(dialog.text()).toContain("Destroy this CA key?");
    expect(dialog.text()).not.toContain(KMS_RELEASE_NOTE);
  });

  it("shows the key and release note in the abandon dialog, then the server's warning", async () => {
    const pending = (): PkiCaDetail => ({ ...kmsCa(), status: "PENDING_CERTIFICATE" });
    const deletePkiCa = vi.fn(async () => ({
      ...pending(),
      status: "FAILED" as const,
      keyState: "DESTROYED" as const,
      warnings: [{ code: "kms_key_release_manual", message: "Release the key by hand." }],
    }));
    const wrapper = await mountView({ getPkiCa: vi.fn(async () => pending()), deletePkiCa });
    await click(wrapper, "abandon");
    const dialog = wrapper.get('[role="dialog"]');
    expect(dialog.text()).toContain("leaf-p256");
    expect(dialog.text()).toContain(ARN);
    expect(dialog.text()).toContain(KMS_RELEASE_NOTE);

    await typeName(wrapper, "prod-issuing-1");
    await wrapper.get('[role="dialog"] form').trigger("submit");
    await flushPromises();
    expect(deletePkiCa).toHaveBeenCalledTimes(1);
    expect(wrapper.text()).toContain("Release the key by hand.");
  });

  it("leaves the abandon dialog without KMS wording for a wrapped CA", async () => {
    const wrapper = await mountView({
      getPkiCa: vi.fn(async () => ca({ status: "PENDING_CERTIFICATE" })),
    });
    await click(wrapper, "abandon");
    expect(wrapper.get('[role="dialog"]').text()).not.toContain(KMS_RELEASE_NOTE);
  });
});
