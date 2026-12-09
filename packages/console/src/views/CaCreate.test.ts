import { QueryClient, VueQueryPlugin } from "@tanstack/vue-query";
import { flushPromises, mount } from "@vue/test-utils";
import { createPinia, setActivePinia } from "pinia";
import { describe, expect, it, vi } from "vitest";
import { createMemoryHistory, createRouter } from "vue-router";
import { ApiError } from "../api/errors";
import {
  ED25519_WARNING,
  EXTERNAL_ROOT_RECOMMENDATION,
  EXTERNAL_ROOT_RECOMMENDATION_KMS,
  KMS_CUSTODY_COST_NOTE,
  kmsNoUnboundKeys,
  ML_DSA_CA_WARNING,
  WEAK_PQ_CHAIN_WARNING,
} from "../api/pki-format";
import type { PkiCaDetail, PkiCaSummary, PkiKmsKey } from "../api/pki-schemas";
import CopyField from "../components/CopyField.vue";
import { useAppStore } from "../stores/app";
import CaCreate from "./CaCreate.vue";

const actor = { type: "human" as const, id: "admin-1" };

const detail = (over: Partial<PkiCaDetail> = {}): PkiCaDetail => ({
  caId: "ca-base",
  environment: "prod",
  name: "prod-issuing-1",
  kind: "EXTERNAL_INTERMEDIATE",
  status: "ACTIVE",
  version: "v1",
  keyAlgorithm: "ECDSA_P384",
  keyState: "ACTIVE",
  createdAt: "2026-11-01T00:00:00Z",
  key: { custody: "WRAPPED", algorithm: "ECDSA_P384", spkiSha256: "ab", state: "ACTIVE" },
  subject: { commonName: "Prod Issuing CA 1", organization: "Example" },
  subjectDn: "CN=Prod Issuing CA 1,O=Example",
  requestedConstraints: {
    nameConstraints: { permitted: { dns: ["example.com"] } },
    extendedKeyUsages: ["serverAuth"],
  },
  crlIssuers: [],
  policy: {
    issueLeaves: true,
    issueSubordinates: false,
    maxLeafLifetimeSeconds: 7_776_000,
    leafKeyAlgorithms: ["ECDSA_P256", "ECDSA_P384"],
    capacity: 9_000,
    issuancePerHour: 1_000,
    crlValiditySeconds: 604_800,
  },
  maxIssueLifetimeEverSeconds: 0,
  createdBy: actor,
  drained: false,
  ...over,
});

const summary = (over: Partial<PkiCaSummary>): PkiCaSummary => ({
  caId: "ca-x",
  environment: "prod",
  name: "x",
  kind: "ROOT",
  status: "ACTIVE",
  version: "v1",
  keyAlgorithm: "ECDSA_P256",
  keyState: "ACTIVE",
  createdAt: "2026-11-01T00:00:00Z",
  ...over,
});

interface Api {
  listPkiCas?: ReturnType<typeof vi.fn>;
  getPkiCa?: ReturnType<typeof vi.fn>;
  createPkiCa: ReturnType<typeof vi.fn>;
  listPkiKmsKeys?: ReturnType<typeof vi.fn>;
}

const mountView = async (
  api: Api,
  props: { rolloverFrom?: string; kind?: "ROOT" | "INTERMEDIATE" | "EXTERNAL_INTERMEDIATE" } = {},
) => {
  const pinia = createPinia();
  setActivePinia(pinia);
  useAppStore().api = api as unknown as ReturnType<ReturnType<typeof useAppStore>["requireApi"]>;
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: "/e/:env/pki", name: "pki", component: { template: "<div/>" } },
      { path: "/e/:env/pki/cas/:caId", name: "pki-ca", component: { template: "<div/>" } },
    ],
  });
  await router.push({ name: "pki", params: { env: "prod" } });
  await router.isReady();
  const wrapper = mount(CaCreate, {
    props: { env: "prod", ...props },
    global: {
      plugins: [
        pinia,
        router,
        [
          VueQueryPlugin,
          { queryClient: new QueryClient({ defaultOptions: { queries: { retry: false } } }) },
        ],
      ],
      stubs: { RouterLink: false },
    },
  });
  await flushPromises();
  return wrapper;
};

type W = Awaited<ReturnType<typeof mountView>>;
const callArg = (fn: ReturnType<typeof vi.fn>, call: number, arg: number): unknown =>
  (fn.mock.calls as unknown[][])[call]?.[arg];
const input = (wrapper: W, id: string) => wrapper.get(`[data-testid="${id}"]`);
const submitButton = (wrapper: W) => input(wrapper, "create-submit");
const submitForm = async (wrapper: W): Promise<void> => {
  await wrapper.get("form").trigger("submit");
  await flushPromises();
};
const fill = async (wrapper: W, name: string, cn: string): Promise<void> => {
  await input(wrapper, "ca-name").setValue(name);
  await input(wrapper, "subject-commonName").setValue(cn);
};

describe("CaCreate", () => {
  it("lists the kinds by who signs them, recommended first, each with a hint", async () => {
    const wrapper = await mountView({ createPkiCa: vi.fn() });
    const labels = wrapper.findAll("[data-testid^=kind-]").map((label) => label.text());
    expect(labels).toEqual([
      expect.stringContaining("Intermediate signed by your offline root (recommended)"),
      expect.stringContaining("Intermediate signed by a Hemlig CA"),
      expect.stringContaining("Root held by Hemlig (not recommended)"),
    ]);
    expect(labels[0]).toContain("You sign the CSR with your root and paste back the certificate.");
    expect(labels[1]).toContain("Hemlig signs it with a root or a CA-issuing intermediate it already holds.");
    expect(labels[2]).toContain("Prefer an offline root.");
    const values = wrapper
      .findAll<HTMLInputElement>('input[name="kind"]')
      .map((radio) => radio.element.value);
    expect(values).toEqual(["EXTERNAL_INTERMEDIATE", "INTERMEDIATE", "ROOT"]);
  });

  it("pre-fills a rollover and blocks a reused DN", async () => {
    const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "prod-issuing-2" }));
    const wrapper = await mountView(
      { getPkiCa: vi.fn(async () => detail()), createPkiCa },
      { rolloverFrom: "ca-base" },
    );

    expect((input(wrapper, "ca-name").element as HTMLInputElement).value).toBe("prod-issuing-2");
    expect((input(wrapper, "subject-commonName").element as HTMLInputElement).value).toBe(
      "Prod Issuing CA 2",
    );
    expect((input(wrapper, "ca-algorithm").element as HTMLSelectElement).value).toBe("ECDSA_P384");
    expect((wrapper.get('textarea[aria-label="Permitted dns"]').element as HTMLTextAreaElement).value).toBe(
      "example.com",
    );
    expect((input(wrapper, "policy-capacity").element as HTMLInputElement).value).toBe("9000");
    expect(submitButton(wrapper).attributes("disabled")).toBeUndefined();

    await input(wrapper, "subject-commonName").setValue("prod issuing ca 1");
    expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
    expect(wrapper.text()).toContain("Subject names are never reused");
    await submitForm(wrapper);
    expect(createPkiCa).not.toHaveBeenCalled();

    await input(wrapper, "subject-commonName").setValue("Prod Issuing CA 2");
    await submitForm(wrapper);
    expect(createPkiCa).toHaveBeenCalledTimes(1);
    const body = callArg(createPkiCa, 0, 0) as Record<string, unknown>;
    expect(body).toMatchObject({
      environment: "prod",
      name: "prod-issuing-2",
      kind: "EXTERNAL_INTERMEDIATE",
      keyAlgorithm: "ECDSA_P384",
      subject: { commonName: "Prod Issuing CA 2", organization: "Example" },
      requestedConstraints: {
        nameConstraints: { permitted: { dns: ["example.com"] } },
        extendedKeyUsages: ["serverAuth"],
      },
      policy: {
        maxLeafLifetimeSeconds: 7_776_000,
        leafKeyAlgorithms: ["ECDSA_P256", "ECDSA_P384"],
        capacity: 9_000,
        issuancePerHour: 1_000,
        crlValiditySeconds: 604_800,
      },
    });
    expect(body).not.toHaveProperty("validitySeconds");
  });

  it("blocks a rollover that keeps the base name", async () => {
    const wrapper = await mountView(
      { getPkiCa: vi.fn(async () => detail()), createPkiCa: vi.fn() },
      { rolloverFrom: "ca-base" },
    );
    await input(wrapper, "ca-name").setValue("prod-issuing-1");
    expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
  });

  it("shows the ROOT callout and gates submit on the acknowledgement", async () => {
    const createPkiCa = vi.fn();
    const wrapper = await mountView({ createPkiCa }, { kind: "ROOT" });
    expect(wrapper.get('[data-testid="root-callout"]').text()).toContain(
      EXTERNAL_ROOT_RECOMMENDATION,
    );
    expect(wrapper.find('[data-testid="policy-max-leaf"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="leaf-algorithms"]').exists()).toBe(false);

    await fill(wrapper, "lab-root", "Lab Root");
    await input(wrapper, "subject-country").setValue("US");
    expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
    await input(wrapper, "root-ack").setValue(true);
    expect(submitButton(wrapper).attributes("disabled")).toBeUndefined();

    await input(wrapper, "subject-country").setValue("USA");
    expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
  });

  it("warns about Ed25519 and shows server warnings on success", async () => {
    const createPkiCa = vi.fn(async () =>
      detail({
        caId: "ca-new",
        name: "edge-ca",
        status: "PENDING_CERTIFICATE",
        csrPem: "-----BEGIN CERTIFICATE REQUEST-----\nAA\n-----END CERTIFICATE REQUEST-----\n",
        warnings: [{ code: "ed25519_compatibility", message: "Server says Ed25519 is risky." }],
      }),
    );
    const wrapper = await mountView({ createPkiCa });
    expect(wrapper.find('[data-testid="ed25519-warning"]').exists()).toBe(false);
    await input(wrapper, "ca-algorithm").setValue("ED25519");
    expect(input(wrapper, "ed25519-warning").text()).toBe(ED25519_WARNING);
    await input(wrapper, "ca-algorithm").setValue("ECDSA_P256");
    expect(wrapper.find('[data-testid="ed25519-warning"]').exists()).toBe(false);

    await input(wrapper, "ca-algorithm").setValue("ED25519");
    await fill(wrapper, "edge-ca", "Edge CA");
    await submitForm(wrapper);

    expect(wrapper.get('[data-testid="create-warning"]').text()).toBe("Server says Ed25519 is risky.");
    expect(wrapper.findComponent(CopyField).props("filename")).toBe("edge-ca.csr.pem");
    expect(wrapper.text()).toContain("Continue to CA");
  });

  it("maps ca_subject_in_use to the subject and name_in_use to the name", async () => {
    const createPkiCa = vi
      .fn()
      .mockRejectedValueOnce(new ApiError(409, "ca_subject_in_use", "m", "c"))
      .mockRejectedValueOnce(
        new ApiError(409, "conflict", "m", "c", undefined, { reason: "name_in_use" }),
      );
    const wrapper = await mountView({ createPkiCa });
    await fill(wrapper, "some-ca", "Some CA");

    await submitForm(wrapper);
    expect(
      wrapper.get("[data-testid=subject-commonName]").element.closest("section")?.textContent,
    ).toContain("That subject name is already claimed");

    await submitForm(wrapper);
    expect(wrapper.get("[data-testid=ca-name]").element.closest("label")?.textContent).toContain(
      "That CA name is already taken",
    );
  });

  it("lists only ACTIVE roots for an intermediate and sends parent and validity", async () => {
    const listPkiCas = vi.fn(async () => ({
      cas: [
        summary({ caId: "ca-root-a", name: "root-a" }),
        summary({ caId: "ca-root-old", name: "root-old", status: "RETIRED" }),
        summary({ caId: "ca-int", name: "int-x", kind: "INTERMEDIATE" }),
      ],
      generatedAt: "2026-11-01T00:00:00Z",
    }));
    const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "int-new" }));
    const wrapper = await mountView({ listPkiCas, createPkiCa }, { kind: "INTERMEDIATE" });

    const options = wrapper.get('[data-testid="ca-parent"]').findAll("option").map((o) => o.text());
    expect(options).toEqual(["Select an active root or CA-issuing intermediate", "root-a (root, 1 tier below)"]);

    await fill(wrapper, "int-new", "Int New");
    await input(wrapper, "ca-parent").setValue("ca-root-a");
    await input(wrapper, "ca-validity").setValue("365d");
    await submitForm(wrapper);

    expect(callArg(createPkiCa, 0, 0)).toMatchObject({
      kind: "INTERMEDIATE",
      parentCaId: "ca-root-a",
      validitySeconds: 365 * 86_400,
    });
  });

  describe("CA tiers", () => {
    const tierList = () =>
      vi.fn(async () => ({
        cas: [
          summary({ caId: "ca-root-legacy", name: "root-legacy" }),
          summary({ caId: "ca-root-three", name: "root-three", pathLen: 3 }),
          summary({
            caId: "ca-mid-two",
            name: "mid-two",
            kind: "INTERMEDIATE",
            pathLen: 2,
            parentCaId: "ca-root-three",
            keyAlgorithm: "ML_DSA_65",
          }),
          summary({ caId: "ca-mid-one", name: "mid-one", kind: "INTERMEDIATE", pathLen: 1, parentCaId: "ca-root-three" }),
          summary({ caId: "ca-svc", name: "svc-zero", kind: "INTERMEDIATE", pathLen: 0, parentCaId: "ca-mid-one" }),
        ],
        generatedAt: "2026-11-01T00:00:00Z",
      }));
    const options = (wrapper: W, id: string) => wrapper.get(`[data-testid="${id}"]`).findAll("option").map((o) => o.text());
    const created = () => vi.fn(async () => detail({ caId: "ca-new", name: "int-new" }));

    it("lists CAs with a pathLen of 1 or more as parents, each with its remaining depth", async () => {
      const wrapper = await mountView({ listPkiCas: tierList(), createPkiCa: created() }, { kind: "INTERMEDIATE" });
      expect(options(wrapper, "ca-parent")).toEqual([
        "Select an active root or CA-issuing intermediate",
        "root-legacy (root, 1 tier below)",
        "root-three (root, 3 tiers below)",
        "mid-two (intermediate, 2 tiers below)",
        "mid-one (intermediate, 1 tier below)",
      ]);
    });

    it("limits the Issues choice by the parent and sends pathLen only when it isn't 0", async () => {
      const createPkiCa = created();
      const wrapper = await mountView({ listPkiCas: tierList(), createPkiCa }, { kind: "INTERMEDIATE" });
      await fill(wrapper, "int-new", "Int New");
      await input(wrapper, "ca-validity").setValue("365d");

      // Under a pathLen 1 root the only choice is leaf certificates, with a hint saying why.
      await input(wrapper, "ca-parent").setValue("ca-root-legacy");
      expect(options(wrapper, "ca-issues")).toEqual(["Leaf certificates"]);
      expect(input(wrapper, "issues-hint").text()).toContain("pathLen is 1");

      // Under a pathLen 3 root: leaf certificates, 1 tier, 2 tiers.
      await input(wrapper, "ca-parent").setValue("ca-root-three");
      expect(options(wrapper, "ca-issues")).toEqual(["Leaf certificates", "CAs, 1 tier below", "CAs, 2 tiers below"]);
      await input(wrapper, "ca-issues").setValue("2");
      // A CA-issuing intermediate issues no leaves: the leaf fields are hidden.
      expect(wrapper.find('[data-testid="policy-max-leaf"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="leaf-algorithms"]').exists()).toBe(false);
      await submitForm(wrapper);
      expect(callArg(createPkiCa, 0, 0)).toMatchObject({
        kind: "INTERMEDIATE",
        parentCaId: "ca-root-three",
        requestedConstraints: { pathLen: 2 },
      });
      expect(callArg(createPkiCa, 0, 0)).not.toHaveProperty("policy");
    });

    it("sends no requestedConstraints for leaf certificates, the default", async () => {
      const createPkiCa = created();
      const wrapper = await mountView({ listPkiCas: tierList(), createPkiCa }, { kind: "INTERMEDIATE" });
      await fill(wrapper, "int-new", "Int New");
      await input(wrapper, "ca-validity").setValue("365d");
      await input(wrapper, "ca-parent").setValue("ca-root-three");
      await submitForm(wrapper);
      expect(callArg(createPkiCa, 0, 0)).not.toHaveProperty("requestedConstraints");
    });

    it("ignores an invalid leaf lifetime once Issues is switched to CAs, and for a root", async () => {
      const wrapper = await mountView({ listPkiCas: tierList(), createPkiCa: created() }, { kind: "INTERMEDIATE" });
      await fill(wrapper, "int-new", "Int New");
      await input(wrapper, "ca-validity").setValue("365d");
      await input(wrapper, "ca-parent").setValue("ca-root-three");
      await input(wrapper, "policy-max-leaf").setValue("abc");
      expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
      await input(wrapper, "ca-issues").setValue("1");
      expect(wrapper.find('[data-testid="policy-max-leaf"]').exists()).toBe(false);
      expect(submitButton(wrapper).attributes("disabled")).toBeUndefined();
      expect(wrapper.text()).not.toContain("Max leaf lifetime must look like");

      const root = await mountView({ createPkiCa: vi.fn() }, { kind: "ROOT" });
      await fill(root, "root-new", "Root New");
      await input(root, "root-ack").setValue(true);
      expect(submitButton(root).attributes("disabled")).toBeUndefined();
    });

    it("blocks an Issues choice that the parent no longer allows", async () => {
      const wrapper = await mountView({ listPkiCas: tierList(), createPkiCa: created() }, { kind: "INTERMEDIATE" });
      await fill(wrapper, "int-new", "Int New");
      await input(wrapper, "ca-validity").setValue("365d");
      await input(wrapper, "ca-parent").setValue("ca-root-three");
      await input(wrapper, "ca-issues").setValue("2");
      await input(wrapper, "ca-parent").setValue("ca-mid-one");
      expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
      expect(wrapper.text()).toContain("The parent allows at most 0 tiers below this CA.");
    });

    it("takes a root's tiers below it from 1 to 4, defaulting to 1 and sending only a non-default", async () => {
      const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "root-new", kind: "ROOT" }));
      const wrapper = await mountView({ createPkiCa }, { kind: "ROOT" });
      await fill(wrapper, "root-new", "Root New");
      await input(wrapper, "root-ack").setValue(true);
      expect((input(wrapper, "root-tiers").element as HTMLInputElement).value).toBe("1");

      for (const bad of ["0", "5", "x", ""]) {
        await input(wrapper, "root-tiers").setValue(bad);
        expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
      }
      await input(wrapper, "root-tiers").setValue("4");
      expect(submitButton(wrapper).attributes("disabled")).toBeUndefined();
      await submitForm(wrapper);
      expect(callArg(createPkiCa, 0, 0)).toMatchObject({ kind: "ROOT", requestedConstraints: { pathLen: 4 } });
    });

    it("sends no requestedConstraints for a root with the default tier", async () => {
      const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "root-new", kind: "ROOT" }));
      const wrapper = await mountView({ createPkiCa }, { kind: "ROOT" });
      await fill(wrapper, "root-new", "Root New");
      await input(wrapper, "root-ack").setValue(true);
      await submitForm(wrapper);
      expect(callArg(createPkiCa, 0, 0)).not.toHaveProperty("requestedConstraints");
    });

    it("walks the whole chain for the weak PQ warning", async () => {
      const wrapper = await mountView({ listPkiCas: tierList(), createPkiCa: created() }, { kind: "INTERMEDIATE" });
      await input(wrapper, "ca-algorithm").setValue("ML_DSA_65");
      // mid-two is ML-DSA itself, but its root is classical.
      await input(wrapper, "ca-parent").setValue("ca-mid-two");
      expect(input(wrapper, "weak-pq-chain-warning").text()).toBe(WEAK_PQ_CHAIN_WARNING);
    });

    it("pre-fills a rollover of a CA-issuing intermediate with its pathLen and parent", async () => {
      const base = detail({
        caId: "ca-mid-old",
        name: "mid-1",
        kind: "INTERMEDIATE",
        parentCaId: "ca-root-three",
        pathLen: 2,
        subject: { commonName: "Mid CA 1" },
        policy: { ...detail().policy, issueLeaves: false, issueSubordinates: true },
        requestedConstraints: { pathLen: 2 },
      });
      const getPkiCa = vi.fn(async () => base);
      const createPkiCa = created();
      const wrapper = await mountView(
        { listPkiCas: tierList(), getPkiCa, createPkiCa },
        { rolloverFrom: "ca-mid-old" },
      );
      expect((input(wrapper, "ca-issues").element as HTMLSelectElement).value).toBe("2");
      expect(wrapper.find('[data-testid="policy-max-leaf"]').exists()).toBe(false);
    });
  });

  it("warns about ML-DSA, and about an ML-DSA CA under a classical root", async () => {
    const listPkiCas = vi.fn(async () => ({
      cas: [
        summary({ caId: "ca-root-ec", name: "root-ec" }),
        summary({ caId: "ca-root-pq", name: "root-pq", keyAlgorithm: "ML_DSA_65" }),
      ],
      generatedAt: "2026-11-01T00:00:00Z",
    }));
    const wrapper = await mountView({ listPkiCas, createPkiCa: vi.fn() }, { kind: "INTERMEDIATE" });
    expect(wrapper.find('[data-testid="ml-dsa-warning"]').exists()).toBe(false);
    await input(wrapper, "ca-algorithm").setValue("ML_DSA_65");
    expect(input(wrapper, "ml-dsa-warning").text()).toBe(ML_DSA_CA_WARNING);
    expect(wrapper.find('[data-testid="weak-pq-chain-warning"]').exists()).toBe(false);
    await input(wrapper, "ca-parent").setValue("ca-root-ec");
    expect(input(wrapper, "weak-pq-chain-warning").text()).toBe(WEAK_PQ_CHAIN_WARNING);
    await input(wrapper, "ca-parent").setValue("ca-root-pq");
    expect(wrapper.find('[data-testid="weak-pq-chain-warning"]').exists()).toBe(false);
    await input(wrapper, "ca-algorithm").setValue("ECDSA_P256");
    expect(wrapper.find('[data-testid="ml-dsa-warning"]').exists()).toBe(false);
  });

  it("sends an ML-DSA key algorithm", async () => {
    const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "pq-ext", keyAlgorithm: "ML_DSA_65" }));
    const wrapper = await mountView({ createPkiCa });
    const values = wrapper.get('[data-testid="ca-algorithm"]').findAll("option").map((o) => o.attributes("value"));
    expect(values).toEqual(expect.arrayContaining(["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"]));
    await input(wrapper, "ca-algorithm").setValue("ML_DSA_65");
    await fill(wrapper, "pq-ext", "PQ Ext");
    await submitForm(wrapper);
    expect(callArg(createPkiCa, 0, 0)).toMatchObject({ keyAlgorithm: "ML_DSA_65" });
  });

  it("omits validitySeconds for an external create", async () => {
    const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "ext-new" }));
    const wrapper = await mountView({ createPkiCa });
    expect(wrapper.find('[data-testid="ca-validity"]').exists()).toBe(false);
    await fill(wrapper, "ext-new", "Ext New");
    await submitForm(wrapper);
    expect(callArg(createPkiCa, 0, 0)).not.toHaveProperty("validitySeconds");
    expect(callArg(createPkiCa, 0, 0)).not.toHaveProperty("policy");
  });

  it("blocks submit when the issuance budget is exceeded", async () => {
    const createPkiCa = vi.fn();
    const wrapper = await mountView({ createPkiCa });
    await fill(wrapper, "ext-new", "Ext New");
    await input(wrapper, "policy-capacity").setValue("10000");
    await input(wrapper, "policy-per-hour").setValue("2000");
    expect(input(wrapper, "budget-error").text()).toContain("12,000");
    expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
    await submitForm(wrapper);
    expect(createPkiCa).not.toHaveBeenCalled();
  });

  it("retries a network failure with the same key", async () => {
    const createPkiCa = vi
      .fn()
      .mockRejectedValueOnce(new ApiError(0, "network", "down"))
      .mockResolvedValueOnce(detail({ caId: "ca-new", name: "ext-new" }));
    const wrapper = await mountView({ createPkiCa });
    await fill(wrapper, "ext-new", "Ext New");
    await submitForm(wrapper);
    expect(wrapper.text()).toContain("The outcome is unknown");

    await wrapper
      .findAll("button")
      .find((b) => b.text() === "Retry with the same key")
      ?.trigger("click");
    await flushPromises();

    expect(createPkiCa).toHaveBeenCalledTimes(2);
    expect(callArg(createPkiCa, 0, 1)).toBe(callArg(createPkiCa, 1, 1));
    expect(wrapper.text()).toContain("Continue to CA");
  });
});

describe("CaCreate KMS custody", () => {
  const kmsKey = (over: Partial<PkiKmsKey> = {}): PkiKmsKey => ({
    name: "leaf-p256",
    keySpec: "ECC_NIST_P256",
    keyAlgorithm: "ECDSA_P256",
    use: "leaves",
    managed: "stack",
    keyArn: "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111",
    ...over,
  });
  const keyList = (keys: PkiKmsKey[]) =>
    vi.fn(async () => ({ keys, generatedAt: "2026-11-01T00:00:00Z" }));
  const mixedKeys = () =>
    keyList([
      kmsKey(),
      kmsKey({ name: "leaf-pq", keyArn: "arn:aws:kms:us-east-1:111122223333:key/22222222-2222-4222-8222-222222222222", keySpec: "ML_DSA_65", keyAlgorithm: "ML_DSA_65" }),
      kmsKey({
        name: "leaf-bound",
        keySpec: "ECC_NIST_P384",
        keyAlgorithm: "ECDSA_P384",
        binding: { caId: "ca-9", caName: "taken", environment: "prod" },
      }),
      kmsKey({ name: "ca-p384", keySpec: "ECC_NIST_P384", keyAlgorithm: "ECDSA_P384", use: "cas" }),
    ]);
  const keyOptions = (wrapper: W): string[] =>
    wrapper
      .get('[data-testid="kms-key"]')
      .findAll("option")
      .map((option) => (option.element as HTMLOptionElement).value)
      .filter((value) => value !== "");

  it("defaults to wrapped custody, asks for no keys and sends neither field", async () => {
    const listPkiKmsKeys = mixedKeys();
    const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "plain-ca" }));
    const wrapper = await mountView({ createPkiCa, listPkiKmsKeys });
    expect(input(wrapper, "custody-WRAPPED").element).toHaveProperty("checked", true);
    expect(wrapper.text()).toContain("Wrapped (default, no monthly cost)");
    expect(wrapper.find('[data-testid="kms-cost-note"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="kms-key"]').exists()).toBe(false);

    await fill(wrapper, "plain-ca", "Plain CA");
    await submitForm(wrapper);
    expect(listPkiKmsKeys).not.toHaveBeenCalled();
    const body = callArg(createPkiCa, 0, 0) as Record<string, unknown>;
    expect(body).not.toHaveProperty("custody");
    expect(body).not.toHaveProperty("kmsKeyName");
  });

  it("shows the cost note only for KMS", async () => {
    const wrapper = await mountView({ createPkiCa: vi.fn(), listPkiKmsKeys: mixedKeys() });
    await input(wrapper, "custody-KMS").setValue(true);
    await flushPromises();
    expect(input(wrapper, "kms-cost-note").text()).toBe(KMS_CUSTODY_COST_NOTE);
    await input(wrapper, "custody-WRAPPED").setValue(true);
    expect(wrapper.find('[data-testid="kms-cost-note"]').exists()).toBe(false);
  });

  it("lists only unbound keys whose use fits, locks the algorithm and sends custody", async () => {
    const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "kms-ca" }));
    const wrapper = await mountView({ createPkiCa, listPkiKmsKeys: mixedKeys() });
    await input(wrapper, "custody-KMS").setValue(true);
    await flushPromises();

    // An external intermediate issues leaves: "leaves" keys only, and not the bound one.
    expect(keyOptions(wrapper)).toEqual(["leaf-p256", "leaf-pq"]);
    await fill(wrapper, "kms-ca", "KMS CA");
    expect(submitButton(wrapper).attributes("disabled")).toBeDefined();

    await input(wrapper, "kms-key").setValue("leaf-pq");
    expect(input(wrapper, "ca-algorithm").attributes("disabled")).toBeDefined();
    expect((input(wrapper, "ca-algorithm").element as HTMLSelectElement).value).toBe("ML_DSA_65");
    expect(wrapper.find('[data-testid="algorithm-locked"]').exists()).toBe(true);
    expect(submitButton(wrapper).attributes("disabled")).toBeUndefined();

    await submitForm(wrapper);
    expect(callArg(createPkiCa, 0, 0)).toMatchObject({
      kind: "EXTERNAL_INTERMEDIATE",
      keyAlgorithm: "ML_DSA_65",
      custody: "KMS",
      kmsKeyName: "leaf-pq",
    });
  });

  it("offers cas keys to a root and to an intermediate that issues CAs, and drops a stale choice", async () => {
    const listPkiCas = vi.fn(async () => ({
      cas: [summary({ caId: "ca-root-a", name: "root-a", pathLen: 3 })],
      generatedAt: "2026-11-01T00:00:00Z",
    }));
    const wrapper = await mountView(
      { createPkiCa: vi.fn(), listPkiCas, listPkiKmsKeys: mixedKeys() },
      { kind: "INTERMEDIATE" },
    );
    await input(wrapper, "custody-KMS").setValue(true);
    await flushPromises();
    await input(wrapper, "kms-key").setValue("leaf-p256");
    await input(wrapper, "ca-parent").setValue("ca-root-a");
    await input(wrapper, "ca-issues").setValue("1");
    await flushPromises();
    expect(keyOptions(wrapper)).toEqual(["ca-p384"]);
    expect((input(wrapper, "kms-key").element as HTMLSelectElement).value).toBe("");
    expect(input(wrapper, "ca-algorithm").attributes("disabled")).toBeUndefined();

    await wrapper.get('input[name="kind"][value="ROOT"]').setValue(true);
    await flushPromises();
    expect(keyOptions(wrapper)).toEqual(["ca-p384"]);
    expect(wrapper.get('[data-testid="root-callout"]').text()).toContain(EXTERNAL_ROOT_RECOMMENDATION_KMS);
    expect(wrapper.get('[data-testid="root-callout"]').text()).not.toContain(EXTERNAL_ROOT_RECOMMENDATION);
  });

  it("shows the empty state when no unbound key fits", async () => {
    const wrapper = await mountView({
      createPkiCa: vi.fn(),
      listPkiKmsKeys: keyList([kmsKey({ use: "cas" }), kmsKey({ name: "taken", binding: { caId: "c", caName: "n", environment: "prod" } })]),
    });
    await input(wrapper, "custody-KMS").setValue(true);
    await flushPromises();
    expect(input(wrapper, "kms-empty").text()).toBe(kmsNoUnboundKeys("leaves"));
    expect(wrapper.find('[data-testid="kms-key"]').exists()).toBe(false);
    await fill(wrapper, "kms-ca", "KMS CA");
    expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
  });

  it("does not block anything else locally: a failed key list surfaces the error", async () => {
    const listPkiKmsKeys = vi.fn(async () => {
      throw new ApiError(503, "service_unavailable", "down");
    });
    const wrapper = await mountView({ createPkiCa: vi.fn(), listPkiKmsKeys });
    await input(wrapper, "custody-KMS").setValue(true);
    await flushPromises();
    expect(wrapper.find('[data-testid="kms-key"]').exists()).toBe(false);
    expect(wrapper.text()).toContain("KMS keys");
  });

  it("unlocks the algorithm and drops custody when switched back to wrapped, and re-entering KMS starts empty", async () => {
    const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "back-ca" }));
    const wrapper = await mountView({ createPkiCa, listPkiKmsKeys: mixedKeys() });
    await input(wrapper, "custody-KMS").setValue(true);
    await flushPromises();
    await input(wrapper, "kms-key").setValue("leaf-pq");
    expect(input(wrapper, "ca-algorithm").attributes("disabled")).toBeDefined();

    await input(wrapper, "custody-WRAPPED").setValue(true);
    await flushPromises();
    expect(input(wrapper, "ca-algorithm").attributes("disabled")).toBeUndefined();
    expect(wrapper.find('[data-testid="algorithm-locked"]').exists()).toBe(false);
    await input(wrapper, "ca-algorithm").setValue("ECDSA_P384");
    await fill(wrapper, "back-ca", "Back CA");
    await submitForm(wrapper);
    const body = callArg(createPkiCa, 0, 0) as Record<string, unknown>;
    expect(body).toMatchObject({ keyAlgorithm: "ECDSA_P384" });
    expect(body).not.toHaveProperty("custody");
    expect(body).not.toHaveProperty("kmsKeyName");

    const again = await mountView({ createPkiCa: vi.fn(), listPkiKmsKeys: mixedKeys() });
    await input(again, "custody-KMS").setValue(true);
    await flushPromises();
    await input(again, "kms-key").setValue("leaf-pq");
    await input(again, "custody-WRAPPED").setValue(true);
    await input(again, "custody-KMS").setValue(true);
    await flushPromises();
    expect((input(again, "kms-key").element as HTMLSelectElement).value).toBe("");
  });

  it("names the needed use in the empty state, cas for a root", async () => {
    const wrapper = await mountView(
      { createPkiCa: vi.fn(), listPkiKmsKeys: keyList([kmsKey()]) },
      { kind: "ROOT" },
    );
    await input(wrapper, "custody-KMS").setValue(true);
    await flushPromises();
    expect(input(wrapper, "kms-empty").text()).toBe(kmsNoUnboundKeys("cas"));
  });

  it("excludes the rollover base's own key from the picker", async () => {
    const baseArn = kmsKey().keyArn;
    const base = detail({
      key: {
        custody: "KMS",
        algorithm: "ECDSA_P256",
        spkiSha256: "ab",
        state: "ACTIVE",
        kms: { keyName: "leaf-p256", keyArn: baseArn, keySpec: "ECC_NIST_P256", use: "leaves" },
      },
    });
    const wrapper = await mountView(
      { getPkiCa: vi.fn(async () => base), createPkiCa: vi.fn(), listPkiKmsKeys: mixedKeys() },
      { rolloverFrom: "ca-base" },
    );
    // The list doesn't show the base key's claim yet (a stale cache), but it is still left out.
    expect(keyOptions(wrapper)).toEqual(["leaf-pq"]);
  });

  it("refreshes the key list after a KMS create and when a key is already in use", async () => {
    const listPkiKmsKeys = mixedKeys();
    const createPkiCa = vi
      .fn()
      .mockRejectedValueOnce(
        new ApiError(409, "conflict", "m", "c", undefined, { reason: "kms_key_in_use" }),
      )
      .mockResolvedValueOnce(detail({ caId: "ca-new", name: "kms-ca" }));
    const wrapper = await mountView({ createPkiCa, listPkiKmsKeys });
    await input(wrapper, "custody-KMS").setValue(true);
    await flushPromises();
    expect(listPkiKmsKeys).toHaveBeenCalledTimes(1);
    await input(wrapper, "kms-key").setValue("leaf-pq");
    await fill(wrapper, "kms-ca", "KMS CA");
    await submitForm(wrapper);
    // The conflict refetched the list.
    expect(listPkiKmsKeys).toHaveBeenCalledTimes(2);
  });

  it("rolls a KMS CA over to KMS with no key selected, and a wrapped CA stays wrapped", async () => {
    const base = detail({
      caId: "ca-base",
      key: {
        custody: "KMS",
        algorithm: "ECDSA_P256",
        spkiSha256: "ab",
        state: "ACTIVE",
        kms: { keyName: "leaf-p256", keyArn: "arn:x", keySpec: "ECC_NIST_P256", use: "leaves" },
      },
      keyAlgorithm: "ECDSA_P256",
    });
    const createPkiCa = vi.fn(async () => detail({ caId: "ca-new", name: "prod-issuing-2" }));
    const wrapper = await mountView(
      { getPkiCa: vi.fn(async () => base), createPkiCa, listPkiKmsKeys: mixedKeys() },
      { rolloverFrom: "ca-base" },
    );
    expect(input(wrapper, "custody-KMS").element).toHaveProperty("checked", true);
    expect(wrapper.find('[data-testid="kms-rollover-hint"]').exists()).toBe(true);
    expect((input(wrapper, "kms-key").element as HTMLSelectElement).value).toBe("");
    expect(submitButton(wrapper).attributes("disabled")).toBeDefined();
    await input(wrapper, "subject-commonName").setValue("Prod Issuing CA 2");
    await input(wrapper, "kms-key").setValue("leaf-pq");
    await submitForm(wrapper);
    expect(callArg(createPkiCa, 0, 0)).toMatchObject({ custody: "KMS", kmsKeyName: "leaf-pq" });

    const wrapped = await mountView(
      { getPkiCa: vi.fn(async () => detail()), createPkiCa: vi.fn(), listPkiKmsKeys: mixedKeys() },
      { rolloverFrom: "ca-base" },
    );
    expect(input(wrapped, "custody-WRAPPED").element).toHaveProperty("checked", true);
  });
});
