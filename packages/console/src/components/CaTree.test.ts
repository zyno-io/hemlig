import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it } from "vitest";
import { createMemoryHistory, createRouter } from "vue-router";
import { TREE_COLUMNS } from "./ca-tree-layout";
import { buildCaForest, type TreeNode } from "../api/pki-tree";
import type { PkiCaSummary } from "../api/pki-schemas";
import CaTree from "./CaTree.vue";

// A Map-backed localStorage: Node's own experimental localStorage can shadow jsdom's.
let data = new Map<string, string>();
const installStorage = (broken = false): void => {
  data = new Map();
  Object.defineProperty(window, "localStorage", {
    configurable: true,
    value: {
      getItem: (k: string) => {
        if (broken) throw new Error("denied");
        return data.get(k) ?? null;
      },
      setItem: (k: string, v: string) => {
        if (broken) throw new Error("denied");
        data.set(k, v);
      },
      removeItem: (k: string) => void data.delete(k),
      clear: () => data.clear(),
    },
  });
};
const KEY = "hemlig.pki.ca-tree-collapsed";

const ca = (caId: string, over: Partial<PkiCaSummary> = {}): PkiCaSummary => ({
  caId,
  environment: "prod",
  name: caId.replace(/^ca-/, ""),
  kind: "INTERMEDIATE",
  status: "ACTIVE",
  version: "v1",
  keyAlgorithm: "ECDSA_P256",
  keyState: "ACTIVE",
  createdAt: "2026-11-01T00:00:00Z",
  ...over,
});
const kid = (caId: string, parentCaId: string): PkiCaSummary => ca(caId, { parentCaId });

// root > (alpha > alpha-one, beta); plus an unlinked orphan.
const cas = [
  ca("ca-root", { kind: "ROOT", name: "root" }),
  kid("ca-alpha", "ca-root"),
  kid("ca-one", "ca-alpha"),
  kid("ca-beta", "ca-root"),
];
const forestOf = (list: PkiCaSummary[], matches: (c: PkiCaSummary) => boolean = () => true) =>
  buildCaForest({ cas: list, externalCas: [], env: "prod", matches, hideFailed: false }).roots;

const mountTree = async (roots: readonly TreeNode[], env = "prod", knownIds?: string[]) => {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: "/e/:env/pki/cas/:caId", name: "pki-ca", component: { template: "<div/>" } }],
  });
  await router.push({ name: "pki-ca", params: { env, caId: "ca-root" } });
  await router.isReady();
  const wrapper = mount(CaTree, {
    attachTo: document.body,
    props: { env, roots, knownIds },
    global: { plugins: [router], stubs: { RouterLink: false } },
  });
  await flushPromises();
  return wrapper;
};
type W = Awaited<ReturnType<typeof mountTree>>;
const item = (w: W, id: string) => w.get(`[data-node-id="${id}"]`);
const press = async (w: W, id: string, key: string) => {
  await item(w, id).trigger("keydown", { key });
  await flushPromises();
};
const focused = (): string | undefined =>
  (document.activeElement as HTMLElement | null)?.dataset.nodeId;
const stops = (w: W): string[] =>
  w.findAll('[role="treeitem"]').filter((i) => i.attributes("tabindex") === "0").map((i) => i.attributes("data-node-id")!);

beforeEach(() => {
  document.body.innerHTML = "";
  installStorage();
});

describe("CaTree", () => {
  it("has tree semantics", async () => {
    const w = await mountTree(forestOf(cas));
    const tree = w.get('[role="tree"]');
    expect(tree.attributes("aria-label")).toBe("Certificate authorities in prod");
    expect(w.findAll('[role="group"]')).toHaveLength(2);
    expect(item(w, "ca-root").attributes("aria-level")).toBe("1");
    expect(item(w, "ca-one").attributes("aria-level")).toBe("3");
    expect(item(w, "ca-root").attributes("aria-expanded")).toBe("true");
    expect(item(w, "ca-beta").attributes("aria-expanded")).toBeUndefined();
    expect(item(w, "ca-root").attributes("href")).toBe("/e/prod/pki/cas/ca-root");
  });

  it("tags a CA-issuing intermediate 'Issues CAs', and no root or leaf-issuing CA", async () => {
    const tiers = [
      ca("ca-root", { kind: "ROOT", name: "root", pathLen: 3 }),
      ca("ca-mid", { parentCaId: "ca-root", pathLen: 1 }),
      ca("ca-svc", { parentCaId: "ca-mid", pathLen: 0 }),
      ca("ca-old", { parentCaId: "ca-root" }),
    ];
    const w = await mountTree(forestOf(tiers));
    const tagged = (id: string) => item(w, id).find('[data-testid="issues-cas-tag"]').exists();
    expect(tagged("ca-mid")).toBe(true);
    expect(item(w, "ca-mid").text()).toContain("Issues CAs");
    expect(tagged("ca-root")).toBe(false);
    expect(tagged("ca-svc")).toBe(false);
    // A server before CA tiers sends no pathLen.
    expect(tagged("ca-old")).toBe(false);
  });

  it("badges a KMS CA, and no wrapped one", async () => {
    const w = await mountTree(
      forestOf([ca("ca-root", { kind: "ROOT", name: "root" }), ca("ca-k", { parentCaId: "ca-root", custody: "KMS" })]),
    );
    expect(item(w, "ca-k").find('[data-testid="kms-tag"]').text()).toBe("KMS");
    expect(item(w, "ca-root").find('[data-testid="kms-tag"]').exists()).toBe(false);
  });

  it("uses a roving tabindex", async () => {
    const w = await mountTree(forestOf(cas));
    expect(stops(w)).toEqual(["ca-root"]);
    await press(w, "ca-root", "ArrowDown");
    expect(stops(w)).toEqual(["ca-alpha"]);
    expect(focused()).toBe("ca-alpha");
  });

  it("moves with Down, Up, Home and End", async () => {
    const w = await mountTree(forestOf(cas));
    await press(w, "ca-root", "End");
    expect(focused()).toBe("ca-beta");
    await press(w, "ca-beta", "ArrowUp");
    expect(focused()).toBe("ca-one");
    await press(w, "ca-one", "Home");
    expect(focused()).toBe("ca-root");
    await press(w, "ca-root", "ArrowUp");
    expect(focused()).toBe("ca-root");
  });

  it("expands and collapses with Right and Left, and walks to the parent and child", async () => {
    const w = await mountTree(forestOf(cas));
    await press(w, "ca-alpha", "ArrowLeft");
    expect(item(w, "ca-alpha").attributes("aria-expanded")).toBe("false");
    expect(w.find('[data-node-id="ca-one"]').exists()).toBe(false);
    await press(w, "ca-alpha", "ArrowLeft");
    expect(focused()).toBe("ca-root");
    await press(w, "ca-root", "ArrowRight");
    expect(focused()).toBe("ca-alpha");
    await press(w, "ca-alpha", "ArrowRight");
    expect(item(w, "ca-alpha").attributes("aria-expanded")).toBe("true");
    await press(w, "ca-alpha", "ArrowRight");
    expect(focused()).toBe("ca-one");
  });

  it("expands every sibling with *", async () => {
    const w = await mountTree(forestOf(cas));
    await press(w, "ca-alpha", "ArrowLeft");
    await press(w, "ca-root", "ArrowLeft");
    await press(w, "ca-root", "ArrowRight");
    expect(w.find('[data-node-id="ca-one"]').exists()).toBe(false);
    await press(w, "ca-alpha", "*");
    expect(w.find('[data-node-id="ca-one"]').exists()).toBe(true);
  });

  it("types ahead on names", async () => {
    const w = await mountTree(forestOf(cas));
    await press(w, "ca-root", "b");
    expect(focused()).toBe("ca-beta");
    await new Promise((resolve) => setTimeout(resolve, 700));
    await press(w, "ca-beta", "r");
    expect(focused()).toBe("ca-root");
  });

  it("types ahead on the visible text of special nodes", async () => {
    const roots = buildCaForest({
      cas: [
        ca("ca-zed", { kind: "EXTERNAL_INTERMEDIATE", parent: { type: "external", id: "ext-7" } }),
        kid("ca-zeta", "ca-gone"),
      ],
      externalCas: [],
      env: "prod",
      matches: () => true,
      hideFailed: false,
    }).roots;
    const w = await mountTree(roots);
    await press(w, "ext-7", "p");
    expect(focused()).toBe("unlinked:ca-gone");
    await new Promise((resolve) => setTimeout(resolve, 700));
    await press(w, "unlinked:ca-gone", "o");
    expect(focused()).toBe("ext-7");
  });

  it("describes position and ownership of each item", async () => {
    const w = await mountTree(forestOf(cas));
    expect(item(w, "ca-root").attributes("aria-setsize")).toBe("1");
    expect(item(w, "ca-root").attributes("aria-posinset")).toBe("1");
    expect(item(w, "ca-beta").attributes("aria-setsize")).toBe("2");
    expect(item(w, "ca-beta").attributes("aria-posinset")).toBe("2");
    const groupId = item(w, "ca-root").attributes("aria-owns")!;
    const group = w.get(`[id="${groupId}"]`);
    expect(group.attributes("role")).toBe("group");
    expect(group.attributes("aria-label")).toBe("Issued by root");
    expect(group.element.querySelector('[data-node-id="ca-alpha"]')).not.toBeNull();
    expect(item(w, "ca-beta").attributes("aria-owns")).toBeUndefined();
    await press(w, "ca-root", "ArrowLeft");
    expect(item(w, "ca-root").attributes("aria-owns")).toBeUndefined();
  });

  it("gives status and key columns room for their badges", () => {
    expect(TREE_COLUMNS).toContain("_9rem_11.5rem_");
  });

  it("leaves Enter on a link to the browser and toggles a node that is not a link", async () => {
    const w = await mountTree(forestOf(cas));
    const event = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    item(w, "ca-root").element.dispatchEvent(event);
    expect(event.defaultPrevented).toBe(false);

    const orphan = forestOf([kid("ca-a", "ca-gone")]);
    const w2 = await mountTree(orphan);
    await press(w2, "unlinked:ca-gone", "Enter");
    expect(w2.find('[data-node-id="ca-a"]').exists()).toBe(false);
    await press(w2, "unlinked:ca-gone", "Enter");
    expect(w2.find('[data-node-id="ca-a"]').exists()).toBe(true);
  });

  it("shows context nodes as links with a text tag", async () => {
    const roots = forestOf(
      [ca("ca-root", { kind: "ROOT" }), { ...kid("ca-x", "ca-root"), status: "REVOKED" }],
      (c) => c.status === "REVOKED",
    );
    const w = await mountTree(roots);
    expect(item(w, "ca-root").element.tagName).toBe("A");
    expect(item(w, "ca-root").text()).toContain("shown for context");
    expect(item(w, "ca-root").classes()).toContain("text-ink-2");
  });

  it("renders the special nodes explicitly", async () => {
    const w = await mountTree(forestOf([kid("ca-a", "ca-gone")]));
    expect(item(w, "unlinked:ca-gone").text()).toContain("Parent not in this list");
    expect(item(w, "unlinked:ca-gone").text()).toContain("ca-gone");
    const roots = buildCaForest({
      cas: [ca("ca-p", { kind: "EXTERNAL_INTERMEDIATE", parent: { type: "external", id: "ext-7" } })],
      externalCas: [],
      env: "prod",
      matches: () => true,
      hideFailed: false,
    }).roots;
    const w2 = await mountTree(roots);
    expect(item(w2, "ext-7").text()).toContain("Offline root");
    expect(item(w2, "ext-7").text()).toContain("details unavailable");
  });

  it("toggles with the chevron without navigating", async () => {
    const w = await mountTree(forestOf(cas));
    const chevron = w.get('[data-node-id="ca-root"]').element.parentElement!.querySelector<HTMLElement>(
      '[data-testid="tree-chevron"]',
    )!;
    expect(chevron.getAttribute("aria-hidden")).toBe("true");
    expect(chevron.getAttribute("tabindex")).toBe("-1");
    const event = new MouseEvent("click", { bubbles: true, cancelable: true });
    chevron.dispatchEvent(event);
    await flushPromises();
    expect(event.defaultPrevented).toBe(true);
    expect(w.find('[data-node-id="ca-alpha"]').exists()).toBe(false);
  });

  it("expands and collapses all", async () => {
    const w = await mountTree(forestOf(cas));
    (w.vm as unknown as { collapseAll: () => void }).collapseAll();
    await flushPromises();
    expect(w.findAll('[role="treeitem"]')).toHaveLength(1);
    (w.vm as unknown as { expandAll: () => void }).expandAll();
    await flushPromises();
    expect(w.findAll('[role="treeitem"]')).toHaveLength(4);
  });

  it("repairs focus after a collapse hides the focused item", async () => {
    const w = await mountTree(forestOf(cas));
    await press(w, "ca-alpha", "ArrowDown");
    expect(focused()).toBe("ca-one");
    // Collapsing the root from the pointer hides the focused item.
    (w.vm as unknown as { collapseAll: () => void }).collapseAll();
    await flushPromises();
    expect(stops(w)).toEqual(["ca-root"]);
    expect(focused()).toBe("ca-root");
  });

  it("repairs focus when Chromium blurs the item before removing it", async () => {
    const w = await mountTree(forestOf(cas));
    await press(w, "ca-alpha", "ArrowDown");
    expect(focused()).toBe("ca-one");
    // Chromium fires focusout (relatedTarget null) first, then removes the node.
    item(w, "ca-one").element.dispatchEvent(
      new FocusEvent("focusout", { bubbles: true, relatedTarget: null }),
    );
    (w.vm as unknown as { collapseAll: () => void }).collapseAll();
    await flushPromises();
    expect(focused()).toBe("ca-root");
  });

  it("repairs focus after a filter change", async () => {
    const w = await mountTree(forestOf(cas));
    await press(w, "ca-root", "End");
    expect(focused()).toBe("ca-beta");
    await w.setProps({ roots: forestOf(cas, (c) => c.caId === "ca-one") });
    await flushPromises();
    expect(w.find('[data-node-id="ca-beta"]').exists()).toBe(false);
    expect(focused()).toBe("ca-root");
    expect(stops(w)).toEqual(["ca-root"]);
  });

  it("writes collapse state and restores it per environment", async () => {
    const w = await mountTree(forestOf(cas));
    await press(w, "ca-alpha", "ArrowLeft");
    expect(JSON.parse(data.get(KEY)!)).toEqual({ prod: ["ca-alpha"] });
    w.unmount();
    const again = await mountTree(forestOf(cas));
    expect(again.find('[data-node-id="ca-one"]').exists()).toBe(false);
    again.unmount();
    const staging = await mountTree(forestOf(cas), "staging");
    expect(staging.find('[data-node-id="ca-one"]').exists()).toBe(true);
    await press(staging, "ca-root", "ArrowLeft");
    expect(JSON.parse(data.get(KEY)!)).toEqual({ prod: ["ca-alpha"], staging: ["ca-root"] });
  });

  it("prunes stored IDs that no longer exist", async () => {
    data.set(KEY, JSON.stringify({ prod: ["ca-alpha", "ca-deleted"], staging: ["ca-x"] }));
    await mountTree(forestOf(cas), "prod", ["ca-root", "ca-alpha", "ca-one", "ca-beta"]);
    expect(JSON.parse(data.get(KEY)!)).toEqual({ prod: ["ca-alpha"], staging: ["ca-x"] });
  });

  it("ignores malformed stored state and caps its size", async () => {
    data.set(KEY, "not json");
    const w = await mountTree(forestOf(cas));
    expect(w.findAll('[role="treeitem"]')).toHaveLength(4);
  });

  it("keeps the newest IDs and the current environment when over the cap", async () => {
    data.set(
      KEY,
      JSON.stringify({
        staging: Array.from({ length: 300 }, (_, i) => `ca-s${i}`),
        prod: Array.from({ length: 600 }, (_, i) => `ca-${i}`),
      }),
    );
    const w = await mountTree(forestOf(cas), "prod");
    await press(w, "ca-root", "ArrowLeft");
    // The collapse took effect in memory, uncapped.
    expect(item(w, "ca-root").attributes("aria-expanded")).toBe("false");
    const stored = JSON.parse(data.get(KEY)!) as Record<string, string[]>;
    expect(stored.prod).toHaveLength(500);
    expect(stored.prod).toContain("ca-root");
    expect(stored.staging ?? []).toHaveLength(0);
  });

  it("keeps another tab's changes to other environments", async () => {
    const w = await mountTree(forestOf(cas));
    data.set(KEY, JSON.stringify({ staging: ["ca-elsewhere"] }));
    await press(w, "ca-alpha", "ArrowLeft");
    expect(JSON.parse(data.get(KEY)!)).toEqual({ staging: ["ca-elsewhere"], prod: ["ca-alpha"] });
  });

  it("handles an environment named like an object property", async () => {
    for (const env of ["constructor", "__proto__", "toString"]) {
      const w = await mountTree(forestOf(cas), env);
      expect(w.findAll('[role="treeitem"]')).toHaveLength(4);
      await press(w, "ca-alpha", "ArrowLeft");
      expect(item(w, "ca-alpha").attributes("aria-expanded")).toBe("false");
      w.unmount();
      const again = await mountTree(forestOf(cas), env);
      expect(again.find('[data-node-id="ca-one"]').exists()).toBe(false);
      again.unmount();
    }
  });

  it("works when storage throws", async () => {
    installStorage(true);
    const w = await mountTree(forestOf(cas));
    await press(w, "ca-alpha", "ArrowLeft");
    expect(item(w, "ca-alpha").attributes("aria-expanded")).toBe("false");
  });
});
