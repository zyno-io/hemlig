import { describe, expect, it } from "vitest";
import type { PkiCaSummary, PkiExternalCaSummary } from "./pki-schemas";
import { allNodeIds, buildCaForest, parentIds, visibleOrder, type TreeNode } from "./pki-tree";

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
const child = (caId: string, parentCaId: string, over: Partial<PkiCaSummary> = {}): PkiCaSummary =>
  ca(caId, { parentCaId, parent: { type: "ca", id: parentCaId }, ...over });
const ext = (over: Partial<PkiExternalCaSummary> = {}): PkiExternalCaSummary => ({
  extId: "ext-1",
  fingerprint: "ff",
  spkiSha256: "ab",
  subjectDn: "CN=Offline Root",
  subjectKeyIdentifier: "01",
  notAfter: "2036-01-01T00:00:00Z",
  dependents: [],
  environments: ["prod"],
  version: "v1",
  createdAt: "2026-11-01T00:00:00Z",
  crlState: "CURRENT",
  ...over,
});

const build = (
  cas: PkiCaSummary[],
  opts: {
    externalCas?: PkiExternalCaSummary[];
    matches?: (ca: PkiCaSummary) => boolean;
    hideFailed?: boolean;
  } = {},
) =>
  buildCaForest({
    cas,
    externalCas: opts.externalCas ?? [],
    env: "prod",
    matches: opts.matches ?? (() => true),
    hideFailed: opts.hideFailed ?? false,
  });
const shape = (nodes: readonly TreeNode[]): unknown[] =>
  nodes.map((n) => (n.children.length > 0 ? { [n.id]: shape(n.children) } : n.id));

describe("buildCaForest", () => {
  it("nests intermediates under a root", () => {
    const forest = build([child("ca-b", "ca-root"), ca("ca-root", { kind: "ROOT" }), child("ca-a", "ca-root")]);
    expect(shape(forest.roots)).toEqual([{ "ca-root": ["ca-a", "ca-b"] }]);
    expect(forest.matchCount).toBe(3);
    expect(forest.contextCount).toBe(0);
    expect(forest.roots[0]?.children[0]?.level).toBe(2);
  });

  it("renders three levels", () => {
    const forest = build([
      ca("ca-root", { kind: "ROOT" }),
      child("ca-mid", "ca-root"),
      child("ca-leaf", "ca-mid"),
    ]);
    expect(shape(forest.roots)).toEqual([{ "ca-root": [{ "ca-mid": ["ca-leaf"] }] }]);
    expect(forest.roots[0]?.children[0]?.children[0]?.level).toBe(3);
  });

  it("shows only this environment's CAs under an external root shared by two", () => {
    const shared = ext({ dependents: ["ca-a", "ca-other"], environments: ["prod", "staging"] });
    const forest = build([ca("ca-a", { kind: "EXTERNAL_INTERMEDIATE" })], { externalCas: [shared] });
    expect(shape(forest.roots)).toEqual([{ "ext-1": ["ca-a"] }]);
    expect(forest.roots[0]).toMatchObject({ kind: "external", context: true });
  });

  it("ignores an external root that is not used in this environment", () => {
    const other = ext({ dependents: ["ca-a"], environments: ["staging"] });
    const forest = build([ca("ca-a", { kind: "EXTERNAL_INTERMEDIATE" })], { externalCas: [other] });
    expect(shape(forest.roots)).toEqual(["ca-a"]);
  });

  it("prefers parent.type external over the dependents join, with an unavailable node", () => {
    const forest = build([ca("ca-a", { parent: { type: "external", id: "ext-9" } })]);
    expect(forest.roots[0]).toMatchObject({ id: "ext-9", kind: "external", refId: "ext-9" });
    expect(forest.roots[0]?.external).toBeUndefined();
  });

  it("puts a pending external intermediate at the top, tagged", () => {
    const forest = build([ca("ca-p", { kind: "EXTERNAL_INTERMEDIATE", status: "PENDING_CERTIFICATE" })]);
    expect(forest.roots[0]).toMatchObject({ id: "ca-p", awaitingSignature: true });
  });

  it("tags only a pending external intermediate as awaiting signature", () => {
    const forest = build([
      ca("ca-f", { kind: "EXTERNAL_INTERMEDIATE", status: "FAILED" }),
      ca("ca-p", { kind: "EXTERNAL_INTERMEDIATE", status: "PENDING_CERTIFICATE" }),
    ]);
    expect(forest.roots.map((n) => [n.id, n.awaitingSignature])).toEqual([
      ["ca-f", false],
      ["ca-p", true],
    ]);
  });

  it("labels special nodes with their visible text", () => {
    const forest = build([ca("ca-a", { parent: { type: "external", id: "ext-9" } }), child("ca-b", "ca-gone")]);
    expect(forest.roots.map((n) => n.label).sort()).toEqual([
      "Offline root ext-9",
      "Parent not in this list ca-gone",
    ]);
    const known = build([ca("ca-a", { parent: { type: "external", id: "ext-1" } })], {
      externalCas: [ext()],
    });
    expect(known.roots[0]?.label).toBe("Offline root CN=Offline Root");
  });

  it("turns a parent missing from the list into an unlinked node", () => {
    const forest = build([child("ca-a", "ca-gone")]);
    expect(forest.roots[0]).toMatchObject({
      id: "unlinked:ca-gone",
      kind: "unlinked",
      refId: "ca-gone",
      reason: "missing",
    });
    expect(shape(forest.roots)).toEqual([{ "unlinked:ca-gone": ["ca-a"] }]);
  });

  it("survives a parentCaId cycle", () => {
    const forest = build([child("ca-a", "ca-b"), child("ca-b", "ca-a")]);
    expect(allNodeIds(forest.roots).sort()).toEqual(["ca-a", "ca-b", "unlinked:ca-b"].sort());
    expect(forest.roots[0]).toMatchObject({ kind: "unlinked", reason: "cycle" });
  });

  it("keeps active ancestors as context for the Revoked filter", () => {
    const forest = build(
      [
        ca("ca-root", { kind: "ROOT" }),
        child("ca-mid", "ca-root"),
        child("ca-leaf", "ca-mid", { status: "REVOKED" }),
        child("ca-live", "ca-root"),
      ],
      { matches: (c) => c.status === "REVOKED" },
    );
    expect(shape(forest.roots)).toEqual([{ "ca-root": [{ "ca-mid": ["ca-leaf"] }] }]);
    expect(forest.matchCount).toBe(1);
    expect(forest.contextCount).toBe(2);
    expect(forest.roots[0]?.context).toBe(true);
    expect(forest.roots[0]?.children[0]?.children[0]?.context).toBe(false);
  });

  it("hides a revoked subtree completely under the Active filter", () => {
    const forest = build(
      [
        ca("ca-root", { kind: "ROOT" }),
        child("ca-dead", "ca-root", { status: "REVOKED" }),
        child("ca-dead-leaf", "ca-dead", { status: "REVOKED" }),
      ],
      { matches: (c) => c.status !== "REVOKED", externalCas: [ext({ dependents: ["ca-dead"] })] },
    );
    expect(shape(forest.roots)).toEqual(["ca-root"]);
    expect(forest.contextCount).toBe(0);
  });

  it("omits external and unlinked nodes with no match below them", () => {
    const forest = build([child("ca-a", "ca-gone", { status: "REVOKED" })], {
      matches: (c) => c.status !== "REVOKED",
    });
    expect(forest.roots).toEqual([]);
  });

  it("hides a FAILED CA with hideFailed", () => {
    const cas = [ca("ca-a"), ca("ca-f", { status: "FAILED" })];
    expect(shape(build(cas, { hideFailed: true }).roots)).toEqual(["ca-a"]);
    expect(shape(build(cas).roots)).toEqual(["ca-a", "ca-f"]);
  });

  it("sorts siblings by display name, else name", () => {
    const forest = build([
      ca("ca-1", { name: "zeta" }),
      ca("ca-2", { name: "alpha-name", displayName: "Zulu" }),
      ca("ca-3", { name: "mid" }),
    ]);
    expect(forest.roots.map((n) => n.label)).toEqual(["mid", "zeta", "Zulu"]);
  });
});

describe("tree helpers", () => {
  const forest = build([
    ca("ca-root", { kind: "ROOT" }),
    child("ca-a", "ca-root"),
    child("ca-a1", "ca-a"),
    child("ca-b", "ca-root"),
  ]);

  it("lists the keyboard order, skipping collapsed subtrees", () => {
    expect(visibleOrder(forest.roots, new Set()).map((n) => n.id)).toEqual([
      "ca-root",
      "ca-a",
      "ca-a1",
      "ca-b",
    ]);
    expect(visibleOrder(forest.roots, new Set(["ca-a"])).map((n) => n.id)).toEqual(["ca-root", "ca-a", "ca-b"]);
  });

  it("lists every node ID and each parent", () => {
    expect(allNodeIds(forest.roots)).toHaveLength(4);
    expect(parentIds(forest.roots).get("ca-a1")).toBe("ca-a");
    expect(parentIds(forest.roots).has("ca-root")).toBe(false);
  });
});
