import type { PkiCaSummary, PkiExternalCaSummary } from "./pki-schemas";

/** Pure CA-hierarchy builder for the overview tree. No Vue in here. */

export type TreeNodeKind = "ca" | "external" | "unlinked";

export interface TreeNode {
  /** Unique within a forest: a `ca-` ID, an `ext-` ID, or `unlinked:<ca-id>`. */
  readonly id: string;
  readonly kind: TreeNodeKind;
  /** The visible name, used for sorting and type-ahead. */
  readonly label: string;
  /** 1-based depth, for `aria-level`. */
  readonly level: number;
  readonly ca?: PkiCaSummary;
  /** An `external` node whose details are in the external CA list. */
  readonly external?: PkiExternalCaSummary;
  /** An `external` node with no list entry, or an `unlinked` node's missing ID. */
  readonly refId?: string;
  /** An `unlinked` node: the parent is absent from the list, or sits in a loop. */
  readonly reason?: "missing" | "cycle";
  /** Shown only because a descendant matches. */
  readonly context: boolean;
  /** A pending or failed EXTERNAL_INTERMEDIATE with no known parent. */
  readonly awaitingSignature: boolean;
  readonly children: readonly TreeNode[];
}

export interface CaForest {
  readonly roots: readonly TreeNode[];
  readonly matchCount: number;
  readonly contextCount: number;
}

export interface BuildInput {
  readonly cas: readonly PkiCaSummary[];
  readonly externalCas: readonly PkiExternalCaSummary[];
  readonly env: string;
  readonly matches: (ca: PkiCaSummary) => boolean;
  readonly hideFailed: boolean;
}

const caLabel = (ca: PkiCaSummary): string => ca.displayName ?? ca.name;

const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const compareLabels = (a: string, b: string): number => compare(a.toLowerCase(), b.toLowerCase()) || compare(a, b);

interface Ref {
  readonly key: string;
  readonly kind: TreeNodeKind;
  readonly refId?: string;
  readonly reason?: "missing" | "cycle";
}

export const buildCaForest = (input: BuildInput): CaForest => {
  const { cas, env, matches, hideFailed } = input;
  const byId = new Map(cas.map((ca) => [ca.caId, ca] as const));
  // Only offline roots used in this environment; only this environment's CAs.
  const externals = input.externalCas.filter((ext) => ext.environments.includes(env));
  const externalById = new Map(externals.map((ext) => [ext.extId, ext] as const));
  const externalByDependent = new Map<string, PkiExternalCaSummary>();
  for (const ext of externals) {
    for (const dependent of ext.dependents) {
      externalByDependent.set(dependent, ext);
    }
  }

  const parentRef = (ca: PkiCaSummary): Ref | undefined => {
    if (ca.parentCaId !== undefined && ca.parentCaId !== ca.caId) {
      return byId.has(ca.parentCaId)
        ? { key: ca.parentCaId, kind: "ca" }
        : {
            key: `unlinked:${ca.parentCaId}`,
            kind: "unlinked",
            refId: ca.parentCaId,
            reason: "missing",
          };
    }
    if (ca.parent?.type === "external") {
      return { key: ca.parent.id, kind: "external", refId: ca.parent.id };
    }
    const dependentOf = externalByDependent.get(ca.caId);
    if (dependentOf !== undefined) {
      return { key: dependentOf.extId, kind: "external", refId: dependentOf.extId };
    }
    return undefined;
  };

  const parents = new Map<string, Ref | undefined>();
  for (const ca of cas) {
    parents.set(ca.caId, parentRef(ca));
  }
  // Break any parentCaId loop: its lowest ID is shown under an unlinked node.
  const settled = new Set<string>();
  for (const ca of cas) {
    const path: string[] = [];
    const onPath = new Set<string>();
    let current: string | undefined = ca.caId;
    while (current !== undefined && !settled.has(current)) {
      if (onPath.has(current)) {
        const loop = path.slice(path.indexOf(current)).sort(compare);
        const breakAt = loop[0]!;
        const parentId = parents.get(breakAt)?.key ?? breakAt;
        parents.set(breakAt, {
          key: `unlinked:${parentId}`,
          kind: "unlinked",
          refId: parentId,
          reason: "cycle",
        });
        break;
      }
      onPath.add(current);
      path.push(current);
      const next: Ref | undefined = parents.get(current);
      current = next?.kind === "ca" ? next.key : undefined;
    }
    for (const id of path) {
      settled.add(id);
    }
  }

  const isMatch = (ca: PkiCaSummary): boolean =>
    matches(ca) && !(hideFailed && ca.status === "FAILED");
  const matched = cas.filter(isMatch);

  // Every ancestor of a match is kept, as context.
  const keptCas = new Set<string>();
  const keptOthers = new Map<string, Ref>();
  for (const ca of matched) {
    let current: PkiCaSummary | undefined = ca;
    while (current !== undefined && !keptCas.has(current.caId)) {
      keptCas.add(current.caId);
      const ref: Ref | undefined = parents.get(current.caId);
      if (ref === undefined) {
        break;
      }
      if (ref.kind === "ca") {
        current = byId.get(ref.key);
      } else {
        keptOthers.set(ref.key, ref);
        break;
      }
    }
  }
  const matchIds = new Set(matched.map((ca) => ca.caId));

  const childrenOf = new Map<string, PkiCaSummary[]>();
  const topCas: PkiCaSummary[] = [];
  for (const ca of cas) {
    if (!keptCas.has(ca.caId)) {
      continue;
    }
    const ref = parents.get(ca.caId);
    if (ref === undefined) {
      topCas.push(ca);
    } else {
      const list = childrenOf.get(ref.key) ?? [];
      list.push(ca);
      childrenOf.set(ref.key, list);
    }
  }

  const caNode = (ca: PkiCaSummary, level: number): TreeNode => ({
    id: ca.caId,
    kind: "ca",
    label: caLabel(ca),
    level,
    ca,
    context: !matchIds.has(ca.caId),
    awaitingSignature:
      ca.kind === "EXTERNAL_INTERMEDIATE" &&
      ca.status === "PENDING_CERTIFICATE" &&
      parents.get(ca.caId) === undefined,
    children: sortNodes(
      (childrenOf.get(ca.caId) ?? []).map((child) => caNode(child, level + 1)),
    ),
  });
  const refNode = (ref: Ref): TreeNode => {
    const children = sortNodes(
      (childrenOf.get(ref.key) ?? []).map((child) => caNode(child, 2)),
    );
    if (ref.kind === "external") {
      const external = externalById.get(ref.key);
      return {
        id: ref.key,
        kind: "external",
        label: `Offline root ${external?.subjectDn ?? ref.key}`,
        level: 1,
        ...(external === undefined ? { refId: ref.key } : { external }),
        context: true,
        awaitingSignature: false,
        children,
      };
    }
    return {
      id: ref.key,
      kind: "unlinked",
      label: `Parent not in this list ${ref.refId ?? ref.key}`,
      level: 1,
      ...(ref.refId === undefined ? {} : { refId: ref.refId }),
      ...(ref.reason === undefined ? {} : { reason: ref.reason }),
      context: true,
      awaitingSignature: false,
      children,
    };
  };

  const roots = sortNodes([
    ...topCas.map((ca) => caNode(ca, 1)),
    ...[...keptOthers.values()].map(refNode),
  ]);
  const contextCount = keptCas.size - matchIds.size;
  return { roots, matchCount: matchIds.size, contextCount };
};

function sortNodes(nodes: TreeNode[]): TreeNode[] {
  return nodes.sort((a, b) => compareLabels(a.label, b.label) || compare(a.id, b.id));
}

/** The nodes a keyboard user can reach: depth-first, skipping collapsed subtrees. */
export const visibleOrder = (
  roots: readonly TreeNode[],
  collapsed: ReadonlySet<string>,
): TreeNode[] => {
  const out: TreeNode[] = [];
  const walk = (nodes: readonly TreeNode[]): void => {
    for (const node of nodes) {
      out.push(node);
      if (!collapsed.has(node.id)) {
        walk(node.children);
      }
    }
  };
  walk(roots);
  return out;
};

/** Every node ID in the forest, so stored collapse state can be pruned. */
export const allNodeIds = (roots: readonly TreeNode[]): string[] => {
  const out: string[] = [];
  const walk = (nodes: readonly TreeNode[]): void => {
    for (const node of nodes) {
      out.push(node.id);
      walk(node.children);
    }
  };
  walk(roots);
  return out;
};

/** The ID of each node's parent, for focus repair and the Left key. */
export const parentIds = (roots: readonly TreeNode[]): Map<string, string> => {
  const out = new Map<string, string>();
  const walk = (nodes: readonly TreeNode[], parent?: string): void => {
    for (const node of nodes) {
      if (parent !== undefined) {
        out.set(node.id, parent);
      }
      walk(node.children, node.id);
    }
  };
  walk(roots);
  return out;
};
