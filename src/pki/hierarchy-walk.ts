import type { PkiRepository } from "../repositories/pki";
import { MAX_HEMLIG_ANCESTORS } from "./hierarchy-model";
import type { CaRecord } from "./types";

const walkConcurrency = 8;

export const mapLimit = async <T>(
  items: readonly T[],
  limit: number,
  work: (item: T) => Promise<void>,
): Promise<void> => {
  let next = 0;
  const worker = async (): Promise<void> => {
    for (let index = next++; index < items.length; index = next++) {
      await work(items[index] as T);
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, worker),
  );
};

export interface DescendantWalkDeps {
  readonly pki: Pick<PkiRepository, "queryDirectory" | "getCa">;
  /** The system flip of a child under a REVOKED parent; undefined when the child changed meanwhile. */
  readonly flip: (
    child: CaRecord,
    parent: CaRecord,
  ) => Promise<CaRecord | undefined>;
}

export interface DescendantWalkResult {
  revokedCaIds: string[];
  remaining: string[];
}

/**
 * Flips every Hemlig descendant of a REVOKED CA, level by level. Best effort: the ancestor checks at issuance are the
 * security boundary, and the maintenance pass finishes whatever this walk misses.
 *
 * It reads the environment's directory once and builds a children map from `parentCaId`. Each level flips the ACTIVE or
 * RETIRED children of the level above, then descends into every REVOKED child, including ones revoked earlier, because
 * they can still have ACTIVE children. The visited set and the depth cap stop a malformed record from looping.
 */
export const revokeDescendantsOf = async (
  deps: DescendantWalkDeps,
  root: CaRecord,
): Promise<DescendantWalkResult> => {
  const childrenOf = new Map<string, string[]>();
  try {
    const items = await deps.pki.queryDirectory("PKI_CAS", {
      sortPrefix: `${root.environment}#`,
    });
    for (const item of items) {
      if (typeof item.parentCaId === "string") {
        const siblings = childrenOf.get(item.parentCaId) ?? [];
        siblings.push(String(item.caId));
        childrenOf.set(item.parentCaId, siblings);
      }
    }
  } catch {
    return { revokedCaIds: [], remaining: ["<unknown>"] };
  }

  const revokedCaIds: string[] = [];
  const remaining: string[] = [];
  const visited = new Set<string>([root.caId]);
  let level: CaRecord[] = [root];

  for (
    let depth = 0;
    depth < MAX_HEMLIG_ANCESTORS && level.length > 0;
    depth += 1
  ) {
    const next: CaRecord[] = [];
    const work = level.flatMap((parent) =>
      (childrenOf.get(parent.caId) ?? [])
        .filter((id) => !visited.has(id))
        .map((id) => ({ id, parent })),
    );
    for (const { id } of work) {
      visited.add(id);
    }
    await mapLimit(work, walkConcurrency, async ({ id, parent }) => {
      try {
        let child = await deps.pki.getCa(id);
        if (child === undefined || child.parentCaId !== parent.caId) {
          return;
        }
        if (child.status === "ACTIVE" || child.status === "RETIRED") {
          try {
            await deps.flip(child, parent);
          } catch {
            // Classified from the reread below.
          }
          child = await deps.pki.getCa(id);
        }
        if (child?.status === "REVOKED") {
          revokedCaIds.push(id);
          next.push(child);
        } else if (child?.status === "ACTIVE" || child?.status === "RETIRED") {
          remaining.push(id);
        }
      } catch {
        // A failed read: the child is unknown, so the walk is incomplete and maintenance finishes it.
        remaining.push(id);
      }
    });
    level = next;
  }
  return { revokedCaIds: revokedCaIds.sort(), remaining: remaining.sort() };
};
