import { computed, ref, type ComputedRef } from "vue";

export const COLLAPSED_STORAGE_KEY = "hemlig.pki.ca-tree-collapsed";
/** The total across environments, so stored state can never grow without bound. */
const MAX_STORED_IDS = 500;

type Stored = Record<string, string[]>;

const read = (): Stored => {
  try {
    const raw = window.localStorage.getItem(COLLAPSED_STORAGE_KEY);
    if (raw === null) {
      return {};
    }
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return {};
    }
    const out: Stored = {};
    for (const [env, ids] of Object.entries(parsed)) {
      if (Array.isArray(ids)) {
        out[env] = ids.filter((id): id is string => typeof id === "string");
      }
    }
    return out;
  } catch {
    return {};
  }
};

const write = (state: Stored): Stored => {
  let budget = MAX_STORED_IDS;
  const capped: Stored = {};
  for (const [env, ids] of Object.entries(state)) {
    if (ids.length === 0 || budget <= 0) {
      continue;
    }
    capped[env] = ids.slice(0, budget);
    budget -= capped[env]!.length;
  }
  try {
    window.localStorage.setItem(COLLAPSED_STORAGE_KEY, JSON.stringify(capped));
  } catch {
    // Per-viewer convenience only.
  }
  return capped;
};

export interface CollapsedNodes {
  readonly collapsed: ComputedRef<ReadonlySet<string>>;
  toggle: (id: string) => void;
  expand: (ids: readonly string[]) => void;
  collapse: (ids: readonly string[]) => void;
  /** Forget IDs that are not in `known`: the unfiltered tree of this environment. */
  prune: (known: readonly string[]) => void;
}

/**
 * Collapsed tree nodes, remembered per environment in this browser. Nodes are
 * expanded by default, so a new CA is never hidden. Storage may be unavailable.
 */
export const useCollapsedNodes = (env: () => string): CollapsedNodes => {
  const state = ref<Stored>(read());
  const collapsed = computed(() => new Set(state.value[env()] ?? []));
  const update = (change: (current: Set<string>) => void): void => {
    const current = new Set(state.value[env()] ?? []);
    change(current);
    state.value = write({ ...state.value, [env()]: [...current] });
  };
  return {
    collapsed,
    toggle: (id) =>
      update((current) => {
        if (!current.delete(id)) {
          current.add(id);
        }
      }),
    expand: (ids) =>
      update((current) => {
        for (const id of ids) {
          current.delete(id);
        }
      }),
    collapse: (ids) =>
      update((current) => {
        for (const id of ids) {
          current.add(id);
        }
      }),
    prune: (known) => {
      const keep = new Set(known);
      const stored = state.value[env()] ?? [];
      if (stored.some((id) => !keep.has(id))) {
        update((current) => {
          for (const id of [...current]) {
            if (!keep.has(id)) {
              current.delete(id);
            }
          }
        });
      }
    },
  };
};
