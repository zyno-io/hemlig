import { computed, ref, type ComputedRef } from "vue";

export const COLLAPSED_STORAGE_KEY = "hemlig.pki.ca-tree-collapsed";
/** The total across environments, so stored state can never grow without bound. */
const MAX_STORED_IDS = 500;

// A Map, so an environment named "constructor" or "__proto__" is just a key.
type Stored = ReadonlyMap<string, readonly string[]>;

/** The stored state, or undefined when storage is unavailable or unreadable. */
const read = (): Stored | undefined => {
  try {
    const raw = window.localStorage.getItem(COLLAPSED_STORAGE_KEY);
    if (raw === null) {
      return new Map();
    }
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return new Map();
    }
    const out = new Map<string, string[]>();
    for (const [env, ids] of Object.entries(parsed)) {
      if (Array.isArray(ids)) {
        out.set(env, ids.filter((id): id is string => typeof id === "string"));
      }
    }
    return out;
  } catch {
    return undefined;
  }
};

/** Persist within the cap: the current environment first, the newest IDs kept. */
const write = (state: Stored, current: string): void => {
  let budget = MAX_STORED_IDS;
  const capped: Record<string, string[]> = {};
  const ordered = [...state.entries()].sort(
    ([a], [b]) => Number(b === current) - Number(a === current),
  );
  for (const [env, ids] of ordered) {
    if (ids.length === 0 || budget <= 0) {
      continue;
    }
    const kept = ids.slice(-budget);
    Object.defineProperty(capped, env, {
      value: kept,
      enumerable: true,
      writable: true,
      configurable: true,
    });
    budget -= kept.length;
  }
  try {
    window.localStorage.setItem(COLLAPSED_STORAGE_KEY, JSON.stringify(capped));
  } catch {
    // Per-viewer convenience only.
  }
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
  // In memory the state is never capped: only what is persisted is.
  const state = ref<Stored>(read() ?? new Map());
  const collapsed = computed(() => new Set(state.value.get(env()) ?? []));
  const update = (change: (current: Set<string>) => void): void => {
    const name = env();
    // Re-read so another tab's changes to other environments are kept.
    const base = read() ?? state.value;
    const current = new Set(state.value.get(name) ?? base.get(name) ?? []);
    change(current);
    const next = new Map(base);
    next.set(name, [...current]);
    state.value = next;
    write(next, name);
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
      if ((state.value.get(env()) ?? []).some((id) => !keep.has(id))) {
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
