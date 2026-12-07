<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from "vue";
import { parentIds, visibleOrder, type TreeNode } from "../api/pki-tree";
import { useCollapsedNodes } from "../composables/useCollapsedNodes";
import CaTreeItem from "./CaTreeItem.vue";
import { TREE_COLUMNS } from "./ca-tree-layout";

// A WAI-ARIA APG navigation tree. Columns are visual only (the header is
// aria-hidden); the flat view keeps real table semantics.
const props = defineProps<{
  env: string;
  roots: readonly TreeNode[];
  /** Every node of the unfiltered tree: stored collapse state is pruned to it. */
  knownIds?: readonly string[] | undefined;
}>();

const nodes = useCollapsedNodes(() => props.env);
const collapsed = nodes.collapsed;

watch(
  () => props.knownIds,
  (known) => {
    if (known !== undefined) {
      nodes.prune(known);
    }
  },
  { immediate: true },
);

const order = computed(() => visibleOrder(props.roots, collapsed.value));
const parents = computed(() => parentIds(props.roots));
const parentNodes = computed(() => {
  const ids: string[] = [];
  const walk = (list: readonly TreeNode[]): void => {
    for (const node of list) {
      if (node.children.length > 0) {
        ids.push(node.id);
        walk(node.children);
      }
    }
  };
  walk(props.roots);
  return ids;
});

const root = ref<HTMLElement | null>(null);
const focusedId = ref<string | undefined>();
// Roving tabindex: exactly one item is a tab stop.
const tabStop = computed(() =>
  order.value.some((n) => n.id === focusedId.value) ? focusedId.value : order.value[0]?.id,
);
// Whether focus was inside the tree before the DOM patch. Chromium fires
// focusout (relatedTarget null) before it removes a focused item, so a
// focusin/focusout flag cannot tell a removal from a real blur.
let hadFocus = false;
watch(
  [order, parents],
  () => {
    hadFocus = root.value?.contains(document.activeElement) ?? false;
  },
  { flush: "pre" },
);

const itemElement = (id: string): HTMLElement | undefined =>
  [...(root.value?.querySelectorAll<HTMLElement>("[role=treeitem]") ?? [])].find(
    (el) => el.dataset.nodeId === id,
  );

const focusNode = async (id: string | undefined): Promise<void> => {
  if (id === undefined) {
    return;
  }
  focusedId.value = id;
  await nextTick();
  itemElement(id)?.focus();
};

const onFocusIn = (event: FocusEvent): void => {
  const id = (event.target as HTMLElement).closest<HTMLElement>("[role=treeitem]")?.dataset.nodeId;
  if (id !== undefined) {
    focusedId.value = id;
  }
};

// Focus repair: when the focused item disappears (filter or collapse), move to
// its nearest visible ancestor, else the first item.
let previousParents = new Map<string, string>();
watch(
  [order, parents],
  ([visible, nextParents]) => {
    const ids = new Set(visible.map((n) => n.id));
    const current = focusedId.value;
    if (current !== undefined && !ids.has(current)) {
      let candidate: string | undefined = previousParents.get(current);
      while (candidate !== undefined && !ids.has(candidate)) {
        candidate = previousParents.get(candidate);
      }
      const target = candidate ?? visible[0]?.id;
      focusedId.value = target;
      if (hadFocus) {
        void focusNode(target);
      }
    }
    previousParents = nextParents;
  },
  { immediate: true, flush: "post" },
);

const nodeById = (id: string): TreeNode | undefined => order.value.find((n) => n.id === id);
const isOpen = (node: TreeNode): boolean => node.children.length > 0 && !collapsed.value.has(node.id);

let typed = "";
let typedTimer: ReturnType<typeof setTimeout> | undefined;
onBeforeUnmount(() => clearTimeout(typedTimer));

const onKeydown = (event: KeyboardEvent): void => {
  if (event.ctrlKey || event.metaKey || event.altKey) {
    return;
  }
  const item = (event.target as HTMLElement).closest<HTMLElement>("[role=treeitem]");
  const id = item?.dataset.nodeId;
  const node = id === undefined ? undefined : nodeById(id);
  if (node === undefined) {
    return;
  }
  const list = order.value;
  const index = list.indexOf(node);
  const handled = (): void => event.preventDefault();
  switch (event.key) {
    case "ArrowDown":
      handled();
      void focusNode(list[Math.min(index + 1, list.length - 1)]?.id);
      return;
    case "ArrowUp":
      handled();
      void focusNode(list[Math.max(index - 1, 0)]?.id);
      return;
    case "Home":
      handled();
      void focusNode(list[0]?.id);
      return;
    case "End":
      handled();
      void focusNode(list[list.length - 1]?.id);
      return;
    case "ArrowRight":
      handled();
      if (node.children.length > 0) {
        if (isOpen(node)) {
          void focusNode(node.children[0]?.id);
        } else {
          nodes.expand([node.id]);
        }
      }
      return;
    case "ArrowLeft": {
      handled();
      if (isOpen(node)) {
        nodes.collapse([node.id]);
      } else {
        void focusNode(parents.value.get(node.id));
      }
      return;
    }
    case "Enter":
      // A CA is a link: let the browser follow it. Other nodes toggle.
      if (node.kind !== "ca" && node.children.length > 0) {
        handled();
        nodes.toggle(node.id);
      }
      return;
    case "*": {
      handled();
      const parentId = parents.value.get(node.id);
      const siblings = parentId === undefined ? props.roots : (nodeLookup(parentId)?.children ?? []);
      nodes.expand(siblings.filter((s) => s.children.length > 0).map((s) => s.id));
      return;
    }
    default:
      if (event.key.length === 1 && event.key !== " ") {
        handled();
        typeAhead(event.key, index);
      }
  }
};

const nodeLookup = (id: string): TreeNode | undefined => {
  const walk = (list: readonly TreeNode[]): TreeNode | undefined => {
    for (const n of list) {
      if (n.id === id) {
        return n;
      }
      const found = walk(n.children);
      if (found !== undefined) {
        return found;
      }
    }
    return undefined;
  };
  return walk(props.roots);
};

const typeAhead = (key: string, from: number): void => {
  clearTimeout(typedTimer);
  const repeated = typed.length > 0 && [...typed].every((c) => c === key.toLowerCase());
  typed += key.toLowerCase();
  typedTimer = setTimeout(() => (typed = ""), 600);
  const prefix = repeated ? key.toLowerCase() : typed;
  const list = order.value;
  for (let step = repeated || typed.length === 1 ? 1 : 0; step <= list.length; step++) {
    const candidate = list[(from + step) % list.length];
    if (candidate?.label.toLowerCase().startsWith(prefix)) {
      void focusNode(candidate.id);
      return;
    }
  }
};

defineExpose({ expandAll: () => nodes.expand(parentNodes.value), collapseAll: () => nodes.collapse(parentNodes.value) });
</script>

<template>
  <div>
    <div class="overflow-x-auto">
      <div class="min-w-[62rem]">
        <div
          :class="['grid gap-x-3 px-3 pb-1 text-[12px] text-ink-3', TREE_COLUMNS]"
          aria-hidden="true"
        >
          <span class="pl-5">Name</span>
          <span>Kind</span>
          <span>Status</span>
          <span>Key</span>
          <span>Expires</span>
        </div>
        <ul
          ref="root"
          role="tree"
          :aria-label="`Certificate authorities in ${env}`"
          @focusin="onFocusIn"
          @keydown="onKeydown"
        >
          <CaTreeItem
            v-for="(node, index) in roots"
            :key="node.id"
            :node="node"
            :env="env"
            :collapsed="collapsed"
            :focused-id="tabStop"
            :set-size="roots.length"
            :position="index + 1"
            @toggle="nodes.toggle"
          />
        </ul>
      </div>
    </div>
  </div>
</template>
