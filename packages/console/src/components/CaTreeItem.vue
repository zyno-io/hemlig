<script setup lang="ts">
import type { TreeNode } from "../api/pki-tree";
import CaTreeCells from "./CaTreeCells.vue";

defineOptions({ name: "CaTreeItem" });

const props = defineProps<{
  node: TreeNode;
  env: string;
  collapsed: ReadonlySet<string>;
  focusedId: string | undefined;
}>();
defineEmits<{ toggle: [id: string] }>();

/** The row grid: shared with the header in CaTree. */
const ROW = "grid grid-cols-[minmax(16rem,1fr)_11rem_7rem_9rem_10rem] items-center gap-x-3 px-3 py-2";
const isOpen = (): boolean => props.node.children.length > 0 && !props.collapsed.has(props.node.id);
</script>

<template>
  <li role="none" class="relative">
    <RouterLink
      v-if="node.kind === 'ca'"
      v-slot="{ href, navigate }"
      custom
      :to="{ name: 'pki-ca', params: { env, caId: node.id } }"
    >
      <a
        role="treeitem"
        :href="href"
        :data-node-id="node.id"
        :aria-level="node.level"
        :aria-expanded="node.children.length > 0 ? isOpen() : undefined"
        :tabindex="focusedId === node.id ? 0 : -1"
        :class="[ROW, 'border-t border-line hover:bg-surface-2', node.context ? 'text-ink-2' : '']"
        @click="navigate"
      >
        <CaTreeCells :node="node" />
      </a>
    </RouterLink>
    <span
      v-else
      role="treeitem"
      :data-node-id="node.id"
      :aria-level="node.level"
      :aria-expanded="node.children.length > 0 ? isOpen() : undefined"
      :tabindex="focusedId === node.id ? 0 : -1"
      :class="[ROW, 'border-t border-line text-ink-2']"
    >
      <CaTreeCells :node="node" />
    </span>
    <!-- Pointer-only: the arrow keys do the same for keyboard users. -->
    <button
      v-if="node.children.length > 0"
      type="button"
      class="absolute top-2 flex h-6 w-5 items-center justify-center text-ink-2"
      :style="{ left: `${(node.level - 1) * 1.25 + 0.75}rem` }"
      aria-hidden="true"
      tabindex="-1"
      data-testid="tree-chevron"
      @mousedown.prevent
      @click.stop.prevent="$emit('toggle', node.id)"
    >{{ isOpen() ? "▾" : "▸" }}</button>
    <ul v-if="node.children.length > 0 && isOpen()" role="group">
      <CaTreeItem
        v-for="child in node.children"
        :key="child.id"
        :node="child"
        :env="env"
        :collapsed="collapsed"
        :focused-id="focusedId"
        @toggle="$emit('toggle', $event)"
      />
    </ul>
  </li>
</template>
