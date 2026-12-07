<script setup lang="ts">
import { computed, useId } from "vue";
import type { TreeNode } from "../api/pki-tree";
import CaTreeCells from "./CaTreeCells.vue";
import { TREE_COLUMNS } from "./ca-tree-layout";

defineOptions({ name: "CaTreeItem" });

const props = defineProps<{
  node: TreeNode;
  env: string;
  collapsed: ReadonlySet<string>;
  focusedId: string | undefined;
  /** Siblings under the same parent, for aria-setsize. */
  setSize: number;
  /** 1-based place among them, for aria-posinset. */
  position: number;
}>();
defineEmits<{ toggle: [id: string] }>();

const ROW = `grid ${TREE_COLUMNS} items-center gap-x-3 px-3 py-2`;
const hasChildren = computed(() => props.node.children.length > 0);
const open = computed(() => hasChildren.value && !props.collapsed.has(props.node.id));
// The group is a sibling of its item (an anchor cannot contain it), so the
// item owns it explicitly.
const groupId = `ca-tree-group-${useId()}`;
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
        :aria-setsize="setSize"
        :aria-posinset="position"
        :aria-expanded="hasChildren ? open : undefined"
        :aria-owns="open ? groupId : undefined"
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
      :aria-setsize="setSize"
      :aria-posinset="position"
      :aria-expanded="hasChildren ? open : undefined"
      :aria-owns="open ? groupId : undefined"
      :tabindex="focusedId === node.id ? 0 : -1"
      :class="[ROW, 'border-t border-line text-ink-2']"
    >
      <CaTreeCells :node="node" />
    </span>
    <!-- Pointer-only: the arrow keys do the same for keyboard users. -->
    <button
      v-if="hasChildren"
      type="button"
      class="absolute top-2 flex h-6 w-5 items-center justify-center text-ink-2"
      :style="{ left: `${(node.level - 1) * 1.25 + 0.75}rem` }"
      aria-hidden="true"
      tabindex="-1"
      data-testid="tree-chevron"
      @mousedown.prevent
      @click.stop.prevent="$emit('toggle', node.id)"
    >{{ open ? "▾" : "▸" }}</button>
    <ul v-if="open" :id="groupId" role="group" :aria-label="`Issued by ${node.label}`">
      <CaTreeItem
        v-for="(child, index) in node.children"
        :key="child.id"
        :node="child"
        :env="env"
        :collapsed="collapsed"
        :focused-id="focusedId"
        :set-size="node.children.length"
        :position="index + 1"
        @toggle="$emit('toggle', $event)"
      />
    </ul>
  </li>
</template>
