<script setup lang="ts">
import { computed } from "vue";
import { CA_KIND_SHORT_LABEL, daysUntil, isoDate, keyAlgorithmLabel } from "../api/pki-format";
import type { TreeNode } from "../api/pki-tree";
import StateBadge from "./StateBadge.vue";

// The columns of one tree row. The grid itself lives on the row element.
const props = defineProps<{ node: TreeNode }>();

const ca = computed(() => props.node.ca);
// A ROOT always signs CAs and its kind column says so, so the tag marks the delegated tiers.
const issuesCas = computed(() => ca.value !== undefined && ca.value.kind !== "ROOT" && (ca.value.pathLen ?? 0) >= 1);
const expiresSoon = computed(
  () =>
    ca.value?.notAfter !== undefined &&
    ca.value.status !== "REVOKED" &&
    daysUntil(ca.value.notAfter) < 30,
);
</script>

<template>
  <span class="min-w-0" :style="{ paddingLeft: `${(node.level - 1) * 1.25 + 1.25}rem` }">
    <template v-if="node.kind === 'ca' && ca">
      <span class="font-medium" :class="node.context ? '' : 'text-accent'">{{ node.label }}</span>
      <span v-if="node.context" class="tag ml-2">shown for context</span>
      <span v-if="issuesCas" class="tag ml-2" data-testid="issues-cas-tag">Issues CAs</span>
      <span v-if="ca.custody === 'KMS'" class="tag ml-2" data-testid="kms-tag">KMS</span>
      <span v-if="node.awaitingSignature" class="tag tag-warning ml-2">awaiting offline signature</span>
      <span v-if="ca.displayName" class="meta mono block">{{ ca.name }}</span>
    </template>
    <template v-else-if="node.kind === 'external'">
      <span class="font-medium">Offline root</span>
      <template v-if="node.external">
        <span class="meta mono block break-all">{{ node.external.subjectDn }}</span>
      </template>
      <template v-else>
        <span class="mono ml-2 text-[13px]">{{ node.refId }}</span>
        <span class="tag tag-warning ml-2">details unavailable</span>
      </template>
    </template>
    <template v-else>
      <span class="font-medium">Parent not in this list</span>
      <span v-if="node.reason === 'cycle'" class="tag tag-warning ml-2">parent loop</span>
      <span class="meta mono block">{{ node.refId }}</span>
    </template>
  </span>
  <span class="text-[13px] whitespace-nowrap">
    <template v-if="ca">{{ CA_KIND_SHORT_LABEL[ca.kind] ?? ca.kind }}</template>
    <template v-else-if="node.kind === 'external'">Offline root</template>
  </span>
  <span class="whitespace-nowrap">
    <StateBadge v-if="ca" :state="ca.status" />
    <StateBadge v-else-if="node.external" :state="node.external.crlState" />
  </span>
  <span class="text-[13px] whitespace-nowrap">
    <template v-if="ca">
      {{ keyAlgorithmLabel(ca.keyAlgorithm) }}
      <!-- The key's own state only matters when it differs from a working key. -->
      <StateBadge v-if="ca.keyState !== 'ACTIVE'" class="ml-1" :state="ca.keyState" />
    </template>
  </span>
  <span class="text-[13px] whitespace-nowrap">
    <template v-if="ca">
      <template v-if="ca.notAfter">
        <span :title="ca.notAfter">{{ isoDate(ca.notAfter) }}</span>
        <span v-if="expiresSoon" class="tag tag-warning ml-1">&lt;30 days</span>
      </template>
      <span v-else class="meta">not issued</span>
    </template>
    <template v-else-if="node.external?.crl?.nextUpdate">
      <span class="meta" :title="node.external.crl.nextUpdate">next {{ isoDate(node.external.crl.nextUpdate) }}</span>
    </template>
  </span>
</template>
