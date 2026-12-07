<script setup lang="ts">
import { useQuery } from "@tanstack/vue-query";
import { computed, ref, watch } from "vue";
import StateBadge from "./StateBadge.vue";
import type { ConsumerStatus, ConsumerSummary } from "../api/schemas";
import { useAppStore } from "../stores/app";

/** Pages read to collect every active consumer; past this the picker is truncated. */
const MAX_PAGES = 50;

const props = defineProps<{ environment: string; removed?: readonly string[] }>();
const model = defineModel<string[]>({ required: true });
const store = useAppStore();

// Only an enrolled, active consumer in the same environment can be newly
// granted, so the picker asks the service for ACTIVE consumers only (retired
// ones are never deleted and would otherwise crowd out the page).
const { data, error } = useQuery({
  queryKey: computed(() => ["consumers", props.environment, "acl"]),
  queryFn: async () => {
    const consumers: ConsumerSummary[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_PAGES; page += 1) {
      const result = await store
        .requireApi()
        .listConsumers({ environment: props.environment, status: ["ACTIVE"], cursor });
      consumers.push(...result.consumers);
      cursor = result.nextCursor;
      if (cursor === undefined) {
        return { consumers, truncated: false };
      }
    }
    return { consumers, truncated: true };
  },
});

const activeIds = computed(
  () => new Set((data.value?.consumers ?? []).map((consumer) => consumer.consumerId)),
);

// Existing members that are not in the active set may be RETIRED; each is read
// once by ID. A failed read leaves the member as a plain, removable row.
const memberStatus = ref<Record<string, ConsumerStatus | undefined>>({});
const requested = new Set<string>();
watch(
  [() => data.value, () => model.value],
  () => {
    if (data.value === undefined) {
      return;
    }
    for (const id of model.value) {
      if (activeIds.value.has(id) || requested.has(id)) {
        continue;
      }
      requested.add(id);
      void store
        .requireApi()
        .getConsumer(id)
        .then((detail) => {
          memberStatus.value = { ...memberStatus.value, [id]: detail.status };
        })
        .catch(() => undefined);
    }
  },
  { immediate: true },
);

// A RETIRED member stays listed so it can be removed (the server accepts
// omitting an inert row); retired consumers not in the ACL are never offered.
const selectable = computed<{ consumerId: string; status?: ConsumerStatus }[]>(() => [
  ...(data.value?.consumers ?? []).map((consumer) => ({
    consumerId: consumer.consumerId,
    status: consumer.status,
  })),
  ...model.value
    .filter((id) => data.value !== undefined && !activeIds.value.has(id))
    .map((id) => ({ consumerId: id, status: memberStatus.value[id] })),
]);
const toggle = (consumerId: string): void => {
  model.value = model.value.includes(consumerId)
    ? model.value.filter((id) => id !== consumerId)
    : [...model.value, consumerId];
};
</script>

<template>
  <div>
    <div class="flex items-baseline justify-between">
      <span class="field-label mb-0">Consumers with read access ({{ model.length }} of 40)</span>
    </div>

    <p v-if="error" class="field-error">
      The consumer list could not be loaded, so grants cannot be edited safely.
    </p>
    <p v-else-if="selectable.length === 0" class="field-hint">
      No active consumers are enrolled in {{ environment }}.
    </p>

    <ul v-else class="mt-2 space-y-2">
      <li v-for="consumer in selectable" :key="consumer.consumerId">
        <label class="flex items-center gap-2">
          <input
            type="checkbox"
            :checked="model.includes(consumer.consumerId)"
            :disabled="
              consumer.status === 'RETIRED'
                ? !model.includes(consumer.consumerId)
                : !model.includes(consumer.consumerId) && model.length >= 40
            "
            :data-testid="`acl-${consumer.consumerId}`"
            @change="toggle(consumer.consumerId)"
          />
          <span class="mono">{{ consumer.consumerId }}</span>
          <template v-if="consumer.status === 'RETIRED'">
            <StateBadge state="RETIRED" />
            <span class="field-hint mt-0" data-testid="acl-retired-hint">
              Retired: uncheck to remove it from the ACL.
            </span>
          </template>
        </label>
      </li>
    </ul>

    <p v-if="data?.truncated" class="field-hint" data-testid="acl-truncated">
      The consumer list is truncated; not every active consumer is shown.
    </p>

    <div v-if="removed && removed.length > 0" class="notice notice-warning mt-3">
      <p class="notice-title">
        Removing {{ removed.join(", ") }} does not delete anything on the consumer.
      </p>
      <p class="mt-1">
        Each removed consumer receives a REVOKED tombstone on its next reconciliation. The
        operator must delete the corresponding Kubernetes Secret.
      </p>
    </div>
  </div>
</template>
