<script setup lang="ts">
import { useQuery } from "@tanstack/vue-query";
import { computed } from "vue";
import StateBadge from "./StateBadge.vue";
import type { ConsumerSummary } from "../api/schemas";
import { useAppStore } from "../stores/app";

const props = defineProps<{ environment: string; removed?: readonly string[] }>();
const model = defineModel<string[]>({ required: true });
const store = useAppStore();

const { data, error } = useQuery({
  queryKey: computed(() => ["consumers", props.environment, "acl"]),
  queryFn: () =>
    store.requireApi().listConsumers({ environment: props.environment, status: ["ACTIVE", "RETIRED"] }),
});

// Only an enrolled, active consumer in the same environment can be newly
// granted, so the picker asks the service rather than encoding that rule here.
// A RETIRED consumer already in the ACL stays listed so it can be removed (the
// server accepts omitting an inert row); retired consumers not in it are hidden.
const selectable = computed(() =>
  (data.value?.consumers ?? []).filter(
    (consumer: ConsumerSummary) =>
      consumer.status === "ACTIVE" ||
      (consumer.status === "RETIRED" && model.value.includes(consumer.consumerId)),
  ),
);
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
