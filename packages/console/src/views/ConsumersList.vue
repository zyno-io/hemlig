<script setup lang="ts">
import { computed, ref, watch } from "vue";
import ErrorNotice from "../components/ErrorNotice.vue";
import StateBadge from "../components/StateBadge.vue";
import { useCursorPages } from "../composables/useCursorPages";
import type { ConsumerStatus, ConsumerSummary } from "../api/schemas";
import { useAppStore } from "../stores/app";

const props = defineProps<{ env: string }>();
const store = useAppStore();

type ConsumerFilter = "active" | "retired" | "all";
const CONSUMER_FILTERS: readonly {
  id: ConsumerFilter;
  label: string;
  empty: string;
  /** Sent as the server-side `status` filter; omitted for All. */
  status?: readonly ConsumerStatus[];
}[] = [
  // No Failed tab: a failed enrollment deletes the consumer record, so nothing
  // writes FAILED on a consumer (it stays in the All tab and the status type).
  // Pending enrollments are in flight, not resting: they belong with Active.
  { id: "active", label: "Active", empty: "No active consumers.", status: ["ACTIVE", "PENDING"] },
  { id: "retired", label: "Retired", empty: "No retired consumers.", status: ["RETIRED"] },
  { id: "all", label: "All", empty: "No consumers are enrolled." },
];
const consumerFilter = ref<ConsumerFilter>("active");
const activeFilter = computed(
  () => CONSUMER_FILTERS.find((f) => f.id === consumerFilter.value) ?? CONSUMER_FILTERS[0]!,
);

const pages = useCursorPages<ConsumerSummary>(async (cursor) => {
  const page = await store.requireApi().listConsumers({
    environment: props.env,
    cursor,
    ...(activeFilter.value.status === undefined ? {} : { status: activeFilter.value.status }),
  });
  return { items: page.consumers, nextCursor: page.nextCursor };
});

const reload = (): void => {
  pages.reset();
  void pages.loadMore();
};
watch([() => props.env, consumerFilter], reload, { immediate: true });
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">Consumers in {{ env }}</h1>
      </div>
      <div class="page-actions">
        <button class="btn" :disabled="pages.loading.value" @click="reload">
          {{ pages.loading.value ? "Loading…" : "Refresh" }}
        </button>
        <RouterLink class="btn btn-primary" :to="{ name: 'consumer-new', params: { env } }">
          Enroll consumer
        </RouterLink>
      </div>
    </div>

    <div class="space-y-4">
      <div class="flex gap-1" role="group" aria-label="Consumer status">
        <button
          v-for="option in CONSUMER_FILTERS"
          :key="option.id"
          type="button"
          class="btn btn-sm"
          :class="consumerFilter === option.id ? 'bg-surface-3! text-ink!' : ''"
          :aria-pressed="consumerFilter === option.id"
          :data-testid="`consumer-filter-${option.id}`"
          @click="consumerFilter = option.id"
        >{{ option.label }}</button>
      </div>

      <ErrorNotice v-if="pages.error.value" :error="pages.error.value" />

      <div v-if="pages.items.value.length > 0" class="card overflow-x-auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>Consumer</th>
              <th>Status</th>
              <th>Active leaves</th>
              <th>Enrolled</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="consumer in pages.items.value" :key="consumer.consumerId">
              <td>
                <RouterLink
                  class="mono link"
                  :to="{ name: 'consumer', params: { env, consumerId: consumer.consumerId } }"
                >{{ consumer.consumerId }}</RouterLink>
                <div class="mono text-xs text-ink-3">{{ consumer.subjectUri }}</div>
              </td>
              <td><StateBadge :state="consumer.status" /></td>
              <td class="text-xs">{{ consumer.activeApiIdentityCount ?? "—" }}</td>
              <td class="mono text-xs text-ink-3">
                {{ consumer.createdAt }}
                <div v-if="consumer.status === 'RETIRED' && consumer.retiredAt" data-testid="retired-at">
                  Retired {{ consumer.retiredAt }}
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-else-if="pages.exhausted.value && !pages.loading.value && !pages.error.value" class="card">
        <div class="empty-state">
          <p class="empty-state-title" data-testid="consumer-filter-empty">
            {{ activeFilter.empty }}
          </p>
        </div>
      </div>

      <button
        v-if="!pages.exhausted.value && !pages.error.value"
        data-testid="consumers-load-more"
        class="btn"
        :disabled="pages.loading.value"
        @click="pages.loadMore()"
      >
        Load more
      </button>
    </div>
  </div>
</template>
