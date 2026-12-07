<script setup lang="ts">
import { computed, ref } from "vue";
import type { ConsumerRetireResult } from "../api/schemas";
import { useGuardedMutation } from "../composables/useGuardedMutation";
import { useAppStore } from "../stores/app";
import MutationState from "./MutationState.vue";
import TypedConfirmDialog from "./TypedConfirmDialog.vue";

const MAX_REASON = 500;

const props = defineProps<{
  consumerId: string;
  /** Active identities that retiring will revoke. */
  activeIdentityCount: number;
}>();
const emit = defineEmits<{ retired: [result: ConsumerRetireResult]; close: [] }>();

const store = useAppStore();
const reason = ref("");
const trimmedReason = computed(() => reason.value.trim());
const reasonValid = computed(
  () => trimmedReason.value.length > 0 && trimmedReason.value.length <= MAX_REASON,
);

const retirement = useGuardedMutation<string, ConsumerRetireResult>({
  family: "consumer",
  mutate: (text, key) => store.requireApi().retireConsumer(props.consumerId, text, key),
});
const submitting = computed(() => retirement.phase.value.kind === "submitting");
// Once a request may have been applied, the reason it carried is fixed: a retry
// replays the same key and input.
const reasonLocked = computed(
  () => submitting.value || retirement.canRetry.value || retirement.result.value !== undefined,
);

const confirm = async (): Promise<void> => {
  if (submitting.value || !reasonValid.value || retirement.result.value !== undefined) {
    return;
  }
  const result = await (retirement.canRetry.value
    ? retirement.retry()
    : retirement.submit(trimmedReason.value));
  if (result !== undefined) {
    emit("retired", result);
  }
};
const retry = async (): Promise<void> => {
  const result = await retirement.retry();
  if (result !== undefined) {
    emit("retired", result);
  }
};
</script>

<template>
  <TypedConfirmDialog
    title="Retire this consumer?"
    :expected="consumerId"
    confirm-label="Retire consumer"
    :busy="submitting"
    :disabled="!reasonValid"
    @confirm="confirm"
    @cancel="emit('close')"
  >
    <p class="text-[13px] text-ink-2">
      Retiring {{ consumerId }} is permanent and cannot be undone.
    </p>
    <ul class="list-disc space-y-1 pl-5 text-[13px] text-ink-2" data-testid="retire-effects">
      <li data-testid="retire-identity-count">
        {{ activeIdentityCount }} active API identit{{ activeIdentityCount === 1 ? "y" : "ies" }}
        will be revoked immediately.
      </li>
      <li>Secret grants and agent access become inert. They are kept for audit, read-only.</li>
      <li>The consumer ID stays reserved and can never be enrolled again.</li>
    </ul>
    <label class="block">
      <span class="field-label">Reason (required, shown on the consumer)</span>
      <textarea
        v-model="reason"
        rows="3"
        :maxlength="MAX_REASON"
        :disabled="reasonLocked"
        class="input text-[13px]"
        data-testid="retire-reason"
      />
      <span class="field-hint" data-testid="retire-reason-count">
        {{ reason.length }}/{{ MAX_REASON }}
      </span>
    </label>
    <MutationState
      :phase="retirement.phase.value"
      :can-retry="retirement.canRetry.value"
      family="consumer"
      intent="retire this consumer"
      @retry="retry"
      @reload="retirement.reset()"
    />
  </TypedConfirmDialog>
</template>
