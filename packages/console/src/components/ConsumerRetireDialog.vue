<script setup lang="ts">
import { useQueryClient } from "@tanstack/vue-query";
import { computed, onMounted, ref } from "vue";
import { ApiError } from "../api/errors";
import { markEnvCertificatesStale } from "../api/pki-query";
import type { PkiLeafRevocationReason } from "../api/pki-schemas";
import type { ConsumerRetireResult } from "../api/schemas";
import { useGuardedMutation } from "../composables/useGuardedMutation";
import { useAppStore } from "../stores/app";
import MutationState from "./MutationState.vue";
import TypedConfirmDialog from "./TypedConfirmDialog.vue";

const MAX_REASON = 500;
/** CLI parity (`pki consumer revoke-certificates`): the server revokes in batches. */
const MAX_PKI_ATTEMPTS = 20;
/** Pages read to count issued certificates; beyond this the count is a lower bound. */
const MAX_COUNT_PAGES = 3;

export interface PkiRevokeSummary {
  readonly revoked: number;
  readonly alreadyRevoked: number;
}

const props = defineProps<{
  consumerId: string;
  /** Active identities that retiring will revoke. */
  activeIdentityCount: number;
  /** The consumer is already retired: this re-runs retirement to revoke what is left. */
  finish?: boolean;
  /** Pre-fills the reason (the stored one when finishing). */
  initialReason?: string;
}>();
const emit = defineEmits<{
  /** The consumer is retired; the parent refreshes but the dialog may still have work. */
  retired: [result: ConsumerRetireResult];
  /** Everything the operator asked for finished; carries the PKI result when requested. */
  done: [pki: PkiRevokeSummary | undefined];
  close: [];
}>();

const store = useAppStore();
const queryClient = useQueryClient();
const reason = ref(props.initialReason ?? "");
const trimmedReason = computed(() => reason.value.trim());
const reasonValid = computed(
  () => trimmedReason.value.length > 0 && trimmedReason.value.length <= MAX_REASON,
);

const retirement = useGuardedMutation<string, ConsumerRetireResult>({
  family: "consumer",
  mutate: (text, key) => store.requireApi().retireConsumer(props.consumerId, text, key),
});
const submitting = computed(() => retirement.phase.value.kind === "submitting");
const retireDone = computed(() => retirement.result.value !== undefined);
// Once a request may have been applied, the reason it carried is fixed: a retry
// replays the same key and input.
const reasonLocked = computed(
  () => submitting.value || retirement.canRetry.value || retireDone.value,
);

// Issued PKI certificates are not touched by retirement; the console revokes
// them as a separate, opt-in step.
const certCount = ref<
  | { readonly kind: "loading" }
  | { readonly kind: "known"; readonly count: number; readonly atLeast: boolean }
  | { readonly kind: "unknown" }
>({ kind: "loading" });
const revokePki = ref(false);
const compromised = ref(false);
const pkiReason = computed<PkiLeafRevocationReason>(() =>
  compromised.value ? "keyCompromise" : "cessationOfOperation",
);

onMounted(async () => {
  try {
    let count = 0;
    let cursor: string | undefined;
    let more = false;
    for (let page = 0; page < MAX_COUNT_PAGES; page += 1) {
      const result = await store
        .requireApi()
        .listConsumerPkiCertificates(props.consumerId, { cursor });
      count += result.certificates.filter((cert) => cert.status === "ISSUED").length;
      cursor = result.nextCursor;
      more = cursor !== undefined;
      if (!more) {
        break;
      }
    }
    certCount.value = { kind: "known", count, atLeast: more };
  } catch {
    certCount.value = { kind: "unknown" };
  }
});

const pkiState = ref<
  | { readonly kind: "idle" }
  | { readonly kind: "running" }
  | { readonly kind: "done"; readonly summary: PkiRevokeSummary }
  | { readonly kind: "failed"; readonly error: unknown }
>({ kind: "idle" });
let pkiKey = crypto.randomUUID();
const pkiRunning = computed(() => pkiState.value.kind === "running");
const pkiFailure = computed(() => {
  const state = pkiState.value;
  if (state.kind !== "failed") {
    return undefined;
  }
  return state.error instanceof ApiError
    ? { forbidden: state.error.status === 403, message: state.error.message }
    : { forbidden: false, message: "The request did not reach Hemlig." };
});

const runPki = async (): Promise<boolean> => {
  pkiState.value = { kind: "running" };
  try {
    let revoked = 0;
    let alreadyRevoked = 0;
    let complete = false;
    for (let attempt = 0; attempt < MAX_PKI_ATTEMPTS && !complete; attempt += 1) {
      const response = await store
        .requireApi()
        .revokeConsumerPkiCertificates(props.consumerId, { reason: pkiReason.value }, pkiKey);
      // An incomplete run leaves no replay record, so a rerun reports earlier
      // revocations as already revoked.
      alreadyRevoked = Math.max(0, response.alreadyRevoked - revoked);
      revoked += response.revoked;
      complete = response.complete;
      markEnvCertificatesStale(queryClient);
    }
    if (!complete) {
      throw new ApiError(
        0,
        "conflict",
        "Some certificates are still unrevoked. Run it again to continue.",
      );
    }
    pkiKey = crypto.randomUUID();
    pkiState.value = { kind: "done", summary: { revoked, alreadyRevoked } };
    return true;
  } catch (caught) {
    pkiState.value = { kind: "failed", error: caught };
    return false;
  }
};

const afterRetire = async (): Promise<void> => {
  if (revokePki.value && pkiState.value.kind !== "done" && !(await runPki())) {
    return;
  }
  emit("done", pkiState.value.kind === "done" ? pkiState.value.summary : undefined);
};

const confirm = async (): Promise<void> => {
  if (submitting.value || pkiRunning.value) {
    return;
  }
  if (!retireDone.value) {
    if (!reasonValid.value) {
      return;
    }
    const result = await (retirement.canRetry.value
      ? retirement.retry()
      : retirement.submit(trimmedReason.value));
    if (result === undefined) {
      return;
    }
    emit("retired", result);
  }
  await afterRetire();
};
const retry = async (): Promise<void> => {
  const result = await retirement.retry();
  if (result === undefined) {
    return;
  }
  emit("retired", result);
  await afterRetire();
};

const confirmLabel = computed(() => {
  if (retireDone.value && pkiState.value.kind === "failed") {
    return "Revoke issued certificates";
  }
  return props.finish ? "Finish retirement" : "Retire consumer";
});
</script>

<template>
  <TypedConfirmDialog
    :title="finish ? 'Finish retiring this consumer?' : 'Retire this consumer?'"
    :expected="consumerId"
    :confirm-label="confirmLabel"
    :busy="submitting || pkiRunning"
    :disabled="!retireDone && !reasonValid"
    @confirm="confirm"
    @cancel="emit('close')"
  >
    <p v-if="finish" class="text-[13px] text-ink-2" data-testid="retire-finish-intro">
      {{ consumerId }} is already retired, but some of its API identities are still active.
      This runs the retirement again to revoke them.
    </p>
    <p v-else class="text-[13px] text-ink-2">
      Retiring {{ consumerId }} is permanent and cannot be undone.
    </p>
    <ul class="list-disc space-y-1 pl-5 text-[13px] text-ink-2" data-testid="retire-effects">
      <li data-testid="retire-identity-count">
        {{ activeIdentityCount }} active API identit{{ activeIdentityCount === 1 ? "y" : "ies" }}
        (mTLS client certificates) will be revoked immediately.
      </li>
      <li>
        Issued PKI certificates are not revoked by retirement. Use the option below, or revoke
        them separately on the Certificate grants tab.
      </li>
      <li>Secret grants and agent access become inert. They are kept for audit, read-only.</li>
      <li>The consumer ID stays reserved and can never be enrolled again.</li>
    </ul>

    <div class="rounded border border-line p-3 text-[13px]" data-testid="retire-pki">
      <p class="text-ink-2" data-testid="retire-pki-count">
        <template v-if="certCount.kind === 'loading'">Counting issued PKI certificates…</template>
        <template v-else-if="certCount.kind === 'unknown'">
          Issued PKI certificates could not be counted. Some may exist.
        </template>
        <template v-else-if="certCount.count === 0 && !certCount.atLeast">
          No unrevoked PKI certificates were issued to this consumer.
        </template>
        <template v-else>
          {{ certCount.atLeast ? "At least " : "" }}{{ certCount.count }} unrevoked PKI
          certificate{{ certCount.count === 1 ? "" : "s" }} issued to this consumer.
        </template>
      </p>
      <label class="mt-2 flex items-start gap-2">
        <input
          v-model="revokePki"
          type="checkbox"
          class="mt-1"
          :disabled="retireDone || pkiRunning"
          data-testid="retire-revoke-pki"
        />
        <span>
          Also revoke issued PKI certificates
          <span class="block text-ink-3">
            Tick this if the consumer is compromised or its certificates must stop being
            trusted. Left unticked, they stay valid until they expire.
          </span>
        </span>
      </label>
      <label v-if="revokePki" class="mt-2 ml-6 flex items-center gap-2">
        <input
          v-model="compromised"
          type="checkbox"
          :disabled="retireDone || pkiRunning"
          data-testid="retire-pki-compromised"
        />
        <span>Consumer is compromised (revoke with reason keyCompromise)</span>
      </label>
      <p v-if="revokePki" class="mt-1 ml-6 text-ink-3" data-testid="retire-pki-reason">
        Reason: {{ pkiReason }}
      </p>
    </div>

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
    <p v-if="pkiRunning" class="text-[13px] text-ink-2" data-testid="retire-pki-running">
      Revoking issued PKI certificates…
    </p>
    <div v-if="pkiFailure" class="notice notice-danger" role="alert" data-testid="retire-pki-failed">
      <p class="notice-title">
        The consumer is retired, but its PKI certificates were not revoked.
      </p>
      <p class="mt-1">
        <template v-if="pkiFailure.forbidden">
          Revoking certificates needs the PKI operator role, which you do not have.
          Ask a PKI operator to revoke them, or retry here once you have it.
        </template>
        <template v-else>{{ pkiFailure.message }}</template>
        Use "Revoke issued certificates" to try again; the retirement is not repeated.
      </p>
    </div>
  </TypedConfirmDialog>
</template>
