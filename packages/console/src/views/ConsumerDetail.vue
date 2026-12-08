<script setup lang="ts">
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { computed, nextTick, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import ConsumerRetireDialog from "../components/ConsumerRetireDialog.vue";
import ConsumerCertificateGrants from "../components/ConsumerCertificateGrants.vue";
import CopyField from "../components/CopyField.vue";
import CsrGeneratorModal from "../components/CsrGeneratorModal.vue";
import ErrorNotice from "../components/ErrorNotice.vue";
import MutationState from "../components/MutationState.vue";
import RuleListField from "../components/RuleListField.vue";
import StateBadge from "../components/StateBadge.vue";
import { inspectCsr } from "../api/csr";
import { ApiError } from "../api/errors";
import type {
  AgentGrant,
  ApiIdentity,
  ApiIdentityResult,
  ConsumerRetireResult,
  ConsumerSecretGrant,
  ConsumerSourceIps,
  ControlRevision,
} from "../api/schemas";
import {
  MAX_SOURCE_IPS,
  joinSourceIps,
  parseSourceIpDraft,
  sourceIpLineError,
  type SourceIpDraft,
} from "../api/source-ips";
import { PKI_QUERY_OPTIONS } from "../api/pki-query";
import { countIssuedCertificates } from "../composables/useIssuedCertificateCount";
import { useCursorPages } from "../composables/useCursorPages";
import { useGuardedMutation } from "../composables/useGuardedMutation";
import { useAppStore } from "../stores/app";

const props = defineProps<{
  env: string;
  consumerId: string;
  tab?: "certificate-grants";
}>();
const store = useAppStore();
const router = useRouter();
const route = useRoute();

type ConsumerTab = "identities" | "certificate-grants";
const activeTab = ref<ConsumerTab>(props.tab ?? "identities");
watch(
  () => props.tab,
  (tab) => {
    activeTab.value = tab ?? "identities";
  },
);

const selectTab = (tab: ConsumerTab): void => {
  activeTab.value = tab;
  const { tab: _previous, ...rest } = route.query;
  void _previous;
  void router.replace({
    query: tab === "identities" ? rest : { ...rest, tab },
  });
};
const queryClient = useQueryClient();

const consumerKey = computed(() => ["consumer", props.consumerId]);
const identitiesKey = computed(() => ["consumer-identities", props.consumerId]);

const consumer = useQuery({
  queryKey: consumerKey,
  queryFn: () => store.requireApi().getConsumer(props.consumerId),
});
const identities = useQuery({
  queryKey: identitiesKey,
  queryFn: () => store.requireApi().listApiIdentities(props.consumerId),
});
const isRetired = computed(() => consumer.data.value?.status === "RETIRED");

// The identities endpoint is paginated but has no filter; later pages are
// appended here and dropped whenever the first page is re-read.
const moreIdentities = ref<ApiIdentity[]>([]);
const identitiesCursor = ref<string | undefined>();
const loadingMoreIdentities = ref(false);
const moreIdentitiesError = ref<unknown>();
watch(
  () => identities.data.value,
  (page) => {
    moreIdentities.value = [];
    identitiesCursor.value = page?.nextCursor;
    moreIdentitiesError.value = undefined;
  },
  { immediate: true },
);
const loadMoreIdentities = async (): Promise<void> => {
  const cursor = identitiesCursor.value;
  if (cursor === undefined || loadingMoreIdentities.value) {
    return;
  }
  const consumerId = props.consumerId;
  loadingMoreIdentities.value = true;
  moreIdentitiesError.value = undefined;
  try {
    const page = await store.requireApi().listApiIdentities(consumerId, cursor);
    if (consumerId === props.consumerId && identitiesCursor.value === cursor) {
      moreIdentities.value = [...moreIdentities.value, ...page.apiIdentities];
      identitiesCursor.value = page.nextCursor;
    }
  } catch (caught) {
    moreIdentitiesError.value = caught;
  } finally {
    loadingMoreIdentities.value = false;
  }
};
const allIdentities = computed<readonly ApiIdentity[]>(() => [
  ...(identities.data.value?.apiIdentities ?? []),
  ...moreIdentities.value,
]);

const grants = useCursorPages<ConsumerSecretGrant>(async (cursor) => {
  const page = await store
    .requireApi()
    .listConsumerSecretGrants(props.consumerId, cursor);
  return { items: page.grants, nextCursor: page.nextCursor };
});

const expired = (identity: ApiIdentity): boolean =>
  new Date(identity.notAfter).getTime() <= Date.now();
const expiringSoon = (identity: ApiIdentity): boolean => {
  const remaining = new Date(identity.notAfter).getTime() - Date.now();
  return remaining > 0 && remaining < 30 * 24 * 60 * 60 * 1000;
};
// The API never writes EXPIRED; expiry is evaluated against notAfter.
const displayStatus = (identity: ApiIdentity): string =>
  identity.status === "ACTIVE" && expired(identity)
    ? "EXPIRED"
    : identity.status;

const activeCount = computed(
  () =>
    allIdentities.value.filter(
      (identity) => identity.status === "ACTIVE" && !expired(identity),
    ).length,
);

type IdentityFilter = "active" | "other" | "all";
const IDENTITY_FILTERS: readonly {
  id: IdentityFilter;
  label: string;
  empty: string;
  matches: (identity: ApiIdentity) => boolean;
}[] = [
  {
    id: "active",
    label: "Active",
    empty: "No active identities.",
    matches: (identity) => displayStatus(identity) === "ACTIVE",
  },
  {
    id: "other",
    label: "Revoked / other",
    empty: "No revoked or other identities.",
    matches: (identity) => displayStatus(identity) !== "ACTIVE",
  },
  { id: "all", label: "All", empty: "This consumer has no identities.", matches: () => true },
];
const identityFilter = ref<IdentityFilter>("active");
const activeIdentityFilter = computed(
  () => IDENTITY_FILTERS.find((f) => f.id === identityFilter.value) ?? IDENTITY_FILTERS[0]!,
);
const identityRows = computed(() =>
  allIdentities.value.filter((identity) => activeIdentityFilter.value.matches(identity)),
);

const retiring = ref(false);
// Fixed when the dialog opens: the status flip mid-retry must not change its mode.
const finishing = ref(false);
const retireNotice = ref<ConsumerRetireResult | undefined>();
const pkiNotice = ref<{ revoked: number; alreadyRevoked: number } | undefined>();
// A retired consumer can still hold ACTIVE identities after a partial
// retirement; re-running retire revokes the rest. It is idempotent, so it is
// offered on every retired consumer: IoT revocation and audit records can
// remain undone even when the identities look revoked.
const hasActiveIdentities = computed(
  () => (consumer.data.value?.activeApiIdentityCount ?? 0) > 0 || activeCount.value > 0,
);

// Issued PKI certificates outlive retirement unless the operator revoked them.
// Counted only for retired consumers; a failure shows nothing.
const issuedCerts = useQuery({
  ...PKI_QUERY_OPTIONS,
  queryKey: computed(() => ["consumer-issued-cert-count", props.consumerId]),
  enabled: isRetired,
  retry: false,
  queryFn: () =>
    countIssuedCertificates((cursor) =>
      store.requireApi().listConsumerPkiCertificates(props.consumerId, { cursor }),
    ),
});
const issuedCertCount = computed(() => (isRetired.value ? issuedCerts.data.value : undefined));
const grantsPanel = ref<InstanceType<typeof ConsumerCertificateGrants> | undefined>();
const openCertificateRevoke = async (): Promise<void> => {
  selectTab("certificate-grants");
  await nextTick();
  grantsPanel.value?.openRevoke();
};
const onCertificatesRevoked = (): void => {
  void issuedCerts.refetch();
};
// The dialog stays mounted through a failure or a pending PKI step even though
// the consumer already reads as RETIRED; only success or cancel closes it.
const onRetireDone = (pki: { revoked: number; alreadyRevoked: number } | undefined): void => {
  retiring.value = false;
  pkiNotice.value = pki;
  if (pki !== undefined) {
    void issuedCerts.refetch();
  }
};
const onRetired = async (result: ConsumerRetireResult): Promise<void> => {
  retireNotice.value = result;
  pkiNotice.value = undefined;
  cancelSourceIpEdit();
  rotating.value = false;
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: consumerKey.value }),
    queryClient.invalidateQueries({ queryKey: identitiesKey.value }),
  ]);
  reloadGrants();
};

interface ManagedSecretPermission {
  readonly secretId: string;
  readonly secretUid: string;
  readonly permission: "read" | "write";
}

const managedSecretPermissions = computed<readonly ManagedSecretPermission[]>(
  () => {
    const agentGrant = consumer.data.value?.agentGrant;
    if (agentGrant === undefined) {
      return grants.items.value.flatMap((grant) =>
        grant.permissions.map((permission) => ({
          secretId: grant.secretId,
          secretUid: grant.secretUid,
          permission,
        })),
      );
    }
    return agentGrant.secretGrants.flatMap((grant) =>
      grant.permissions.map((permission) => ({
        secretId: grant.secretId,
        secretUid: grant.secretUid,
        permission,
      })),
    );
  },
);

const csr = ref("");
const csrProblem = ref<string | undefined>();
const rotating = ref(false);
const showGenerator = ref(false);
const revokeTarget = ref<ApiIdentity | undefined>();
const revokeGrantTarget = ref<ManagedSecretPermission | undefined>();

// Pasting an operator-generated CSR remains the default, primary path; this
// only fills the same textarea the paste/upload flow already validates.
const onGenerated = (csrPem: string): void => {
  csr.value = csrPem;
  csrProblem.value = undefined;
};

const rotation = useGuardedMutation<string, ApiIdentityResult>({
  family: "consumer",
  mutate: (pem, key) =>
    store.requireApi().rotateApiIdentity(props.consumerId, pem, key),
});
const revocation = useGuardedMutation<string, ApiIdentityResult>({
  family: "consumer",
  mutate: (fingerprint, key) =>
    store.requireApi().revokeApiIdentity(props.consumerId, fingerprint, key),
});
const grantRevocation = useGuardedMutation<string, ControlRevision>({
  family: "secret",
  mutate: (secretId, key) =>
    store
      .requireApi()
      .revokeConsumerSecretGrant(props.consumerId, secretId, key),
});
const agentGrantRevocation = useGuardedMutation<
  ManagedSecretPermission,
  AgentGrant
>({
  family: "secret",
  mutate: (target) => {
    const agentGrant = consumer.data.value?.agentGrant;
    if (agentGrant === undefined) {
      throw new Error("The consumer does not have an agent grant.");
    }
    const secretGrants = agentGrant.secretGrants.flatMap((grant) => {
      if (
        grant.secretUid !== target.secretUid ||
        !grant.permissions.includes(target.permission)
      ) {
        return [grant];
      }
      const permissions = grant.permissions.filter(
        (permission) => permission !== target.permission,
      );
      return permissions.length === 0 ? [] : [{ ...grant, permissions }];
    });
    const capabilities = agentGrant.capabilities.filter((capability) =>
      secretGrants.some((grant) => grant.permissions.includes(capability)),
    );
    return store.requireApi().updateAgentGrant(agentGrant.grantId, {
      capabilities,
      secretGrants: secretGrants.map((grant) => ({
        secretId: grant.secretId,
        permissions: grant.permissions,
      })),
      ...(agentGrant.displayName === undefined
        ? {}
        : { displayName: agentGrant.displayName }),
    });
  },
});

/** Absent (an older API) means the edge is off. */
const deliveryEdge = computed<"off" | "parallel" | "primary">(
  () => consumer.data.value?.deliveryEdge ?? "off",
);
const allowedSourceIps = computed<readonly string[]>(
  () => consumer.data.value?.allowedSourceIps ?? [],
);
const editingSourceIps = ref(false);
const sourceIpText = ref("");
const sourceIpErrors = ref<Record<number, string>>({});
const sourceIpProblem = ref<string | undefined>();
const confirmingSourceIpClear = ref(false);

/**
 * Not a guarded mutation. The PUT replaces the whole allowlist and carries no
 * idempotency key or `If-Match`, so replaying it after an ambiguous outcome
 * could overwrite a newer policy saved in the meantime. An unknown outcome is
 * reported with a reload action, the draft is kept, and only a fresh,
 * deliberate save sends it again.
 */
type SourceIpSave =
  | { readonly kind: "idle" }
  | { readonly kind: "saving" }
  | { readonly kind: "saved"; readonly result: ConsumerSourceIps }
  | { readonly kind: "failed"; readonly error: ApiError }
  | {
      readonly kind: "unknown";
      readonly error: ApiError;
      /** The request would have removed the restriction. */
      readonly clearing: boolean;
      /** The allowlist has been re-read since the outcome became unknown. */
      readonly reloaded: boolean;
    };

const sourceIpSave = ref<SourceIpSave>({ kind: "idle" });
const reloadingSourceIps = ref(false);
// Bumped by every save, edit start, and navigation. A request that settles
// under an older generation belongs to an edit or consumer the view has left,
// so it must not touch the current state.
let sourceIpGeneration = 0;
const savingSourceIps = computed(() => sourceIpSave.value.kind === "saving");

const resetSourceIpSave = (): void => {
  sourceIpGeneration += 1;
  sourceIpSave.value = { kind: "idle" };
  reloadingSourceIps.value = false;
};

const startSourceIpEdit = (): void => {
  resetSourceIpSave();
  sourceIpText.value = joinSourceIps(allowedSourceIps.value);
  sourceIpErrors.value = {};
  sourceIpProblem.value = undefined;
  editingSourceIps.value = true;
};

const cancelSourceIpEdit = (): void => {
  editingSourceIps.value = false;
  sourceIpErrors.value = {};
  sourceIpProblem.value = undefined;
};

const submitSourceIps = async (draft: SourceIpDraft): Promise<void> => {
  // Captured before the await: navigating to another consumer changes
  // props.consumerId while this request is in flight.
  const consumerId = props.consumerId;
  sourceIpGeneration += 1;
  const generation = sourceIpGeneration;
  const isCurrent = (): boolean =>
    generation === sourceIpGeneration && consumerId === props.consumerId;
  sourceIpSave.value = { kind: "saving" };
  reloadingSourceIps.value = false;

  let saved: ConsumerSourceIps;
  try {
    saved = await store
      .requireApi()
      .setConsumerSourceIps(consumerId, draft.entries);
  } catch (caught) {
    if (!isCurrent()) {
      return;
    }
    const error =
      caught instanceof ApiError
        ? caught
        : new ApiError(0, "network", "Hemlig's response could not be read.");
    if (error.outcomeUnknown) {
      sourceIpSave.value = {
        kind: "unknown",
        error,
        clearing: draft.entries.length === 0,
        reloaded: false,
      };
    } else {
      sourceIpSave.value = { kind: "failed", error };
      sourceIpErrors.value = sourceIpLineError(error, draft) ?? {};
    }
    return;
  }

  // Always the consumer this write targeted, never whichever one is shown now.
  const targetKey = ["consumer", consumerId];
  if (!isCurrent()) {
    await queryClient.invalidateQueries({ queryKey: targetKey });
    return;
  }
  sourceIpSave.value = { kind: "saved", result: saved };
  editingSourceIps.value = false;
  await queryClient.invalidateQueries({ queryKey: targetKey });
};

/** Re-reads the allowlist after an unknown outcome; never resends the draft. */
const reloadSourceIps = async (): Promise<void> => {
  const consumerId = props.consumerId;
  const generation = sourceIpGeneration;
  reloadingSourceIps.value = true;
  const refreshed = await consumer.refetch();
  if (generation !== sourceIpGeneration || consumerId !== props.consumerId) {
    return;
  }
  reloadingSourceIps.value = false;
  const state = sourceIpSave.value;
  if (state.kind === "unknown" && refreshed.status === "success") {
    sourceIpSave.value = { ...state, reloaded: true };
  }
};

const saveSourceIps = async (): Promise<void> => {
  const draft = parseSourceIpDraft(sourceIpText.value);
  sourceIpErrors.value = draft.lineErrors;
  sourceIpProblem.value = draft.problem;
  if (draft.problem !== undefined || Object.keys(draft.lineErrors).length > 0) {
    return;
  }
  if (draft.entries.length === 0) {
    // Saving an empty list lifts the restriction; that is confirmed like the
    // explicit clear action.
    if (allowedSourceIps.value.length === 0) {
      editingSourceIps.value = false;
      return;
    }
    confirmingSourceIpClear.value = true;
    return;
  }
  await submitSourceIps(draft);
};

const confirmSourceIpClear = async (): Promise<void> => {
  confirmingSourceIpClear.value = false;
  await submitSourceIps(parseSourceIpDraft(""));
};

const reloadGrants = (): void => {
  grants.reset();
  void grants.loadMore();
};

const refresh = (): void => {
  void consumer.refetch();
  void identities.refetch();
  reloadGrants();
};

watch(() => props.consumerId, reloadGrants, { immediate: true });
watch(
  () => props.consumerId,
  () => {
    // Invalidates any in-flight save for the previous consumer.
    resetSourceIpSave();
    cancelSourceIpEdit();
    sourceIpText.value = "";
    confirmingSourceIpClear.value = false;
    retiring.value = false;
    retireNotice.value = undefined;
    pkiNotice.value = undefined;
  },
);

const submitRotation = async (): Promise<void> => {
  const problem = await inspectCsr(csr.value);
  csrProblem.value = problem?.message;
  if (problem !== undefined) {
    return;
  }
  const result = await rotation.submit(csr.value.trim());
  if (result !== undefined) {
    csr.value = "";
    rotating.value = false;
    await queryClient.invalidateQueries({ queryKey: identitiesKey.value });
  }
};

const confirmRevoke = async (): Promise<void> => {
  const target = revokeTarget.value;
  if (target === undefined) {
    return;
  }
  revokeTarget.value = undefined;
  const result = await revocation.submit(target.apiFingerprint);
  if (result !== undefined) {
    await queryClient.invalidateQueries({ queryKey: identitiesKey.value });
  }
};

const confirmGrantRevoke = async (): Promise<void> => {
  const target = revokeGrantTarget.value;
  if (target === undefined) {
    return;
  }
  revokeGrantTarget.value = undefined;
  const result =
    consumer.data.value?.agentGrant === undefined
      ? await grantRevocation.submit(target.secretId)
      : await agentGrantRevocation.submit(target);
  if (result !== undefined) {
    if (consumer.data.value?.agentGrant === undefined) {
      reloadGrants();
    } else {
      await queryClient.invalidateQueries({ queryKey: consumerKey.value });
      reloadGrants();
    }
  }
};
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <RouterLink class="link text-xs" :to="{ name: 'consumers', params: { env } }">
          ← Consumers
        </RouterLink>
        <h1 class="page-title mono">{{ consumerId }}</h1>
      </div>
      <div class="page-actions">
        <button class="btn" @click="refresh">Refresh</button>
        <button
          v-if="consumer.data.value && !isRetired"
          type="button"
          class="btn btn-danger"
          data-testid="retire-open"
          @click="finishing = false; retiring = true"
        >
          Retire consumer
        </button>
        <button
          v-if="isRetired"
          type="button"
          class="btn"
          :class="{ 'btn-danger': hasActiveIdentities }"
          data-testid="retire-finish"
          @click="finishing = true; retiring = true"
        >
          Finish retirement
        </button>
      </div>
    </div>

    <div
      v-if="consumer.data.value && isRetired"
      class="notice notice-danger mb-4"
      role="status"
      data-testid="retired-banner"
    >
      <p class="notice-title flex items-center gap-2">
        <StateBadge state="RETIRED" /> This consumer is retired.
      </p>
      <p class="mt-1 text-[13px]">
        It is permanent and read-only: its identities are revoked, its grants are
        inert, and the consumer ID stays reserved.
      </p>
      <dl class="facts mt-2">
        <dt>Retired</dt>
        <dd class="mono" data-testid="retired-at">{{ consumer.data.value.retiredAt ?? "unknown" }}</dd>
        <dt>By</dt>
        <dd data-testid="retired-by">
          {{
            consumer.data.value.retiredBy?.email ??
            consumer.data.value.retiredBy?.id ??
            "unknown"
          }}
        </dd>
        <dt>Reason</dt>
        <dd class="break-words" data-testid="retired-reason">
          {{ consumer.data.value.retiredReason ?? "none recorded" }}
        </dd>
      </dl>
    </div>

    <div
      v-if="issuedCertCount && issuedCertCount.count > 0"
      class="notice notice-warning mb-4 flex flex-wrap items-center justify-between gap-3"
      role="status"
      data-testid="retired-certs-notice"
    >
      <p>
        {{ issuedCertCount.atLeast ? "At least " : "" }}{{ issuedCertCount.count }} issued
        certificate{{ issuedCertCount.count === 1 ? " is" : "s are" }} still valid.
        Retirement does not revoke them.
      </p>
      <button
        type="button"
        class="btn btn-danger"
        data-testid="retired-certs-revoke"
        @click="openCertificateRevoke"
      >
        Revoke issued certificates
      </button>
    </div>

    <p
      v-if="retireNotice"
      class="notice notice-success mb-4"
      role="status"
      data-testid="retire-result"
    >
      Consumer retired. {{ retireNotice.revokedApiIdentityCount }} API identit{{
        retireNotice.revokedApiIdentityCount === 1 ? "y was" : "ies were"
      }} revoked.
    </p>
    <p
      v-if="pkiNotice"
      class="notice notice-success mb-4"
      role="status"
      data-testid="retire-pki-result"
    >
      {{ pkiNotice.revoked }} issued PKI certificate{{ pkiNotice.revoked === 1 ? "" : "s" }}
      revoked ({{ pkiNotice.alreadyRevoked }} already revoked).
    </p>

    <div class="mb-4 flex gap-1" role="tablist" aria-label="Consumer sections">
      <button
        v-for="option in [
          { id: 'identities', label: 'Identities and secrets' },
          { id: 'certificate-grants', label: 'Certificate grants' },
        ] as const"
        :key="option.id"
        type="button"
        role="tab"
        class="btn btn-sm"
        :aria-selected="activeTab === option.id"
        :class="activeTab === option.id ? 'bg-surface-3! text-ink!' : ''"
        @click="selectTab(option.id)"
      >
        {{ option.label }}
      </button>
    </div>

    <!-- Mounted only while selected: its PKI reads are audited, so it must not
         fetch until the operator asks for it. -->
    <ConsumerCertificateGrants
      v-if="activeTab === 'certificate-grants'"
      ref="grantsPanel"
      @revoked="onCertificatesRevoked"
      :env="env"
      :consumer-id="consumerId"
      :no-new-grants="isRetired"
    />

    <div v-show="activeTab === 'identities'" class="space-y-4">
      <ErrorNotice v-if="consumer.error.value" :error="consumer.error.value" />

      <section v-if="consumer.data.value" class="card card-body">
        <dl class="facts">
          <dt>Status</dt>
          <dd><StateBadge :state="consumer.data.value.status" /></dd>
          <dt>Environment</dt>
          <dd class="mono">{{ consumer.data.value.environment }}</dd>
          <dt>SPIFFE identity</dt>
          <dd class="mono break-all">{{ consumer.data.value.subjectUri }}</dd>
          <dt>Enrolled</dt>
          <dd class="mono">{{ consumer.data.value.createdAt }}</dd>
          <dt v-if="consumer.data.value.rootFingerprint">Root fingerprint</dt>
          <dd v-if="consumer.data.value.rootFingerprint" class="mono break-all">
            {{ consumer.data.value.rootFingerprint }}
          </dd>
        </dl>
      </section>

      <section
        v-if="consumer.data.value"
        class="card"
        aria-labelledby="consumer-source-ips-title"
      >
        <div class="card-header">
          <div>
            <h2 id="consumer-source-ips-title" class="section-title">
              Source IP allowlist
            </h2>
            <p class="meta">
              Applies to all of this consumer's certificates on the HTTPS
              delivery API. Hemlig checks the public source address, which is
              the NAT egress address for clients behind NAT.
            </p>
          </div>
          <button
            v-if="!editingSourceIps && !isRetired"
            type="button"
            class="btn"
            :disabled="savingSourceIps"
            @click="startSourceIpEdit"
          >
            Edit
          </button>
        </div>

        <div class="card-body space-y-3">
          <div
            v-if="deliveryEdge === 'off'"
            class="notice notice-warning"
            role="note"
            data-testid="source-ips-unavailable"
          >
            <p class="notice-title">Not available yet.</p>
            <p class="mt-1">
              The delivery API cannot see client addresses until it moves behind
              CloudFront, so Hemlig refuses new allowlists and accepts only
              clearing one.
            </p>
          </div>
          <div
            v-else-if="deliveryEdge === 'parallel'"
            class="notice notice-warning"
            role="note"
            data-testid="source-ips-parallel"
          >
            <p class="notice-title">Enforced on the CloudFront name only.</p>
            <p class="mt-1">
              Allowlists are evaluated for requests that arrive through
              CloudFront. Until the CloudFront edge becomes primary, a consumer
              with an allowlist is refused on the delivery API's regular name,
              so only the canary name can use it.
            </p>
          </div>
          <div
            v-if="sourceIpSave.kind === 'unknown'"
            class="notice notice-warning"
            role="status"
          >
            <p class="notice-title">The outcome is unknown.</p>
            <p class="mt-1">
              The request to
              {{
                sourceIpSave.clearing
                  ? "remove the source IP restriction"
                  : "replace the source IP allowlist"
              }}
              may or may not have been applied. It is not resent automatically:
              it replaces the whole allowlist, so resending it could overwrite a
              newer change.
            </p>
            <p class="mt-1 text-xs">
              {{ sourceIpSave.error.message }}
              <span v-if="sourceIpSave.error.correlationId" class="mono">
                ({{ sourceIpSave.error.correlationId }})
              </span>
            </p>
            <template v-if="sourceIpSave.reloaded">
              <p class="mt-2">Hemlig currently has:</p>
              <ul
                v-if="allowedSourceIps.length > 0"
                class="mt-1 space-y-1"
                aria-label="Current source IPs"
              >
                <li
                  v-for="entry in allowedSourceIps"
                  :key="entry"
                  class="mono text-xs"
                >
                  {{ entry }}
                </li>
              </ul>
              <p v-else class="mt-1">No allowlist. This consumer is unrestricted.</p>
              <p class="mt-2">
                Review it{{ editingSourceIps ? " against your draft" : "" }}. Save
                again only if it still needs your change.
              </p>
            </template>
            <p v-else class="mt-1">
              Reload the current allowlist and review it before saving again.
            </p>
            <button
              type="button"
              class="btn mt-3"
              :disabled="reloadingSourceIps"
              @click="reloadSourceIps"
            >
              {{ reloadingSourceIps ? "Reloading…" : "Reload current allowlist" }}
            </button>
          </div>
          <ErrorNotice
            v-else-if="sourceIpSave.kind === 'failed'"
            :error="sourceIpSave.error"
          />
          <p
            v-else-if="sourceIpSave.kind === 'saved' && !editingSourceIps"
            class="notice notice-success"
            role="status"
          >
            {{
              sourceIpSave.result.allowedSourceIps.length
                ? "Source IP allowlist saved."
                : "Source IP allowlist removed. This consumer is unrestricted."
            }}
          </p>

          <div v-if="editingSourceIps && !isRetired">
            <RuleListField
              v-model="sourceIpText"
              label="Allowed source IPs"
              :errors="sourceIpErrors"
              :disabled="savingSourceIps"
              :hint="`One IPv4 or IPv6 address or CIDR range per line, up to ${MAX_SOURCE_IPS}. A bare address means a single host; a range must use its network address. Requests from any other address are refused. Leave empty to remove the restriction.`"
            />
            <p v-if="sourceIpProblem" class="field-error" role="alert">
              {{ sourceIpProblem }}
            </p>
            <div class="mt-3 flex gap-2">
              <button
                type="button"
                class="btn btn-primary"
                :disabled="savingSourceIps"
                @click="saveSourceIps"
              >
                {{ savingSourceIps ? "Saving…" : "Save allowlist" }}
              </button>
              <button
                type="button"
                class="btn"
                :disabled="savingSourceIps"
                @click="cancelSourceIpEdit"
              >
                Cancel
              </button>
            </div>
          </div>

          <p
            v-else-if="allowedSourceIps.length === 0"
            class="text-[13px] text-ink-2"
          >
            <span class="tag mr-1">UNRESTRICTED</span>
            Requests are accepted from any source address.
          </p>

          <div v-else>
            <p v-if="deliveryEdge === 'off'" class="text-[13px] text-ink-2">
              <span class="tag tag-danger mr-1">BLOCKING</span>
              Hemlig cannot see client addresses yet, so every request from this
              consumer is refused. Clear the allowlist to restore access.
            </p>
            <p
              v-else-if="deliveryEdge === 'parallel'"
              class="text-[13px] text-ink-2"
            >
              <span class="tag tag-danger mr-1">CANARY ONLY</span>
              Requests through CloudFront are checked against this list; requests
              on the regular delivery API name are refused until CloudFront
              becomes primary.
            </p>
            <p v-else class="text-[13px] text-ink-2">
              <span class="tag mr-1">ENFORCED</span>
              Requests from addresses outside this list are refused.
            </p>
            <ul class="mt-2 space-y-1" aria-label="Allowed source IPs">
              <li
                v-for="entry in allowedSourceIps"
                :key="entry"
                class="mono text-xs"
              >
                {{ entry }}
              </li>
            </ul>
            <button
              v-if="!isRetired"
              type="button"
              class="btn btn-sm mt-3"
              :disabled="savingSourceIps"
              @click="confirmingSourceIpClear = true"
            >
              Remove restriction
            </button>
          </div>
        </div>
      </section>

      <MutationState
        :phase="rotation.phase.value"
        :can-retry="rotation.canRetry.value"
        intent="sign a new client certificate"
        @retry="rotation.retry()"
        @reload="identities.refetch()"
      />
      <MutationState
        :phase="revocation.phase.value"
        :can-retry="revocation.canRetry.value"
        intent="revoke this identity"
        @retry="revocation.retry()"
        @reload="identities.refetch()"
      />
      <MutationState
        :phase="grantRevocation.phase.value"
        :can-retry="grantRevocation.canRetry.value"
        intent="revoke this grant"
        @retry="grantRevocation.retry()"
        @reload="reloadGrants"
      />
      <MutationState
        :phase="agentGrantRevocation.phase.value"
        :can-retry="agentGrantRevocation.canRetry.value"
        intent="revoke this grant"
        @retry="agentGrantRevocation.retry()"
        @reload="consumer.refetch()"
      />

      <div
        v-if="
          rotation.phase.value.kind === 'succeeded' &&
          rotation.result.value?.apiCertificatePem
        "
        class="notice notice-success"
      >
        <p class="notice-title">New certificate issued. This is shown once.</p>
        <div class="mt-3 space-y-3">
          <CopyField
            label="Leaf fingerprint"
            :value="rotation.result.value.apiFingerprint"
          />
          <CopyField
            label="Client certificate"
            :value="rotation.result.value.apiCertificatePem"
            multiline
          />
        </div>
      </div>

      <section class="card">
        <div class="card-header">
          <h2 class="section-title">API identities</h2>
          <button v-if="!isRetired" class="btn" @click="rotating = !rotating">Rotate leaf</button>
        </div>

        <div v-if="rotating && !isRetired" class="card-body border-b border-line">
          <div class="rounded-md bg-surface-2 p-3">
            <p class="field-hint mt-0">
              Rotation is additive: the new leaf becomes active alongside the
              current one, so distribute it before revoking anything.
            </p>
            <textarea
              v-model="csr"
              rows="6"
              spellcheck="false"
              placeholder="-----BEGIN CERTIFICATE REQUEST-----"
              class="input mono mt-2 text-xs"
            />
            <button type="button" class="btn mt-2" @click="showGenerator = true">
              Generate key and CSR
            </button>
            <p v-if="csrProblem" class="field-error">
              {{ csrProblem }}
            </p>
            <div class="mt-2">
              <button
                class="btn btn-primary"
                :disabled="rotation.phase.value.kind === 'submitting'"
                @click="submitRotation"
              >
                {{
                  rotation.phase.value.kind === "submitting"
                    ? "Signing…"
                    : "Sign certificate"
                }}
              </button>
            </div>
          </div>
        </div>

        <div v-if="identities.error.value" class="card-body">
          <ErrorNotice :error="identities.error.value" />
        </div>

        <div v-else-if="identities.data.value">
          <div class="card-body flex gap-1 border-b border-line" role="group" aria-label="Identity status">
            <button
              v-for="option in IDENTITY_FILTERS"
              :key="option.id"
              type="button"
              class="btn btn-sm"
              :class="identityFilter === option.id ? 'bg-surface-3! text-ink!' : ''"
              :aria-pressed="identityFilter === option.id"
              :data-testid="`identity-filter-${option.id}`"
              @click="identityFilter = option.id"
            >{{ option.label }}</button>
          </div>
          <div v-if="identityRows.length > 0" class="overflow-x-auto">
          <table class="data-table">
            <thead>
              <tr>
                <th>Fingerprint</th>
                <th>Status</th>
                <th>Valid until</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="identity in identityRows"
                :key="identity.apiFingerprint"
              >
                <td class="mono text-xs break-all">
                  {{ identity.apiFingerprint }}
                </td>
                <td>
                  <StateBadge :state="displayStatus(identity)" />
                </td>
                <td class="mono text-xs">
                  {{ identity.notAfter }}
                  <span v-if="expiringSoon(identity)" class="tag tag-warning ml-1">soon</span>
                </td>
                <td class="text-right">
                  <button
                    v-if="identity.status === 'ACTIVE'"
                    class="btn btn-sm btn-danger"
                    @click="revokeTarget = identity"
                  >
                    Revoke
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
          </div>
          <p
            v-else
            class="card-body text-center text-[13px] text-ink-3"
            data-testid="identity-filter-empty"
          >
            {{ activeIdentityFilter.empty }}
            <template v-if="identitiesCursor !== undefined">
              More identities have not been loaded yet.
            </template>
          </p>
          <div v-if="identitiesCursor !== undefined || moreIdentitiesError" class="card-body border-t border-line">
            <ErrorNotice v-if="moreIdentitiesError" :error="moreIdentitiesError" />
            <button
              v-if="identitiesCursor !== undefined"
              type="button"
              class="btn"
              data-testid="identities-load-more"
              :disabled="loadingMoreIdentities"
              @click="loadMoreIdentities"
            >
              {{ loadingMoreIdentities ? "Loading…" : "Load more" }}
            </button>
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="section-title">Grants</h2>
            <p v-if="isRetired" class="meta" data-testid="grants-inert">
              Read-only and inert: kept for audit, no longer effective.
            </p>
            <p v-else-if="consumer.data.value?.agentGrant" class="meta">
              Canonical exact permissions from this consumer's AgentGrant. Read
              access is projected automatically into the delivery feed.
            </p>
            <p v-else class="meta">
              Effective secret ACL permissions for this consumer.
            </p>
          </div>
          <button class="btn" :disabled="grants.loading.value" @click="reloadGrants">
            {{ grants.loading.value ? "Loading…" : "Refresh" }}
          </button>
        </div>

        <div
          v-if="
            grants.error.value && consumer.data.value?.agentGrant === undefined
          "
          class="card-body"
        >
          <ErrorNotice :error="grants.error.value" />
        </div>

        <div v-else-if="managedSecretPermissions.length > 0" class="overflow-x-auto">
          <table class="data-table">
            <thead>
              <tr>
                <th>Secret</th>
                <th>Permission</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="grant in managedSecretPermissions"
                :key="`${grant.secretUid}:${grant.permission}`"
              >
                <td>
                  <RouterLink
                    class="mono link text-xs"
                    :to="{
                      name: 'secret',
                      params: { env, secretId: grant.secretId },
                    }"
                    >{{ grant.secretId }}</RouterLink
                  >
                  <div class="mono mt-0.5 text-[11px] text-ink-3">
                    {{ grant.secretUid }}
                  </div>
                </td>
                <td class="text-xs">{{ grant.permission }}</td>
                <td class="text-right">
                  <button
                    v-if="!isRetired"
                    class="btn btn-sm btn-danger"
                    :aria-label="`Revoke ${grant.permission} permission for ${grant.secretId}`"
                    @click="revokeGrantTarget = grant"
                  >
                    Revoke
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p
          v-else-if="
            (consumer.data.value?.agentGrant !== undefined ||
              grants.exhausted.value) &&
            !grants.loading.value
          "
          class="card-body text-center text-[13px] text-ink-3"
        >
          This consumer has no secret permissions.
        </p>

        <div
          v-if="
            consumer.data.value?.agentGrant === undefined &&
            !grants.exhausted.value &&
            managedSecretPermissions.length > 0 &&
            !grants.error.value
          "
          class="card-body border-t border-line"
        >
          <button class="btn" :disabled="grants.loading.value" @click="grants.loadMore()">
            {{ grants.loading.value ? "Loading…" : "Load more" }}
          </button>
        </div>
      </section>
    </div>

    <div
      v-if="revokeTarget"
      class="modal-scrim"
      role="dialog"
      aria-modal="true"
    >
      <div class="modal-panel max-w-md">
        <h2 class="text-[17px] font-semibold">Revoke this client certificate?</h2>
        <p class="mono mt-2 break-all text-xs">
          {{ revokeTarget.apiFingerprint }}
        </p>
        <p class="mt-2 text-[13px] text-ink-2">
          Revocation takes effect immediately. The delivery API reads the
          identity strongly consistently on every request, so it does not wait
          for truststore propagation.
        </p>
        <p v-if="activeCount <= 1" class="notice notice-danger mt-3">
          This is the last active identity for {{ consumerId }}. Revoking it
          stops the consumer from reading any secret until a new leaf is issued
          and installed.
        </p>
        <p v-else class="meta mt-2">
          {{ activeCount - 1 }} other active identit{{
            activeCount - 1 === 1 ? "y" : "ies"
          }}
          will remain.
        </p>
        <div class="mt-5 flex justify-end gap-2">
          <button class="btn" @click="revokeTarget = undefined">Cancel</button>
          <button class="btn btn-danger" @click="confirmRevoke">Revoke</button>
        </div>
      </div>
    </div>

    <div
      v-if="revokeGrantTarget"
      class="modal-scrim"
      role="dialog"
      aria-modal="true"
    >
      <div class="modal-panel max-w-md">
        <h2 class="text-[17px] font-semibold">Revoke this permission?</h2>
        <p class="mono mt-2 break-all text-xs">
          {{ revokeGrantTarget.permission }}: {{ revokeGrantTarget.secretId }}
        </p>
        <p v-if="consumer.data.value?.agentGrant" class="mt-2 text-[13px] text-ink-2">
          This removes the exact permission from the canonical AgentGrant and
          reconciles its read delivery access automatically.
        </p>
        <p v-else class="mt-2 text-[13px] text-ink-2">
          This removes {{ consumerId }} from the secret ACL immediately and
          sends a durable delivery revocation.
        </p>
        <div class="mt-5 flex justify-end gap-2">
          <button class="btn" @click="revokeGrantTarget = undefined">Cancel</button>
          <button class="btn btn-danger" @click="confirmGrantRevoke">Revoke</button>
        </div>
      </div>
    </div>

    <div
      v-if="confirmingSourceIpClear"
      class="modal-scrim"
      role="dialog"
      aria-modal="true"
      aria-labelledby="consumer-source-ips-clear-title"
    >
      <div class="modal-panel max-w-md">
        <h2 id="consumer-source-ips-clear-title" class="text-[17px] font-semibold">
          Remove the source IP restriction?
        </h2>
        <p class="mt-2 text-[13px] text-ink-2">
          {{ consumerId }} will be able to call the delivery API from any
          source address with any of its certificates.
        </p>
        <div class="mt-5 flex justify-end gap-2">
          <button class="btn" @click="confirmingSourceIpClear = false">Cancel</button>
          <button class="btn btn-danger" @click="confirmSourceIpClear">
            Remove restriction
          </button>
        </div>
      </div>
    </div>

    <ConsumerRetireDialog
      v-if="retiring && consumer.data.value"
      :consumer-id="consumerId"
      :active-identity-count="consumer.data.value.activeApiIdentityCount ?? activeCount"
      :finish="finishing"
      :initial-reason="finishing ? (consumer.data.value.retiredReason ?? '') : ''"
      @retired="onRetired"
      @done="onRetireDone"
      @close="retiring = false"
    />

    <CsrGeneratorModal
      v-if="showGenerator"
      :common-name="consumerId"
      @generated="onGenerated"
      @close="showGenerator = false"
    />
  </div>
</template>
