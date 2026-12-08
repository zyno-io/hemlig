<script setup lang="ts">
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { computed, ref, watch } from "vue";
import { useRouter } from "vue-router";
import CaTree from "../components/CaTree.vue";
import ErrorNotice from "../components/ErrorNotice.vue";
import PkiCertificatesTab from "../components/PkiCertificatesTab.vue";
import RootCrlUploadDialog from "../components/RootCrlUploadDialog.vue";
import StateBadge from "../components/StateBadge.vue";
import { CA_KIND_SHORT_LABEL, daysUntil, isoDate, keyAlgorithmLabel } from "../api/pki-format";
import { buildCaForest, allNodeIds } from "../api/pki-tree";
import { useStoredTab } from "../composables/useStoredTab";
import { fetchAllPages, PKI_QUERY_OPTIONS, pkiKeys } from "../api/pki-query";
import type { PkiCaSummary, PkiExternalCaSummary } from "../api/pki-schemas";
import { useAppStore } from "../stores/app";

type PkiTab = "cas" | "certificates";

const props = defineProps<{ env: string; tab?: PkiTab | undefined }>();
const store = useAppStore();
const router = useRouter();
const queryClient = useQueryClient();

const TABS: readonly { id: PkiTab; label: string }[] = [
  { id: "cas", label: "CAs" },
  { id: "certificates", label: "Certificates" },
];
const activeTab = ref<PkiTab>(props.tab ?? "cas");
const rootsWanted = ref(activeTab.value !== "certificates");
watch(activeTab, (tab) => {
  rootsWanted.value ||= tab !== "certificates";
});
watch(
  () => props.tab,
  (tab) => {
    activeTab.value = tab ?? "cas";
  },
);
const selectTab = (tab: PkiTab): void => {
  activeTab.value = tab;
  void router.replace({ query: { tab } });
};
// Every PKI read is audited: these two list queries are the whole page. The
// overview never reads a CA detail (see PKI_QUERY_OPTIONS).
const cas = useQuery({
  queryKey: computed(() => pkiKeys.cas(props.env)),
  queryFn: () =>
    fetchAllPages<PkiCaSummary>(async (cursor) => {
      const page = await store
        .requireApi()
        .listPkiCas({ environment: props.env, cursor });
      return { items: page.cas, nextCursor: page.nextCursor };
    }),
  ...PKI_QUERY_OPTIONS,
});
const externalCas = useQuery({
  queryKey: pkiKeys.externalCas(),
  // Only the CAs tab shows offline roots; do not audit-read them for the other.
  // Latched: once the CAs tab has been shown, switching tabs must not re-read.
  enabled: computed(() => rootsWanted.value),
  queryFn: () =>
    fetchAllPages<PkiExternalCaSummary>(async (cursor) => {
      const page = await store.requireApi().listExternalCas({ cursor });
      return { items: page.externalCas, nextCursor: page.nextCursor };
    }),
  ...PKI_QUERY_OPTIONS,
});

const certificatesTab = ref<InstanceType<typeof PkiCertificatesTab> | null>(null);

const hideFailed = ref(true);
const uploadTarget = ref<PkiExternalCaSummary | undefined>();

type CaFilter = "active" | "expired" | "revoked" | "all";
const isExpired = (ca: PkiCaSummary): boolean =>
  ca.notAfter !== undefined && daysUntil(ca.notAfter) < 0;
const CA_FILTERS: readonly {
  id: CaFilter;
  label: string;
  empty: string;
  matches: (ca: PkiCaSummary) => boolean;
}[] = [
  // Pending and retired-but-valid CAs stay here: neither is revoked or expired.
  { id: "active", label: "Active", empty: "No active CAs.", matches: (ca) => ca.status !== "REVOKED" && !isExpired(ca) },
  { id: "expired", label: "Expired", empty: "No expired CAs.", matches: (ca) => ca.status !== "REVOKED" && isExpired(ca) },
  { id: "revoked", label: "Revoked", empty: "No revoked CAs.", matches: (ca) => ca.status === "REVOKED" },
  { id: "all", label: "All", empty: "No CAs match.", matches: () => true },
];
const caFilter = ref<CaFilter>("active");
const activeCaFilter = computed(() => CA_FILTERS.find((f) => f.id === caFilter.value) ?? CA_FILTERS[0]!);

const rows = computed(() =>
  (cas.data.value ?? []).filter(
    (ca) => activeCaFilter.value.matches(ca) && (!hideFailed.value || ca.status !== "FAILED"),
  ),
);
const failedCount = computed(
  () => (cas.data.value ?? []).filter((ca) => ca.status === "FAILED").length,
);
// Tree or flat, remembered per browser like the other PKI tab choices.
const [caView, setCaView] = useStoredTab<"tree" | "flat">("hemlig.pki.ca-view", ["tree", "flat"], "tree");
const caTree = ref<InstanceType<typeof CaTree> | null>(null);
const matchesCa = (ca: PkiCaSummary): boolean => activeCaFilter.value.matches(ca);
const forest = computed(() =>
  buildCaForest({
    cas: cas.data.value ?? [],
    externalCas: externalCas.data.value ?? [],
    env: props.env,
    matches: matchesCa,
    hideFailed: hideFailed.value,
  }),
);
// Stored collapse state is pruned against the unfiltered tree.
const knownNodeIds = computed(() =>
  cas.data.value === undefined
    ? undefined
    : allNodeIds(
        buildCaForest({
          cas: cas.data.value,
          externalCas: externalCas.data.value ?? [],
          env: props.env,
          matches: () => true,
          hideFailed: false,
        }).roots,
      ),
);

const roots = computed(() =>
  (externalCas.data.value ?? []).filter((ext) => ext.environments.includes(props.env)),
);

const rootFor = (ca: PkiCaSummary): PkiExternalCaSummary | undefined =>
  (externalCas.data.value ?? []).find((ext) => ext.dependents.includes(ca.caId));

const expiresSoon = (ca: PkiCaSummary): boolean =>
  ca.notAfter !== undefined && ca.status !== "REVOKED" && daysUntil(ca.notAfter) < 30;

const refresh = async (): Promise<void> => {
  const tab = certificatesTab.value;
  const before = tab?.signature;
  // The CA list first: the certificate fan-out depends on it.
  await Promise.all([
    cas.refetch().then(() => tab?.refresh(before)),
    activeTab.value === "certificates" ? undefined : externalCas.refetch(),
  ]);
};

// Mount the tab once the CA list is settled (not while a stale list is being
// refetched), then keep it, so the fan-out is not run for a list about to change.
const certificatesReady = ref(false);
watch(
  () => cas.data.value !== undefined && !cas.isFetching.value,
  (settled) => {
    certificatesReady.value ||= settled;
  },
  { immediate: true },
);

const onUploaded = async (): Promise<void> => {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: pkiKeys.externalCas() }),
    queryClient.invalidateQueries({ queryKey: pkiKeys.cas(props.env) }),
  ]);
};
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">PKI in {{ env }}</h1>
        <p class="page-subtitle">
          Certificate authorities and the offline roots they chain to. Reads here are
          audited, so this page refreshes only when you ask.
        </p>
      </div>
      <div class="page-actions">
        <button class="btn" @click="refresh">Refresh</button>
        <RouterLink class="btn btn-primary" :to="{ name: 'pki-ca-new', params: { env } }">
          New CA
        </RouterLink>
      </div>
    </div>

    <div class="space-y-4">
      <div class="flex gap-1" role="tablist">
        <button
          v-for="tab in TABS"
          :key="tab.id"
          type="button"
          role="tab"
          class="btn btn-sm"
          :class="activeTab === tab.id ? 'bg-surface-3! text-ink!' : ''"
          :aria-selected="activeTab === tab.id"
          :data-testid="`tab-${tab.id}`"
          @click="selectTab(tab.id)"
        >{{ tab.label }}</button>
      </div>

      <ErrorNotice v-if="cas.error.value" :error="cas.error.value" context="the CA list" />

      <template v-if="activeTab === 'certificates'">
        <p v-if="!certificatesReady && !cas.error.value" class="card-body meta">Loading…</p>
        <PkiCertificatesTab v-else-if="cas.data.value" ref="certificatesTab" :env="env" :cas="cas.data.value" />
      </template>

      <template v-else>
      <section class="card">
        <div class="card-header">
          <h2 class="section-title">Certificate authorities</h2>
          <div class="flex flex-wrap items-center gap-3">
            <label v-if="failedCount > 0" class="flex items-center gap-2 text-[13px]">
              <input v-model="hideFailed" type="checkbox" data-testid="hide-failed" />
              Hide failed ({{ failedCount }})
            </label>
            <div class="flex gap-1" role="group" aria-label="CA view">
              <button
                v-for="option in ([['tree', 'Tree'], ['flat', 'Flat']] as const)"
                :key="option[0]"
                type="button"
                class="btn btn-sm"
                :class="caView === option[0] ? 'bg-surface-3! text-ink!' : ''"
                :aria-pressed="caView === option[0]"
                :data-testid="`ca-view-${option[0]}`"
                @click="setCaView(option[0])"
              >{{ option[1] }}</button>
            </div>
            <template v-if="caView === 'tree'">
              <button type="button" class="btn btn-sm" data-testid="tree-expand-all" @click="caTree?.expandAll()">Expand all</button>
              <button type="button" class="btn btn-sm" data-testid="tree-collapse-all" @click="caTree?.collapseAll()">Collapse all</button>
            </template>
            <div class="flex gap-1" role="group" aria-label="CA status">
              <button
                v-for="option in CA_FILTERS"
                :key="option.id"
                type="button"
                class="btn btn-sm"
                :class="caFilter === option.id ? 'bg-surface-3! text-ink!' : ''"
                :aria-pressed="caFilter === option.id"
                :data-testid="`ca-filter-${option.id}`"
                @click="caFilter = option.id"
              >{{ option.label }}</button>
            </div>
          </div>
        </div>
        <p v-if="cas.isPending.value" class="card-body meta">Loading…</p>
        <p v-else-if="(cas.data.value ?? []).length === 0 && !cas.error.value" class="card-body meta">
          No certificate authorities in this environment yet.
        </p>
        <p v-else-if="rows.length === 0 && !cas.error.value" class="card-body meta" data-testid="ca-filter-empty">
          {{ activeCaFilter.empty }}
        </p>
        <template v-else-if="rows.length > 0 && caView === 'tree'">
          <p class="meta px-3 pb-2" data-testid="ca-tree-summary">
            {{ forest.matchCount }} {{ forest.matchCount === 1 ? "CA" : "CAs" }}<template v-if="forest.contextCount > 0">, plus {{ forest.contextCount }} {{ forest.contextCount === 1 ? "issuer" : "issuers" }} outside this filter, shown for context</template>
          </p>
          <CaTree ref="caTree" :env="env" :roots="forest.roots" :known-ids="knownNodeIds" />
        </template>
        <div v-else-if="rows.length > 0" class="overflow-x-auto">
          <table class="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Status</th>
                <th>Key</th>
                <th>Expires</th>
                <th>Root CRL</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="ca in rows" :key="ca.caId">
                <td class="align-middle">
                  <RouterLink
                    class="link font-medium"
                    :to="{ name: 'pki-ca', params: { env, caId: ca.caId } }"
                  >{{ ca.displayName ?? ca.name }}</RouterLink>
                  <p v-if="ca.displayName" class="meta mono">{{ ca.name }}</p>
                </td>
                <td class="align-middle text-[13px] whitespace-nowrap">
                  {{ CA_KIND_SHORT_LABEL[ca.kind] ?? ca.kind }}
                </td>
                <td class="align-middle"><StateBadge :state="ca.status" /></td>
                <td class="align-middle text-[13px] whitespace-nowrap">
                  {{ keyAlgorithmLabel(ca.keyAlgorithm) }}
                  <!-- The key's own state only matters when it differs from a working key. -->
                  <StateBadge v-if="ca.keyState !== 'ACTIVE'" class="ml-1" :state="ca.keyState" />
                </td>
                <td class="align-middle text-[13px] whitespace-nowrap">
                  <template v-if="ca.notAfter">
                    <span :title="ca.notAfter">{{ isoDate(ca.notAfter) }}</span>
                    <span v-if="expiresSoon(ca)" class="tag tag-warning ml-1">&lt;30 days</span>
                  </template>
                  <span v-else class="meta">not issued</span>
                </td>
                <td class="align-middle text-[13px] whitespace-nowrap">
                  <template v-if="ca.kind === 'EXTERNAL_INTERMEDIATE'">
                    <template v-if="rootFor(ca)">
                      <StateBadge :state="rootFor(ca)!.crlState" />
                      <span
                        v-if="rootFor(ca)!.crl?.nextUpdate"
                        class="meta ml-2"
                        :title="rootFor(ca)!.crl?.nextUpdate"
                      >next {{ isoDate(rootFor(ca)!.crl?.nextUpdate ?? "") }}</span>
                    </template>
                    <span v-else class="meta">none yet</span>
                  </template>
                  <span v-else class="meta">generated, see detail</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="card" data-testid="offline-roots">
        <div class="card-header">
          <h2 class="section-title">Offline roots</h2>
        </div>
        <ErrorNotice
          v-if="externalCas.error.value"
          class="m-4"
          :error="externalCas.error.value"
          context="the offline roots"
        />
        <p v-else-if="externalCas.isPending.value" class="card-body meta">Loading…</p>
        <p v-else-if="roots.length === 0" class="card-body meta">
          No offline roots are in use in this environment.
        </p>
        <div v-else class="overflow-x-auto">
          <table class="data-table">
            <thead>
              <tr>
                <th>Root</th>
                <th>CRL</th>
                <th>Next update</th>
                <th>CAs</th>
                <th><span class="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="ext in roots" :key="ext.extId">
                <td class="align-middle text-[13px] break-all">{{ ext.subjectDn }}</td>
                <td class="align-middle"><StateBadge :state="ext.crlState" /></td>
                <td class="align-middle text-[13px] whitespace-nowrap">
                  <span v-if="ext.crl?.nextUpdate" :title="ext.crl.nextUpdate">{{
                    isoDate(ext.crl.nextUpdate)
                  }}</span>
                  <span v-else class="meta">-</span>
                </td>
                <td class="align-middle text-[13px]">{{ ext.dependents.length }}</td>
                <td class="align-middle text-right">
                  <button
                    class="btn btn-sm"
                    :data-testid="`upload-crl-${ext.extId}`"
                    @click="uploadTarget = ext"
                  >
                    Upload CRL
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
      </template>
    </div>

    <RootCrlUploadDialog
      v-if="uploadTarget"
      :ext-id="uploadTarget.extId"
      :subject-dn="uploadTarget.subjectDn"
      :current-number-hex="uploadTarget.crl?.numberHex"
      @uploaded="onUploaded"
      @close="uploadTarget = undefined"
    />
  </div>
</template>
