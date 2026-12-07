<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useRoute } from "vue-router";
import { confirmationCode } from "../auth/confirmationCode";
import { useAppStore } from "../stores/app";

/**
 * Hands this console's existing OIDC access token to `hemlig login`, which is
 * listening on a loopback port. The CLI never performs OAuth itself. The token
 * travels in a top-level form POST body, never in a URL and never through
 * fetch (browsers restrict fetch to local-network targets).
 *
 * With `mode=code` (remote/SSH sessions, where this browser's 127.0.0.1 is not
 * the CLI's machine) nothing is sent anywhere: the token is shown as a
 * `hemlig1.<state>.<jwt>` code for the operator to copy into the terminal.
 */
const store = useAppStore();
const route = useRoute();

const RENEW_WITHIN_MS = 5 * 60 * 1000;
/** Authorize stays disabled this long after the page becomes visible (clickjacking guard). */
const ARM_DELAY_MS = 1500;

const single = (value: unknown): string | undefined =>
  typeof value === "string" ? value : undefined;

const port = computed(() => {
  const raw = single(route.query.port);
  if (raw === undefined || !/^\d{1,5}$/.test(raw)) return undefined;
  const value = Number(raw);
  return value >= 1024 && value <= 65535 ? value : undefined;
});
const state = computed(() => {
  const raw = single(route.query.state);
  return raw !== undefined && /^[A-Za-z0-9_-]{32,128}$/.test(raw)
    ? raw
    : undefined;
});
// `mode=code` takes no port; a link with both is malformed.
const codeMode = computed(() => single(route.query.mode) === "code");
// Only an absent mode (loopback) or `code` is recognized.
const modeKnown = computed(
  () => route.query.mode === undefined || codeMode.value,
);
const valid = computed(() =>
  !modeKnown.value
    ? false
    : codeMode.value
    ? route.query.port === undefined && state.value !== undefined
    : port.value !== undefined && state.value !== undefined,
);
const target = computed(() =>
  codeMode.value ? "Paste into terminal" : `127.0.0.1:${port.value}`,
);

const signedInAs = computed(
  () =>
    store.session?.email ??
    store.session?.displayName ??
    store.session?.subject ??
    "—",
);

const code = ref<string | undefined>();
watch(
  state,
  async (value) => {
    code.value = undefined;
    if (value !== undefined) code.value = await confirmationCode(value);
  },
  { immediate: true },
);

const armed = ref(false);
let armTimer: ReturnType<typeof setTimeout> | undefined;
const arm = (): void => {
  armed.value = false;
  clearTimeout(armTimer);
  // Arm only while this window actually has focus; a click that lands before
  // the focus event (for example right after a pop-up closes) stays inert.
  if (document.visibilityState === "visible" && document.hasFocus()) {
    armTimer = setTimeout(() => {
      armed.value = true;
    }, ARM_DELAY_MS);
  }
};
const disarm = (): void => {
  armed.value = false;
  clearTimeout(armTimer);
};
// Re-arm whenever the page regains visibility or focus, and disarm when it
// loses focus, so a click delivered while another window had focus (or a
// just-switched-to window) cannot hit Authorize.
onMounted(() => {
  arm();
  document.addEventListener("visibilitychange", arm);
  window.addEventListener("focus", arm);
  window.addEventListener("blur", disarm);
});
onBeforeUnmount(() => {
  clearTimeout(armTimer);
  document.removeEventListener("visibilitychange", arm);
  window.removeEventListener("focus", arm);
  window.removeEventListener("blur", disarm);
});

const phase = ref<"idle" | "sending" | "cancelled">("idle");
const error = ref<string | undefined>();

/** Revealed login code; kept only in this ref, never in the URL, a form or a log. */
const REVEAL_MS = 5 * 60 * 1000;
const revealed = ref<string | undefined>();
const copyNote = ref<string | undefined>();
let revealTimer: ReturnType<typeof setTimeout> | undefined;
const hide = (): void => {
  clearTimeout(revealTimer);
  revealed.value = undefined;
  copyNote.value = undefined;
  if (phase.value === "sending") phase.value = "idle";
};
onBeforeUnmount(hide);
const copy = async (): Promise<void> => {
  if (revealed.value === undefined) return;
  try {
    await navigator.clipboard.writeText(revealed.value);
    copyNote.value = "Copied.";
  } catch {
    copyNote.value = "Could not copy automatically. Select the code and copy it manually.";
  }
};

const authorize = async (): Promise<void> => {
  if (!valid.value || !armed.value || phase.value === "sending") return;
  error.value = undefined;
  phase.value = "sending";
  try {
    const token = await store.accessToken(RENEW_WITHIN_MS);
    if (token === undefined) {
      // Renewal failed (after a reload it can only use the silent iframe):
      // sign in again and come back here, where Authorize is re-armed.
      await store.signIn(route.fullPath);
      // Normally the page has navigated away. Back from the provider (a
      // restored page), or a driver that cannot sign in, lands here.
      phase.value = "idle";
      error.value = "This console session has no access token to hand over. Sign in again, then authorize.";
      return;
    }
    if (codeMode.value) {
      revealed.value = `hemlig1.${state.value!}.${token}`;
      phase.value = "idle";
      clearTimeout(revealTimer);
      revealTimer = setTimeout(hide, REVEAL_MS);
      return;
    }
    const form = document.createElement("form");
    form.method = "POST";
    form.action = `http://127.0.0.1:${port.value}/callback`;
    form.enctype = "application/x-www-form-urlencoded";
    form.hidden = true;
    for (const [name, value] of [
      ["access_token", token],
      ["state", state.value!],
    ] as const) {
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = name;
      input.value = value;
      form.appendChild(input);
    }
    document.body.appendChild(form);
    form.submit();
  } catch (caught) {
    phase.value = "idle";
    error.value = caught instanceof Error ? caught.message : String(caught);
  }
};

const cancel = (): void => {
  hide();
  phase.value = "cancelled";
};
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">Authorize the Hemlig CLI</h1>
      </div>
    </div>

    <div class="space-y-4">
      <section v-if="!valid" class="notice notice-danger max-w-xl" role="alert">
        <p class="notice-title">This CLI sign-in link is invalid.</p>
        <p class="mt-1">
          The port, mode or state is missing or malformed. Run
          <code>hemlig login</code> again.
        </p>
      </section>

      <section
        v-else-if="phase === 'cancelled'"
        class="card card-body max-w-xl"
      >
        <p class="font-medium">Cancelled</p>
        <p class="mt-1 text-[13px] text-ink-2">Nothing was sent to the CLI.</p>
      </section>

      <section v-else class="card card-body max-w-xl">
        <h2 class="section-title">
          {{
            codeMode
              ? "Authorize the Hemlig CLI in your terminal?"
              : "Authorize the Hemlig CLI on this computer?"
          }}
        </h2>
        <div class="mt-3">
          <p class="text-[13px] text-ink-2">Confirmation code</p>
          <p
            class="mono text-2xl font-semibold tracking-wider"
            data-testid="confirmation-code"
          >
            {{ code ?? "…" }}
          </p>
          <p class="mt-1 text-[13px] text-ink-2">
            Only authorize if this matches the code in your terminal.
          </p>
        </div>
        <dl class="facts mt-3">
          <dt>Target</dt>
          <dd class="mono">{{ target }}</dd>
          <dt>Signed in as</dt>
          <dd class="mono break-all">{{ signedInAs }}</dd>
        </dl>
        <p v-if="!codeMode" class="mt-3 text-[13px] text-ink-2">
          The token grants full administrator access until it expires.
        </p>
        <div v-if="codeMode && revealed !== undefined" class="mt-3">
          <div class="notice notice-danger" role="alert">
            <p class="notice-title">Treat this code like a password.</p>
            <p class="mt-1">
              It grants full administrator access until it expires. Paste it
              only into the terminal showing confirmation code
              {{ code }}. Never share it.
            </p>
          </div>
          <textarea
            class="mono mt-3 w-full text-[12px]"
            data-testid="login-code"
            readonly
            rows="6"
            spellcheck="false"
            autocomplete="off"
            :value="revealed"
            @focus="($event.target as HTMLTextAreaElement).select()"
          />
          <div class="mt-2 flex items-center gap-2">
            <button type="button" class="btn btn-primary" @click="copy">
              Copy
            </button>
            <button type="button" class="btn" @click="hide">Hide</button>
            <span v-if="copyNote" class="text-[13px] text-ink-2" role="status">{{
              copyNote
            }}</span>
          </div>
          <p class="mt-2 text-[13px] text-ink-2">
            This code is cleared from the page after 5 minutes.
          </p>
        </div>
        <p
          v-else-if="codeMode"
          class="mt-3 text-[13px] text-ink-2"
        >
          Authorizing shows a login code to copy into your terminal.
          It grants full administrator access until it expires.
        </p>
        <div v-if="error" class="notice notice-danger mt-3" role="alert">
          <p class="notice-title">Could not authorize the CLI.</p>
          <p class="mt-1">{{ error }}</p>
        </div>
        <!-- Once the code is shown it is already authorized: only Copy and Hide apply. -->
        <div v-if="revealed === undefined" class="mt-4 flex gap-2">
          <button
            type="button"
            class="btn btn-primary"
            :disabled="phase === 'sending' || !armed || code === undefined"
            @click="authorize"
          >
            {{ phase === "sending" ? "Authorizing…" : "Authorize" }}
          </button>
          <button
            type="button"
            class="btn"
            :disabled="phase === 'sending'"
            @click="cancel"
          >
            Cancel
          </button>
        </div>
      </section>
    </div>
  </div>
</template>
