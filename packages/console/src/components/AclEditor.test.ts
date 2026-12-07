import { QueryClient, VueQueryPlugin } from "@tanstack/vue-query";
import { flushPromises, mount } from "@vue/test-utils";
import { createPinia, setActivePinia } from "pinia";
import { describe, expect, it, vi } from "vitest";
import { defineComponent, ref } from "vue";
import type { ConsumerStatus, ConsumerSummary } from "../api/schemas";
import { useAppStore } from "../stores/app";
import AclEditor from "./AclEditor.vue";

const summary = (id: string, status: ConsumerStatus): ConsumerSummary => ({
  consumerId: id,
  environment: "prod",
  status,
  subjectUri: `spiffe://hemlig/consumer/${id}`,
  createdAt: "2026-08-25T00:00:00.000Z",
});

const mountEditor = async (
  initial: string[],
  all: ConsumerSummary[] = [
    summary("a-active", "ACTIVE"),
    summary("b-retired-in-acl", "RETIRED"),
    summary("c-retired-other", "RETIRED"),
  ],
  PAGE = 100,
) => {
  const pinia = createPinia();
  setActivePinia(pinia);
  // Honors the status filter and pages of 100, like the service.
  const listConsumers = vi.fn(
    async (input: { status?: readonly ConsumerStatus[]; cursor?: string }) => {
      const matching = all.filter((c) => input.status === undefined || input.status.includes(c.status));
      const start = input.cursor === undefined ? 0 : Number(input.cursor);
      const end = start + PAGE;
      return {
        consumers: matching.slice(start, end),
        ...(end < matching.length ? { nextCursor: String(end) } : {}),
        generatedAt: "t",
      };
    },
  );
  const getConsumer = vi.fn(async (id: string) => {
    const found = all.find((c) => c.consumerId === id);
    if (found === undefined) {
      throw new Error("not found");
    }
    return found;
  });
  useAppStore().api = { listConsumers, getConsumer } as unknown as ReturnType<
    ReturnType<typeof useAppStore>["requireApi"]
  >;
  const acl = ref<string[]>(initial);
  const Host = defineComponent({
    components: { AclEditor },
    setup: () => ({ acl }),
    template: '<AclEditor v-model="acl" environment="prod" />',
  });
  const wrapper = mount(Host, {
    global: {
      plugins: [pinia, [VueQueryPlugin, { queryClient: new QueryClient({ defaultOptions: { queries: { retry: false } } }) }]],
    },
  });
  await flushPromises();
  return { wrapper, acl, listConsumers, getConsumer };
};

describe("AclEditor", () => {
  it("asks for ACTIVE consumers only", async () => {
    const { listConsumers } = await mountEditor([]);
    expect(listConsumers).toHaveBeenCalledWith({ environment: "prod", status: ["ACTIVE"], cursor: undefined });
  });

  it("follows the cursor past 100 retired consumers to the active ones", async () => {
    const retired = Array.from({ length: 100 }, (_, i) => summary(`r-${i}`, "RETIRED"));
    const active = Array.from({ length: 101 }, (_, i) => summary(`act-${i}`, "ACTIVE"));
    const { wrapper, listConsumers } = await mountEditor([], [...retired, ...active]);
    expect(listConsumers).toHaveBeenCalledTimes(2);
    expect(wrapper.text()).not.toContain("No active consumers");
    expect(wrapper.find('[data-testid="acl-act-0"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="acl-act-100"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="acl-r-0"]').exists()).toBe(false);
  });

  it("shows a truncation hint when the page bound is hit", async () => {
    const active = Array.from({ length: 51 }, (_, i) => summary(`act-${i}`, "ACTIVE"));
    const { wrapper, listConsumers } = await mountEditor([], active, 1);
    expect(listConsumers).toHaveBeenCalledTimes(50);
    expect(wrapper.get('[data-testid="acl-truncated"]').text()).toContain("truncated");
  });

  it("resolves a retired ACL member by ID and badges it", async () => {
    const { wrapper, getConsumer } = await mountEditor(["b-retired-in-acl"]);
    expect(getConsumer).toHaveBeenCalledWith("b-retired-in-acl");
    const text = wrapper.text();
    expect(text).toContain("a-active");
    expect(text).toContain("b-retired-in-acl");
    expect(text).toContain("RETIRED");
    expect(text).not.toContain("c-retired-other");
  });

  it("does not read members that are already in the active set", async () => {
    const { getConsumer } = await mountEditor(["a-active"]);
    expect(getConsumer).not.toHaveBeenCalled();
  });

  it("hides retired consumers that are not in the ACL", async () => {
    const { wrapper } = await mountEditor(["a-active"]);
    expect(wrapper.text()).not.toContain("b-retired-in-acl");
    expect(wrapper.text()).not.toContain("c-retired-other");
  });

  it("keeps a member whose read fails as a checked, removable row", async () => {
    const { wrapper, acl } = await mountEditor(["gone-member"]);
    const box = wrapper.get('[data-testid="acl-gone-member"]');
    expect((box.element as HTMLInputElement).checked).toBe(true);
    await box.setValue(false);
    expect(acl.value).toEqual([]);
  });

  it("lets a retired ACL member be removed", async () => {
    const { wrapper, acl } = await mountEditor(["a-active", "b-retired-in-acl"]);
    const box = wrapper.get('[data-testid="acl-b-retired-in-acl"]');
    expect((box.element as HTMLInputElement).disabled).toBe(false);
    expect((box.element as HTMLInputElement).checked).toBe(true);
    expect(wrapper.find('[data-testid="acl-retired-hint"]').exists()).toBe(true);
    await box.setValue(false);
    expect(acl.value).toEqual(["a-active"]);
    // Removed rows leave the list and cannot be added back.
    expect(wrapper.find('[data-testid="acl-b-retired-in-acl"]').exists()).toBe(false);
  });
});
