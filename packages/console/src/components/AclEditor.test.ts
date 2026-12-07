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

const mountEditor = async (initial: string[]) => {
  const pinia = createPinia();
  setActivePinia(pinia);
  const listConsumers = vi.fn(async () => ({
    consumers: [
      summary("a-active", "ACTIVE"),
      summary("b-retired-in-acl", "RETIRED"),
      summary("c-retired-other", "RETIRED"),
    ],
    generatedAt: "t",
  }));
  useAppStore().api = { listConsumers } as unknown as ReturnType<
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
  return { wrapper, acl, listConsumers };
};

describe("AclEditor", () => {
  it("asks for ACTIVE and RETIRED consumers", async () => {
    const { listConsumers } = await mountEditor([]);
    expect(listConsumers).toHaveBeenCalledWith({ environment: "prod", status: ["ACTIVE", "RETIRED"] });
  });

  it("offers retired consumers only when they are already in the ACL", async () => {
    const { wrapper } = await mountEditor(["b-retired-in-acl"]);
    const text = wrapper.text();
    expect(text).toContain("a-active");
    expect(text).toContain("b-retired-in-acl");
    expect(text).toContain("RETIRED");
    expect(text).not.toContain("c-retired-other");
  });

  it("hides retired consumers that are not in the ACL", async () => {
    const { wrapper } = await mountEditor(["a-active"]);
    expect(wrapper.text()).not.toContain("b-retired-in-acl");
    expect(wrapper.text()).not.toContain("c-retired-other");
  });

  it("lets a retired ACL member be removed", async () => {
    const { wrapper, acl } = await mountEditor(["a-active", "b-retired-in-acl"]);
    const box = wrapper.get('[data-testid="acl-b-retired-in-acl"]');
    expect((box.element as HTMLInputElement).disabled).toBe(false);
    expect((box.element as HTMLInputElement).checked).toBe(true);
    await box.setValue(false);
    expect(acl.value).toEqual(["a-active"]);
    // Removed rows leave the list and cannot be added back.
    expect(wrapper.find('[data-testid="acl-b-retired-in-acl"]').exists()).toBe(false);
  });
});
