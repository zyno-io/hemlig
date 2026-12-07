import { flushPromises, mount } from "@vue/test-utils";
import { createPinia, setActivePinia } from "pinia";
import { describe, expect, it, vi } from "vitest";
import { createMemoryHistory, createRouter } from "vue-router";
import type { ConsumerStatus, ConsumerSummary } from "../api/schemas";
import { useAppStore } from "../stores/app";
import ConsumersList from "./ConsumersList.vue";

const summary = (id: string, status: ConsumerStatus, extra: Partial<ConsumerSummary> = {}): ConsumerSummary => ({
  consumerId: id,
  environment: "prod",
  status,
  subjectUri: `spiffe://hemlig/consumer/${id}`,
  createdAt: "2026-08-25T00:00:00.000Z",
  ...extra,
});

interface ListInput {
  environment: string;
  cursor?: string;
  status?: readonly ConsumerStatus[];
}

const ALL: ConsumerSummary[] = [
  summary("c-active", "ACTIVE"),
  summary("c-pending", "PENDING"),
  summary("c-failed", "FAILED"),
  summary("c-retired", "RETIRED", { retiredAt: "2026-09-01T00:00:00.000Z" }),
];

const mountView = async (
  list: (input: ListInput) => Promise<{ consumers: ConsumerSummary[]; nextCursor?: string; generatedAt: string }>,
) => {
  const pinia = createPinia();
  setActivePinia(pinia);
  const listConsumers = vi.fn(list);
  useAppStore().api = { listConsumers } as unknown as ReturnType<
    ReturnType<typeof useAppStore>["requireApi"]
  >;
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: "/e/:env/consumers", name: "consumers", component: { template: "<div/>" } },
      { path: "/e/:env/consumers/new", name: "consumer-new", component: { template: "<div/>" } },
      { path: "/e/:env/consumers/:consumerId", name: "consumer", component: { template: "<div/>" } },
    ],
  });
  await router.push({ name: "consumers", params: { env: "prod" } });
  await router.isReady();
  const wrapper = mount(ConsumersList, {
    props: { env: "prod" },
    global: { plugins: [pinia, router], stubs: { RouterLink: false } },
  });
  await flushPromises();
  return { wrapper, listConsumers };
};

// A server that honors the status filter, as the real one does.
const serve = async (input: ListInput) => ({
  consumers: ALL.filter((c) => input.status === undefined || input.status.includes(c.status)),
  generatedAt: "2026-11-01T00:00:00Z",
});

const rowIds = (wrapper: Awaited<ReturnType<typeof mountView>>["wrapper"]): string[] =>
  wrapper.findAll("tbody tr").map((row) => row.find("a").text());

describe("ConsumersList status tabs", () => {
  it("defaults to Active, requesting ACTIVE and PENDING and hiding retired consumers", async () => {
    const { wrapper, listConsumers } = await mountView(serve);
    expect(listConsumers).toHaveBeenCalledTimes(1);
    expect(listConsumers.mock.calls[0]![0]).toMatchObject({ environment: "prod", status: ["ACTIVE", "PENDING"] });
    expect(wrapper.get('[data-testid="consumer-filter-active"]').attributes("aria-pressed")).toBe("true");
    expect(wrapper.get('[data-testid="consumer-filter-retired"]').attributes("aria-pressed")).toBe("false");
    expect(rowIds(wrapper)).toEqual(["c-active", "c-pending"]);
    expect(wrapper.text()).not.toContain("c-retired");
  });

  it("requests the matching server-side filter for each tab and resets the list", async () => {
    const { wrapper, listConsumers } = await mountView(serve);
    await wrapper.get('[data-testid="consumer-filter-failed"]').trigger("click");
    await flushPromises();
    expect(listConsumers.mock.lastCall![0]).toMatchObject({ status: ["FAILED"] });
    expect(listConsumers.mock.lastCall![0].cursor).toBeUndefined();
    expect(rowIds(wrapper)).toEqual(["c-failed"]);
    expect(wrapper.get('[data-testid="consumer-filter-failed"]').attributes("aria-pressed")).toBe("true");
    expect(wrapper.get('[data-testid="consumer-filter-active"]').attributes("aria-pressed")).toBe("false");

    await wrapper.get('[data-testid="consumer-filter-retired"]').trigger("click");
    await flushPromises();
    expect(listConsumers.mock.lastCall![0]).toMatchObject({ status: ["RETIRED"] });
    expect(rowIds(wrapper)).toEqual(["c-retired"]);
    expect(wrapper.get('[data-testid="retired-at"]').text()).toContain("2026-09-01T00:00:00.000Z");

    await wrapper.get('[data-testid="consumer-filter-all"]').trigger("click");
    await flushPromises();
    expect(listConsumers.mock.lastCall![0].status).toBeUndefined();
    expect(rowIds(wrapper)).toEqual(["c-active", "c-pending", "c-failed", "c-retired"]);
  });

  it("shows a per-tab empty state", async () => {
    const { wrapper } = await mountView(async () => ({ consumers: [], generatedAt: "2026-11-01T00:00:00Z" }));
    const empty = (): string => wrapper.get('[data-testid="consumer-filter-empty"]').text();
    expect(empty()).toBe("No active consumers.");
    await wrapper.get('[data-testid="consumer-filter-failed"]').trigger("click");
    await flushPromises();
    expect(empty()).toBe("No failed consumers.");
    await wrapper.get('[data-testid="consumer-filter-retired"]').trigger("click");
    await flushPromises();
    expect(empty()).toBe("No retired consumers.");
    await wrapper.get('[data-testid="consumer-filter-all"]').trigger("click");
    await flushPromises();
    expect(empty()).toBe("No consumers are enrolled.");
  });

  it("keeps load more working per tab and restarts pagination on a switch", async () => {
    const { wrapper, listConsumers } = await mountView(async (input) => {
      if (input.status?.[0] === "RETIRED") {
        return { consumers: [summary("r-1", "RETIRED")], generatedAt: "t" };
      }
      return input.cursor === undefined
        ? { consumers: [summary("a-1", "ACTIVE")], nextCursor: "next", generatedAt: "t" }
        : { consumers: [summary("a-2", "ACTIVE")], generatedAt: "t" };
    });
    expect(rowIds(wrapper)).toEqual(["a-1"]);
    await wrapper.findAll("button").find((b) => b.text() === "Load more")!.trigger("click");
    await flushPromises();
    expect(listConsumers.mock.lastCall![0]).toMatchObject({ cursor: "next", status: ["ACTIVE", "PENDING"] });
    expect(rowIds(wrapper)).toEqual(["a-1", "a-2"]);
    await wrapper.get('[data-testid="consumer-filter-retired"]').trigger("click");
    await flushPromises();
    expect(listConsumers.mock.lastCall![0].cursor).toBeUndefined();
    expect(rowIds(wrapper)).toEqual(["r-1"]);
  });

  it("discards a response that arrives after the tab changed", async () => {
    let releaseActive: (() => void) | undefined;
    const { wrapper } = await mountView(async (input) => {
      if (input.status?.[0] === "ACTIVE") {
        await new Promise<void>((resolve) => {
          releaseActive = resolve;
        });
        return { consumers: [summary("late-active", "ACTIVE")], generatedAt: "t" };
      }
      return { consumers: [summary("r-1", "RETIRED")], generatedAt: "t" };
    });
    await wrapper.get('[data-testid="consumer-filter-retired"]').trigger("click");
    await flushPromises();
    releaseActive!();
    await flushPromises();
    expect(rowIds(wrapper)).toEqual(["r-1"]);
  });
});
