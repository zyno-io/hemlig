import { mount } from "@vue/test-utils";
import { describe, expect, it } from "vitest";
import StateBadge from "./StateBadge.vue";

const classes = (state: string): string[] =>
  mount(StateBadge, { props: { state } }).classes();

describe("StateBadge", () => {
  it("renders RETIRED as a neutral tag, distinct from REVOKED and FAILED", () => {
    const retired = mount(StateBadge, { props: { state: "RETIRED" } });
    expect(retired.text()).toBe("RETIRED");
    expect(retired.classes()).toEqual(["tag"]);
    expect(classes("REVOKED")).toContain("tag-danger");
    expect(classes("FAILED")).toContain("tag-danger");
    expect(classes("ACTIVE")).toContain("tag-success");
  });
});
