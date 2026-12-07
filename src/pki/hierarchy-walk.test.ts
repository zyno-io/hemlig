import { MAX_HEMLIG_ANCESTORS } from "./hierarchy-model";
import { revokeDescendantsOf } from "./hierarchy-walk";
import type { CaRecord } from "./types";

const record = (
  caId: string,
  parentCaId: string | undefined,
  status: CaRecord["status"] = "ACTIVE",
): CaRecord =>
  ({
    caId,
    environment: "prod",
    status,
    ...(parentCaId === undefined ? {} : { parentCaId }),
  }) as CaRecord;

const world = (records: CaRecord[]) => {
  const state = new Map(records.map((r) => [r.caId, r]));
  const pki = {
    queryDirectory: jest.fn(async () =>
      [...state.values()].map((r) => ({
        caId: r.caId,
        ...(r.parentCaId === undefined ? {} : { parentCaId: r.parentCaId }),
      })),
    ),
    getCa: jest.fn(async (id: string) => state.get(id)),
  };
  const flip = jest.fn(async (child: CaRecord, parent: CaRecord) => {
    const next = { ...child, status: "REVOKED" as const };
    state.set(child.caId, next);
    return parent.status === "REVOKED" ? next : undefined;
  });
  return { state, pki, flip };
};

/** A chain `c0 <- c1 <- ... <- c{n}`, with c0 the REVOKED top. */
const chain = (length: number): CaRecord[] =>
  Array.from({ length }, (_, i) =>
    i === 0
      ? record("c0", undefined, "REVOKED")
      : record(`c${i}`, `c${i - 1}`),
  );

describe("revokeDescendantsOf", () => {
  it("flips every level and reports the REVOKED descendants, sorted", async () => {
    const w = world(chain(MAX_HEMLIG_ANCESTORS + 1));
    const result = await revokeDescendantsOf(w, w.state.get("c0")!);
    expect(result).toEqual({
      revokedCaIds: ["c1", "c2", "c3", "c4"],
      remaining: [],
    });
    expect(w.pki.queryDirectory).toHaveBeenCalledTimes(1);
    // Each flip names the immediate parent.
    expect(w.flip.mock.calls.map(([child, parent]) => [child.caId, parent.caId])).toEqual([
      ["c1", "c0"],
      ["c2", "c1"],
      ["c3", "c2"],
      ["c4", "c3"],
    ]);
  });

  it("goes no deeper than the depth cap", async () => {
    const w = world(chain(MAX_HEMLIG_ANCESTORS + 3));
    const result = await revokeDescendantsOf(w, w.state.get("c0")!);
    expect(result.revokedCaIds).toHaveLength(MAX_HEMLIG_ANCESTORS);
    expect(w.state.get(`c${MAX_HEMLIG_ANCESTORS + 1}`)!.status).toBe("ACTIVE");
  });

  it("descends through a child that was revoked earlier", async () => {
    const records = chain(3);
    records[1] = { ...records[1]!, status: "REVOKED" };
    const w = world(records);
    const result = await revokeDescendantsOf(w, w.state.get("c0")!);
    expect(result.revokedCaIds).toEqual(["c1", "c2"]);
    expect(w.flip.mock.calls.map(([child]) => child.caId)).toEqual(["c2"]);
  });

  it("skips another tree and leaves a failed flip in `remaining`", async () => {
    const w = world([...chain(3), record("o0", undefined), record("o1", "o0")]);
    w.flip.mockImplementation(async (child) => {
      if (child.caId === "c1") {
        throw new Error("boom");
      }
      return undefined;
    });
    const result = await revokeDescendantsOf(w, w.state.get("c0")!);
    expect(result).toEqual({ revokedCaIds: [], remaining: ["c1"] });
    expect(w.state.get("o1")!.status).toBe("ACTIVE");
  });

  it("is incomplete when the directory cannot be read, and when a child read fails", async () => {
    const down = world(chain(2));
    down.pki.queryDirectory.mockRejectedValueOnce(new Error("index not ready"));
    expect(await revokeDescendantsOf(down, down.state.get("c0")!)).toEqual({
      revokedCaIds: [],
      remaining: ["<unknown>"],
    });
    const flaky = world(chain(3));
    const real = flaky.pki.getCa.getMockImplementation()!;
    flaky.pki.getCa.mockImplementation(async (id: string) => {
      if (id === "c2") {
        throw new Error("throttled");
      }
      return real(id);
    });
    expect(await revokeDescendantsOf(flaky, flaky.state.get("c0")!)).toEqual({
      revokedCaIds: ["c1"],
      remaining: ["c2"],
    });
  });

  it("stops on a parentCaId cycle", async () => {
    const w = world([
      record("c0", "c2", "REVOKED"),
      record("c1", "c0"),
      record("c2", "c1"),
    ]);
    const result = await revokeDescendantsOf(w, w.state.get("c0")!);
    expect(result.revokedCaIds).toEqual(["c1", "c2"]);
    expect(w.flip).toHaveBeenCalledTimes(2);
  });

  it("ignores a child whose record names another parent", async () => {
    const w = world([record("c0", undefined, "REVOKED"), record("c1", "c0")]);
    w.state.set("c1", record("c1", "other"));
    const result = await revokeDescendantsOf(w, w.state.get("c0")!);
    expect(result).toEqual({ revokedCaIds: [], remaining: [] });
    expect(w.flip).not.toHaveBeenCalled();
  });
});
