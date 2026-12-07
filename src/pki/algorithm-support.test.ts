import { ApiError } from "../domain/errors";

const load = (generate: (type: string) => unknown) => {
  jest.resetModules();
  const actual =
    jest.requireActual<typeof import("node:crypto")>("node:crypto");
  const generateKeyPairSync = jest.fn(generate);
  jest.doMock("node:crypto", () => ({ ...actual, generateKeyPairSync }));
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const support =
    require("./algorithm-support") as typeof import("./algorithm-support");
  return { support, generateKeyPairSync };
};

afterEach(() => {
  jest.dontMock("node:crypto");
  jest.resetModules();
});

describe("ML-DSA runtime capability", () => {
  it("probes once with ml-dsa-44 and memoizes the answer", () => {
    const actual =
      jest.requireActual<typeof import("node:crypto")>("node:crypto");
    const { support, generateKeyPairSync } = load((type) =>
      actual.generateKeyPairSync(type as "ml-dsa-44"),
    );
    expect(support.mlDsaAvailable()).toBe(true);
    expect(support.mlDsaAvailable()).toBe(true);
    support.requireMlDsa();
    expect(generateKeyPairSync).toHaveBeenCalledTimes(1);
    expect(generateKeyPairSync).toHaveBeenCalledWith("ml-dsa-44");
  });

  it("reports unavailable, memoized, and requireMlDsa raises 503 algorithm_unavailable", () => {
    const { support, generateKeyPairSync } = load(() => {
      throw new Error("Invalid key type");
    });
    expect(support.mlDsaAvailable()).toBe(false);
    expect(support.mlDsaAvailable()).toBe(false);
    expect(generateKeyPairSync).toHaveBeenCalledTimes(1);
    let error: unknown;
    try {
      support.requireMlDsa();
    } catch (caught) {
      error = caught;
    }
    // The module graph was reloaded, so compare by shape rather than class identity.
    expect(error).toMatchObject({
      statusCode: 503,
      code: "algorithm_unavailable",
    });
    expect(ApiError).toBeDefined();
  });
});
