// Test-only. Under Jest, node-forge's RSA math ran ~40x slower than in plain
// Node (a 3072-bit signature took about 7 s instead of 150 ms). The cause is
// Jest's sandbox: jsbn's default multiply (am1, also what Node and the Lambda
// bundles use) looks up Math.floor on the sandbox global on every iteration.
// jsbn picks am1 because Node 21+ defines a global navigator; with none it
// picks am3, which avoids that lookup. Load forge once with navigator hidden,
// then restore it. Results are identical; production is not affected (plain
// Node runs am1 at full speed).
const descriptor = Object.getOwnPropertyDescriptor(globalThis, "navigator");
Object.defineProperty(globalThis, "navigator", {
  configurable: true,
  value: undefined,
});
try {
  require("node-forge");
} finally {
  if (descriptor === undefined) {
    delete globalThis.navigator;
  } else {
    Object.defineProperty(globalThis, "navigator", descriptor);
  }
}
