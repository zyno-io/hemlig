// Test-only. node-forge's bundled jsbn picks its big-number multiply from
// `navigator`: with no navigator it uses the fast 28-bit routine (am3), but any
// navigator whose appName is not "Netscape" selects the slow 26-bit one (am1).
// Node 21+ defines a global navigator, and Jest's sandbox exposes one without
// appName, so every RSA operation in forge ran ~40x slower under Jest than under
// plain Node (a 3072-bit signature took about 7 s instead of 175 ms). Load forge
// once with navigator hidden so jsbn selects am3, then restore it. The math is
// identical; only the speed changes.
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
