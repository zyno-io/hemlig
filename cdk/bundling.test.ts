import { App } from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import { HemligStack } from "./stack";

// Every other CDK test synthesizes with testApp(), which skips esbuild. This one
// bundles for real, once, with every optional feature on, so a broken entry,
// an unresolvable import or an esbuild option it rejects (target, format,
// externals, the afterBundling hook) fails CI instead of the first deploy.
const VIEWER_CERT =
  "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012";

it("bundles every Lambda with the real esbuild step", () => {
  const stack = new HemligStack(new App(), "hml-bundle", {
    environmentName: "test",
    adminFqdn: "admin.test.example.com",
    apiFqdn: "api.test.example.com",
    consoleFqdn: "console.test.example.com",
    consoleCertificateArn: VIEWER_CERT,
    zoneDomain: "test.example.com",
    oidcIssuer: "https://login.example.com/tenant/v2.0",
    oidcAudience: "hemlig-api",
    oidcSubjectClaim: "sub",
    oidcAdminScope: "hemlig.admin",
    oidcConsoleAccessScope: "api://hemlig-api/hemlig.admin",
    oidcClientId: "console-client",
    edgeCertificateArn: VIEWER_CERT,
    adminCanaryFqdn: "admin-canary.test.example.com",
    adminOriginFqdn: "admin-origin.test.example.com",
    adminEdge: "primary",
    apiEdgeCertificateArn: VIEWER_CERT,
    apiCanaryFqdn: "api-canary.test.example.com",
    apiOriginFqdn: "api-origin.test.example.com",
    apiEdge: "primary",
  });
  const functions = Object.values(
    Template.fromStack(stack).findResources("AWS::Lambda::Function"),
  ) as { Properties: { Runtime?: string; Code?: { S3Key?: unknown } } }[];
  const bundled = functions.filter(
    (fn) => fn.Properties.Runtime === "nodejs26.x",
  );
  expect(bundled.length).toBeGreaterThanOrEqual(12);
  for (const fn of bundled) expect(fn.Properties.Code?.S3Key).toBeDefined();
}, 300_000);
