import { App } from "aws-cdk-lib";

/**
 * A CDK App for unit tests. An empty `aws:cdk:bundling-stacks` list makes every
 * NodejsFunction skip its esbuild bundling step, which otherwise runs once per
 * Lambda per synthesized stack. The assertions here inspect the CloudFormation
 * template, never the bundled code, so the template is unchanged.
 */
export const testApp = (): App =>
  new App({ context: { "aws:cdk:bundling-stacks": [] } });

/**
 * The edge fields every HemligStack now requires (the CloudFront edges are
 * mandatory): a us-east-1 viewer certificate and both origin FQDNs, which must
 * lie in the zone. Spread it into the props of a test stack.
 */
export const EDGE_TEST_VIEWER_CERTIFICATE_ARN =
  "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012";

export const edgeTestProps = (
  zoneDomain = "test.example.com",
): {
  readonly edgeCertificateArn: string;
  readonly adminOriginFqdn: string;
  readonly apiOriginFqdn: string;
} => ({
  edgeCertificateArn: EDGE_TEST_VIEWER_CERTIFICATE_ARN,
  adminOriginFqdn: `admin-origin.${zoneDomain}`,
  apiOriginFqdn: `api-origin.${zoneDomain}`,
});
