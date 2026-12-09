import { App } from "aws-cdk-lib";

/**
 * A CDK App for unit tests. An empty `aws:cdk:bundling-stacks` list makes every
 * NodejsFunction skip its esbuild bundling step, which otherwise runs once per
 * Lambda per synthesized stack. The assertions here inspect the CloudFormation
 * template, never the bundled code, so the template is unchanged.
 */
export const testApp = (): App =>
  new App({ context: { "aws:cdk:bundling-stacks": [] } });
