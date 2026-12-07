ARG NODE_IMAGE=node:26.14.0-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb

FROM ${NODE_IMAGE} AS build
WORKDIR /workspace
COPY . .
# Build the controller and its workspace dependencies, then bundle it into one
# file so the runtime image needs no node_modules. Third-party license and
# notice files from the production dependency closure ship alongside it.
# supports-color is only an optional, try/catch require of debug that resolves
# here through dev tooling; keep it out so the bundle matches that closure.
# Node 25+ no longer bundles Corepack.
RUN npm install --global corepack@0.37.0 && corepack enable \
  && yarn install --immutable \
  && yarn workspaces foreach -R --topological \
    --from @zyno-io/hemlig-kubernetes-controller run build \
  && mkdir -p /out \
  && yarn esbuild packages/kubernetes-controller/dist/main.js \
    --bundle --platform=node --target=node26 --format=cjs \
    --minify-syntax --minify-whitespace --legal-comments=eof \
    --external:supports-color \
    --outfile=/out/main.js \
  && rm -rf node_modules packages/*/node_modules \
  && yarn workspaces focus --production @zyno-io/hemlig-kubernetes-controller \
  && find -L node_modules -mindepth 1 -type f \
    \( -iname 'licen[cs]e*' -o -iname 'notice*' -o -iname 'copying*' \) \
    -exec sh -c 'for f; do mkdir -p "/out/third-party/$(dirname "${f#node_modules/}")" && cp "$f" "/out/third-party/${f#node_modules/}"; done' sh {} + \
  && cp packages/kubernetes-controller/LICENSE /out/LICENSE

# The runtime is Alpine plus the Node binary and the three runtime libraries it
# links against (Node 26 adds libatomic), all taken from the same pinned Node
# image, on the Alpine release that image is built on. Leaving out npm,
# yarn and corepack keeps the image small and drops tooling the controller
# never runs.
FROM ${NODE_IMAGE} AS node

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
COPY --from=node /usr/lib/libstdc++.so.6 /usr/lib/libgcc_s.so.1 /usr/lib/libatomic.so.1 /usr/lib/
COPY --from=node /usr/local/bin/node /usr/local/bin/node
# The Helm chart enforces runAsNonRoot. Use a numeric UID so Kubernetes can
# verify that constraint from image metadata before it starts the container.
RUN addgroup -g 1000 node && adduser -D -H -u 1000 -G node node
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /out/ ./
USER 1000
CMD ["node", "main.js"]
