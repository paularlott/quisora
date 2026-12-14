# syntax=docker/dockerfile:1
# Quisora container image: a static binary (web assets embedded) on a distroless base, running as a non-root user.
#
#   docker build -t paularlott/quisora .   # the full build, with 1Password service accounts, as released
#   docker run -p 8443:8443 -v quisora-data:/data -e QUISORA_PUBLIC_URL=https://localhost:8443 \
#     -e QUISORA_MASTER_KEY -e QUISORA_BOOTSTRAP_ADMIN=admin@example.com paularlott/quisora
#
# Every setting is an QUISORA_* environment variable, a flag after "serve", or /etc/quisora/quisora.toml (mount it).

# Base images are pinned by digest (the multi-platform index), so a build uses exactly the images that were reviewed
# even if a tag is moved. With a tag and a digest the digest decides: change a version and its digest together, e.g.
#   skopeo inspect --raw docker://docker.io/library/golang:1.27.5-alpine | shasum -a 256
ARG NODE_VERSION=26.15.0
ARG NODE_DIGEST=sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e
ARG GO_VERSION=1.27.5
ARG GO_DIGEST=sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1
ARG DISTROLESS_DIGEST=sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

# The web assets and the binary are built on the build machine's own platform; Go cross-compiles for the target.
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine@${NODE_DIGEST} AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine@${GO_DIGEST} AS build
ARG TARGETOS
ARG TARGETARCH
# the version is in internal/build/version.go; the build stamps the commit and the date
ARG COMMIT=
ARG BUILT_AT=
# "onepassword" links the 1Password SDK for service accounts (secrets.onepassword.service_account_token): the image
# is always the full build
ARG GO_TAGS=onepassword
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -trimpath -tags "${GO_TAGS}" \
      -ldflags "-s -w -X github.com/paularlott/quisora/internal/build.Commit=${COMMIT} -X github.com/paularlott/quisora/internal/build.Date=${BUILT_AT}" \
      -o /out/quisora . \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian13:nonroot@${DISTROLESS_DIGEST}
COPY --from=build /out/quisora /usr/local/bin/quisora
COPY --from=build --chown=nonroot:nonroot /out/data /data
WORKDIR /data
ENV QUISORA_LISTEN=0.0.0.0:8443 \
    QUISORA_DATA_DIR=/data
VOLUME ["/data"]
# 8443: HTTPS (the only listener). 7946: cluster gossip, when QUISORA_CLUSTER_BIND is set.
EXPOSE 8443 7946/tcp 7946/udp
USER nonroot:nonroot
# Liveness: a cluster node that is catching up or cut off from the majority is alive but not ready, and must not be
# restarted for it. Point load balancers at /readyz ("quisora healthcheck --ready").
HEALTHCHECK --interval=15s --timeout=6s --start-period=20s --retries=3 CMD ["quisora", "healthcheck"]
ENTRYPOINT ["quisora"]
CMD ["serve"]
