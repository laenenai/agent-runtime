# Server images for the runtime lab, built natively for linux/amd64 by
# scripts/lab-runtime-build-push.sh through the pn55-lab BuildKit builder.
# One target per image; the context is the repository root.
# syntax=docker/dockerfile:1
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY sdk/go/go.mod sdk/go/go.sum ./sdk/go/
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY gen ./gen
COPY sdk/go ./sdk/go
RUN mkdir /out \
  && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/runtime ./cmd/runtime \
  && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/apigw ./cmd/apigw \
  && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/toolsd ./cmd/toolsd \
  && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/agent-runtime ./cmd/agent-runtime \
  && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/artctl ./cmd/artctl

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS base
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/*

# The four server images. Each runs as the uid the manifests pin; none of them
# needs a shell beyond its own process, but the apigw and runtime images keep
# the debian toolchain for their key-staging init containers.
FROM base AS runtime-image
COPY --from=build /out/runtime /usr/local/bin/runtime
USER 10000:10000
CMD ["/usr/local/bin/runtime"]

FROM base AS apigw-image
COPY --from=build /out/apigw /usr/local/bin/apigw
USER 10000:10000
CMD ["/usr/local/bin/apigw"]

FROM base AS toolsd-image
COPY --from=build /out/toolsd /usr/local/bin/toolsd
USER 10000:10000
CMD ["/usr/local/bin/toolsd"]

FROM base AS toolgw-image
COPY --from=build /out/agent-runtime /usr/local/bin/agent-runtime
USER 10000:10000
ENTRYPOINT ["/usr/local/bin/agent-runtime"]

# The lab-ops image: artctl for the issuer and tool-provider apply Jobs, curl
# for the Restate registration Job.
FROM base AS ops-image
RUN apt-get update \
  && apt-get install -y --no-install-recommends curl \
  && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/artctl /usr/local/bin/artctl
USER 10000:10000
CMD ["/usr/local/bin/artctl"]
