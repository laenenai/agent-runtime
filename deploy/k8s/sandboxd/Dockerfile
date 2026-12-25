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
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/sandboxd ./cmd/sandboxd \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/sandboxd-lab ./cmd/sandboxd-lab \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/envd ./cmd/envd \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o /out/node.test ./internal/sandbox/node

# The artifacts target exports the native outputs for the guest rootfs build.
# They are never executed on the arm64 operator machine.
FROM scratch AS artifacts
COPY --from=build /out/ /

# The staged-finalize measurement binary: the natsx test binary, compiled
# natively on pn55 like node.test above and never executed on the Mac.
FROM build AS natsx-test
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -trimpath -buildvcs=false -o /out/natsx.test ./internal/natsx

# The finalize-measure image: only the measurement test binary, run as nobody.
# Built with --target finalize-measure; the default target below is unchanged.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS finalize-measure
COPY --from=natsx-test /out/natsx.test /usr/local/bin/natsx.test
RUN chmod 0755 /usr/local/bin/natsx.test
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/natsx.test"]

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates e2fsprogs procps \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/sandboxd /usr/local/bin/sandboxd
COPY --from=build /out/sandboxd-lab /usr/local/bin/sandboxd-lab
COPY --from=build /out/node.test /usr/local/bin/node.test
COPY deploy/k8s/sandboxd/sandboxd-entrypoint.sh /usr/local/bin/sandboxd-entrypoint
RUN chmod 0755 /usr/local/bin/sandboxd /usr/local/bin/sandboxd-lab \
    /usr/local/bin/node.test /usr/local/bin/sandboxd-entrypoint

CMD ["/usr/local/bin/sandboxd"]
