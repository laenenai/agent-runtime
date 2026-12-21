# Builds toolsd from this repo for the dev stack.
#
# The toolchain tag matches mise.toml (go = "1.27.5"). The time-zone database
# is embedded in the binary, and the CA bundle is copied in, so the runtime
# image can stay scratch while still reaching the public HTTPS upstreams.
FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
# go.mod replaces the Go SDK with ./sdk/go, so its module files must be present for go mod download.
COPY sdk/go/go.mod sdk/go/go.sum ./sdk/go/
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go build -trimpath -o /out/toolsd ./cmd/toolsd

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/toolsd /toolsd
USER 65532:65532
EXPOSE 13002
ENTRYPOINT ["/toolsd"]
