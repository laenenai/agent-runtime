# Builds one spike binary. The build context is the repository root so the
# module has its go.mod and go.sum.
#
# The toolchain image tag matches mise.toml (go = "1.27.5"); the runtime is the
# same pinned image, which keeps every image in this spike exact.
FROM golang:1.27.5-bookworm AS build
ARG BIN
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go build -trimpath -o /out/bin ./spikes/agentgateway/${BIN}

FROM golang:1.27.5-bookworm
COPY --from=build /out/bin /usr/local/bin/spike
ENTRYPOINT ["/usr/local/bin/spike"]
