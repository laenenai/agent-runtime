# Builds the dev stack's sample MCP server from its own Go module.
#
# The toolchain tag matches mise.toml (go = "1.27.5"). The binary is static
# (CGO_ENABLED=0), so the runtime image can be scratch.
FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go build -trimpath -o /out/notes-mcp .

FROM scratch
COPY --from=build /out/notes-mcp /notes-mcp
USER 65532:65532
ENTRYPOINT ["/notes-mcp"]
