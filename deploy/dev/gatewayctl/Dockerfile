# Builds gatewayctl from this repo for the dev stack.
#
# The toolchain tag matches mise.toml (go = "1.27.5").
FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go build -trimpath -o /out/gatewayctl ./cmd/gatewayctl

FROM scratch
COPY --from=build /out/gatewayctl /gatewayctl
# Deliberately not USER 65532: this process writes the rendered config into the
# directory bind-mounted from the host, and a fixed unprivileged uid cannot
# write into a developer's checkout on every platform. Dev-only image, nothing
# it does is reachable outside localhost.
EXPOSE 9082
ENTRYPOINT ["/gatewayctl"]
