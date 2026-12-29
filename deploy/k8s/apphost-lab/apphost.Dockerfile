# linux/amd64 apphost lab image, built by scripts/lab-apphost-build-push.sh
# through the shared PN55 BuildKit builder. The context is the repository root.
# syntax=docker/dockerfile:1
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY sdk/go/go.mod sdk/go/go.sum ./sdk/go/
RUN go mod download
COPY apphost ./apphost
COPY cmd/apphost ./cmd/apphost
COPY sdk/go ./sdk/go
ARG VERSION=lab-r1
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
  -ldflags="-s -w -X main.version=${VERSION}" -o /out/apphost ./cmd/apphost

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/apphost /usr/local/bin/apphost
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/apphost"]
CMD ["serve", "--dev-lab"]
