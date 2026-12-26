# Republish the pinned Restate release through the lab registry. Building this
# empty stage on pn55 avoids a Mac-local image pull or emulated process, the
# same way deploy/k8s/sandboxd/nats.Dockerfile republishes NATS. The digest is
# the 1.8.1 image index; --platform linux/amd64 resolves it on the builder.
# syntax=docker/dockerfile:1
FROM restatedev/restate:1.8.1@sha256:31b1842591e131ff754240b4bde168f1d41c71658bb292b7cc5f348f0b0b32f3
