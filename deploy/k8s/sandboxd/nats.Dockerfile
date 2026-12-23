# Republish the pinned NATS image through the lab registry. Building this empty
# stage on pn55 avoids a Mac-local image pull or emulated process.
# syntax=docker/dockerfile:1
FROM nats:2.15.3-alpine@sha256:558394a23dd3c36f2d3a64b51865fd09908010e80a542cea5e75c2af543ed62a
