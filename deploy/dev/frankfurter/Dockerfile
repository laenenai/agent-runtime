# The dev stack's self-hosted Frankfurter.
#
# The pinned v1.0.0 image is the version that serves the /v1 API toolsd calls,
# but its Debian base predates the current CA roots, so its start-up ECB
# backfill fails certificate verification and leaves an empty database.
# Refreshing ca-certificates keeps the pinned API image while making the first
# run work.
FROM docker.io/lineofflight/frankfurter:v1.0.0
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
