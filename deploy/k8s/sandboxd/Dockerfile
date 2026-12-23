# syntax=docker/dockerfile:1
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates e2fsprogs procps \
 && rm -rf /var/lib/apt/lists/*

COPY build/lab/context/sandboxd /usr/local/bin/sandboxd
COPY build/lab/context/sandboxd-lab /usr/local/bin/sandboxd-lab
COPY build/lab/context/node.test /usr/local/bin/node.test
COPY deploy/k8s/sandboxd/sandboxd-entrypoint.sh /usr/local/bin/sandboxd-entrypoint
RUN chmod 0755 /usr/local/bin/sandboxd /usr/local/bin/sandboxd-lab \
    /usr/local/bin/node.test /usr/local/bin/sandboxd-entrypoint

CMD ["/usr/local/bin/sandboxd"]
