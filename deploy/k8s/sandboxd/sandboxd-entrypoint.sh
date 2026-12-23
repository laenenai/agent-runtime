#!/bin/sh
set -eu
install -d -m 0750 /var/lib/sandboxd/images /var/lib/sandboxd/bin \
  /var/lib/sandboxd/jails /var/lib/sandboxd/tmp
exec /usr/local/bin/sandboxd "$@"
