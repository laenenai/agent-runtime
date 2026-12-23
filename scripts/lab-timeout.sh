#!/usr/bin/env bash
# Shared process deadline for the pn55 lab scripts. Callers keep their own EXIT
# traps for cleanup; lab_run adds a TERM and, if needed, a KILL deadline.
# shellcheck shell=bash

lab_timeout_init() {
  if command -v timeout >/dev/null 2>&1; then
    LAB_TIMEOUT=("$(command -v timeout)")
  elif command -v gtimeout >/dev/null 2>&1; then
    LAB_TIMEOUT=("$(command -v gtimeout)")
  elif command -v mise >/dev/null 2>&1 && mise which timeout >/dev/null 2>&1; then
    LAB_TIMEOUT=("$(mise which timeout)")
  elif command -v mise >/dev/null 2>&1 && mise which gtimeout >/dev/null 2>&1; then
    LAB_TIMEOUT=("$(mise which gtimeout)")
  elif command -v mise >/dev/null 2>&1 && mise which coreutils >/dev/null 2>&1; then
    # The mise/uutils package exposes one multicall executable, not per-tool
    # shims. Its timeout subcommand implements the GNU flags used below.
    LAB_TIMEOUT=("$(mise which coreutils)" timeout)
  else
    echo "lab: GNU-compatible timeout is required; run 'mise install coreutils'" >&2
    return 1
  fi
}

lab_run() {
  local limit="$1"
  shift
  local status
  if "${LAB_TIMEOUT[@]}" --kill-after=10s "$limit" "$@"; then
    return 0
  else
    status=$?
  fi
  if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
    echo "lab: step timed out after $limit: $1" >&2
  fi
  return "$status"
}
