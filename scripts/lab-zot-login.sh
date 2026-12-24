#!/usr/bin/env bash
# Read the registry password only through docker's stdin. Keep the caller's
# xtrace setting, but never trace the credential-bearing login region.
# shellcheck shell=bash

lab_zot_login() {
  local restore_xtrace=0
  if [[ $- == *x* ]]; then
    restore_xtrace=1
    set +x
  fi
  local password_file="$1"
  local status
  if lab_run 60s docker login zot.home.laenen.ai -u admin --password-stdin < "$password_file"; then
    status=0
  else
    status=$?
  fi
  if [ "$restore_xtrace" -eq 1 ]; then
    set -x
  fi
  return "$status"
}
