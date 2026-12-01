#!/bin/bash

set -e

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The Lidar tree carries the source-built mt8167 payload and no chain images:
# the install takes --preloader, --kaeru and --tee from the caller. The route
# stays explicit because building the payload must not change what the default
# command does. Unattended runs (a piped installer) skip the Enter prompt.
if [ "${1:-}" = "--lidar" ]; then
  shift
  args=("$@")
  if [ ! -t 0 ]; then
    args+=(--yes)
  fi
  exec python3 "$ROOT/modules/lidar_chain.py" "${args[@]}"
fi

cd "$ROOT/modules"
exec python3 main.py
