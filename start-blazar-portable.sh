#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if ! command -v python3 >/dev/null 2>&1; then
  printf '%s\n' 'Python 3.11 or newer is required. Install python3 and python3-venv.' >&2
  exit 2
fi
action="${1:-start}"
if [[ $# -gt 0 ]]; then shift; fi
exec python3 -m portable.bootstrap "$action" "$@"
