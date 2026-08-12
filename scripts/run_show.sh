#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${project_dir}/.venv/bin/activate"
exec glassbox show --output "${project_dir}/.glassbox/show" "$@"

