#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
exec ./dify_doctor.py serve --host "${HOST:-127.0.0.1}" --port "${PORT:-10086}"
