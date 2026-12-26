#!/usr/bin/env sh
# Cross-platform launcher for security_scan.py (macOS, Linux, Git Bash).
# Picks the first working Python 3.8+ interpreter: python3, python, or py -3.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SCANNER="$SCRIPT_DIR/security_scan.py"

is_py38() {
  "$@" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" >/dev/null 2>&1
}

if command -v python3 >/dev/null 2>&1 && is_py38 python3; then
  exec python3 "$SCANNER" "$@"
elif command -v python >/dev/null 2>&1 && is_py38 python; then
  exec python "$SCANNER" "$@"
elif command -v py >/dev/null 2>&1 && is_py38 py -3; then
  exec py -3 "$SCANNER" "$@"
else
  echo "ERROR: Python 3.8+ is required for security-guidance but was not found (tried python3, python, py -3). Install it from https://www.python.org/downloads/ and re-run." >&2
  exit 1
fi
