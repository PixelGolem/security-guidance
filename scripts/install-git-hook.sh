#!/usr/bin/env sh
# Installs scripts/run-scanner.sh as a git pre-commit hook in the current repository.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAUNCHER="$SCRIPT_DIR/run-scanner.sh"
HOOK="$(git rev-parse --git-path hooks/pre-commit)"
HOOK_DIR="$(dirname "$HOOK")"

if ! sh "$LAUNCHER" --help >/dev/null 2>&1; then
  echo "error: Python 3.8+ is required for the pre-commit hook." >&2
  exit 1
fi

# POSIX single-quote escaping so special characters in $LAUNCHER cannot execute or break the hook.
ESCAPED_LAUNCHER="$(printf '%s' "$LAUNCHER" | sed "s/'/'\\\\''/g")"

if [ -e "$HOOK" ] && ! grep -q "run-scanner.sh" "$HOOK"; then
  echo "error: existing pre-commit hook at $HOOK would be overwritten; merge manually to call: sh '${ESCAPED_LAUNCHER}' --staged" >&2
  exit 1
fi

mkdir -p "$HOOK_DIR"
cat > "$HOOK" <<EOF
#!/usr/bin/env sh
sh '${ESCAPED_LAUNCHER}' --staged
EOF
chmod +x "$HOOK"
echo "Installed pre-commit hook at $HOOK"
