#!/usr/bin/env sh
# mcpsheriff one-line installer
# Usage: curl -fsSL https://normahubcc.github.io/mcpsheriff/install.sh | sh
#        curl -fsSL https://normahubcc.github.io/mcpsheriff/install.sh | sh -s -- --version 2.0.0
set -eu

VERSION=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      if [ "$#" -lt 2 ]; then
        printf 'error: --version requires an argument\n' >&2
        exit 2
      fi
      VERSION="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
mcpsheriff installer

Usage:
  curl -fsSL https://normahubcc.github.io/mcpsheriff/install.sh | sh
  curl -fsSL https://normahubcc.github.io/mcpsheriff/install.sh | sh -s -- --version 2.0.0

Installs mcpsheriff via uv tool, pipx, or python3 -m pip --user (zero LLM calls, 100% offline).
EOF
      exit 0
      ;;
    *)
      printf 'error: unknown option: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

PKG="mcpsheriff"
if [ -n "$VERSION" ]; then
  PKG="mcpsheriff==${VERSION}"
fi

printf 'Installing %s...\n' "$PKG"

if command -v uv >/dev/null 2>&1; then
  uv tool install --upgrade "$PKG"
  printf 'Installed via uv tool. Run: mcpsheriff scan\n'
  exit 0
fi

if command -v pipx >/dev/null 2>&1; then
  pipx install --force "$PKG"
  printf 'Installed via pipx. Run: mcpsheriff scan\n'
  exit 0
fi

if command -v python3 >/dev/null 2>&1; then
  python3 -m pip install --user --upgrade "$PKG"
  printf 'Installed via python3 -m pip --user. Ensure ~/.local/bin is in PATH, then run: mcpsheriff scan\n'
  exit 0
fi

printf 'error: install requires uv, pipx, or python3 (Python 3.10+).\n' >&2
printf 'Install uv first: https://docs.astral.sh/uv/getting-started/installation/\n' >&2
exit 1
