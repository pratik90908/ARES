#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
INSTALL_DIR=${INSTALL_DIR:-"$HOME/.local/bin"}
INSTALL_TOOLS=0

case "${1:-}" in
    "") ;;
    --with-tools) INSTALL_TOOLS=1 ;;
    --core-only) ;;
    *) printf '%s\n' "Usage: ./scripts/install.sh [--with-tools|--core-only]" >&2; exit 2 ;;
esac

if ! command -v go >/dev/null 2>&1; then
    printf '%s\n' "ARES requires Go 1.23 or newer to install from source." >&2
    printf '%s\n' "Install Go from https://go.dev/dl/ and run this script again." >&2
    exit 2
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/ares-install.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

printf '%s\n' "Building ARES..."
(cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -o "$TMP_DIR/ares" ./cmd/ares)

mkdir -p "$INSTALL_DIR"
cp "$TMP_DIR/ares" "$INSTALL_DIR/ares.new"
chmod 0755 "$INSTALL_DIR/ares.new"
mv "$INSTALL_DIR/ares.new" "$INSTALL_DIR/ares"

if [ "$INSTALL_TOOLS" -eq 1 ]; then
    printf '%s\n' "Installing pinned Subfinder and httpx adapters..."
    GOBIN="$INSTALL_DIR" go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.14.0
    GOBIN="$INSTALL_DIR" go install github.com/projectdiscovery/httpx/cmd/httpx@v1.10.0
fi

printf 'Installed ARES to %s/ares\n' "$INSTALL_DIR"
case ":${PATH:-}:" in
    *:"$INSTALL_DIR":*) ;;
    *) printf 'Add %s to PATH, for example:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR" ;;
esac
printf '%s\n' "Run: ares version"
