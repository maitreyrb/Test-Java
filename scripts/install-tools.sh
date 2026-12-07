#!/usr/bin/env bash
# Install the deterministic scanners at pinned versions and verify checksums.
# Usage: scripts/install-tools.sh <install-dir>
set -euo pipefail

BIN_DIR="${1:-$HOME/.local/bin}"
mkdir -p "$BIN_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

GITLEAKS_VERSION="8.30.1"
OSV_SCANNER_VERSION="2.7.1"
SEMGREP_VERSION="1.188.0"
ZIZMOR_VERSION="1.33.1"

case "$(uname -m)" in
  x86_64|amd64) GL_ARCH="x64"; OSV_ARCH="amd64" ;;
  aarch64|arm64) GL_ARCH="arm64"; OSV_ARCH="arm64" ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

fetch() { curl --fail --silent --show-error --location --retry 3 --output "$2" "$1"; }

verify() {  # verify <file> <checksums-file> <name-in-checksums>
  local want got
  want="$(grep -E "[[:space:]]\*?$3\$" "$2" | awk '{print $1}')"
  got="$(sha256sum "$1" | awk '{print $1}')"
  if [[ -z "$want" || "$want" != "$got" ]]; then
    echo "checksum mismatch for $3 (want '$want', got '$got')" >&2
    exit 1
  fi
}

# gitleaks (secrets)
gl="gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz"
gl_base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
fetch "$gl_base/$gl" "$TMP/$gl"
fetch "$gl_base/gitleaks_${GITLEAKS_VERSION}_checksums.txt" "$TMP/gl.sums"
verify "$TMP/$gl" "$TMP/gl.sums" "$gl"
tar -xzf "$TMP/$gl" -C "$TMP" gitleaks
install -m 0755 "$TMP/gitleaks" "$BIN_DIR/gitleaks"

# osv-scanner (known-vulnerable dependencies)
osv="osv-scanner_linux_${OSV_ARCH}"
osv_base="https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}"
fetch "$osv_base/$osv" "$TMP/$osv"
fetch "$osv_base/osv-scanner_SHA256SUMS" "$TMP/osv.sums"
verify "$TMP/$osv" "$TMP/osv.sums" "$osv"
install -m 0755 "$TMP/$osv" "$BIN_DIR/osv-scanner"

# semgrep (SAST) and zizmor (GitHub Actions) from PyPI, pinned
python3 -m pip install --quiet --disable-pip-version-check "semgrep==${SEMGREP_VERSION}" "zizmor==${ZIZMOR_VERSION}"

"$BIN_DIR/gitleaks" version
"$BIN_DIR/osv-scanner" --version | head -1
semgrep --version
zizmor --version
