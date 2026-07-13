#!/bin/bash
# BLAST Release Script — builds multi-arch binaries
# Usage: ./scripts/release.sh [version]
# Requires: Go 1.22+, docker (for cross-compilation with CGO)

set -euo pipefail

VERSION="${1:-v0.1.0}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"

echo "=== BLAST Release ${VERSION} ==="
echo "Repo: ${REPO_ROOT}"
echo "Dist: ${DIST_DIR}"
echo ""

# Clean and create dist
rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"

# Build native (current platform, CGO enabled for sqlite)
echo "Building native (CGO enabled)..."
cd "${REPO_ROOT}/BlastTui"
CGO_ENABLED=1 go build -race -ldflags "-X main.version=${VERSION}" -o "${DIST_DIR}/blast_$(go env GOOS)_$(go env GOARCH)" ./cmd/blast/
echo "  ✓ $(go env GOOS)/$(go env GOARCH) (native, CGO)"

# Cross-compile targets (CGO disabled for cross-compilation)
# Note: For CGO-enabled cross-compilation, use docker with appropriate toolchain
TARGETS=(
    "linux/amd64"
    "linux/arm64"
    "darwin/amd64"
    "darwin/arm64"
    "windows/amd64"
)

for target in "${TARGETS[@]}"; do
    GOOS="${target%/*}"
    GOARCH="${target#*/}"
    OUTPUT="${DIST_DIR}/blast_${GOOS}_${GOARCH}"
    if [[ "${GOOS}" == "windows" ]]; then
        OUTPUT="${OUTPUT}.exe"
    fi

    if [[ "$(go env GOOS)" == "${GOOS}" && "$(go env GOARCH)" == "${GOARCH}" ]]; then
        echo "  ⏭  Skipping ${target} (native platform)"
        continue
    fi

    echo "Building ${target} (CGO disabled)..."
    CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" go build \
        -ldflags "-X main.version=${VERSION}" \
        -o "${OUTPUT}" ./cmd/blast/
    echo "  ✓ ${target}"
done

# Generate checksums
echo ""
echo "Generating SHA256SUMS..."
cd "${DIST_DIR}"
sha256sum blast_* > SHA256SUMS
cat SHA256SUMS

echo ""
echo "=== Release ${VERSION} ready in ${DIST_DIR} ==="
ls -la "${DIST_DIR}"

# Tag instructions
echo ""
echo "To create git tag:"
echo "  git tag -a ${VERSION} -m \"Release ${VERSION}\""
echo "  git push origin ${VERSION}"