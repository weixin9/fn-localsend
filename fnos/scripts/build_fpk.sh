#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   ./fnos/scripts/build_fpk.sh <platform: x86|arm> <binary_path> <version> [output_dir]
#
# Optional environment variables:
#   FNPACK_VERSION       - fnpack CLI version to download if `fnpack` is not in PATH (default: 1.3.4)
#   FNPACK_PRIVATE_KEY   - PEM content of fnOS developer private key (for signed release builds)
#   FNPACK_CERTIFICATE   - PEM content of fnOS developer certificate (for signed release builds)

if [ "$#" -lt 3 ]; then
    echo "Usage: $0 <x86|arm> <binary_path> <version> [output_dir]" >&2
    exit 1
fi

PLATFORM="$1"
BINARY_PATH="$2"
VERSION="$3"
OUTPUT_DIR="${4:-./dist}"

if [ "$PLATFORM" != "x86" ] && [ "$PLATFORM" != "arm" ]; then
    echo "Error: platform must be 'x86' or 'arm' (got '$PLATFORM')" >&2
    exit 1
fi

if [ ! -f "$BINARY_PATH" ]; then
    echo "Error: compiled binary not found at '$BINARY_PATH'" >&2
    exit 1
fi

# Validate X.Y.Z semantic version required by fnOS manifest
if ! echo "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
    echo "Error: version must follow X.Y.Z format (got '$VERSION')" >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
FPK_TEMPLATE_DIR="${REPO_ROOT}/fnos/fpk"
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

WORK_ROOT="$(mktemp -d)"
cleanup() {
    rm -rf "$WORK_ROOT"
}
trap cleanup EXIT

# 1. Resolve or download official `fnpack` CLI
if command -v fnpack >/dev/null 2>&1; then
    FNPACK_BIN="$(command -v fnpack)"
else
    FNPACK_VERSION="${FNPACK_VERSION:-1.3.4}"
    UNAME_M="$(uname -m)"
    case "$UNAME_M" in
        x86_64|amd64) FNPACK_HOST_ARCH="linux-amd64" ;;
        aarch64|arm64) FNPACK_HOST_ARCH="linux-arm64" ;;
        *)
            echo "Error: unsupported host architecture for fnpack download: $UNAME_M" >&2
            exit 1
            ;;
    esac

    FNPACK_CACHE_DIR="${HOME}/.cache/fnpack"
    mkdir -p "$FNPACK_CACHE_DIR"
    FNPACK_BIN="${FNPACK_CACHE_DIR}/fnpack-${FNPACK_VERSION}-${FNPACK_HOST_ARCH}"

    if [ ! -x "$FNPACK_BIN" ]; then
        FNPACK_URL="https://static2.fnnas.com/fnpack/fnpack-${FNPACK_VERSION}-${FNPACK_HOST_ARCH}"
        echo "Downloading fnpack ${FNPACK_VERSION} (${FNPACK_HOST_ARCH}) from ${FNPACK_URL} ..."
        curl -fSL --retry 3 --retry-delay 2 -o "${FNPACK_BIN}.tmp" "$FNPACK_URL"
        chmod +x "${FNPACK_BIN}.tmp"
        mv "${FNPACK_BIN}.tmp" "$FNPACK_BIN"
    fi
fi

echo "Using fnpack: $("$FNPACK_BIN" --version 2>/dev/null || echo "$FNPACK_BIN")"

# 2. Assemble staging directory
STAGE_DIR="${WORK_ROOT}/localsend"
mkdir -p "${STAGE_DIR}/app/server"
cp -R "${FPK_TEMPLATE_DIR}/." "${STAGE_DIR}/"
cp "$BINARY_PATH" "${STAGE_DIR}/app/server/localsend-fnos"

# Normalize LF line endings to prevent CRLF issues when pushed from Windows
find "$STAGE_DIR" -type f ! -name "*.png" ! -name "*.PNG" ! -name "localsend-fnos" \
    -exec sed -i 's/\r$//' {} +

# Inject target version and architecture into manifest
sed -i "s/^version=.*/version=${VERSION}/" "${STAGE_DIR}/manifest"
sed -i "s/^platform=.*/platform=${PLATFORM}/" "${STAGE_DIR}/manifest"

# Restore executable permissions on lifecycle scripts and daemon binary
chmod 755 "${STAGE_DIR}/cmd/"*
chmod 755 "${STAGE_DIR}/app/server/localsend-fnos"

echo "--- Staged manifest (${PLATFORM}) ---"
cat "${STAGE_DIR}/manifest"
echo "-------------------------------------"

# 3. Build .fpk (signed if developer cert secrets are provided, else --nosign)
BUILD_ARGS=()
if [ -n "${FNPACK_PRIVATE_KEY:-}" ] && [ -n "${FNPACK_CERTIFICATE:-}" ]; then
    echo "Importing fnOS developer certificate for signed build..."
    KEY_FILE="${WORK_ROOT}/developer.key"
    CRT_FILE="${WORK_ROOT}/developer.crt"
    printf '%s\n' "$FNPACK_PRIVATE_KEY" > "$KEY_FILE"
    printf '%s\n' "$FNPACK_CERTIFICATE" > "$CRT_FILE"
    chmod 600 "$KEY_FILE" "$CRT_FILE"
    "$FNPACK_BIN" cert import -key "$KEY_FILE" -crt "$CRT_FILE"
    rm -f "$KEY_FILE" "$CRT_FILE"
else
    if "$FNPACK_BIN" build --help 2>&1 | grep -q -- "--nosign"; then
        echo "No developer certificate configured; building unsigned package (--nosign)..."
        BUILD_ARGS+=("--nosign")
    fi
fi

(
    cd "$STAGE_DIR"
    "$FNPACK_BIN" build "${BUILD_ARGS[@]}"
)

GENERATED_FPK="$(find "$WORK_ROOT" -maxdepth 3 -type f -name "*.fpk" | head -n 1)"
if [ -z "$GENERATED_FPK" ] || [ ! -f "$GENERATED_FPK" ]; then
    echo "Error: fnpack finished without producing a .fpk file!" >&2
    exit 1
fi

FINAL_NAME="LocalSend-${VERSION}-fnos-${PLATFORM}.fpk"
FINAL_PATH="${OUTPUT_DIR}/${FINAL_NAME}"
mv -f "$GENERATED_FPK" "$FINAL_PATH"

(
    cd "$OUTPUT_DIR"
    sha256sum "$FINAL_NAME" > "${FINAL_NAME}.sha256"
)

echo "Successfully built: ${FINAL_PATH}"
ls -lh "$FINAL_PATH" "${FINAL_PATH}.sha256"
