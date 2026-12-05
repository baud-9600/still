#!/usr/bin/env bash
# Builds and signs a release APK for GitHub Releases (`dist/still-<version>.apk`).
#
# Reads signing configuration from gitignored `local.properties`:
#   still.keystore.password=...   (required)
#   still.keystore.path=...       (optional, default: release.keystore)
#   still.keystore.alias=...      (optional, default: still)
#   still.signing.lineage=...     (optional; enables APK Signature Scheme v3 key rotation)
#
# Pass `--skip-rust` to skip `boltffi pack android --release` when native libs are already built.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROPS="$ROOT/local.properties"
SKIP_RUST=0
for arg in "$@"; do
  case "$arg" in
    --skip-rust) SKIP_RUST=1 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

prop() {
  local key="$1"
  [ -f "$PROPS" ] || return 0
  (grep -E "^${key}=" "$PROPS" || true) | head -1 | cut -d= -f2- | tr -d '\r'
}

if [ -z "${ANDROID_HOME:-}" ]; then
  SDK_DIR="$(prop sdk.dir)"
  if [ -n "$SDK_DIR" ]; then
    export ANDROID_HOME="$SDK_DIR"
  fi
fi
: "${ANDROID_HOME:?Set ANDROID_HOME or sdk.dir in local.properties}"

if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -d "$ANDROID_HOME/ndk/27.1.12297006" ]; then
  export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.1.12297006"
fi

APKSIGNER="${APKSIGNER:-$ANDROID_HOME/build-tools/34.0.0/apksigner}"
if [ ! -x "$APKSIGNER" ]; then
  APKSIGNER="$(find "$ANDROID_HOME/build-tools" -maxdepth 2 -name apksigner -type f | sort -V | tail -1)"
fi
[ -x "${APKSIGNER:-}" ] || { echo "apksigner not found under $ANDROID_HOME/build-tools" >&2; exit 1; }

KEYSTORE_PATH="$(prop still.keystore.path)"
KEYSTORE="${KEYSTORE_PATH:-$ROOT/release.keystore}"
ALIAS="$(prop still.keystore.alias)"
ALIAS="${ALIAS:-still}"
PASS="$(prop still.keystore.password)"
LINEAGE="$(prop still.signing.lineage)"

[ -f "$KEYSTORE" ] || { echo "Keystore not found: $KEYSTORE" >&2; exit 1; }
[ -n "$PASS" ] || { echo "still.keystore.password missing in local.properties" >&2; exit 1; }

VERSION_NAME="$(grep -E '^\s*versionName\s*=' "$ROOT/app/build.gradle.kts" | head -1 | sed -E 's/.*"([^"]+)".*/\1/')"
VERSION_CODE="$(grep -E '^\s*versionCode\s*=' "$ROOT/app/build.gradle.kts" | head -1 | sed -E 's/[^0-9]*([0-9]+).*/\1/')"
[ -n "$VERSION_NAME" ] || { echo "Could not read versionName from app/build.gradle.kts" >&2; exit 1; }

echo "==> Building Still ${VERSION_NAME} (versionCode=${VERSION_CODE})"
if [ "$SKIP_RUST" -eq 0 ]; then
  : "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME for Rust Android cross-compilation}"
  (cd "$ROOT/rust/crates/still-ffi" && boltffi pack android --release)
fi

(cd "$ROOT" && gradle :app:assembleRelease)

UNSIGNED_OR_DEFAULT="$ROOT/app/build/outputs/apk/release/app-release.apk"
mkdir -p "$ROOT/dist"
OUT="$ROOT/dist/still-${VERSION_NAME}.apk"

if [ -n "$LINEAGE" ]; then
  [ -f "$LINEAGE" ] || { echo "Lineage file not found: $LINEAGE" >&2; exit 1; }
  echo "==> Signing with APK Signature Scheme v3 + rotation lineage"
  "$APKSIGNER" sign \
    --min-sdk-version 31 \
    --rotation-min-sdk-version 31 \
    --v1-signing-enabled false \
    --v2-signing-enabled false \
    --v3-signing-enabled true \
    --ks "$KEYSTORE" \
    --ks-key-alias "$ALIAS" \
    --ks-pass "pass:$PASS" \
    --key-pass "pass:$PASS" \
    --lineage "$LINEAGE" \
    --out "$OUT" \
    "$UNSIGNED_OR_DEFAULT"
else
  echo "==> Signing with APK Signature Scheme v2 + v3 (no rotation lineage configured)"
  "$APKSIGNER" sign \
    --min-sdk-version 31 \
    --v1-signing-enabled false \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --ks "$KEYSTORE" \
    --ks-key-alias "$ALIAS" \
    --ks-pass "pass:$PASS" \
    --key-pass "pass:$PASS" \
    --out "$OUT" \
    "$UNSIGNED_OR_DEFAULT"
fi
rm -f "${OUT}.idsig"

VERIFY_OUT="$("$APKSIGNER" verify --verbose --print-certs "$OUT")"
echo "$VERIFY_OUT" | grep -E "Verifies|Verified using|Signer #1 certificate SHA-256|Signer #1 key algorithm|lineage"

if [ -n "$LINEAGE" ]; then
  echo "$VERIFY_OUT" | grep -q "Verified using v3 scheme (APK Signature Scheme v3): true" \
    || { echo "ERROR: APK is not v3-signed!" >&2; exit 1; }
  LINEAGE_OUT="$("$APKSIGNER" lineage --in "$OUT" --print-certs)"
  echo "$LINEAGE_OUT" | grep -E "Signer #[0-9]+ in lineage certificate SHA-256|Has rollback capability"
  echo "$LINEAGE_OUT" | grep -q "Signer #2 in lineage" \
    || { echo "ERROR: Signing rotation lineage missing from APK!" >&2; exit 1; }
fi

ls -lh "$OUT"
