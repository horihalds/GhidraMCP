#!/usr/bin/env bash
#
# Runs the Java service regression tests headlessly against a generated raw binary.
#
# Requirements:
#   - GHIDRA_INSTALL_DIR points at a Ghidra 12.2 installation
#
# The extension is built first unless SKIP_BUILD=1 is set. The built jar is loaded as a
# temporary external module, so the user's installed extensions are left untouched.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-}"

if [[ -z "$GHIDRA_INSTALL_DIR" ]]; then
	echo "error: set GHIDRA_INSTALL_DIR to a Ghidra 12.2 installation" >&2
	exit 1
fi

ANALYZE_HEADLESS="$GHIDRA_INSTALL_DIR/support/analyzeHeadless"
GRADLEW="$GHIDRA_INSTALL_DIR/support/gradle/gradlew"
JAR="$ROOT_DIR/extension/build/libs/GhidraMCP.jar"

if [[ ! -x "$ANALYZE_HEADLESS" ]]; then
	echo "error: $ANALYZE_HEADLESS not found" >&2
	exit 1
fi

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
	(cd "$ROOT_DIR/extension" && GHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" "$GRADLEW" \
		--no-daemon buildExtension)
fi

if [[ ! -f "$JAR" ]]; then
	echo "error: $JAR not found (run the build or unset SKIP_BUILD)" >&2
	exit 1
fi

WORK_DIR="$(mktemp -d)"
cleanup() {
	rm -rf "$WORK_DIR"
}
trap cleanup EXIT

MODULE_DIR="$WORK_DIR/RegressionExtension"
PROJECT_DIR="$WORK_DIR/project"
SETTINGS_DIR="$WORK_DIR/settings"
BLOB="$WORK_DIR/blob.bin"
LOG="$WORK_DIR/regression.log"

mkdir -p "$MODULE_DIR/lib" "$PROJECT_DIR" "$SETTINGS_DIR"
cp "$JAR" "$MODULE_DIR/lib/GhidraMCP.jar"
: > "$MODULE_DIR/Module.manifest"
head -c 4096 /dev/zero > "$BLOB"

# REGRESSION_BINARY optionally points at a real 64-bit ELF image base program (for example
# the sample binary) instead of the generated raw binary used by CI.
if [[ -n "${REGRESSION_BINARY:-}" ]]; then
	IMPORT_ARGS=(-import "$REGRESSION_BINARY" -overwrite -noanalysis)
else
	IMPORT_ARGS=(-import "$BLOB" -overwrite -noanalysis
		-processor x86:LE:64:default
		-loader BinaryLoader
		-loader-baseAddr 0x100000
		-loader-blockName REGION)
fi

# Use a temporary settings directory so an installed GhidraMCP extension cannot shadow the
# freshly built classes, and a distinct module name to avoid extension-name collisions.
GHIDRA_HEADLESS_JAVA_OPTIONS="${GHIDRA_HEADLESS_JAVA_OPTIONS:-} -Dapplication.settingsdir=$SETTINGS_DIR -Dghidra.external.modules=$MODULE_DIR" \
	"$ANALYZE_HEADLESS" "$PROJECT_DIR" Regression \
	"${IMPORT_ARGS[@]}" \
	-scriptPath "$ROOT_DIR/tests/ghidra" \
	-postScript RegressionSuiteTest.java \
	-deleteProject > "$LOG" 2>&1 || true

if ! grep -q "REGRESSION SUITE PASSED" "$LOG"; then
	cat "$LOG"
	echo "FAILED: headless regression suite did not pass" >&2
	exit 1
fi

grep -E "RUN:|PASS:|SKIP:|REGRESSION (SUITE )?PASSED" "$LOG"
