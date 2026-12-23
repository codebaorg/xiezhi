#!/bin/sh
# Build xzhi's private trimmed JRE 21 with jlink.
#
# Usage:
#   scripts/build-jre21.sh --jdk-home /path/to/jdk-21 --out /path/to/out/jre-21
#
# The script writes ONLY under --out (plus its parent directory if missing) and
# never modifies JAVA_HOME, PATH, or any other system/user environment. It prints
# the manifest-required tool entry (version, absolute path, lowercase SHA-256 of
# bin/java) as a single JSON object on stdout for inclusion in manifest.json.
set -eu

usage() {
	printf '%s\n' "usage: $0 --jdk-home <path> --out <dir>"
}

JDK_HOME=""
OUT=""
while [ $# -gt 0 ]; do
	case "$1" in
		--jdk-home)
			if [ $# -lt 2 ] || [ -z "$2" ]; then
				printf '%s\n' "error: --jdk-home requires a value" >&2
				exit 2
			fi
			JDK_HOME=$2
			shift 2
			;;
		--jdk-home=*)
			JDK_HOME=${1#*=}
			shift
			;;
		--out)
			if [ $# -lt 2 ] || [ -z "$2" ]; then
				printf '%s\n' "error: --out requires a value" >&2
				exit 2
			fi
			OUT=$2
			shift 2
			;;
		--out=*)
			OUT=${1#*=}
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			printf '%s\n' "error: unknown argument" >&2
			usage >&2
			exit 2
			;;
	esac
done

if [ -z "$JDK_HOME" ] || [ -z "$OUT" ]; then
	printf '%s\n' "error: --jdk-home and --out are required" >&2
	usage >&2
	exit 2
fi

# Normalize trailing slashes FIRST so paths like "../", "./", and "//" cannot bypass
# the dangerous-path checks below.
while [ "${OUT%/}" != "$OUT" ]; do
	OUT=${OUT%/}
done
case "$OUT" in
	""|/|.|..|-*)
		printf '%s\n' "error: refusing unsafe --out path" >&2
		exit 2
		;;
esac
if printf '%s' "$OUT" | LC_ALL=C grep -q '[[:cntrl:]]'; then
	printf '%s\n' "error: refusing --out path with control characters" >&2
	exit 2
fi
case "$OUT" in
	*//*)
		printf '%s\n' "error: refusing unsafe --out path with empty segment" >&2
		exit 2
		;;
esac
CHECK_PATH=$OUT
while [ -n "$CHECK_PATH" ]; do
	while [ "${CHECK_PATH#/}" != "$CHECK_PATH" ]; do
		CHECK_PATH=${CHECK_PATH#/}
	done
	[ -z "$CHECK_PATH" ] && break
	case "$CHECK_PATH" in
		*/*)
			OUT_SEGMENT=${CHECK_PATH%%/*}
			CHECK_PATH=${CHECK_PATH#*/}
			;;
		*)
			OUT_SEGMENT=$CHECK_PATH
			CHECK_PATH=""
			;;
	esac
	case "$OUT_SEGMENT" in
		.|..)
			printf '%s\n' "error: refusing --out path with dot segment" >&2
			exit 2
			;;
	esac
done

if [ ! -d "$JDK_HOME" ]; then
	printf '%s\n' "error: --jdk-home is not a directory" >&2
	exit 1
fi
JLINK_BIN="$JDK_HOME/bin/jlink"
if [ ! -x "$JLINK_BIN" ]; then
	printf '%s\n' "error: jlink not found or not executable under --jdk-home/bin" >&2
	exit 1
fi

if [ -r "$JDK_HOME/release" ]; then
	JDK_RELEASE_VERSION=$(sed -n 's/^JAVA_VERSION="\([^"]*\)".*/\1/p' "$JDK_HOME/release" | head -n 1)
	case "$JDK_RELEASE_VERSION" in
		""|21|21.*)
			;;
		*)
			printf '%s\n' "error: --jdk-home must be a JDK 21 installation (found $JDK_RELEASE_VERSION)" >&2
			exit 1
			;;
	esac
fi

OUT_PARENT=$(dirname -- "$OUT")
OUT_BASE=$(basename -- "$OUT")
case "$OUT_BASE" in
	""|/|.|..|-*)
		printf '%s\n' "error: refusing unsafe --out path" >&2
		exit 2
		;;
esac
mkdir -p -- "$OUT_PARENT"
OUT_PARENT_ABS=$(cd -- "$OUT_PARENT" && pwd)
OUT="$OUT_PARENT_ABS/$OUT_BASE"

if [ -L "$OUT" ]; then
	printf '%s\n' "error: refusing symlink --out path" >&2
	exit 1
fi
if [ -e "$OUT" ]; then
	if [ ! -d "$OUT" ]; then
		printf '%s\n' "error: --out exists and is not a directory" >&2
		exit 1
	fi
	if ! OUT_ENTRIES=$(ls -A -- "$OUT"); then
		printf '%s\n' "error: cannot list --out directory" >&2
		exit 1
	fi
	if [ -n "$OUT_ENTRIES" ]; then
		printf '%s\n' "error: --out directory must be empty" >&2
		exit 1
	fi
	rmdir -- "$OUT"
fi

# jdk.compiler is required by spotless-cli --remove-unused-imports (google-java-format uses javac's tree API).
MODULES="java.base,java.logging,java.xml,java.naming,java.sql,java.management,java.desktop,jdk.unsupported,jdk.zipfs,jdk.crypto.ec,jdk.compiler"

"$JLINK_BIN" \
	--add-modules "$MODULES" \
	--strip-debug \
	--no-header-files \
	--no-man-pages \
	--compress=zip-6 \
	--output "$OUT"

JAVA_BIN="$OUT/bin/java"
if [ ! -x "$JAVA_BIN" ]; then
	printf '%s\n' "error: jlink output missing executable bin/java" >&2
	exit 1
fi

JAVA_VERSION="21"
if [ -r "$OUT/release" ]; then
	JAVA_RELEASE_VERSION=$(sed -n 's/^JAVA_VERSION="\([^"]*\)".*/\1/p' "$OUT/release" | head -n 1)
	if [ -n "$JAVA_RELEASE_VERSION" ]; then
		JAVA_VERSION=$JAVA_RELEASE_VERSION
	fi
elif [ -r "$JDK_HOME/release" ] && [ -n "${JDK_RELEASE_VERSION:-}" ]; then
	JAVA_VERSION=$JDK_RELEASE_VERSION
fi

if command -v sha256sum >/dev/null 2>&1; then
	JAVA_SHA256=$(sha256sum "$JAVA_BIN" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
	JAVA_SHA256=$(shasum -a 256 "$JAVA_BIN" | awk '{print $1}')
elif command -v openssl >/dev/null 2>&1; then
	JAVA_SHA256=$(openssl dgst -sha256 "$JAVA_BIN" | awk '{print $NF}')
else
	printf '%s\n' "error: no SHA-256 tool found (need sha256sum, shasum, or openssl)" >&2
	exit 1
fi

case "$JAVA_SHA256" in
	""|*[!0-9a-f]*)
		printf '%s\n' "error: unexpected SHA-256 output" >&2
		exit 1
		;;
esac
if [ "${#JAVA_SHA256}" -ne 64 ]; then
	printf '%s\n' "error: unexpected SHA-256 length" >&2
	exit 1
fi

case "$JAVA_VERSION" in
	""|*[!0-9A-Za-z._+-]*)
		printf '%s\n' "error: unexpected Java version string" >&2
		exit 1
		;;
esac

json_escape() {
	printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

printf '{"schema_version":1,"tools":{"rule_runner_jdk":{"version":"%s","path":"%s","sha256":"%s"}}}\n' \
	"$(json_escape "$JAVA_VERSION")" \
	"$(json_escape "$JAVA_BIN")" \
	"$JAVA_SHA256"
