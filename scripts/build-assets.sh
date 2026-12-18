#!/usr/bin/env bash
#
# Build redocker v2 frontend / bridge assets.
#
# Modes:
#   scripts/build-assets.sh --vercel-only   Build `vercel_bridge` and copy the
#                                           clean ESM output (no .map files) to
#                                           src/generated/redocker_core.js.
#   scripts/build-assets.sh --server-only   Build `web` and embed
#                                           web/index.html, web/styles.css and
#                                           the compiled JS into server/assets.mbt.
#   scripts/build-assets.sh                 Both of the above (default).
#
# Requirements: `moon` in PATH (MoonBit toolchain); `awk` (used to emit
# escaped MoonBit string constants without extra runtime dependencies).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERCEL_OUT="src/generated/redocker_core.js"
SERVER_OUT="server/assets.mbt"
TMP_FILE=""

cleanup() {
	if [[ -n "${TMP_FILE:-}" ]]; then
		rm -f -- "$TMP_FILE"
	fi
}
trap cleanup EXIT

usage() {
	cat <<'EOF'
Usage: build-assets.sh [--vercel-only | --server-only]

Build redocker v2 client assets:
  --vercel-only  Build the MoonBit `vercel_bridge` package (JS target) and copy
                 the ESM output to src/generated/redocker_core.js (no .map).
  --server-only  Build the MoonBit `web` package (JS target) and generate
                 server/assets.mbt embedding web/index.html, web/styles.css and
                 the compiled JS.
  (no options)   Run both modes.
  -h, --help     Show this help and exit.
EOF
}

die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

do_vercel=0
do_server=0
if [[ $# -eq 0 ]]; then
	do_vercel=1
	do_server=1
fi
while [[ $# -gt 0 ]]; do
	case "$1" in
		--vercel-only)
			do_vercel=1
			shift
			;;
		--server-only)
			do_server=1
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			usage >&2
			die "unknown argument: $1"
			;;
	esac
done

command -v moon >/dev/null 2>&1 || die "moon not found in PATH (install the MoonBit toolchain first)"

# Build a MoonBit package for the JS target in release mode.
# Fails immediately (non-zero) if the package is missing or fails to compile.
build_js_package() {
	local pkg="$1"
	if ! moon build --target js --release "$pkg"; then
		die "moon build --target js --release $pkg failed"
	fi
}

# Print the JS artifact emitted for a package. MoonBit writes build outputs
# under _build/js/release/build/<pkg>/<pkg>.js (older layouts used target/).
find_js_artifact() {
	local pkg="$1" dir candidate
	for dir in "_build/js/release/build/${pkg}" "target/js/release/build/${pkg}"; do
		for candidate in "${dir}/${pkg}.js" "${dir}/app.js" "${dir}"/*.js; do
			if [[ -f "$candidate" ]]; then
				printf '%s\n' "$candidate"
				return 0
			fi
		done
	done
	return 1
}

# Emit a MoonBit top-level string constant embedding a file verbatim.
# Uses `LC_ALL=C awk` for portable escaping (works on both BSD and GNU awk) and
# splits large files into separate `///|`-delimited ~16 KiB string chunks joined
# via `StringBuilder` so MoonBit never hits `[0033] text_segment_excceed` or
# O(N^2) string concatenation during startup.
emit_moonbit_string_const() {
	local name="$1" file="$2" strip_sourcemap="${3:-0}" trailing_nl=1 byte_size=0
	if [[ -s "$file" ]]; then
		byte_size="$(wc -c < "$file" | tr -d '[:space:]')"
		if [[ "$(tail -c 1 "$file" | od -An -t u1 | tr -d '[:space:]')" != "10" ]]; then
			trailing_nl=0
		fi
	fi
	LC_ALL=C awk -v name="$name" -v trailing_nl="$trailing_nl" -v strip_sm="$strip_sourcemap" -v cap="$byte_size" '
		function replace_literal(s, needle, repl,    out, pos, nlen) {
			if (index(s, needle) == 0) return s
			out = ""
			nlen = length(needle)
			while ((pos = index(s, needle)) > 0) {
				out = out substr(s, 1, pos - 1) repl
				s = substr(s, pos + nlen)
			}
			return out s
		}
		function flush_chunk(    idx) {
			if (chunk == "") return
			idx = chunk_count
			chunks[idx] = chunk
			chunk_count++
			chunk = ""
		}
		{
			if (strip_sm == 1 && $0 ~ /^[ \t]*\/\/[#@][ \t]*sourceMappingURL=/) {
				next
			}
			lines[++n] = $0
		}
		END {
			if (n == 0) {
				printf "///|\npub let %s : String = \"\"\n\n", name
				exit 0
			}
			chunk = ""
			chunk_count = 0
			max_chunk = 16384
			for (i = 1; i <= n; i++) {
				line = lines[i]
				line = replace_literal(line, "\\", "\\\\")
				line = replace_literal(line, "\"", "\\\"")
				line = replace_literal(line, "\t", "\\t")
				line = replace_literal(line, "\r", "\\r")
				suffix = (i < n || trailing_nl == 1) ? "\\n" : ""
				piece = line suffix
				if (chunk != "" && length(chunk) + length(piece) > max_chunk) {
					flush_chunk()
				}
				chunk = chunk piece
				if (length(chunk) >= max_chunk) {
					flush_chunk()
				}
			}
			flush_chunk()
			if (chunk_count == 1) {
				printf "///|\npub let %s : String = \"%s\"\n\n", name, chunks[0]
				exit 0
			}
			for (k = 0; k < chunk_count; k++) {
				printf "///|\nlet %s_chunk_%d : String = \"%s\"\n\n", name, k, chunks[k]
			}
			printf "///|\npub let %s : String = {\n", name
			printf "  let buf = StringBuilder(capacity=%d)\n", cap
			for (k = 0; k < chunk_count; k++) {
				printf "  buf.write_string(%s_chunk_%d)\n", name, k
			}
			printf "  buf.to_string()\n"
			printf "}\n\n"
		}
	' "$file"
}

build_vercel() {
	[[ -d vercel_bridge ]] || die "missing input package: vercel_bridge/"
	build_js_package vercel_bridge

	local artifact
	artifact="$(find_js_artifact vercel_bridge)" \
		|| die "compiled JS artifact not found for vercel_bridge (looked under _build/js/release/build/vercel_bridge)"

	mkdir -p "$(dirname "$VERCEL_OUT")"
	local tmp="${VERCEL_OUT}.tmp.$$"
	TMP_FILE="$tmp"
	{
		printf '// AUTO-GENERATED by scripts/build-assets.sh -- do not edit by hand.\n'
		printf '// Source: MoonBit package vercel_bridge (moon build --target js --release vercel_bridge).\n'
		printf '// Clean ESM output; no source map is copied into src/generated/.\n'
		# Drop dangling sourceMappingURL comments (no .map file is shipped).
		sed -e '/^[[:space:]]*\/\/[#@][[:space:]]*sourceMappingURL=/d' "$artifact"
	} > "$tmp"

	[[ -s "$tmp" ]] || die "generated file is empty: $VERCEL_OUT"
	mv "$tmp" "$VERCEL_OUT"
	TMP_FILE=""
	# Never leave a .map file next to the generated bridge.
	rm -f "${VERCEL_OUT}.map"
	printf 'Built %s from %s\n' "$VERCEL_OUT" "$artifact"
}

build_server() {
	local html="web/index.html"
	local css="web/styles.css"

	[[ -d web ]] || die "missing input package: web/"
	[[ -f "$html" ]] || die "missing input file: $html"
	[[ -f "$css" ]] || die "missing input file: $css"
	[[ -d server ]] || die "missing target package directory: server/"
	command -v awk >/dev/null 2>&1 || die "awk not found in PATH"

	build_js_package web

	local artifact
	artifact="$(find_js_artifact web)" \
		|| die "compiled JS artifact not found for web (looked under _build/js/release/build/web)"

	local tmp="${SERVER_OUT}.tmp.$$"
	TMP_FILE="$tmp"
	{
		printf '// AUTO-GENERATED by scripts/build-assets.sh -- do not edit by hand.\n'
		printf '// Sources: %s, %s, %s\n' "$html" "$css" "$artifact"
		printf '\n'
		emit_moonbit_string_const index_html "$html" 0
		emit_moonbit_string_const styles_css "$css" 0
		emit_moonbit_string_const app_js "$artifact" 1
	} > "$tmp"

	[[ -s "$tmp" ]] || die "generated file is empty: $SERVER_OUT"
	mv "$tmp" "$SERVER_OUT"
	TMP_FILE=""
	printf 'Built %s from %s, %s, %s\n' "$SERVER_OUT" "$html" "$css" "$artifact"
}

if [[ "$do_vercel" -eq 1 ]]; then
	build_vercel
fi
if [[ "$do_server" -eq 1 ]]; then
	build_server
fi
