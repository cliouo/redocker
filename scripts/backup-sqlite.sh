#!/usr/bin/env bash
#
# WAL-safe online SQLite backup for the self-hosted redocker v2 server.
#
# Usage:
#   scripts/backup-sqlite.sh [--db PATH] [--out-dir DIR] [--keep N] [--prefix NAME]
#
# Defaults:
#   --db       $REDOCKER_DB, otherwise /data/redocker.db
#   --out-dir  $BACKUP_DIR, otherwise ./backups
#   --keep     $BACKUP_KEEP, otherwise 14 most recent backups (0 = keep all)
#   --prefix   redocker
#
# Example (host-side backup of a Docker named volume):
#   scripts/backup-sqlite.sh \
#     --db /var/lib/docker/volumes/deploy_redocker_data/_data/redocker.db \
#     --out-dir /var/backups/redocker --keep 14
#
# Cron:
#   0 3 * * * /opt/redocker/scripts/backup-sqlite.sh --db /path/redocker.db --out-dir /var/backups/redocker --keep 14
#
# `sqlite3 ... ".backup ..."` uses SQLite's online backup API, so it is safe
# to run while the server is writing in WAL mode (no need to stop the server
# and no manual WAL/SHM file copying).

set -euo pipefail

DB_PATH="${REDOCKER_DB:-/data/redocker.db}"
OUT_DIR="${BACKUP_DIR:-./backups}"
KEEP="${BACKUP_KEEP:-14}"
PREFIX="redocker"

usage() {
	cat <<'EOF'
Usage: backup-sqlite.sh [OPTIONS]

Create a consistent, WAL-safe online backup of the redocker SQLite database.

Options:
  --db PATH        SQLite database to back up (default: $REDOCKER_DB or /data/redocker.db)
  --out-dir DIR    Directory for backup files (default: $BACKUP_DIR or ./backups)
  --keep N         Keep only the N newest backups; 0 keeps all (default: 14)
  --prefix NAME    Backup filename prefix (default: redocker)
  -h, --help       Show this help and exit

Environment variables: REDOCKER_DB, BACKUP_DIR, BACKUP_KEEP.
EOF
}

die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--db)
			[[ $# -ge 2 ]] || die "--db requires a path"
			DB_PATH="$2"
			shift 2
			;;
		--db=*)
			DB_PATH="${1#*=}"
			shift
			;;
		--out-dir)
			[[ $# -ge 2 ]] || die "--out-dir requires a directory"
			OUT_DIR="$2"
			shift 2
			;;
		--out-dir=*)
			OUT_DIR="${1#*=}"
			shift
			;;
		--keep)
			[[ $# -ge 2 ]] || die "--keep requires a number"
			KEEP="$2"
			shift 2
			;;
		--keep=*)
			KEEP="${1#*=}"
			shift
			;;
		--prefix)
			[[ $# -ge 2 ]] || die "--prefix requires a name"
			PREFIX="$2"
			shift 2
			;;
		--prefix=*)
			PREFIX="${1#*=}"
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

[[ -n "$DB_PATH" ]] || die "database path is empty (use --db PATH)"
[[ -f "$DB_PATH" ]] || die "database file not found: $DB_PATH"
command -v sqlite3 >/dev/null 2>&1 || die "sqlite3 command not found in PATH"

[[ "$KEEP" =~ ^[0-9]+$ ]] || die "--keep must be a non-negative integer, got: $KEEP"
[[ "$PREFIX" =~ ^[A-Za-z0-9._-]+$ ]] || die "--prefix may only contain letters, digits, '.', '_' and '-'"

# Normalize paths so sqlite3's dot-commands (which resolve relative to the
# process working directory) and retention pruning use absolute locations.
DB_PATH="$(cd "$(dirname "$DB_PATH")" && pwd)/$(basename "$DB_PATH")"
mkdir -p "$OUT_DIR" || die "cannot create output directory: $OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${OUT_DIR}/${PREFIX}-${STAMP}.db"
# Avoid overwriting a backup made within the same second; the _NN suffix sorts
# after the bare timestamp filename so retention order stays chronological.
suffix=1
while [[ -e "$OUT_FILE" ]]; do
	OUT_FILE="${OUT_DIR}/${PREFIX}-${STAMP}_$(printf '%03d' "$suffix").db"
	suffix=$((suffix + 1))
done

INCOMPLETE=1
cleanup() {
	if [[ "${INCOMPLETE:-0}" -eq 1 ]]; then
		rm -f -- "${OUT_FILE:-}" "${OUT_FILE:-}-wal" "${OUT_FILE:-}-shm"
	fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Single quotes delimit the filename in sqlite3's .backup dot-command. Our
# generated filename cannot contain one, but verify explicitly in case the
# output directory was crafted with quotes in its path.
[[ "$OUT_FILE" != *"'"* ]] || die "backup path must not contain a single quote: $OUT_FILE"

# Online backup: safe with WAL mode and concurrent writers. Check exit status
# explicitly rather than trusting a partial file.
if ! sqlite3 "$DB_PATH" ".backup '$OUT_FILE'"; then
	die "sqlite3 .backup failed for database: $DB_PATH"
fi

[[ -s "$OUT_FILE" ]] || die "backup file is missing or empty: $OUT_FILE"

# The backup copies the source DB header, including journal_mode=WAL. Switch
# the backup copy to a rollback journal so it is a single self-contained .db
# file (no -wal/-shm sidecars); the server re-enables WAL when it opens it.
if ! sqlite3 "$OUT_FILE" "PRAGMA journal_mode=DELETE;" >/dev/null; then
	die "failed to finalize backup file: $OUT_FILE"
fi
rm -f -- "${OUT_FILE}-wal" "${OUT_FILE}-shm"

# Sanity-check the resulting database before declaring success.
CHECK_OUTPUT="$(sqlite3 "$OUT_FILE" "PRAGMA quick_check;" 2>&1 || true)"
[[ "$CHECK_OUTPUT" == "ok" ]] || die "backup integrity check failed: $CHECK_OUTPUT"

INCOMPLETE=0
trap - EXIT INT TERM

printf 'Backup written: %s\n' "$OUT_FILE"

# Retention pruning: keep the newest $KEEP backups matching PREFIX-*.db.
# Filenames are UTC timestamps, so lexical sort == chronological order.
if [[ "$KEEP" -gt 0 ]]; then
	shopt -s nullglob
	backups=("${OUT_DIR}/${PREFIX}"-*.db)
	if (( ${#backups[@]} > KEEP )); then
		excess=$(( ${#backups[@]} - KEEP ))
		while IFS= read -r old_backup; do
			[[ -n "$old_backup" ]] || continue
			rm -f -- "$old_backup"
			printf 'Pruned old backup: %s\n' "$old_backup"
		done < <(printf '%s\n' "${backups[@]}" | LC_ALL=C sort | head -n "$excess")
	fi
fi

cat <<'EOF'

IMPORTANT: Back up REDOCKER_MASTER_KEY separately from this database backup.
The key is NOT stored in the SQLite file; it lives in deploy/.env.server or
your secret manager. Without that key, encrypted data in the backup cannot be
recovered. Store a copy in a password manager or another offline location.
EOF
