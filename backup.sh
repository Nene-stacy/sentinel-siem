#!/usr/bin/env bash
#
# Back up and restore SEER.
#
# Retention stops the disk filling. It does nothing about a failed disk, a
# deleted volume, or an upgrade that goes wrong, and SEER holds the record
# of what happened on a network -- which is exactly the thing an attacker
# would like to erase. This takes a copy that can be carried off the
# machine.
#
#   ./backup.sh backup              write a dated archive into ./backups
#   ./backup.sh restore <file>      restore one (destructive, asks first)
#   ./backup.sh list                show what is there
#
set -euo pipefail

cd "$(dirname "$0")"

DIRECTORY="${SEER_BACKUP_DIR:-./backups}"
KEEP="${SEER_BACKUP_KEEP:-14}"
STAMP="$(date +%Y%m%d-%H%M%S)"

database_user() { grep -E '^POSTGRES_USER=' .env 2>/dev/null | cut -d= -f2- || echo seer; }
database_name() { grep -E '^POSTGRES_DB=' .env 2>/dev/null | cut -d= -f2- || echo seer; }

case "${1:-backup}" in
backup)
    mkdir -p "$DIRECTORY"
    target="$DIRECTORY/seer-$STAMP.sql.gz"

    echo "Backing up the database..."
    # --clean so the restore replaces what is there rather than colliding
    # with it.
    docker compose exec -T db pg_dump \
        --username "$(database_user)" \
        --dbname "$(database_name)" \
        --clean --if-exists \
        | gzip > "$target"

    # The encryption key is not in the database. Without it the stored
    # integration credentials cannot be read back, so a backup without it
    # is only half a backup.
    if [ -f .env ]; then
        cp .env "$DIRECTORY/seer-$STAMP.env"
        chmod 600 "$DIRECTORY/seer-$STAMP.env"
    fi

    echo "Wrote $target ($(du -h "$target" | cut -f1))"
    echo "Wrote $DIRECTORY/seer-$STAMP.env  — keep this somewhere safe, it holds your keys."

    # Keep the last few, so this can run nightly without filling the disk
    # it was meant to protect.
    ls -1t "$DIRECTORY"/seer-*.sql.gz 2>/dev/null | tail -n "+$((KEEP + 1))" | xargs -r rm --
    ls -1t "$DIRECTORY"/seer-*.env 2>/dev/null | tail -n "+$((KEEP + 1))" | xargs -r rm --
    ;;

restore)
    file="${2:-}"
    [ -f "$file" ] || { echo "Usage: ./backup.sh restore <file.sql.gz>"; exit 1; }

    echo "This replaces everything currently in the SEER database with the"
    echo "contents of $file."
    read -r -p "Type RESTORE to continue: " confirmation
    [ "$confirmation" = "RESTORE" ] || { echo "Nothing was changed."; exit 1; }

    gunzip -c "$file" | docker compose exec -T db psql \
        --username "$(database_user)" \
        --dbname "$(database_name)"

    echo "Restored. Restarting SEER..."
    docker compose restart api
    echo "Done. If this backup came from an older version, run:"
    echo "  docker compose run --rm migrate"
    ;;

list)
    ls -lht "$DIRECTORY"/seer-*.sql.gz 2>/dev/null || echo "No backups in $DIRECTORY yet."
    ;;

*)
    echo "Usage: ./backup.sh [backup|restore <file>|list]"
    exit 1
    ;;
esac
