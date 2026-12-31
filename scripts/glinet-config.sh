#!/bin/sh
# Config step only. Stop the service and retain the original AGH executable separately.
set -eu
umask 077

fail() { echo "$*" >&2; exit 1; }
test "$#" = 3 || fail "Usage: $0 backup|restore CONFIG_DIR STOCK_AGH_BINARY"
case "$1" in backup|restore) ;; *) fail "Expected backup or restore" ;; esac
case "$3" in /*) stock=$3 ;; *) stock=$PWD/$3 ;; esac
test -f "$stock" && test -x "$stock" || fail "Missing stock AdGuard Home executable"
cd "$2"
backup=.adwardo-backup
test ! -L "$backup" && test ! -L config.yaml || fail "Refusing linked configuration or backup"
test ! -e config.yaml || test -f config.yaml || fail "Expected a regular config.yaml"

# Hash the binary instead of making a second large copy on router flash.
binary=$(sha256sum < "$stock")
if test "$1" = backup && test ! -e "$backup"; then
    test -s config.yaml || fail "Missing or empty config.yaml"
    version=$("$stock" --version)
    case "$version" in "AdGuard Home, version "*) ;; *) fail "Expected the original AdGuard Home executable" ;; esac
    mkdir "$backup"
    printf '%s\n' "$version" > "$backup/version"
    cat config.yaml > "$backup/config.yaml"
    original=$(sha256sum < config.yaml)
    printf '%s\n%s\n' "$binary" "$original" > "$backup/checksums"
fi
for file in config.yaml checksums version; do
    test -f "$backup/$file" && test ! -L "$backup/$file" && test -s "$backup/$file" ||
        fail "Missing, linked or incomplete backup"
done
original=$(sha256sum < "$backup/config.yaml")
saved=$(cat "$backup/checksums")
test "$saved" = "$(printf '%s\n%s\n' "$binary" "$original")" ||
    fail "Backup damaged or AdGuard Home executable does not match the original"
if test "$1" = restore; then
    tmp=$(mktemp .adwardo-restore.XXXXXX)
    trap 'rm -f "$tmp"' EXIT
    cat "$backup/config.yaml" > "$tmp"
    restored=$(sha256sum < "$tmp")
    test "$restored" = "$original" || fail "Restore verification failed"
    mv -f "$tmp" config.yaml
fi
cat "$backup/version"
