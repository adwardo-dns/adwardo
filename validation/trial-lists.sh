#!/bin/sh
# Optional OpenWrt test. Run beside adwardo. Needs dig and two free loopback ports.
set -eu
binary=./adwardo
command -v dig >/dev/null
awk '$2=="/tmp" && $3=="tmpfs" {found=1} END{exit !found}' /proc/mounts
umask 077
trial=$(mktemp -d /tmp/rg-lists.XXXXXX)
pid=
upstream=
cleanup() {
    for process in "$pid" "$upstream"; do
        if test -n "$process"; then
            kill "$process" 2>/dev/null || true
            wait "$process" 2>/dev/null || true
        fi
    done
    rm -f "$trial/upstream.yaml" "$trial/Adwardo.yaml" "$trial/rules.txt" \
        "$trial/upstream.log" "$trial/service.log"
    if test -d "$trial/.adwardo"; then rmdir "$trial/.adwardo"; fi
    rmdir "$trial"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cat > "$trial/upstream.yaml" <<'YAML'
dns:
  port: 11053
  upstream_dns: ["127.0.0.1:1"]
filtering:
  blocked_response_ttl: 60
user_rules:
  - "||answer.test^$dnsrewrite=192.0.2.42"
YAML
cat > "$trial/Adwardo.yaml" <<'YAML'
dns:
  port: 1053
  upstream_dns: ["127.0.0.1:11053"]
filters:
  - enabled: true
    id: 1
    url: rules.txt
user_rules:
  - "||alias.test^$dnsrewrite=answer.test"
  - "||live.test^$dnsrewrite=192.0.2.55"
YAML
rules() {
    awk -v prefix="$1" 'BEGIN {for (i=0;i<100000;i++) printf "||%s%06d.test^\n",prefix,i}' > "$trial/rules.txt"
}
wait_for() {
    tries=0
    while ! grep -Fq "event=\"$1\"" "$2"; do
        kill -0 "$3" || { cat "$2" >&2; exit 1; }
        tries=$((tries+1))
        test "$tries" -le 10
        sleep 1
    done
}
query() {
    dig @127.0.0.1 -p 1053 "$1." A +short +noedns +tries=1 +time=2 "$2" | grep -Fx "$3"
}

rules initial
"$binary" -w "$trial" -c "$trial/upstream.yaml" 2>"$trial/upstream.log" &
upstream=$!
wait_for ready "$trial/upstream.log" "$upstream"
"$binary" -w "$trial" 2>"$trial/service.log" &
pid=$!
wait_for ready "$trial/service.log" "$pid"
query sub.initial099999.test +notcp 0.0.0.0
query alias.test +tcp 192.0.2.42
grep -E '^(VmRSS|VmHWM):' "/proc/$pid/status"
rules changed
kill -HUP "$pid"
queries=0
while ! grep -q 'event="reloaded"' "$trial/service.log"; do
    query live.test +notcp 192.0.2.55 >/dev/null
    queries=$((queries+1))
    test "$queries" -lt 1000
done
query sub.changed099999.test +tcp 0.0.0.0
query answer.test +notcp 192.0.2.42
kill -TERM "$upstream"
wait "$upstream"
upstream=
# Only the cache can serve the answer now.
query answer.test +tcp 192.0.2.42
grep -E '^(VmRSS|VmHWM):' "/proc/$pid/status"
if test -r "/proc/$pid/io"; then grep '^write_bytes:' "/proc/$pid/io"; fi
kill -TERM "$pid"
wait "$pid"
pid=
echo "PASS 100000 rules, $queries queries during replacement, UDP, TCP, CNAME, cache"
