#!/bin/sh
# Isolated --network=none Alpine container. The only HTTP peer serves generated lists.
set -eu
cd /tmp
test "$(cat /sys/fs/cgroup/memory.max)" = 134217728
test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0
log=/dev/shm/server.log
cache=.adwardo/subscriptions
first=/data/domains-2000000.txt
next=/data/replacement.txt
mkfifo /dev/shm/body
cat >Adwardo.yaml <<'YAML'
dns:
  upstream_dns: ["127.0.0.1:10153"]
  port: 1053
filters:
  - enabled: true
    id: 1
    url: http://127.0.0.1:12853/list
    subscribe: true
YAML

# The response pipe lets the test hold a transfer open after staging begins.
listen() {
    nc -l -s 127.0.0.1 -p 12853 </dev/shm/body >/dev/shm/request &
    peer=$!
    exec 3>/dev/shm/body
    attempts=0
    until grep -q '0100007F:3235 .* 0A ' /proc/net/tcp; do
        kill -0 "$peer"
        attempts=$((attempts+1))
        test "$attempts" -le 100
        sleep 0.02
    done
}

headers() {
    printf 'HTTP/1.1 200 OK\r\nContent-Length: %s\r\nETag: "test"\r\nConnection: close\r\n\r\n' "$(wc -c < "$1")" >&3
}

finish() {
    exec 3>&-
    wait "$peer" || true
}

start() {
    : >"$log"
    ADWARDO_LOG_LEVEL=debug /adwardo 3>&- 2>>"$log" &
    pid=$!
    trap 'cat "$log" >&2; kill "$pid" 2>/dev/null || true' EXIT
}

wait_for() {
    attempts=0
    until grep -Fq "event=\"$1\"" "$log"; do
        kill -0 "$pid"
        attempts=$((attempts+1))
        test "$attempts" -le 400
        sleep 0.05
    done
}

query() {
    nslookup -type=A "$1" 127.0.0.1:1053 | grep -Fq 'Address: 0.0.0.0'
}

measure() {
    awk -v key="$1:" '$1 == key { print $2 }' "/proc/$pid/$2"
}

reload() {
    : >"$log"
    listen
    kill -HUP "$pid"
}

partial() {
    reload
    headers "$next"
    head -c 131072 "$next" >&3
    attempts=0
    until test "$(find "$cache" -name 'list-*' -size +4096c | wc -l)" -eq 2; do
        attempts=$((attempts+1))
        test "$attempts" -le 200
        sleep 0.03
    done
    query sentinel.test
}

/adwardo --check-config
test ! -e "$cache"
listen
start
headers "$first"
cat "$first" >&3
finish
wait_for ready
query sentinel.test
initial=$(measure write_bytes io)
test "$(ls -1 "$cache" | wc -l)" -eq 2
reload
printf 'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n' >&3
finish
wait_for reloaded
grep -qi 'if-none-match: "test"' /dev/shm/request
test "$(measure write_bytes io)" -eq "$initial"
reload
headers "$first"
cat "$first" >&3
finish
wait_for reloaded
test "$(measure write_bytes io)" -eq "$initial"
echo "subscription_startup_bytes=$initial unchanged_304_bytes=0 unchanged_200_bytes=0"

if test "$1" = subscription-tmpfs; then
    # Consume the remaining private mount after preflight. The next write must fail.
    partial
    if dd if=/dev/zero of=/tmp/fill bs=65536 count=1536 2>/dev/shm/fill.log; then exit 1; fi
    grep -qi 'No space left' /dev/shm/fill.log
    head -c 65536 "$next" >&3 || true
    finish
    wait_for reload_failed
    grep -q 'reason="disk_full"' "$log"
    test "$(grep -c 'event="reload_failed"' "$log")" -eq 1
    : >/tmp/fill
    query sentinel.test
    test "$(ls -1 "$cache" | wc -l)" -eq 2
    echo "ok  ENOSPC during streaming preserved the active list"
fi

partial
kill -KILL "$pid"
wait "$pid" || true
trap - EXIT
finish
start
wait_for ready
query sentinel.test
wait_for filter_refresh_failed
test "$(ls -1 "$cache" | wc -l)" -eq 2
test "$(measure write_bytes io)" -eq 0
echo "ok  offline recovery after SIGKILL removed the orphan, restart_bytes=0"

kill -TERM "$pid"
wait "$pid"
trap - EXIT
listen
start
wait_for ready
query sentinel.test
printf 'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n' >&3
finish
wait_for filter_unchanged
grep -qi 'if-none-match: "test"' /dev/shm/request
test "$(measure write_bytes io)" -eq 0
echo "ok  DNS available during startup check, startup_304_bytes=0"

reload
headers "$next"
cat "$next" >&3
finish
wait_for reloaded
query replacement.test
test "$(ls -1 "$cache" | wc -l)" -eq 2
echo "subscription_replacement_bytes=$(measure write_bytes io) peak_rss_kib=$(measure VmHWM status) cgroup_peak=$(cat /sys/fs/cgroup/memory.peak)"
kill -TERM "$pid"
wait "$pid"
trap - EXIT
test "$(awk '$1 == "oom" {print $2}' /sys/fs/cgroup/memory.events)" -eq 0
test "$(cat /sys/fs/cgroup/memory.swap.peak)" = 0
