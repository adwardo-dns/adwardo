#!/bin/sh
# Run in an isolated ARM64 Alpine container via python3 -B validation/server.py --memory.
set -eu
cd /tmp
if test "$1" = glinet; then
    umask 077
    cd "$(mktemp -d /tmp/firmware.XXXXXX)"
fi
cg=/sys/fs/cgroup
case "$1" in
    low-ram) test "$(cat "$cg/memory.max")" = 100663296 ;;
    *) test "$(cat "$cg/memory.max")" = 134217728 ;;
esac
test "$(cat "$cg/memory.swap.max")" = 0
test "$(wc -l < /data/domains-2000000.txt)" -eq 2000000
test "$(wc -l < /data/replacement.txt)" -eq 2000000
ln -s /data/domains-2000000.txt active.txt
cat > Adwardo.yaml <<'YAML'
dns:
  upstream_dns: ["127.0.0.1:10153"]
  port: 1053
filters:
  - enabled: true
    id: 1
    url: active.txt
user_rules:
  - "||live.test^$dnsrewrite=192.0.2.90"
YAML

if test "$1" = dashboard; then
    cat >> Adwardo.yaml <<'YAML'
history: {queries: 1024, statistics: true}
http: {address: "127.0.0.1:31080"}
users:
  - name: fixture
    password: '$2y$04$FXjnTIL/JflKoYT7rcJ1r.RjGMXtkPpXvn7yDaW8Js8updZty..rm'
YAML
fi

if test "$1" = check; then
    # Charge file space as for startup, but never stage the 42 MiB input.
    measure_offline() {
        label=$1
        shift
        /usr/bin/time -v -o /dev/shm/usage /adwardo "$@" 2>/dev/shm/report || {
            cat /dev/shm/report
            exit 1
        }
        rss=$(awk '/Maximum resident set size/ {print $NF}' /dev/shm/usage)
        writes=$(awk '/File system outputs/ {print $NF}' /dev/shm/usage)
        if test "$label" != import; then test "$writes" -eq 0; fi
        test "$rss" -gt 0
        test "$rss" -lt 8192
        test "$(cat "$cg/memory.swap.peak")" -eq 0
        echo "ok  offline $label peak_rss_kib=$rss write_blocks=$writes"
    }
    measure_offline check --check-config
    mv Adwardo.yaml AdGuardHome.yaml
    echo 'tls: {enabled: false, certificate_chain: secret-placeholder}' >> AdGuardHome.yaml
    sha256sum AdGuardHome.yaml > /dev/shm/source.sha256
    set -- --import-config AdGuardHome.yaml --allow-partial
    measure_offline preview "$@" --check-config
    test ! -e Adwardo.yaml
    grep -qx 'skipped tls.enabled' /dev/shm/report
    grep -qx 'skipped tls.certificate_chain' /dev/shm/report
    cp /dev/shm/report /dev/shm/preview
    measure_offline import "$@"
    cmp /dev/shm/preview /dev/shm/report
    test "$(stat -c %a Adwardo.yaml)" = 600
    if grep -q 'secret-placeholder' /dev/shm/report Adwardo.yaml; then exit 1; fi
    sha256sum -c /dev/shm/source.sha256
    exit 0
fi

# Keep the harness's stderr capture out of the server's block I/O counters.
# A flushed log page can otherwise be dirtied again by the "reloaded" message.
test -d /dev/shm
if test "$1" = glinet; then
    mv Adwardo.yaml config.yaml
    cat >> config.yaml <<'YAML'
schema_version: 35
http: {address: '0.0.0.0:31080'}
YAML
    cat > Adwardo.overrides.json <<'JSON'
{"queries":1024,"statistics":true,"user_rules":["||live.test^$dnsrewrite=192.0.2.90","||saved.test^$dnsrewrite=192.0.2.91"]}
JSON
    sha256sum config.yaml Adwardo.overrides.json > /dev/shm/inputs
    /adwardo --glinet 2>/dev/shm/service.log &
else
    /adwardo 2>/dev/shm/service.log &
fi
pid=$!
trap 'cat /dev/shm/service.log >&2; kill "$pid" 2>/dev/null || true' EXIT

wait_for() {
    tries=0
    while ! grep -q "^$1" /dev/shm/service.log; do
        kill -0 "$pid"
        tries=$((tries + 1))
        test "$tries" -le 400
        sleep 0.05
    done
}

query() {
    nslookup -type=A "$1" 127.0.0.1:1053 | grep -Fq "Address: $2"
}

measure() {
    awk -v key="$1:" '$1 == key { print $2 }' "/proc/$pid/$2"
}

wait_for ready
query sentinel.test 0.0.0.0
query live.test 192.0.2.90
if test "$1" = glinet || test "$1" = dashboard; then
    for i in $(seq 1 1024); do query "$i.sentinel.test" 0.0.0.0; done
fi
if test "$1" = glinet; then
    query saved.test 192.0.2.91
fi
if test "$1" = dashboard; then
    web=http://127.0.0.1:31080
    auth="Authorization: Basic $(printf %s fixture:fixture-sample | base64)"
    for asset in / /ui.js /ui.css; do
        wget -q -T 5 -O /dev/shm/page "$web$asset"
        test -s /dev/shm/page
    done
    dashboard() {
        wget -q -T 5 --header "$auth" -O /dev/shm/page "$web/api/v1/$1"
        grep -Fq "$2" /dev/shm/page
    }
    dashboard 'queries?limit=100' '"count":1024'
    dashboard stats/history '"dropped":0'
    dashboard filters '"accepted":2000000'
    dashboard settings '"statistics":true'
fi
rss=$(measure VmRSS status)
writes=$(measure write_bytes io)

# No new list file on a byte-identical reload.
kill -HUP "$pid"
wait_for reloaded
same=$(measure write_bytes io)
if test "$same" -ne "$writes"; then
    echo "unchanged reload wrote $((same-writes)) bytes" >&2
    exit 1
fi
ln -sf /data/replacement.txt active.txt
# Separate traffic through read(2) from writeback of the startup snapshot.
dirty=$(awk '$1 == "file_dirty" { print $2 }' "$cg/memory.stat")
reads=$(measure rchar io)
read -r start _ < /proc/uptime
kill -HUP "$pid"
case "$1" in
    low-space|low-ram)
        wait_for 'reload failed'
        if test "$1" = low-space; then
            grep -q 'insufficient scratch space' /dev/shm/service.log
        else
            grep -q 'insufficient RAM' /dev/shm/service.log
        fi
        query sentinel.test 0.0.0.0
        query live.test 192.0.2.90
        test "$(measure write_bytes io)" -eq 0
        kill -TERM "$pid"
        wait "$pid"
        trap - EXIT
        test "$(awk '$1 == "oom" {print $2}' "$cg/memory.events")" -eq 0
        echo "ok  $1 refusal preserved the old list with no storage writes"
        exit 0
        ;;
esac
queries=0
while test "$(grep -c '^reloaded' /dev/shm/service.log)" -lt 2; do
    if grep -q '^reload failed' /dev/shm/service.log; then exit 1; fi
    query live.test 192.0.2.90
    queries=$((queries + 1))
    test "$queries" -le 20000
done
read -r finish _ < /proc/uptime
test "$queries" -gt 0
awk -v start="$start" -v finish="$finish" 'BEGIN {printf "replacement_seconds=%.2f\n", finish - start}'
read_delta=$(( $(measure rchar io) - reads ))
# One planning scan and one installation scan. A last-line change also
# compares both files up to the difference. Allow 1 MiB for other reads.
passes=2
if test "$1" = last-line; then passes=4; fi
if test "$read_delta" -gt $((passes * $(wc -c < active.txt) + 1048576)); then
    echo "excessive replacement reads ($read_delta bytes)" >&2
    exit 1
fi
echo "dirty_before_bytes=$dirty replacement_read_bytes=$read_delta"
query replacement.test 0.0.0.0
changed=$(measure write_bytes io)

# A rejected candidate must not take the active list out of service.
ln -sf /dev/null active.txt
kill -HUP "$pid"
wait_for 'reload failed'
query replacement.test 0.0.0.0
if test "$1" = dashboard; then
    dashboard 'queries?limit=100' '"count":1024'
    dashboard 'queries?limit=1' '"name":"replacement.test"'
    dashboard stats/history '"dropped":0'
    echo "ok  dashboard assets, full RAM log, statistics, update and rollback"
fi
if test "$1" = glinet; then
    query saved.test 192.0.2.91
    sha256sum -c /dev/shm/inputs
    echo "ok  GL.iNet override, immutable inputs, update and rollback"
fi
if test "$1" = tmpfs || test "$1" = last-line || test "$1" = dashboard || test "$1" = glinet; then
    test "$(measure write_bytes io)" -eq 0
fi
peak=$(measure VmHWM status)
final=$(measure VmRSS status)
kill -TERM "$pid"
wait "$pid"
trap - EXIT
test "$(cat "$cg/memory.swap.peak")" -eq 0
test "$(awk '$1 == "oom" {print $2}' "$cg/memory.events")" -eq 0
echo "rss_kib=$rss peak_rss_kib=$peak final_rss_kib=$final cgroup_peak=$(cat "$cg/memory.peak")"
echo "startup_bytes=$writes unchanged_bytes=$((same-writes)) replacement_bytes=$((changed-same)) concurrent_queries=$queries"
