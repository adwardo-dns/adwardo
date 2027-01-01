#!/bin/sh
# From the repository root, set binary to an absolute ARM64 Adwardo path.
# tmp=$(mktemp -d)
# rustc --edition=2024 -O --target aarch64-unknown-linux-musl -C linker=rust-lld validation/history-load.rs -o "$tmp/driver"
# docker run --rm --network none --user 65534:65534 --cpus 2 --memory 128m --memory-swap 128m \
#   -v "$binary:/adwardo:ro" -v "$tmp/driver:/driver:ro" -v "$PWD/validation/history-load.sh:/load.sh:ro" \
#   alpine:3.23 sh /load.sh off
# Repeat with ram, then dashboard for active overview requests with both collectors on.
# A second argument overrides the 1,000,000 timed queries for smoke checks.
set -eu
test -f /.dockerenv
test "$(id -u)" -eq 65534
cg=/sys/fs/cgroup
test "$(cat "$cg/memory.max")" = 134217728
test "$(cat "$cg/memory.swap.max")" = 0
umask 077
cd "$(mktemp -d /tmp/rg-load.XXXXXX)"
cat > Adwardo.yaml <<'YAML'
dns:
  bind_hosts: ["127.0.0.1"]
  port: 1053
  upstream_dns: ["127.0.0.1:1"]
  cache_enabled: false
filtering: {blocking_mode: nxdomain}
user_rules: ["||load.test^"]
http:
  address: "127.0.0.1:31080"
users:
  - name: fixture
    password: '$2y$04$FXjnTIL/JflKoYT7rcJ1r.RjGMXtkPpXvn7yDaW8Js8updZty..rm'
YAML
case "$1" in
    off) ;;
    ram|dashboard) echo 'history: {queries: 1024, statistics: true}' >> Adwardo.yaml ;;
    *) exit 2 ;;
esac
count=${2:-1000000}
if test "$1" = dashboard; then
    # Match the documented interactive cost for the disposable fixture.
    sed -i 's|^    password: .*|    password: "$2y$10$caEyg4qkmrqI6tduT3jAiOqiUl/5KN9IsGM.HVM866hz0lY5yk.qO"|' Adwardo.yaml
fi

get_api() {
    wget -q -T 5 -O /dev/shm/reply --header "Authorization: Basic $(printf %s fixture:fixture-sample | base64)" "http://127.0.0.1:31080/api/v1/$1"
}

# The load can straddle two UTC hours. Sum the matching numeric fields.
sum_counter() {
    grep -Eo "\"$1\":[0-9]+" /dev/shm/reply | awk -F: '{n+=$2} END {if (!NR) exit 1; print n}'
}

# Include shutdown in block accounting, and keep diagnostic output off disk.
start_server() {
    : > /dev/shm/pid
    : > /dev/shm/service.log
    /usr/bin/time -v -o /dev/shm/usage sh -c 'echo $$ > /dev/shm/pid; exec /adwardo' >/dev/shm/service.log 2>&1 &
    timer=$!
    trap 'cat /dev/shm/service.log >&2; if test -s /dev/shm/pid; then kill "$(cat /dev/shm/pid)" 2>/dev/null || true; fi' EXIT
    for i in $(seq 1 50); do
        if grep -q 'event="ready"' /dev/shm/service.log; then break; fi
        sleep 0.1
    done
    grep -q 'event="ready"' /dev/shm/service.log
    pid=$(cat /dev/shm/pid)
}

stop_server() {
    kill -TERM "$pid"
    wait "$timer"
    trap - EXIT
    blocks=$(awk '/File system outputs/ {print $NF}' /dev/shm/usage)
    test -n "$blocks"
    test "$((blocks*512))" -eq "$startup"
    if grep -Fq '.load.test' /dev/shm/service.log; then exit 1; fi
}

start_server
startup=$(awk '/^write_bytes:/ {print $2}' "/proc/$pid/io")
idle=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status")
echo "mode=$1 idle_rss_kib=$idle startup_bytes=$startup"
cat "/proc/$pid/io" > /dev/shm/before
# Repeat a manual overview refresh under DNS load. The UI itself never polls.
overview() {
    while :; do
        read -r start _ < /proc/uptime
        get_api status
        grep -Fq '"protection_enabled":true' /dev/shm/reply
        get_api stats
        grep -Fq '"queries":' /dev/shm/reply
        get_api stats/history
        grep -Fq '"hours":[' /dev/shm/reply
        get_api 'queries?limit=5'
        grep -Fq '"queries":[' /dev/shm/reply
        read -r finish _ < /proc/uptime
        awk -v start="$start" -v finish="$finish" 'BEGIN {printf "overview_ms=%.0f\n", 1000*(finish-start)}'
        sleep 2
        if test -f /dev/shm/done; then break; fi
    done
}
if test "$1" = dashboard; then
    overview &
    reader=$!
fi
/driver "$pid" "$count"
if test "$1" = dashboard; then
    : > /dev/shm/done
    wait "$reader"
fi
# wchar and syscw also include writes to non-storage descriptors.
awk 'NR==FNR {before[$1]=$2; next}
    /^(wchar|syscw|write_bytes|cancelled_write_bytes):/ {
        delta=$2-before[$1]; print $1,delta
        if ($1 ~ /write_bytes:/ && delta) bad=1
    }
    END {exit bad}' /dev/shm/before "/proc/$pid/io"
grep '^VmHWM:' "/proc/$pid/status"

get_api stats
total=$((count+128))
for field in queries blocked; do
    test "$(sum_counter "$field")" -eq "$total"
done
for field in failed cached rewritten; do
    test "$(sum_counter "$field")" -eq 0
done
if test "$1" != off; then
    get_api 'queries?limit=1'
    grep -Fq '"enabled":true' /dev/shm/reply
    grep -Fq '.load.test' /dev/shm/reply
    test "$(sum_counter capacity)" -eq 1024
    test "$(sum_counter count)" -eq 1024
    dropped=$(sum_counter dropped)
    evicted=$(sum_counter evicted)
    test "$((1024+dropped+evicted))" -eq "$total"
    get_api stats/history
    grep -Fq '"enabled":true' /dev/shm/reply
    missed=$(sum_counter dropped)
    test "$missed" -lt "$total"
    test "$(sum_counter queries)" -eq "$((total-missed))"
    test "$(sum_counter blocked)" -eq "$((total-missed))"
    echo "retained=1024 evicted=$evicted queries_dropped=$dropped statistics_dropped=$missed"
fi
stop_server
for attempt in 1 2 3; do
    start_server
    get_api stats
    test "$(sum_counter queries)" -eq 0
    if test "$1" != off; then
        get_api queries
        test "$(sum_counter count)" -eq 0
        get_api stats/history
        test "$(sum_counter queries)" -eq 0
        grep -Fq '"items":[]' /dev/shm/reply
    fi
    stop_server
    echo "restart=$attempt output_bytes=$((blocks*512))"
done
test "$(cat "$cg/memory.swap.peak")" -eq 0
test "$(awk '$1 == "oom" {print $2}' "$cg/memory.events")" -eq 0
echo "PASS $1 lifetime_output_blocks=$blocks cgroup_peak_bytes=$(cat "$cg/memory.peak")"
