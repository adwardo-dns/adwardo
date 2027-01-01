#!/bin/sh
# Run beside the candidate binary on Linux with BusyBox. No network upstream.
set -eu
binary=./adwardo
port=${1:-1053}
case "$port" in
    ''|*[!0-9]*) echo "Expected a numeric port" >&2; exit 2 ;;
esac
test "$port" -ge 1024 && test "$port" -le 65535 || exit 2
uname -m
df -h /tmp
if test -d /overlay; then df -h /overlay; fi

"$binary" --version
umask 077
trial=$(mktemp -d /tmp/adwardo.XXXXXX)
pid=
cleanup() {
    if test -n "$pid"; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        cat "$trial/service.log" >&2
    fi
    rm -f "$trial/Adwardo.yaml" "$trial/rules.txt" "$trial/service.log"
    if test -d "$trial/.adwardo"; then rmdir "$trial/.adwardo"; fi
    rmdir "$trial"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cat > "$trial/Adwardo.yaml" <<YAML
dns:
  bind_hosts: ["127.0.0.1"]
  port: $port
  upstream_dns: ["127.0.0.1:1"]
filters:
  - enabled: true
    id: 1
    url: rules.txt
YAML

rule() {
    printf '||trial.test^$dnsrewrite=%s\n' "$1" > "$trial/rules.txt"
}
expect() {
    tries=0
    while ! grep -Fq "event=\"$1\"" "$trial/service.log"; do
        kill -0 "$pid"
        tries=$((tries + 1))
        test "$tries" -le 10
        sleep 1
    done
    nslookup -type=A trial.test. "127.0.0.1:$port" | grep -F "Address: $2"
}

rule 192.0.2.41
"$binary" -w "$trial" --check-config
"$binary" -w "$trial" 2>"$trial/service.log" &
pid=$!
expect ready 192.0.2.41
rule 192.0.2.42
kill -HUP "$pid"
expect reloaded 192.0.2.42
printf '! no usable rules\n' > "$trial/rules.txt"
kill -HUP "$pid"
expect reload_failed 192.0.2.42
grep -E '^(VmRSS|VmHWM):' "/proc/$pid/status"
kill -TERM "$pid"
wait "$pid"
pid=
echo "PASS startup, live DNS, reload, rollback and shutdown on 127.0.0.1:$port"
