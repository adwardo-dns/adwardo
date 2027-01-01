#!/bin/sh
# Isolated Spitz Plus trial. Stage AdGuardHome (the candidate), wire,
# glinet14.yaml and this script in RAM. Run as nobody with a private data/
# containing copies of factory.yaml, current.yaml and data/filters/1.txt.
set -eu
test "$(id -u)" -eq 65534
base=$PWD
cd data
umask 077
mkdir scratch
export TMPDIR="$PWD/scratch"
pid=
stop_trial() {
    if test -n "$pid"; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" || true
        pid=
    fi
}
trap stop_trial EXIT
trap 'exit 1' HUP TERM INT
set -- --glinet --no-check-update -w "$PWD" -l syslog
sha256sum factory.yaml current.yaml data/filters/1.txt > originals
for document in factory.yaml current.yaml; do
    "$base/AdGuardHome" "$@" -c "$PWD/$document" --check-config > check.log 2>&1
    printf '%s offline, %s skipped fields, ' "$document" "$(grep -c '^skipped ' check.log)"
    grep '^configuration valid' check.log
    test -z "$(ls -A scratch)"
done

wait_for() {
    attempt=0
    until grep -Fq "event=\"$1\"" events; do
        kill -0 "$pid"
        attempt=$((attempt + 1))
        test "$attempt" -le 15
        sleep 1
    done
}
probe() {
    for transport in +notcp +tcp; do
        test "$(DNS_SERVER=127.0.0.1:32053 "$base/wire" trial.test A "$transport")" = "$1"
    done
}

# Only synthetic configs run. Use the existing cached list and no public upstreams.
for schema in 14 35; do
    if test "$schema" = 14; then
        sed -e 's/bind_port: 3000/bind_port: 32080/' -e 's/port: 3053/port: 32053/' \
            -e '/^user_rules:/d' -e '/^clients:$/d' -e '/^  persistent: /d' \
            "$base/glinet14.yaml" > config.yaml
    else
        cat > config.yaml <<'YAML'
schema_version: 35
http: {address: '0.0.0.0:32080'}
users: []
dns:
  bind_hosts: [0.0.0.0]
  port: 32053
  upstream_dns: ['127.0.0.1:1']
filters:
  - {enabled: true, id: 1, url: 'https://example.invalid/block.txt'}
YAML
    fi
    cat >> config.yaml <<'YAML'
clients:
  persistent: [{name: Before, ids: [127.0.0.1], use_global_settings: true}]
user_rules: ["||trial.test^$dnsrewrite=192.0.2.77"]
YAML
    cp config.yaml good.yaml
    # Clear the last run's ready marker before the child can race wait_for.
    : > events
    "$base/AdGuardHome" "$@" -c "$PWD/config.yaml" >> events 2>&1 &
    pid=$!
    wait_for ready
    test "$(cat "/proc/$pid/comm")" = AdGuardHome
    # Confirm the loopback bind directly. Service logs must omit addresses.
    grep -qi '0100007F:7D35 ' /proc/net/udp
    if grep -Fq '127.0.0.1:32053' events; then exit 1; fi
    probe 192.0.2.77
    for route in /control/stats /control/stats_info / /ui.js /ui.css /api/v1/status /api/v1/settings \
        /control/adwardo/ /control/adwardo/api/v1/settings; do
        code=$(curl -q -s --noproxy '*' -o /dev/null --max-time 3 -w '%{http_code}' \
            "http://127.0.0.1:32080$route?_=1")
        test "$code" = 401
    done
    # Port changes require a restart. Keep this failure distinct from the
    # invalid configuration below, since repeated causes are rate-limited.
    sed 's/32053/32054/' good.yaml > config.yaml
    kill -HUP "$pid"
    wait_for reload_failed
    probe 192.0.2.77
    sed 's/192\.0\.2\.77/192.0.2.78/' good.yaml > config.yaml
    kill -HUP "$pid"
    wait_for reloaded
    probe 192.0.2.78
    cp config.yaml previous.yaml
    sha256sum config.yaml > firmware.sha256
    # This answer requires both the saved profile rename and the saved rule.
    sed -e 's/name: Before/name: After/' -e 's/dnsrewrite=192\.0\.2\.78/client=After,dnsrewrite=192.0.2.79/' \
        previous.yaml > config.yaml
    : > events
    kill -HUP "$pid"
    wait_for reloaded
    probe 192.0.2.79
    echo 'adwardo: {unknown: true}' >> config.yaml
    : > events
    kill -HUP "$pid"
    wait_for reload_failed
    probe 192.0.2.79
    cp previous.yaml config.yaml
    : > events
    kill -HUP "$pid"
    wait_for reloaded
    probe 192.0.2.78
    sha256sum -c firmware.sha256
    grep -E '^(VmRSS|VmHWM):' "/proc/$pid/status"
    kill -TERM "$pid"
    wait "$pid"
    pid=
    test -z "$(ls -A scratch)"
    test ! -e Adwardo.yaml
    test ! -e .adwardo
    echo "PASS schema $schema, 12 UDP/TCP replies, 9 HTTP 401s, profile edits, rollback, revert, shutdown"
done
sha256sum -c originals
