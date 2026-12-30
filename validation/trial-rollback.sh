#!/bin/sh
# Exercise a binary swap under /tmp, never in the installed service directory.
# Run as nobody beside ./adwardo, with the original AGH executable as $1.
set -eu
test "$(id -u)" = 65534
test "$#" = 1 && test -x "$1" && test -x ./adwardo || exit 2
awk '$2=="/tmp" && $3=="tmpfs" {found=1} END{exit !found}' /proc/mounts
umask 077
trial=$(mktemp -d /tmp/rg-rollback.XXXXXX)
pid=
stop() {
    if test -n "$pid"; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" || true
        pid=
    fi
}
cleanup() {
    stop
    cd /
    case "$trial" in /tmp/rg-rollback.??????) rm -r "$trial" ;; esac
}
trap cleanup EXIT
trap 'exit 1' HUP TERM INT
cp "$1" "$trial/AdGuardHome"
cp ./adwardo "$trial/candidate"
cd "$trial"
export HOME="$trial" TMPDIR="$trial" GOMAXPROCS=2 GOMEMLIMIT=48MiB
chmod 700 candidate AdGuardHome
sha256sum AdGuardHome > before
mkdir -p data/filters
echo '||block.test^' > data/filters/1.txt
cat > config.yaml <<'YAML'
schema_version: 35
http: {address: "127.0.0.1:32180"}
users: []
dns:
  bind_hosts: ["127.0.0.1"]
  port: 32153
  upstream_dns: ["127.0.0.1:1"]
  bootstrap_dns: ["127.0.0.1:1"]
  fallback_dns: []
  use_private_ptr_resolvers: false
  ratelimit: 0
  upstream_timeout: 2s
filtering: {protection_enabled: true, filtering_enabled: true, filters_update_interval: 0}
filters:
  - {enabled: true, id: 1, name: Trial, url: "http://127.0.0.1:1/unused"}
user_rules: ["||recovery.test^$dnsrewrite=192.0.2.47"]
querylog: {enabled: false, file_enabled: false}
statistics: {enabled: false}
clients:
  runtime_sources: {whois: false, arp: false, rdns: false, dhcp: false, hosts: false}
YAML
sha256sum config.yaml data/filters/1.txt > inputs
launch() {
    if grep -qi '0100007F:7D99 ' /proc/net/udp; then
        echo "Test DNS port 32153 already in use" >&2
        exit 1
    fi
    ./AdGuardHome --no-check-update -w "$PWD" -c "$PWD/config.yaml" "$@" >service.log 2>&1 &
    pid=$!
    attempts=0
    until grep -qi '0100007F:7D99 ' /proc/net/udp; do
        kill -0 "$pid"
        attempts=$((attempts+1))
        test "$attempts" -le 15
        sleep 1
    done
    kill -0 "$pid"
    test "$(cat "/proc/$pid/comm")" = AdGuardHome
    if command -v dig >/dev/null; then
        for proto in +tcp +notcp; do
            dig @127.0.0.1 -p 32153 recovery.test. A "$proto" +short +noedns +tries=1 +time=2 2>/dev/null | grep -Fxq 192.0.2.47
        done
    else
        nslookup -type=A recovery.test. 127.0.0.1:32153 | grep -Fq 'Address: 192.0.2.47'
    fi
    stop
}
# All three names live on the same tmpfs. The backup needs no second copy.
ln AdGuardHome previous
mv -f candidate AdGuardHome
launch --glinet -l syslog
launch --glinet -l syslog
# Reject a bad candidate configuration before touching the backed-up inputs.
echo 'schema_version: 99' > invalid.yaml
if ./AdGuardHome --glinet -l syslog --no-check-update -w "$PWD" -c "$PWD/invalid.yaml" >invalid.log 2>&1; then
    echo "Expected startup rejection" >&2
    exit 1
fi
sha256sum -c inputs
mv -f previous AdGuardHome
sha256sum -c before
# The stock process may rewrite its own private test YAML.
launch --web-addr 127.0.0.1:32180
echo "PASS RAM-only swap, restart, failed start, original binary restoration and DNS"
