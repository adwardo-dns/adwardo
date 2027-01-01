#!/bin/sh
# Local-only Spitz Plus trial. Both test daemons run as nobody on high ports.
# Usage: from a temporary directory containing ./adwardo, run sh trial-router.sh.
set -eu
test "$(id -u)" = 65534
awk '$2=="/tmp" && $3=="tmpfs" {found=1} END{exit !found}' /proc/mounts
base=$PWD
umask 077
trial=$(mktemp -d /tmp/rg-forward.XXXXXX)
pid=
forwarder=
cleanup() {
    for process in "$forwarder" "$pid"; do
        if test -n "$process"; then
            kill -TERM "$process" 2>/dev/null || true
            wait "$process" || true
        fi
    done
    cd /
    case "$trial" in /tmp/rg-forward.??????) rm -r "$trial" ;; esac
}
trap cleanup EXIT
trap 'exit 1' HUP TERM INT
cd "$trial"
export HOME="$trial" TMPDIR="$trial"
cat > AdGuardHome.yaml <<'YAML'
dns:
  bind_hosts: ["127.0.0.1"]
  port: 32253
  upstream_dns: ["127.0.0.1:1"]
http: {address: "127.0.0.1:32280", agh_api: true}
users:
  - name: fixture
    password: '$2y$04$FXjnTIL/JflKoYT7rcJ1r.RjGMXtkPpXvn7yDaW8Js8updZty..rm'
history: {queries: 64, statistics: true}
filters:
  - {enabled: true, id: 1, url: trial.txt}
user_rules:
  - "||peer.test^$client=127.0.0.1,dnsrewrite=192.0.2.11"
  - "||peer.test^$client=127.0.0.2,dnsrewrite=192.0.2.12"
  - "||peer.test^$client=127.0.0.3,dnsrewrite=192.0.2.13"
YAML
echo '||block.test^' > trial.txt
sha256sum AdGuardHome.yaml trial.txt > original
"$base/adwardo" -w "$PWD" --import-config AdGuardHome.yaml --check-config
test ! -e Adwardo.yaml
"$base/adwardo" -w "$PWD" --import-config AdGuardHome.yaml
cmp AdGuardHome.yaml Adwardo.yaml
test "$(stat -c %a Adwardo.yaml)" = 600
: > events
"$base/adwardo" -w "$PWD" >> events 2>&1 &
pid=$!
ready() {
    tries=0
    until grep -q "$1" "$2"; do
        kill -0 "$3" || { tail -n 4 "$2"; exit 1; }
        tries=$((tries+1))
        test "$tries" -le 12
        sleep 1
    done
}
ready 'event="ready"' events "$pid"
: > proxy
dnsmasq --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces \
    --listen-address=127.0.0.1 --port=32254 --server=127.0.0.1#32253 --cache-size=0 \
    --bogus-priv --local=/lan/ --host-record=printer.lan,10.23.45.67 --log-facility=- >>proxy 2>&1 &
forwarder=$!
ready 'started' proxy "$forwarder"
ask() {
    answer=$(dig -b "$source" @127.0.0.1 -p "$1" "$2." "$3" +short +noedns +tries=1 +time=2 "$proto" 2>dig.log)
    test "$answer" = "$4" || { echo "unexpected $3 answer for $2 on $1" >&2; exit 1; }
}
for i in 2 3; do
    source=127.0.0.$i
    for proto in +notcp +tcp; do
        ask 32253 peer.test A "192.0.2.1$i"
        ask 32254 peer.test A 192.0.2.11
        ask 32254 block.test A 0.0.0.0
        ask 32254 printer.lan A 10.23.45.67
        ask 32254 67.45.23.10.in-addr.arpa PTR printer.lan.
        dig -b "$source" @127.0.0.1 -p 32254 68.45.23.10.in-addr.arpa. PTR +noedns \
            +tries=1 +time=2 "$proto" 2>dig.log | grep -q 'status: NXDOMAIN'
    done
done
get() {
    curl -q --noproxy '*' -fsS --max-time 4 -o reply "$@" 2>curl.log
}
url=http://127.0.0.1:32280
get -D headers -H 'Accept-Encoding: gzip' "$url/ui.js"
grep -iq '^content-encoding: gzip' headers
gzip -t reply
get -H 'Accept-Encoding: identity' "$url/ui.js"
test "$(wc -c < reply)" -gt 0
# There must be no forwarded printer or reverse requests in the server counters.
get -u fixture:fixture-sample "$url/api/v1/stats"
grep -q '"queries":12[,}]' reply
get -u fixture:fixture-sample "$url/control/filtering/status"
grep -q '"rules_count":1[,}]' reply
if grep -q 'trial.txt' reply; then exit 1; fi
grep -E '^(VmRSS|VmHWM):' "/proc/$pid/status"
sha256sum -c original
cmp AdGuardHome.yaml Adwardo.yaml
echo "PASS isolated import, two client identities, one forwarder, 24 DNS replies, dashboard compression and private list status"
