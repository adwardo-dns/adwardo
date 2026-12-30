#!/bin/sh
# Optional GL-X2000 comparison, separate from the Adwardo package.
# From the extracted bundle run as nobody with dig, the installed AdGuardHome,
# free ports 1053, 11053 and 12053, and enough free RAM for both servers.
set -eu
test "$(id -u)" = 65534
base=$PWD
umask 077
pair=$(mktemp -d /tmp/rg-both.XXXXXX)
agh=
rg=
finish() {
  for pid in "$agh" "$rg"; do
    if test -n "$pid"; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  done
  cd "$base"
  case "$pair" in /tmp/rg-both.??????) rm -r "$pair" ;; esac
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
cd "$pair"
export HOME="$pair" TMPDIR="$pair"
mkdir -p data/filters
awk 'BEGIN {for (i=0;i<100000;i++) printf "||rule%06d.test^\n",i}' > data/filters/1.txt
cat >Adwardo.yaml <<'YAML'
dns:
  bind_hosts: ["127.0.0.1"]
  port: 1053
  upstream_dns: ["127.0.0.1:1"]
filters:
  - enabled: true
    id: 1
    name: Test rules
    url: data/filters/1.txt
user_rules:
  - "||shared.test^$dnsrewrite=192.0.2.12"
  - "||via-adwardo.test^$dnsrewrite=192.0.2.43"
YAML
cat >AGH.yaml <<'YAML'
schema_version: 35
http:
  address: "127.0.0.1:12053"
dns:
  bind_hosts: ["127.0.0.1"]
  port: 11053
  upstream_dns: ["127.0.0.1:1053"]
  bootstrap_dns: ["127.0.0.1:1"]
  fallback_dns: []
  use_private_ptr_resolvers: false
  cache_size: 4194304
  cache_enabled: true
  ratelimit: 0
  upstream_timeout: 2s
filtering:
  protection_enabled: true
  filtering_enabled: true
  filters_update_interval: 0
  blocking_mode: default
  blocked_response_ttl: 10
filters:
  - enabled: true
    id: 1
    name: Test rules
    url: "http://127.0.0.1:1/unused"
whitelist_filters: []
user_rules:
  - "||shared.test^$dnsrewrite=192.0.2.12"
  - "||via-agh.test^$dnsrewrite=192.0.2.44"
querylog:
  enabled: false
  file_enabled: false
statistics:
  enabled: false
clients:
  runtime_sources: {whois: false, arp: false, rdns: false, dhcp: false, hosts: false}
YAML
"$base/adwardo" -w "$pair" 2>rg.log &
rg=$!
GOMEMLIMIT=48MiB GOMAXPROCS=2 /usr/bin/AdGuardHome -w "$pair" -c "$pair/AGH.yaml" --no-check-update --web-addr 127.0.0.1:12053 >agh.log 2>&1 &
agh=$!
probe() {
  dig @127.0.0.1 -p "$1" "$2." A +short +noedns +tries=1 +time=2 "$3" 2>dig.log | grep -Fx "$4" || { tail -n 12 agh.log; cat rg.log; return 1; }
}
n=0
while ! grep -qi '0100007F:2B2D' /proc/net/udp; do
  n=$((n+1))
  if test "$n" -gt 12 || ! kill -0 "$agh" 2>/dev/null; then tail -n 14 agh.log; exit 1; fi
  sleep 1
done
for proto in tcp udp; do awk -v p="$proto" 'toupper($2) ~ /:(041D|2B2D|2F15)$/ { print p, $2, $4 }' /proc/net/$proto; done
probe 1053 shared.test +tcp 192.0.2.12
probe 11053 shared.test +notcp 192.0.2.12
probe 11053 via-agh.test +tcp 192.0.2.44
probe 11053 via-adwardo.test +notcp 192.0.2.43
probe 1053 sub.rule099999.test +notcp 0.0.0.0
probe 11053 sub.rule099999.test +tcp 0.0.0.0
echo "Coexistence confirmed"
for pid in "$rg" "$agh"; do grep -E '^(Name|VmHWM|VmRSS):' /proc/$pid/status; done
kill -TERM "$rg"
wait "$rg"
rg=
probe 11053 sub.rule000123.test +notcp 0.0.0.0
kill -TERM "$agh"
wait "$agh"
agh=
echo "PASS AGH serves fresh list hit independently after stopping Adwardo"
