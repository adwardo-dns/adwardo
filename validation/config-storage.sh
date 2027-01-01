#!/bin/sh
# Disposable ARM64 Alpine container only. No external network or writable host mounts.
set -eu
test "$(id -u)" -eq 65534
test -f /.dockerenv
cd /tmp
case "$1" in
    disk) ;;
    tmpfs|custom|sources) awk '$2=="/tmp" && $3=="tmpfs" {ok=1} END{exit !ok}' /proc/mounts
           test "$(df -k /tmp | awk 'END{print $2}')" -eq 16384 ;;
    *) exit 2 ;;
esac
umask 077
cd "$(mktemp -d /tmp/rg-config.XXXXXX)"
pid=
cleanup() {
    if test -n "$pid"; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

cat > AdGuardHome.yaml <<'YAML'
dns:
  port: 31953
  upstream_dns: ["127.0.0.1:1"]
  blocked_hosts: ["old.test"]
http:
  address: "127.0.0.1:31080"
  agh_api: true
users:
  - name: fixture
    password: '$2y$04$FXjnTIL/JflKoYT7rcJ1r.RjGMXtkPpXvn7yDaW8Js8updZty..rm'
YAML
: > rules.txt
case "$1" in
    custom)
        awk 'BEGIN {print "user_rules:"; for(i=1;i<=40000;i++)
             printf "  - \"||rule-%d.demo.test^\"\n",i}' >> AdGuardHome.yaml ;;
    sources)
        awk 'BEGIN {print "filters:"; for(i=1;i<=4096;i++)
             printf "  - {id: %d, name: demo%d, url: entry%d.txt, enabled: false}\n",i,i,i}' >> AdGuardHome.yaml ;;
    *)
        awk 'BEGIN {for (i=0;i<100000;i++) print "||host" i ".test^"}' > rules.txt
        printf 'filters:\n  - {enabled: true, id: 1, url: rules.txt}\n' >> AdGuardHome.yaml ;;
esac
sha256sum AdGuardHome.yaml rules.txt > /dev/shm/input.sha256
/adwardo --import-config AdGuardHome.yaml
cmp AdGuardHome.yaml Adwardo.yaml
test "$(stat -c %a Adwardo.yaml)" = 600
/adwardo 2>/dev/shm/service.log &
pid=$!
for i in $(seq 1 50); do
    if grep -q 'event="ready"' /dev/shm/service.log; then break; fi
    sleep 0.1
done
grep -q 'event="ready"' /dev/shm/service.log || { cat /dev/shm/service.log; exit 1; }

request() {
    endpoint=$2
    expected=$4
    if test "$1" = POST; then
        set -- --post-data="$3" --header "Content-Type: application/json"
    else
        set --
    fi
    wget -S -T 5 -O /dev/shm/reply --header "Authorization: Basic $(printf %s fixture:fixture-sample | base64)" "$@" "http://127.0.0.1:31080/control/access/$endpoint" 2>/dev/shm/status || true
    grep -q "HTTP/1.1 $expected " /dev/shm/status || { tail -5 /dev/shm/status; exit 1; }
}
written() { awk '/^write_bytes:/{print $2}' "/proc/$pid/io"; }
# BusyBox wget has no PATCH support. Use the same native request as the dashboard.
# Keep nc's input open while the server authenticates and returns the response.
native() {
    body=${4:-}
    : > /dev/shm/reply
    {
        printf '%s /api/v1/%s HTTP/1.1\r\nHost: 127.0.0.1:31080\r\n' "$1" "$2"
        printf 'Authorization: Basic %s\r\n' "$(printf %s fixture:fixture-sample | base64)"
        printf 'Content-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' "${#body}" "$body"
        for i in $(seq 1 100); do
            test ! -s /dev/shm/reply || break
            sleep 0.05
        done
    } | timeout 8 nc -w 5 127.0.0.1 31080 > /dev/shm/reply
    grep -q "^HTTP/1.1 $3 " /dev/shm/reply || { head -n 1 /dev/shm/reply; exit 1; }
}
settings_patch() {
    revision=$(sha256sum Adwardo.yaml | cut -d' ' -f1)
    native PATCH settings "$2" "{\"revision\":\"$revision\",$1}"
}
history_patch() { settings_patch "\"history\":{\"queries\":$1,\"statistics\":true}" "$2"; }
rename='"source":{"action":"update","index":0,"name":"Local"}'
profile='"client":{"action":"save","name":"Study","ids":["192.0.2.1"],"tags":[],"filtering":"inherit"'
old='{"blocked_hosts":["old.test"]}'
new='{"blocked_hosts":["new.test"]}'
before=$(written)
inode=$(stat -c %i Adwardo.yaml)
if test "$1" = custom || test "$1" = sources; then
    echo "Before settings reads"
    grep -E '^Vm(HWM|RSS):' "/proc/$pid/status"
    for i in $(seq 1 8); do native GET settings 200; done
    if test "$1" = custom; then
        test "$(tr ',' '\n' < /dev/shm/reply | grep -cE 'rule-[0-9]+\.demo\.test')" -eq 40000
    else
        test "$(tr ',' '\n' < /dev/shm/reply | grep -cE '"name":"demo[0-9]+"')" -eq 4096
        if grep -Fq 'entry1.txt' /dev/shm/reply; then exit 1; fi
    fi
    test "$before" -eq "$(written)"
    cmp AdGuardHome.yaml Adwardo.yaml
    echo "PASS $1 eight reads, unchanged file and zero storage writes"
    grep -E '^Vm(HWM|RSS):' "/proc/$pid/status"
    if test "$1" = sources; then
        for i in $(seq 1 8); do
            wget -q -T 5 -O /dev/shm/reply --header "Authorization: Basic $(printf %s fixture:fixture-sample | base64)" \
                http://127.0.0.1:31080/control/filtering/status
        done
        test "$(tr ',' '\n' < /dev/shm/reply | grep -cE '"name":"demo[0-9]+"')" -eq 4096
        if grep -Fq 'entry1.txt' /dev/shm/reply; then exit 1; fi
        test "$before" -eq "$(written)"
        cmp AdGuardHome.yaml Adwardo.yaml
        echo "PASS compatibility catalog, eight reads and zero storage writes"
        grep -E '^Vm(HWM|RSS):' "/proc/$pid/status"
    fi
    exit 0
fi
for i in $(seq 1 10); do request POST set "$old" 200; done
request POST set '{"blocked_hosts":["/unfinished"]}' 400
test "$before" -eq "$(written)"
test "$inode" = "$(stat -c %i Adwardo.yaml)"
if test "$1" = tmpfs; then
    if dd if=/dev/zero of=fill bs=65536 count=256 2>/dev/shm/fill.log; then exit 1; fi
    grep -q 'No space left' /dev/shm/fill.log
    request POST set "$new" 500
    history_patch 1024 500
    settings_patch "$rename" 500
    settings_patch "$profile}" 500
    test "$(grep -c 'event="settings_save_failed"' /dev/shm/service.log)" -eq 4
    test "$(grep -c 'reason="disk_full".*retained_previous=true' /dev/shm/service.log)" -eq 4
    native GET clients 200
    grep -Fq '"clients":[]' /dev/shm/reply
    native GET settings 200
    grep -Fq '"name":""' /dev/shm/reply
    native GET queries 200
    grep -Fq '"enabled":false' /dev/shm/reply
    request GET list '' 200
    grep -Fq '"old.test"' /dev/shm/reply
    cmp AdGuardHome.yaml Adwardo.yaml
    : > fill
    echo "PASS full filesystem preserved file and active lists"
fi
request POST set "$new" 200
request GET list '' 200
grep -Fq '"new.test"' /dev/shm/reply
grep -Fq '"new.test"' Adwardo.yaml
test "$(stat -c %i Adwardo.yaml)" != "$inode"
test "$(stat -c %a Adwardo.yaml)" = 600
after=$(written)
cost=$((after-before))
if test "$1" = disk; then
    test "$cost" -gt 0 && test "$cost" -le 16384 || exit 1
else
    test "$cost" -eq 0
fi
for i in $(seq 1 10); do request POST set "$new" 200; done
test "$after" -eq "$(written)"
history_patch 4097 400
test "$after" -eq "$(written)"
history_patch 1024 200
native GET queries 200
grep -Fq '"capacity":1024' /dev/shm/reply
saved=$(written)
settings_cost=$((saved-after))
if test "$1" = disk; then
    test "$settings_cost" -gt 0 && test "$settings_cost" -le 16384 || exit 1
else
    test "$settings_cost" -eq 0
fi
inode=$(stat -c %i Adwardo.yaml)
for i in $(seq 1 10); do history_patch 1024 200; done
native POST filters/refresh 200 '{}'
native GET settings 200
native DELETE queries 204
native DELETE stats/history 204
test "$saved" -eq "$(written)"
test "$inode" = "$(stat -c %i Adwardo.yaml)"
echo "PASS $1 native_settings_bytes=$settings_cost repeated_save_refresh_clear_bytes=0"
settings_patch "$rename" 200
renamed=$(written)
settings_patch "$profile}" 200
added=$(written)
rename_cost=$((renamed-saved))
profile_cost=$((added-renamed))
for bytes in "$rename_cost" "$profile_cost"; do
    if test "$1" = disk; then
        test "$bytes" -gt 0 && test "$bytes" -le 16384 || exit 1
    else
        test "$bytes" -eq 0
    fi
done
inode=$(stat -c %i Adwardo.yaml)
for i in $(seq 1 10); do
    settings_patch "$rename" 200
    settings_patch "$profile,\"index\":0}" 200
done
settings_patch "$profile}" 400
native GET clients 200
grep -Fq '"name":"Study"' /dev/shm/reply
native GET settings 200
grep -Fq '"name":"Local"' /dev/shm/reply
test "$added" -eq "$(written)"
test "$inode" = "$(stat -c %i Adwardo.yaml)"
echo "PASS $1 rename_bytes=$rename_cost profile_bytes=$profile_cost repeated_and_rejected_bytes=0"
sha256sum -c /dev/shm/input.sha256
grep '^VmHWM:' "/proc/$pid/status"
echo "PASS $1 startup_bytes=$before unchanged_bytes=0 changed_bytes=$cost"
