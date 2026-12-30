#!/bin/sh
# Runs inside a fresh, memory-limited Linux container with no network.
set -eu
cg=/sys/fs/cgroup
test "$(cat "$cg/memory.max")" = "$LIMIT"
test "$(cat "$cg/memory.swap.max")" = 0
# Keep file-backed lookups on Linux storage for both engines. A macOS
# bind mount would add a VM crossing to every reference candidate read.
if [ "$RF_MODE" = speed ]; then
    cp "$RF_LIST" /tmp/input
    export RF_LIST=/tmp/input
fi
/usr/bin/time -v -o /tmp/usage /probe
awk '
/Maximum resident set size/ {rss = $NF}
/File system inputs/ {reads = $NF}
/File system outputs/ {writes = $NF}
END {
    printf "{\"rss_kib\":%d,\"read_blocks\":%d,\"write_blocks\":%d,",
        rss, reads, writes
}' /tmp/usage
printf '"cgroup_peak":%s,"swap_peak":%s,' "$(cat "$cg/memory.peak")" "$(cat "$cg/memory.swap.peak")"
awk '$1 == "oom" {print "\"oom\":" $2 "}"}' "$cg/memory.events"
