"""Run inside the separate load-generator container only. See updates.py."""
import contextlib
import http.client
import json
import math
import select
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from time import monotonic

from inputs import domain
from server import (ADDRESS, FIXTURE_AUTH, HOST, NXDOMAIN, check, question, request,
                    upstream_response, verify)

PROC = Path("/proc/1")
CG = PROC / "root/sys/fs/cgroup"
DNS = (HOST, 1053)
URL = "http://127.0.0.1:12853/list"
TIMEOUT = 1.0
STEPS = (("install", "-", "A"), ("unchanged", "A", "A"),
         ("changed", "A", "B"), ("rejected", "B", "B"))


class Publisher(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        check(self.path == "/list", self.path)
        path = Path("/data") / (self.server.source + ".txt")
        size = path.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(size))
        self.end_headers()
        # The final transfer advertises all of A and closes halfway through.
        with path.open("rb") as f:
            self.server.sent.append(self.connection.sendfile(f, count=size // 2 if self.server.cut else size))


def control(action, body=None):
    with contextlib.closing(http.client.HTTPConnection(HOST, 12053, timeout=60)) as conn:
        conn.request("GET" if body is None else "POST", "/control/filtering/" + action,
                     None if body is None else json.dumps(body),
                     {"Authorization": FIXTURE_AUTH, "Content-Type": "application/json"})
        response = conn.getresponse()
        return response.status, response.read()


def update(engine, phase):
    if phase == "install":
        status, body = control("add_url", dict(url=URL, name="Synthetic", whitelist=False))
    else:
        body = {"whitelist": False}
        if engine == "agh":
            body["force"] = True  # Bypass AGH's manual refresh interval.
        status, body = control("refresh", body)
    return monotonic(), status, body


def fields(path):
    return {parts[0].rstrip(":"): int(parts[1]) for parts in map(str.split, path.read_text().splitlines())
            if len(parts) >= 2 and parts[1].isdigit()}


def sample():
    rss = fields(PROC / "status")
    mem = fields(CG / "memory.stat")
    return dict(rss=rss["VmRSS"] * 1024, container=int((CG / "memory.current").read_text()),
                cache=mem["file"] - mem["shmem"], shmem=mem["shmem"])


def counters():
    io = fields(PROC / "io")
    return dict(write_bytes=io["write_bytes"], cancelled_write_bytes=io["cancelled_write_bytes"], wchar=io["wchar"],
                cpu_us=fields(CG / "cpu.stat")["usage_usec"])


def traffic(names, rate, results, stop):
    # Open-loop UDP. Keep issuing questions during a stall. A different socket
    # supplies the fixed upstream answer so it never waits on the resolver.
    with socket.socket(type=socket.SOCK_DGRAM) as client, socket.socket(type=socket.SOCK_DGRAM) as peer:
        peer.bind((HOST, 10153))
        client.bind((HOST, 0))
        start = monotonic()
        while not stop.is_set():
            seq = len(results)
            deadline = start + seq / rate
            ready, _, _ = select.select([client, peer], [], [], max(0, deadline - monotonic()))
            for sock in ready:
                data, addr = sock.recvfrom(65535)
                now = monotonic()
                if sock is peer:
                    peer.sendto(upstream_response(data, *question(data), False, ADDRESS), addr)
                elif addr == DNS and len(data) >= 2:
                    ident = int.from_bytes(data[:2], "big")
                    index = seq - 1 - ((seq - 1 - ident) % 65536)
                    if index < 0:
                        continue
                    item = results[index]
                    if item[2] is not None or now - item[0] > TIMEOUT:
                        continue
                    query = request(names[index % len(names)], ident)
                    blocked = data[3] & 15 == NXDOMAIN if len(data) >= 4 else False
                    try:
                        verify(data, query, () if blocked else (ADDRESS,), NXDOMAIN if blocked else 0)
                    except (AssertionError, ValueError, IndexError, OSError, struct.error):
                        blocked = None
                    item[2:] = [now, blocked]
            if monotonic() >= deadline:
                packet = request(names[seq % len(names)], seq % 65536)
                sent = monotonic()
                client.sendto(packet, DNS)
                results.append([sent, sent - deadline, None, None])


def dns_report(rows, start, end):
    selected = [r for r in rows if start <= r[0] < end]
    sends = [start, *(r[0] for r in selected), end]
    good = [r for r in selected if r[3]]
    latency = sorted(1e6 * (arrival - sent) for sent, _, arrival, _ in good)
    arrivals = sorted(r[2] for r in good)
    boundaries = [start, *arrivals, max(end, arrivals[-1] if arrivals else end)]
    timeout = sum(r[2] is None for r in selected)
    return dict(sent=len(selected), ok=len(good), qps=round(len(good) / (end - start), 2),
                timeouts=timeout, unexpected=len(selected) - len(good) - timeout,
                latency_us=[round(latency[math.ceil(p * len(good)) - 1]) if good else None
                            for p in (0.50, 0.95, 0.99)],
                max_gap_ms=round(max(b - a for a, b in zip(boundaries, boundaries[1:])) * 1000, 3),
                send_gap_ms=round(max(b - a for a, b in zip(sends, sends[1:])) * 1000, 3),
                max_late_ms=round(max((r[1] for r in selected), default=0) * 1000, 3))


def validate(results, tags, start, end, old, new):
    # A query in flight at publication may see either generation. Once a probe
    # sees the new answer, later sends for that name may not regress.
    rows, switched, settled = [], {}, set()
    for i, (sent, late, arrival, blocked) in enumerate(results):
        if not start <= sent < end:
            continue
        tag = tags[i % len(tags)]
        before, after = tag in ("both", old), tag in ("both", new)
        if before != after and blocked == after:
            switched.setdefault(i % len(tags), arrival)
        expected = after if sent >= end - 1 or i % len(tags) in switched else before
        good = blocked == expected
        if sent >= end - 1 and good:
            settled.add(i % len(tags))
        rows.append((sent, late, arrival, good))
    changed = sum(tag in (old, new) and old != new for tag in tags)
    cutover = max(switched.values()) if changed and len(switched) == changed else None
    return rows, cutover, len(settled) == len(tags)


def measure(pool, publisher, engine, phase, seconds, results, tags, old, new):
    publisher.source = "B" if phase == "changed" else "A"
    publisher.cut = phase == "rejected"
    publisher.sent = []
    before = sample()
    base = counters()
    peak = before.copy()
    # Require each probe to give its old answer before initiating a change.
    baseline = {}
    for i in range(len(results) - 1, -1, -1):
        if results[i][2] is not None:
            baseline.setdefault(i % len(tags), results[i][3])
        if len(baseline) == len(tags):
            break
    check(all(baseline.get(i) == (tag in ("both", old)) for i, tag in enumerate(tags)),
          f"DNS did not start {phase} with generation {old}")
    cursor = len(results)
    pending = {i for i, tag in enumerate(tags) if old != new and tag in (old, new)}
    start = monotonic()
    action = pool.submit(update, engine, phase)
    end = start + (seconds if old != new else min(seconds, 5))
    finished = None
    visible = start
    while True:
        now = monotonic()
        if finished is None and action.done():
            finished, status, body = action.result()
        # A successful HTTP response may precede the DNS engine swap.
        while pending and cursor < len(results):
            sent, _, arrival, blocked = results[cursor]
            if arrival is None and now - sent < TIMEOUT:
                break
            index = cursor % len(tags)
            if sent >= start and index in pending and blocked == (tags[index] == new):
                pending.remove(index)
                visible = max(visible, arrival)
            cursor += 1
        if finished is not None and (not pending or now >= finished + 45 or status >= 400):
            end = max(end, max(finished, visible) + 3)
            if now >= end:
                if pending:
                    end = now
                break
        for key, value in sample().items():
            peak[key] = max(peak[key], value)
        time.sleep(0.005)
    after = sample()
    for key in peak:
        peak[key] = max(peak[key], after[key])
    costs = {k: v - base[k] for k, v in counters().items()}
    code, response = control("status")
    check(code == 200, f"status returned {code}")
    active = json.loads(response)["filters"]
    count = active[0]["rules_count"] if len(active) == 1 and active[0]["enabled"] else 0
    row = dict(phase=phase, api_ms=round(1000 * (finished - start), 2), status=status,
               updated=json.loads(body).get("updated") if status == 200 and phase != "install" else None,
               downloads=publisher.sent, rules=count, seconds=round(end - start, 3),
               before=before, peak=peak, after=after, **costs,
               rss_hwm=fields(PROC / "status")["VmHWM"] * 1024,
               container_hwm=int((CG / "memory.peak").read_text()),
               swap_peak=int((CG / "memory.swap.peak").read_text()), events=fields(CG / "memory.events"))
    return start, finished, end, row


def failure(row, engine, expected_bytes, settled):
    if row["downloads"] != [expected_bytes]:
        return "unexpected transfer size or request count"
    if row["events"]["oom"] or row["swap_peak"]:
        return "OOM or swap use"
    if row["skipped"] or not settled:
        return "wrong rule count or final DNS answers"
    if row["dns"]["timeouts"] or row["dns"]["unexpected"]:
        return "missing or incorrect DNS replies"
    phase = row["phase"]
    if phase in ("install", "changed") and row["cutover_ms"] is None:
        return "no DNS switch"
    if phase == "rejected":
        if row["updated"] or (engine == "adwardo" and row["status"] < 400):
            return "interrupted download accepted"
    elif row["status"] != 200 or row["updated"] != {"install": None, "unchanged": 0, "changed": 1}[phase]:
        return "unexpected update response"


def main(engine, storage, count, rate, memory, seconds):
    check(int((CG / "memory.max").read_text()) == memory << 20, "wrong cgroup")
    check(int((CG / "memory.swap.max").read_text()) == 0, "swap enabled")
    check((CG / "cpuset.cpus.effective").read_text().strip() == "0-1", "wrong cpuset")
    tmpfs = any(" /tmp " in line and " - tmpfs " in line for line in (PROC / "mountinfo").read_text().splitlines())
    check(tmpfs == (storage == "tmpfs"), "wrong filesystem")
    names = ("always.test", "open.test", "sentinel.test", "replacement.test",
             "always.test", "open.test", domain(count - 1), domain(2 * count - 1))
    tags = ("both", "none", "A", "B", "both", "none", "A", "B")
    stop = threading.Event()
    results = []
    with HTTPServer((HOST, 12853), Publisher) as publisher, ThreadPoolExecutor(3) as pool:
        pool.submit(publisher.serve_forever, 0.05)
        worker = pool.submit(traffic, names, rate, results, stop)
        try:
            time.sleep(max(1, 16 / rate))
            for phase, old, new in STEPS:
                if worker.done():
                    worker.result()
                start, finished, end, row = measure(pool, publisher, engine, phase, seconds,
                                                    results, tags, old, new)
                # Allow every outstanding ID its full deadline before judging loss.
                time.sleep(TIMEOUT)
                rows, switch, settled = validate(results, tags, start, end, old, new)
                row["cutover_ms"] = round(1000 * (switch - start), 2) if switch else None
                row["dns"] = dns_report(rows, start, end)
                row["during"] = dns_report(rows, start, max(finished, switch or start))
                row["skipped"] = count - row["rules"]
                expected_bytes = (Path("/data") / (publisher.source + ".txt")).stat().st_size
                if phase == "rejected":
                    expected_bytes //= 2
                if error := failure(row, engine, expected_bytes, settled):
                    row["error"] = error
                print(json.dumps(row), flush=True)
                if not settled or row["skipped"]:
                    break
        finally:
            stop.set()
            publisher.shutdown()
        worker.result()


if __name__ == "__main__":
    main(*sys.argv[1:3], *map(int, sys.argv[3:]))
