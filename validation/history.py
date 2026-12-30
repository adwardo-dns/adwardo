#!/usr/bin/env python3
"""Exercise native RAM history through loopback DNS and HTTP in temporary work directories."""

import argparse
import contextlib
import http.client
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from server import (A, ADDRESS, FIXTURE_AUTH, FIXTURE_HASH, HOST, NXDOMAIN, OLD, SERVFAIL,
                    check, request, running, sockets, verify)

LOG = "/api/v1/queries"
HISTORY = "/api/v1/stats/history"
STATS = "/api/v1/stats"


def configure(server):
    with sockets() as (tcp, _):
        server.web = tcp.getsockname()
    server.config.update(http=dict(address=f"{HOST}:{server.web[1]}"),
                         users=[dict(name="fixture", password=FIXTURE_HASH)])


def totals(report):
    hours = report["hours"]
    check(report["enabled"] and len(hours) == 24, "expected 24 hourly buckets")
    check(all(b["start_ms"] - a["start_ms"] == 3600000 for a, b in zip(hours, hours[1:])),
          "nonconsecutive hourly buckets")
    return {key: sum(hour[key] for hour in hours)
            for key in ("queries", "blocked", "cached", "rewritten", "failed")}


def run(binary):
    args = SimpleNamespace(bench=False, reference=False, binary=binary)

    def api(path, method="GET", status=200, *, auth=True, body=None):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = FIXTURE_AUTH
        with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=4)) as web:
            web.request(method, path, body=None if body is None else json.dumps(body), headers=headers)
            reply = web.getresponse()
            data = reply.read()
            check(reply.status == status, f"{method} {path} expected {status}, got {reply.status}")
            check(reply.getheader("Cache-Control") == "no-store", "cacheable control reply")
            if status == 200 and method == "GET":
                return json.loads(data)
            check(not data, "unexpected response body")
            if status == 405:
                check(reply.getheader("Allow") == "GET, DELETE", "wrong history methods")

    def ask(name, answers=(), code=0, tcp=False, ident=1):
        packet = request(name, ident)
        verify(server.exchange(packet, stream=tcp), packet, answers, code)

    def reload_history(invalid=False, **settings):
        server.config["history"] = settings
        server.reload(invalid=invalid)

    with running(args, configure=configure, import_native=True) as server:
        ask("blocked.test", code=NXDOMAIN)
        check(api(LOG) == {"enabled": False, "queries": []} and
              api(HISTORY) == {"enabled": False, "hours": []}, "history on by default")
        check(api(STATS)["queries"] == 1, "lifetime counters disabled")
        reload_history(queries=4, statistics=True)
        ask("MiXeD.test", (ADDRESS,))
        ask("MiXeD.test", (ADDRESS,), tcp=True, ident=2)
        ask("rewrite.test", (OLD,))
        ask("blocked.test", code=NXDOMAIN)
        ask("servfail.up.test", code=SERVFAIL, tcp=True)
        check([name for name, _ in server.seen] == ["mixed.test", "servfail.up.test"],
              "unexpected upstream traffic")
        log = api(LOG)
        rows = log["queries"]
        check(log["enabled"] and log["capacity"] == log["count"] == len(rows) == 4 and
              log["evicted"] == 1 and not log["dropped"], "incorrect ring accounting")
        check([(r["name"], r["transport"], r["rcode"], r["cached"], r["blocked"], r["rewritten"])
               for r in rows] == [
                   ("servfail.up.test", "tcp", SERVFAIL, False, False, False),
                   ("blocked.test", "udp", NXDOMAIN, False, True, False),
                   ("rewrite.test", "udp", 0, False, False, True),
                   ("mixed.test", "tcp", 0, True, False, False),
               ], "incorrect ordering or DNS outcome")
        check(all(r["client"] == HOST and r["type"] == A and r["time_ms"] > 0 and
                  r["elapsed_us"] >= 0 for r in rows), "invalid query metadata")
        cursor = rows[1]["id"]
        check(api(LOG + "?limit=2")["queries"] == rows[:2] and
              api(LOG + f"?before={cursor}&limit=2")["queries"] == rows[2:], "cursor overlap or gap")
        history = api(HISTORY)
        expected = dict(queries=5, cached=1, rewritten=1, blocked=1, failed=1)
        check(totals(history) == expected and not history["dropped"], "incorrect DNS totals")
        for key, name, count in (("top_domains", "mixed.test", 2),
                                 ("top_blocked_domains", "blocked.test", 1), ("top_clients", HOST, 5)):
            rank = history[key]
            check(not rank["max_undercount"] and rank["items"][0] == dict(name=name, count=count),
                  f"incorrect {key}")

        for path in (LOG, HISTORY):
            api(path, status=401, auth=False)
            api(path, "DELETE", 401, auth=False)
            api(path, "POST", 405)
            api(path + "?limit=1", "DELETE", 400)
        for query in ("limit=0", "limit=101", "limit=1&limit=2", "before=-1", "before=1&before=2",
                      "before=18446744073709551616", "before=", "unknown=1"):
            api(LOG + "?" + query, status=400)
        check(api(LOG) == log and totals(api(HISTORY)) == expected, "rejected request changed history")

        api("/api/v1/access", "PUT", body=dict(blocked_hosts=["denied.test"]))
        ask("denied.test", code=5, tcp=True)
        server.config = json.loads(server.path.read_text())
        check(server.config["history"] == dict(queries=4, statistics=True), "ACL save changed retention")
        check(api(LOG) == log and totals(api(HISTORY)) == expected, "ACL save lost history")
        ask("MiXeD.test", (ADDRESS,))
        expected.update(queries=6, cached=2)
        log = api(LOG)
        check(log["queries"][0]["cached"] and totals(api(HISTORY)) == expected,
              "ACL save detached history or flushed cache")
        server.reload()
        reload_history(invalid=True, queries=4097)
        reload_history(invalid=True, max_age_seconds=0)
        check(api(LOG) == log and totals(api(HISTORY)) == expected, "reload lost history")
        api(LOG, "DELETE", 204)
        check(not api(LOG)["queries"] and totals(api(HISTORY)) == expected, "query clear affected stats")
        ask("blocked.test", code=NXDOMAIN)
        after = api(LOG)
        check(after["count"] == 1 and after["queries"][0]["id"] > log["queries"][0]["id"] and
              not after["evicted"] and totals(api(HISTORY))["queries"] == 7, "bad post-clear record")
        api(HISTORY, "DELETE", 204)
        empty = api(HISTORY)
        check(not any(totals(empty).values()) and not empty["top_domains"]["items"] and
              api(LOG) == after and api(STATS)["queries"] == 8, "statistics clear affected log or counters")

        reload_history(queries=4)
        check(api(LOG) == after and not api(HISTORY)["enabled"], "statistics disable lost log")
        reload_history(statistics=True)
        ask("rewrite.test", (OLD,))
        check(not api(LOG)["enabled"] and totals(api(HISTORY))["rewritten"] == 1, "statistics-only mode")
        reload_history(queries=4, max_age_seconds=1, statistics=True)
        ask("blocked.test", code=NXDOMAIN)
        check(api(LOG)["count"] == 1, "re-enabled stale history")
        time.sleep(1.05)
        check(not api(LOG)["queries"] and totals(api(HISTORY))["queries"] == 2, "wrong expiry scope")

        reload_history(queries=128, statistics=True)
        api(HISTORY, "DELETE", 204)
        start = api(STATS)["queries"]
        ready, stop = threading.Event(), threading.Event()

        def traffic():
            count = 0
            while not stop.is_set():
                ask(f"q{count}.blocked.test", code=NXDOMAIN, ident=count & 65535)
                count += 1
                if count == 256:
                    ready.set()
            return count

        with ThreadPoolExecutor(1) as pool:
            task = pool.submit(traffic)
            try:
                check(ready.wait(5), "concurrent DNS did not fill the ring")
                for malformed in (False, True, False):
                    server.reload(malformed=malformed)
                    check(len(api(LOG + "?limit=100")["queries"]) == 100, "wrong concurrent page size")
                    check(totals(api(HISTORY))["blocked"] > 0, "missing concurrent blocks")
            finally:
                stop.set()
            count = task.result()
        log, history = api(LOG), api(HISTORY)
        check(count > 256 and log["count"] == 128 and api(STATS)["queries"] == start + count and
              log["count"] + log["evicted"] + log["dropped"] == count and
              totals(history)["blocked"] + history["dropped"] == count, "lost DNS events during reload")

    def panel(s):
        configure(s)
        s.config.update(schema_version=35, statistics=dict(enabled=True, interval="1d"))

    with running(args, configure=panel, glinet=True) as server:
        for path in (LOG, HISTORY):
            api(path, status=401, auth=False)
            api(path, status=401)
            api(path, "DELETE", 401)
        reload_history(invalid=True, queries=4, statistics=True)
        ask("blocked.test", code=NXDOMAIN)
        api("/control/stats", status=401, auth=False)
        # A local dashboard account cannot authorize the router panel.
        api("/control/stats", status=401)
        ask("rewrite.test", (OLD,), tcp=True)
    print(f"ok  native history, auth, pagination, expiry, independent clears, ACL, GL.iNet and "
          f"{count} concurrent DNS replies across three reloads")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/adwardo"))
    run(parser.parse_args().binary)
