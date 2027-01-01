#!/usr/bin/env python3
"""Check GL.iNet startup with no firmware filter cache, entirely on loopback."""

import argparse
import contextlib
import http.client
import json
import os
import signal
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from server import ADDRESS, HOST, NXDOMAIN, check, request, running, sockets, verify


def run(binary, scratch, publisher, schema):
    args = SimpleNamespace(bench=False, reference=False, binary=binary)
    allow = b"||allowed.test^\n"
    publisher.rules = {"/block": b"||blocked.test^\n||allowed.test^\n", "/allow": None}
    publisher.requests = []
    pair = ["/block", "/allow"]

    def configure(server):
        with sockets() as (tcp, _):
            server.web = tcp.getsockname()
        server.config.update(schema_version=schema, users=[], user_rules=[])
        if schema == 14:
            server.config.update(bind_host="0.0.0.0", bind_port=server.web[1])
            server.config["dns"].update(server.config.pop("filtering"), statistics_interval=1,
                                        bind_hosts=["0.0.0.0"], filters_update_interval=24)
        else:
            server.config["http"] = dict(address=f"{HOST}:{server.web[1]}")
        for key, path in zip(("filters", "whitelist_filters"), pair):
            server.config[key][0]["url"] = f"http://{HOST}:{publisher.server_port}{path}"
        server.path.write_text(json.dumps(server.config))
        original = server.path.read_bytes()
        command = [binary, "--glinet", "--no-check-update", "-w", server.path.parent, "-l", "syslog"]
        result = subprocess.run(command + ["--check-config"], capture_output=True, timeout=5)
        check(result.returncode == 0 and result.stderr.count(b"pending first download") == 2
              and not publisher.requests, "offline check fetched or missed pending filters")
        check(result.stderr.count(b"GL.iNet Local Access") == int(schema == 35),
              "unexpected quoted address warning")
        if schema == 35:
            for quote in ("", "'"):
                address = f"{quote}0.0.0.0:{server.web[1]}{quote}"
                raw = (f"schema_version: 35\nhttp:\n  address: {address}\n"
                       "dns:\n  port: 3053\n  upstream_dns: ['127.0.0.1:5353']\n")
                server.path.write_text(raw)
                result = subprocess.run(command + ["--check-config"], capture_output=True, timeout=5)
                check(result.returncode == 0 and server.path.read_text() == raw
                      and result.stderr.count(b"GL.iNet Local Access") == int(bool(quote))
                      and address.encode() not in result.stderr, "router port preflight")
            server.path.write_bytes(original)
        result = subprocess.run(command, capture_output=True, timeout=5)
        check(result.returncode != 0 and result.stderr.count(b'event="startup_failed"') == 1
              and b'reason="http_status" status=503' in result.stderr and b'filter_id=2 ' in result.stderr
              and b'event="ready"' not in result.stderr and b'/allow' not in result.stderr,
              "started without a required filter")
        check(publisher.requests == pair and not list(scratch.iterdir()), "failed startup left files")
        check(server.path.read_bytes() == original and not (server.path.parent / "data").exists(),
              "failed startup changed firmware files")
        publisher.rules["/allow"] = allow

    with running(args, configure=configure, glinet=True) as server:
        original = server.path.read_bytes()
        check(len(list(scratch.glob("adwardo-gl-*/subscriptions/current.json"))) == 1,
              "missing private subscription cache")

        def dns(name, blocked):
            before = len(server.seen)
            query = request(name, 74)
            for tcp in (False, True):
                verify(server.exchange(query, tcp), query, () if blocked else (ADDRESS,),
                       NXDOMAIN if blocked else 0)
            check(not blocked or len(server.seen) == before, "blocked name reached upstream")

        dns("blocked.test", True)
        dns("allowed.test", False)
        for path in ("/control/stats", "/control/stats_info", "/", "/ui.js", "/ui.css",
                     "/api/v1/status", "/api/v1/settings", "/api/v1/clients", "/adguardhome/",
                     "/control/adwardo/", "/control/adwardo/api/v1/settings"):
            with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=3)) as web:
                web.request("GET", path)
                response = web.getresponse()
                check(response.status == 401 and not response.read(), "anonymous panel access")
        for path in ("/control/access/list", "/panel.html", "/api/v1/accounts"):
            with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=3)) as web:
                web.request("GET", path)
                response = web.getresponse()
                check(response.status == 404 and not response.read(), "unexpected firmware route")

        publisher.rules["/block"] = b"||new.test^\n"
        for updated in (False, True):
            publisher.rules["/allow"] = allow if updated else None
            server.process.send_signal(signal.SIGHUP)
            server.wait("reloaded" if updated else "reload_failed")
            dns("blocked.test", not updated)
            dns("new.test", updated)
        check(publisher.requests == pair * 4, "unexpected filter requests")
        check(server.path.read_bytes() == original and not (server.path.parent / "data").exists(),
              "changed firmware files")
        # A later firmware cache takes precedence. Do not fetch around a bad file.
        cache = server.path.parent / "data/filters"
        cache.mkdir(parents=True)
        deny_path, allow_path = cache / "1.txt", cache / "2.txt"
        allow_path.write_bytes(allow)
        for data, event in [(b"", "reload_failed"), (b"||cached.test^\n", "reloaded")]:
            deny_path.write_bytes(data)
            server.process.send_signal(signal.SIGHUP)
            server.wait(event)
            dns("new.test", not data)
            dns("cached.test", bool(data))
            check(deny_path.read_bytes() == data and allow_path.read_bytes() == allow,
                  "firmware cache modified")
            check(publisher.requests == pair * 4 and server.path.read_bytes() == original,
                  "unexpected download or firmware configuration write")
        # A rejected edit must keep the last working policy in memory.
        port = next(p for p in (32054, 32055, 32056) if p not in (server.address[1], server.web[1]))
        for edit, event, blocked in (
            ({"user_rules": ["||saved.test^"], "adwardo": {"history": {"queries": 8}}}, "reloaded", True),
            ({"dns": server.config["dns"] | {"port": port}}, "reload_failed", True),
            ({"adwardo": {"unknown": True}}, "reload_failed", True),
            ({}, "reloaded", False),
        ):
            updated = json.dumps(json.loads(original) | edit).encode() if edit else original
            server.path.write_bytes(updated)
            server.process.send_signal(signal.SIGHUP)
            server.wait(event)
            if "dns" in edit:
                check('reason="restart_required"' in server.tail[-1], "did not recognize a port change")
            dns("saved.test", blocked)
            dns("cached.test", True)
            check(server.path.read_bytes() == updated and deny_path.read_bytes() == data
                  and allow_path.read_bytes() == allow and publisher.requests == pair * 4,
                  "reload wrote the configuration or cache, or downloaded a list")
    check(not list(scratch.iterdir()), "shutdown left private files")
    print(f"ok  GL.iNet schema {schema} offline check, first download, cache handover, YAML edits, 36 DNS replies, eleven 401s, rollback and cleanup")


class Publisher(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        data = self.server.rules.get(self.path)
        self.send_response(200 if data else 503)
        self.send_header("Content-Length", str(len(data or b"")))
        self.end_headers()
        if data:
            self.wfile.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/adwardo"))
    binary = parser.parse_args().binary
    help_text = subprocess.check_output([binary, "--no-check-update", "--help"], timeout=5)
    check(b"--glinet" in help_text and b"--no-check-update" not in help_text,
          "CLI help should hide the compatibility-only flag")
    with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, TMPDIR=temp), \
            HTTPServer((HOST, 0), Publisher) as publisher:
        worker = threading.Thread(target=publisher.serve_forever)
        worker.start()
        try:
            for schema in (14, 35):
                run(binary, Path(temp), publisher, schema)
        finally:
            publisher.shutdown()
            worker.join()
