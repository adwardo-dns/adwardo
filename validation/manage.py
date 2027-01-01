#!/usr/bin/env python3
"""Exercise native management against a private imported YAML and mock DNS server."""
import argparse
import base64
import contextlib
import gzip
import hashlib
import http.client
import json
import os
import re
import select
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

from history import configure
from server import (ADDRESS, ALT, FIXTURE_AUTH, FIXTURE_HASH, HOST, NXDOMAIN, OLD, check, client,
                    request, running, sockets, verify)


def stalled_logs(binary):
    args = SimpleNamespace(bench=False, reference=False, binary=binary)
    for closed in (True, False):
        read, write = os.pipe()
        with os.fdopen(read, "rb") as reader, os.fdopen(write, "wb") as writer:
            if closed:
                reader.close()
            else:
                os.set_blocking(write, False)
                with contextlib.suppress(BlockingIOError):
                    while True:
                        os.write(write, b"x" * 4096)
                os.set_blocking(write, True)
            with running(args, stderr=writer) as server:
                # Exceed the log queue capacity. Each DNS answer proves the
                # corresponding reload completed, even when stderr cannot drain.
                for i in range(1, 81):
                    expected = f"192.0.2.{i}"
                    server.config["user_rules"] = [f"||rewrite.test^$dnsrewrite={expected}"]
                    server.path.write_text(json.dumps(server.config))
                    server.process.send_signal(signal.SIGHUP)
                    query = request("rewrite.test", i)
                    deadline = time.monotonic() + 3
                    while True:
                        address, _ = verify(server.exchange(query), query, (expected, OLD, f"192.0.2.{i-1}"))
                        if address == expected:
                            break
                        check(time.monotonic() < deadline, "logging blocked a reload")
                        time.sleep(0.005)
    print("PASS DNS, reloads and shutdown with closed or stalled stderr")


def service_logs(binary):
    # The occupied port makes startup fail after validation, without a readiness race.
    with tempfile.TemporaryDirectory(prefix="adwardo-private-") as directory, sockets() as (dns, _):
        work = Path(directory)
        path = work / "private-path\nforged"
        config = dict(dns=dict(port=dns.getsockname()[1], upstream_dns=["127.0.0.1:1"]),
                      user_rules=["||private.test^", "||private.test^$unknown"])
        path.write_text(json.dumps(config))
        command = [binary.resolve(), "-w", work, "-c", path]
        env = dict(os.environ, ADWARDO_LOG_LEVEL="private\nforged")
        for flags in (["--help"], ["--version"], ["--check-config"]):
            result = subprocess.run(command + flags, env=env, capture_output=True, timeout=5)
            check(result.returncode == 0 and result.stdout and b"event=" not in result.stderr,
                  "service logging affected standalone output")
        for level in ("error", "warn", "info", "debug", None, "private\nforged"):
            if level is None:
                env.pop("ADWARDO_LOG_LEVEL")
            else:
                env["ADWARDO_LOG_LEVEL"] = level
            result = subprocess.run(command, env=env, capture_output=True, timeout=5, text=True)
            events = re.findall(r'event="(\w+)"', result.stderr)
            expected = ["listener_failed"]
            if level != "error":
                expected.insert(0, "rules_skipped")
            if level and "private" in level:
                expected.insert(0, "invalid_log_level")
            check(result.returncode == 1 and not result.stdout and events == expected
                  and len(result.stderr.splitlines()) == len(expected)
                  and 'stage="dns_bind" reason="address_in_use"' in result.stderr
                  and "private" not in result.stderr and "forged" not in result.stderr,
                  "listener failure, level filtering or redaction failed")
    def compatible(server):
        configure(server)
        server.config["http"]["agh_api"] = True
        server.list = server.list.rename(server.list.with_name("private-path\nforged"))
        server.config["filters"][0]["url"] = str(server.list)

    args = SimpleNamespace(bench=False, reference=False, binary=binary)
    with running(args, configure=compatible, import_native=True, log_level="private\nforged") as server:
        server.list.unlink()
        with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=5)) as web:
            for _ in range(5):
                web.request("POST", "/control/filtering/refresh", body='{"whitelist":false}',
                            headers={"Content-Type": "application/json", "Authorization": FIXTURE_AUTH,
                                     "X-Test": "private-header"})
                reply = web.getresponse()
                check(reply.status == 500 and reply.read() == b"operation failed", "compatibility response changed")
        server.config["private-setting\nforged"] = "private-value"
        server.reload(invalid=True)
        query = request("blocked.test", 101)
        verify(server.exchange(query), query, (), NXDOMAIN)
    text = "\n".join(server.tail)
    check(re.findall(r'event="(\w+)"', text) == ["invalid_log_level", "ready", "filter_refresh_failed",
                                                  "reload_failed", "shutdown"]
          and text.count("retained_previous=true") == 2 and text.count(" ERROR ") == 2
          and "private" not in text and "forged" not in text and FIXTURE_AUTH not in text,
          "expected one safe event per operation and cause with info fallback")
    print("PASS CLI output, listener error, levels, compatibility refresh and newline redaction")


def setup(binary):
    with tempfile.TemporaryDirectory(prefix="adwardo-setup-") as directory:
        work = Path(directory) / "native"
        path = work / "Adwardo.yaml"
        command = [binary.resolve(), "-w", work]
        secret = work / "initial-password"
        env = dict(os.environ, ADWARDO_UPSTREAM="192.0.2.53")
        for flags in (["--glinet"], ["--check-config"],
                      ["-c", str(path)], ["--import-config", str(path)]):
            result = subprocess.run(command + flags, env=env, capture_output=True, timeout=5)
            check(result.returncode and not path.exists() and not secret.exists(), "unexpected setup")
        work.mkdir()
        path.symlink_to("missing")
        result = subprocess.run(command, env=env, capture_output=True, timeout=5)
        check(result.returncode and path.is_symlink() and not path.exists()
              and not secret.exists(), "dangling configuration replaced")
        path.unlink()
        secret.write_bytes(b"existing")
        result = subprocess.run(command, env=env, capture_output=True, timeout=10)
        check(result.returncode and not path.exists() and secret.read_bytes() == b"existing",
              "existing password file replaced")
        for flag in ("--show-initial-password", "--remove-initial-password"):
            result = subprocess.run([command[0], flag], cwd=work, capture_output=True, timeout=5)
            check(result.returncode and not result.stdout and secret.read_bytes() == b"existing",
                  "unexpected file displayed or removed")
        secret.unlink()
        other = work / "other"
        other.write_bytes(b"x" * 24 + b"\n")
        other.chmod(0o600)
        secret.symlink_to(other)
        for flag in ("--show-initial-password", "--remove-initial-password"):
            result = subprocess.run([command[0], flag], cwd=work, capture_output=True, timeout=5)
            check(result.returncode and not result.stdout and secret.is_symlink(),
                  "linked password file displayed or removed")
        secret.unlink()
        init = command + ["--init-config"]
        for flags in ([], ["--glinet"], ["--check-config"], ["-c", str(path)]):
            result = subprocess.run(init + flags, input=b"127.0.0.1\n", capture_output=True, timeout=5)
            check(result.returncode and not result.stdout and not path.exists(), "unsafe setup")

        # Both ends are private. Never echo the disposable password into a test log.
        master, slave = os.openpty()
        try:
            os.write(master, b"127.0.0.1:5353\n")
            result = subprocess.run(init, stdin=slave, stdout=slave, stderr=subprocess.PIPE, timeout=10)
            check(result.returncode == 0 and not result.stderr, "terminal setup failed")
            output = os.read(master, 4096)
            login = re.findall(rb"for admin now > ([a-zA-Z0-9_-]{24})", output)
            check(len(login) == 1 and output.count(login[0]) == 1, "expected one password")
            raw = path.read_bytes()
            check(login[0] not in raw and path.stat().st_mode & 0o777 == 0o600, "insecure config")
            result = subprocess.run(init, stdin=slave, stdout=slave, stderr=subprocess.PIPE, timeout=5)
            check(result.returncode and path.read_bytes() == raw, "setup overwrote native config")
        finally:
            os.close(slave)
            os.close(master)

        with sockets() as (dns, _), sockets() as (web, _):
            address = web.getsockname()
            raw = raw.replace(b"port: 1053", f"port: {dns.getsockname()[1]}".encode())
            path.write_bytes(raw.replace(b"127.0.0.1:3000", f"{HOST}:{address[1]}".encode()))
        with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
            try:
                check(select.select([proc.stderr], [], [], 5)[0] and b'event="ready"' in proc.stderr.readline(),
                      "setup output could not start")
                auth = b"Basic " + base64.b64encode(b"admin:" + login[0])
                for headers, status in [({}, 401), ({"Authorization": auth}, 200)]:
                    with contextlib.closing(http.client.HTTPConnection(*address, timeout=5)) as http_conn:
                        http_conn.request("GET", "/api/v1/settings", headers=headers)
                        response = http_conn.getresponse()
                        data = response.read()
                        check(response.status == status and login[0] not in data, "initial login failed")
                        if status == 200:
                            check(json.loads(data)["upstream_dns"] == ["127.0.0.1:5353"], "upstream changed")
            finally:
                proc.terminate()
                proc.wait(timeout=5)
    print("PASS private terminal setup, no overwrite, anonymous denial and initial login")


@contextlib.contextmanager
def list_server():
    class Publisher(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.server.hits.append(self.path)
            data = self.server.rules.get(self.path)
            if callable(data):
                data = data()
            self.send_response(200 if data else 503)
            self.send_header("Content-Length", str(len(data or b"")))
            self.end_headers()
            if data:
                self.wfile.write(data)

    with HTTPServer((HOST, 0), Publisher) as publisher:
        publisher.hits = []
        publisher.rules = {"/private-source": b"||subscribed.test^\n", "/allow": b"@@||subscribed.test^\n"}
        worker = threading.Thread(target=publisher.serve_forever)
        worker.start()
        try:
            yield publisher
        finally:
            publisher.shutdown()
            worker.join()


def startup_refresh(binary):
    args = SimpleNamespace(bench=False, reference=False, binary=binary)
    started, release = threading.Event(), threading.Event()

    def delayed():
        started.set()
        check(release.wait(10), "DNS startup waited for the publisher")
        return b"||updated.test^\n"

    def configure_list(server):
        server.config["filters"][0].update(url=f"http://{HOST}:{publisher.server_port}/list", subscribe=True)
        if cache:
            shutil.copytree(cache, server.path.parent / ".adwardo/subscriptions")

    def blocked(server, name):
        query = request(name, 108)
        for tcp in (False, True):
            verify(server.exchange(query, tcp), query, (), NXDOMAIN)

    with list_server() as publisher:
        cache = None
        publisher.rules["/list"] = b"||cached.test^\n"
        with running(args, configure=configure_list) as seed:
            cache = seed.path.parent / ".adwardo/subscriptions"
            publisher.rules["/list"] = delayed
            with running(args, configure=configure_list) as server:
                try:
                    check(started.wait(5), "missing startup check")
                    blocked(server, "cached.test")
                finally:
                    release.set()
                server.wait("filter_refreshed")
                blocked(server, "updated.test")
            publisher.rules["/list"] = None
            with running(args, configure=configure_list) as server:
                server.wait("filter_refresh_failed")
                check('trigger="startup"' in server.tail[-1] and 'status=503' in server.tail[-1],
                      "missing startup refresh cause")
                blocked(server, "cached.test")
            check(publisher.hits == ["/list"] * 3, "unexpected startup downloads")
    print("PASS cached UDP and TCP during startup refresh, changed rules and offline recovery")


def sources(api, save, dns, server):
    with list_server() as publisher:
        url = f"http://{HOST}:{publisher.server_port}"
        pin = hashlib.sha256(publisher.rules["/private-source"]).hexdigest()
        block = dict(action="add", name="Subscription", allowlist=False,
                     url=url + "/private-source", sha256=pin)
        first = api("settings")
        before = server.path.read_bytes()
        for invalid in [dict(block, url="/tmp/list"), dict(block, url=url + "/unavailable"),
                        dict(block, sha256="0" * 64)]:
            save(400, source=invalid)
            check(before == server.path.read_bytes(), "invalid source changed YAML")
        publisher.hits.clear()
        save(source=block)
        dns("subscribed.test", None, NXDOMAIN)
        stale = dict(revision=first["revision"], source={"action":"remove", "index":1})
        api("settings", "PATCH", stale, 409)
        save(400, source=block)
        save(source=dict(action="add", name="Exception", allowlist=True, url=url + "/allow"))
        dns("subscribed.test")
        loaded = api("settings")
        check([s["id"] for s in loaded["filters"]] == [1, 3, 2, 4], "wrong order or ID")
        check("private-source" not in json.dumps(loaded) and pin not in json.dumps(loaded),
              "settings exposed a source URL or pin")
        cache = server.path.parent / ".adwardo" / "subscriptions"
        files = {f.name: f.stat().st_ino for f in cache.iterdir()}

        def subscription():
            return next(row for row in api("filters")["lists"] if row["id"] == 3)

        installed = subscription()
        entry = json.loads((cache / "current.json").read_bytes())["3"]
        check(installed["last_updated_ms"] == (cache / entry["file"]).stat().st_mtime_ns // 1_000_000,
              "wrong local update time")
        check(installed["last_checked_ms"] is not None, "missing initial check time")
        check(loaded["refresh_on_startup"] and loaded["filters_update_interval"] == 24,
              "wrong subscription defaults")
        save(400, refresh_on_startup=None)
        save(refresh_on_startup=False)
        check(not api("settings")["refresh_on_startup"] and subscription() == installed,
              "startup preference did not persist or changed list metadata")
        save(source=dict(action="update", index=3, enabled=False))
        dns("subscribed.test", None, NXDOMAIN)
        stamp = server.path.stat()
        save(source=dict(action="update", index=3, enabled=False))
        check(stamp.st_ino == server.path.stat().st_ino, "unchanged source wrote YAML")
        save(source=dict(action="update", index=3, enabled=True, name="Updated"))
        dns("subscribed.test")
        check(files == {f.name: f.stat().st_ino for f in cache.iterdir()}, "rewrote cached files")
        check(publisher.hits == ["/private-source", "/allow"], "unexpected subscription download")
        api("filters/refresh", "POST", {})
        checked = subscription()
        check(checked["last_checked_ms"] > installed["last_checked_ms"]
              and checked["last_updated_ms"] == installed["last_updated_ms"], "unchanged check times")
        publisher.rules["/private-source"] = None
        api("filters/refresh", "POST", {}, 500)
        check(subscription() == checked, "failed refresh changed active list metadata")
        check(files == {f.name: f.stat().st_ino for f in cache.iterdir()}, "replaced unchanged files")
        save(source=dict(action="remove", index=3))
        dns("subscribed.test", None, NXDOMAIN)
        check(pin in server.path.read_text(), "lost the hidden subscription pin")
        save(source=dict(action="remove", index=1))
        dns("subscribed.test")
        check(api("settings")["filters"] == first["filters"], "unrelated sources changed")
        api("filters/refresh", "POST", {})
        check(not list(cache.glob("list-*")), "unused cached subscriptions retained after refresh")
    print("PASS list add, pin, hidden URLs, conflict, failed download, enable, disable, cache reuse and removal")


def clients(api, save, dns, server):
    original = api("clients")
    check(original["revision"] == api("settings")["revision"], "stale client view")
    check("device_pc" in original["available_tags"] and len(original["clients"]) == 2, "client tags")
    before = server.path.read_bytes()
    add = dict(action="save", name="Lab", ids=["127.0.0.1", "2001:db8::7"], tags=["device_pc"],
               filtering="off")
    for edit in [dict(add, ids=[]), dict(add, ids=["192.0.2.8/32"]), dict(add, tags=["bad"]),
                 dict(add, index=2), dict(add, index=None), dict(add, filtering="bad"),
                 dict(add, upstreams=[f"{HOST}:{server.address[1]}"]), dict(add, uid="extra"),
                 dict(action="remove", index=2)]:
        save(400, client=edit)
        check(server.path.read_bytes() == before, "invalid profile saved")
    save(client=add)
    dns("new.test")
    api("settings", "PATCH", dict(client=add, revision=original["revision"]), 409)
    edit = dict(add, index=2, filtering="inherit", upstreams=[server.alternate],
                upstreams_cache_enabled=True, upstreams_cache_size=65536)
    save(client=edit)
    dns("new.test", None, NXDOMAIN)
    dns("forward.test", ALT)
    status = api("clients")["clients"][2]
    for key in ["name", "ids", "tags", "filtering", "upstreams", "upstreams_cache_enabled",
                "upstreams_cache_size"]:
        check(status[key] == edit[key], "changed profile field " + key)
    for address in add["ids"]:
        decision = api("filters/test", "POST", {"name":"desk.test", "type":"AAAA", "client":address})
        check(decision["decision"] == "block", "client tag not active")
    stamp = server.path.stat()
    save(client=edit)
    check(server.path.stat().st_ino == stamp.st_ino, "no-op profile rewrote configuration")
    save(client=dict(action="remove", index=2))
    check(api("clients")["clients"] == original["clients"], "unrelated profile changed")
    dns("forward.test")
    print("PASS client add, filtering, tags, routes, cache settings, conflicts, no-op and removal")


def imported_labels(server):
    configure(server)
    for i, key in enumerate(("filters", "whitelist_filters")):
        entry = server.config[key][0]
        entry.update(id=2**53 + i, name=entry["url"] if i else "https://private.test/list")


def run(binary):
    args = SimpleNamespace(bench=False, reference=False, binary=binary)

    def api(path, method="GET", body=None, status=200, *, auth=True, mime="application/json", revision=None):
        headers = {"Content-Type": mime}
        if revision is not None:
            headers["If-Match"] = f'"{revision}"'
        if auth:
            headers["Authorization"] = FIXTURE_AUTH
        data = json.dumps(body) if body is not None else None
        with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=5)) as http_conn:
            http_conn.request(method, "/api/v1/" + path, body=data, headers=headers)
            reply = http_conn.getresponse()
            result = reply.read()
            check(reply.status == status, f"{method} {path} expected {status}, got {reply.status}")
            check(reply.getheader("Cache-Control") == "no-store", "cacheable response")
            check(FIXTURE_HASH.encode() not in result, "leaked password hash")
            if status == 500:
                check(result == b"operation failed", "private failure details in HTTP response")
            if status == 200 and result:
                return json.loads(result)

    def dns(name, answer=ADDRESS, code=0):
        question = request(name, 108)
        verify(server.exchange(question), question, () if not answer else (answer,), code)

    def save(status=200, **values):
        return api("settings", "PATCH", dict(revision=api("settings")["revision"], **values), status)

    profiles = [client("Desk", ["192.0.2.0/24"], "device_pc"),
                client("Exception", ["192.0.2.8"], inherit=False)]
    with running(args, configure=configure, import_native=True, persistent=profiles,
                 log_level="debug") as server:
        for path, content in [("/", "text/html"), ("/ui.js", "text/javascript"), ("/ui.css", "text/css")]:
            for encoding in ("gzip", "identity", "gzip;q=0, *;q=0"):
                with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=5)) as http_conn:
                    http_conn.request("GET", path, headers={"Accept-Encoding": encoding})
                    reply = http_conn.getresponse()
                    data = reply.read()
                    check(reply.getheader("Vary") == "Accept-Encoding", "missing asset Vary")
                    if encoding.endswith("*;q=0"):
                        check(reply.status == 406 and not data, "ignored exclusions")
                        continue
                    check(reply.status == 200 and reply.getheader("Content-Type").startswith(content), path)
                    check("frame-ancestors 'none'" in reply.getheader("Content-Security-Policy"), "missing CSP")
                    check(reply.getheader("Cache-Control") == "no-store", "cached dashboard")
                    if encoding == "gzip":
                        check(reply.getheader("Content-Encoding") == "gzip", "missing compression")
                        plain = gzip.decompress(data)
                        check(0 < len(data) < len(plain), "empty or uncompressed asset")
                    else:
                        check(reply.getheader("Content-Encoding") is None and data == plain, "identity mismatch")
            if path == "/":
                for tag in [b'src="/ui.js"', b'href="/ui.css"', b'id="root"']:
                    check(plain.count(tag) == 1, "dashboard entry point missing")
                check(b"/src/" not in plain and b"/@vite/" not in plain, "development assets")
        for path, method in [("settings", "GET"), ("settings", "PATCH"), ("clients", "GET"), ("filters", "GET"),
                             ("filters/test", "POST"), ("filters/refresh", "POST")]:
            api(path, method, {}, 401, auth=False)
        api("settings", "POST", {}, 405)
        api("clients", "POST", {}, 405)
        api("settings", "PATCH", {}, 415, mime="text/plain")
        settings = api("settings")
        api("access", "PUT", api("access"), revision=settings["revision"])
        check(settings["protection_enabled"] and "users" not in settings and settings["client_count"] == 2,
              "unsafe or incomplete settings")
        check({l["id"] for l in api("filters")["lists"]} == {0, 1, 2}, "active list IDs")
        for name, result in [("blocked.test", "block"), ("open.blocked.test", "allow"),
                             ("rewrite.test", "rewrite"), ("normal.test", "none")]:
            data = api("filters/test", "POST", {"name": name, "type": "A", "client": HOST})
            check(data["decision"] == result, "wrong local rule decision")
        api("filters/test", "POST", {"name": "private-body\nforged"}, 400)
        api("filters/test", "POST", {"name": "a..b"}, 400)
        api("filters/test", "POST", {"name": "a.test", "type": "fake"}, 400)
        api("filters/test", "POST", {"name": "z"*1025}, 413)
        check(not server.seen and api("stats")["queries"] == 0, "rule test reached DNS")
        original = server.path.read_bytes()
        stamp = server.path.stat()
        save(protection_enabled=True)
        check(server.path.stat().st_ino == stamp.st_ino, "no-op settings write")
        for patch in (dict(history={"queries": 5000}), dict(blocking_mode="invalid"),
                      dict(users=[]), dict(upstream_dns=[f"{HOST}:{server.address[1]}"]),
                      dict(upstream_dns=[]), dict(user_rules=["||typo.test^$unknownmodifier"])):
            save(400, **patch)
        check(server.path.read_bytes() == original, "invalid patch wrote configuration")
        dns("blocked.test", None, NXDOMAIN)
        save(protection_enabled=False, history={"queries": 8, "statistics": True})
        dns("blocked.test")
        dns("rewrite.test", OLD)
        check(not api("status")["protection_enabled"], "pause failed")
        api("settings", "PATCH", dict(revision=settings["revision"], protection_enabled=True), 409)
        api("access", "PUT", {}, 409, revision=settings["revision"])
        check(api("queries")["count"] == 2, "query log unavailable")
        save(protection_enabled=True, user_rules=["||new.test^", "||other.test^$dnsrewrite=" + OLD,
                                                  "||desk.test^$ctag=device_pc,dnstype=AAAA"])
        for addr, kind, expected in [("192.0.2.7", "AAAA", "block"), ("192.0.2.7", "A", "none"),
                                     ("192.0.2.8", "AAAA", "none"), (HOST, "AAAA", "none")]:
            result = api("filters/test", "POST", {"name": "desk.test", "client": addr, "type": kind})
            check(result["decision"] == expected, "rule test ignored client prefix, tag, type or opt-out")
        dns("new.test", None, NXDOMAIN)
        dns("other.test", OLD)
        check(api("queries")["count"] == 4, "unrelated edit cleared history")
        save(filtering_enabled=False)
        check(not api("status")["filtering_enabled"], "disabled filter status")
        dns("new.test")
        save(filtering_enabled=True)
        dns("new.test", None, NXDOMAIN)
        sources(api, save, dns, server)
        clients(api, save, dns, server)
        server.list.write_text("||updated.test^\n")
        before = server.path.read_bytes()
        api("filters/refresh", "POST", {})
        dns("updated.test", None, NXDOMAIN)
        check(server.path.read_bytes() == before, "refresh changed YAML")
        server.list.unlink()
        api("filters/refresh", "POST", {}, 500)
        dns("updated.test", None, NXDOMAIN)
        server.path.write_bytes(before + b"\n")
        api("settings", "GET", status=409)
        api("filters/refresh", "POST", {}, 409)
        check(server.path.read_bytes() == before + b"\n", "external edit overwritten")
        check(server.source.read_bytes() == server.original, "import source modified")
        print("PASS authenticated settings, conflict, no-op, loop rejection, protection, live rule edits, test, refresh and rollback")

    # Check the completed stderr stream, including API failures, conflicts and shutdown.
    lines = list(server.tail)
    record = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z +'
                        r'(ERROR|WARN|INFO|DEBUG) adwardo: .+ event="\w+".*')
    check(all(record.fullmatch(line) for line in lines), "malformed service event")
    text = "\n".join(lines)
    check(not any(value in text for value in (FIXTURE_AUTH, FIXTURE_HASH, "private", "forged",
              "blocked.test", "updated.test", "192.0.2.", HOST, str(server.path.parent), "\x1b")),
          "private data or terminal escape in logs")
    errors = [line for line in lines if " ERROR " in line]
    check(len(errors) == 4 and all('retained_previous=true' in line for line in errors)
          and text.count('event="settings_save_failed"') == 2
          and text.count('event="filter_refresh_failed" trigger="manual"') == 2
          and 'filter_id=3 reason="http_status" status=503' in errors[2]
          and 'filter_id=1 reason="file_missing"' in errors[3],
          "missing, duplicate or unexpected management error")
    check('event="ready"' in lines[0] and 'event="shutdown"' in lines[-1]
          and 'event="filter_unchanged"' in text and 'event="filter_refreshed"' in text,
          "missing service or refresh events")
    print("PASS structured service logs, redacted failure causes and active filters after HTTP 500")

    with running(args, configure=imported_labels, import_native=True) as server:
        sources_view = api("settings")["filters"]
        counts = {row["id_text"]: row["accepted"] for row in api("filters")["lists"] if row["id"]}
        check(counts == {str(2**53): 2, str(2**53 + 1): 1}, "large IDs lost distinct counts")
        for i, item in enumerate(sources_view):
            check(item["id"] == 2**53 + i and item["id_text"] == str(item["id"]) and not item["name"],
                  "private source display name or incorrect identifier")
        save(source=dict(action="update", index=1, enabled=False))
        dns("safe.test", None, NXDOMAIN)
        check("https://private.test/list" in server.path.read_text(), "hidden label changed")
        print("PASS hidden imported source labels and distinct 64-bit list IDs")


def slow_refresh(binary):
    class Publisher(BaseHTTPRequestHandler):
        requests = 0

        def log_message(self, *_):
            pass

        def do_GET(self):
            Publisher.requests += 1
            if Publisher.requests > 1:
                # Longer than the control connection's input deadline.
                time.sleep(9)
            data = f"||version{Publisher.requests}.test^\n".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def setup(server):
        configure(server)
        server.config["filters"][0].update(url=f"http://{HOST}:{publisher.server_port}/list", subscribe=True)

    args = SimpleNamespace(bench=False, reference=False, binary=binary)
    with HTTPServer((HOST, 0), Publisher) as publisher:
        worker = threading.Thread(target=publisher.serve_forever)
        worker.start()
        try:
            with running(args, configure=setup, import_native=True) as server:
                with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=16)) as web:
                    web.request("POST", "/api/v1/filters/refresh", body="{}",
                                headers={"Content-Type": "application/json", "Authorization": FIXTURE_AUTH})
                    reply = web.getresponse()
                    check(reply.status == 200 and not reply.read(), "slow refresh failed")
                question = request("version2.test", 101)
                verify(server.exchange(question), question, (), NXDOMAIN)
                check(Publisher.requests == 2, "wrong subscription fetch count")
        finally:
            publisher.shutdown()
            worker.join()
    print("PASS authenticated nine-second refresh, new list active")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/adwardo"))
    parser.add_argument("--slow", action="store_true", help="also delay a subscribed list for nine seconds")
    args = parser.parse_args()
    service_logs(args.binary)
    stalled_logs(args.binary)
    setup(args.binary)
    startup_refresh(args.binary)
    run(args.binary)
    if args.slow:
        slow_refresh(args.binary)
