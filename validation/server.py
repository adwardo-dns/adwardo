#!/usr/bin/env python3
"""Loopback-only DNS checks and UDP benchmarks. Requires Python 3.9+."""

import argparse
import base64
import http.client
import collections
import concurrent.futures
import contextlib
import errno
import json
import math
import multiprocessing
import os
import queue
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

HOST = "127.0.0.1"
A, AAAA = 1, 28
OK, SERVFAIL, NXDOMAIN = 0, 2, 3
ADDRESS, ALT, V6 = "192.0.2.1", "192.0.2.2", "2001:db8::1"
OLD, NEW = "192.0.2.77", "192.0.2.88"
HEADER = struct.Struct("!6H")
RECORD = struct.Struct("!HHIH")


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def encode_name(name):
    return b"".join(bytes([len(label)]) + label for label in name.encode().split(b".")) + b"\0"


def request(name, ident, kind=A):
    return HEADER.pack(ident, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", kind, 1)


def question(packet):
    # The first question has no earlier name to point to.
    end = packet.index(0, HEADER.size)
    labels = []
    pos = HEADER.size
    while pos < end:
        size = packet[pos]
        check(0 < size <= 63 and pos + size < end, "bad question label")
        labels.append(packet[pos + 1:pos + 1 + size])
        pos += size + 1
    kind, cls = struct.unpack_from("!HH", packet, end + 1)
    check(cls == 1, "unexpected question class")
    return b".".join(labels).decode().lower(), kind, end + 5


def receive_frame(sock):
    def read(length):
        data = bytearray()
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            check(chunk, "premature TCP EOF")
            data.extend(chunk)
        return bytes(data)

    return read(struct.unpack("!H", read(2))[0])


def frame(packet):
    return struct.pack("!H", len(packet)) + packet


def verify(reply, query, expected, code=OK):
    ident, flags, questions, answers, _, _ = HEADER.unpack_from(reply)
    name, kind, offset = question(query)
    check(ident == int.from_bytes(query[:2], "big"), f"{name}: mismatched ID {ident}")
    check(flags & 0x8000 and not flags & 0x0200 and questions == 1,
          f"{name}: invalid or truncated response, flags={flags:#x}")
    check(flags & 15 == code, f"{name}: expected RCODE {code}, got {flags & 15}")
    check(question(reply)[:2] == (name, kind), f"{name}: mismatched question")
    check(answers == int(bool(expected)), f"{name}: unexpected answer count {answers}")
    if not expected:
        return
    if reply[offset] & 0xC0 == 0xC0:
        check(reply[offset:offset + 2] == b"\xc0\x0c", f"{name}: bad owner pointer")
        offset += 2
    else:
        owner = encode_name(name)
        check(reply[offset:offset + len(owner)].lower() == owner, f"{name}: wrong owner")
        offset += len(owner)
    rtype, cls, ttl, length = RECORD.unpack_from(reply, offset)
    check((rtype, cls) == (kind, 1), f"{name}: unexpected answer type/class")
    offset += RECORD.size
    result = socket.inet_ntop(socket.AF_INET6 if kind == AAAA else socket.AF_INET,
                              reply[offset:offset + length])
    check(result in expected, f"{name}: got {result}, expected one of {expected}")
    return result, ttl


@contextlib.contextmanager
def sockets():
    for attempt in range(10):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((HOST, 0))
            try:
                udp.bind(tcp.getsockname())
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE and attempt < 9:
                    continue
                raise
            tcp.listen()
            yield tcp, udp
            return


def ipv6_available(port):
    if not socket.has_ipv6:
        return False
    try:
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            with socket.socket(socket.AF_INET6, kind) as sock:
                sock.bind(("::1", port))
    except OSError as exc:
        if exc.errno not in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            raise
        return False
    return True


def upstream_response(query, name, kind, end, tcp, address):
    flags, answers, authority = 0x8180, 1, 0
    if name == "slow.test":
        time.sleep(0.06)
    if address == ADDRESS and name in ("refused.up.test", "servfail.up.test"):
        code = 5 if name == "refused.up.test" else SERVFAIL
        return query[:2] + struct.pack("!5H", flags | code, 1, 0, 0, 0) + query[12:end]
    if name == "resolver.endpoint.test":
        if kind == A:
            address = HOST
        else:
            return query[:2] + struct.pack("!5H", flags, 1, 0, 0, 0) + query[12:end]
    if name == "truncated.test" and not tcp:
        flags |= 0x0200
        answers, rr = 0, b""
    elif name in ("missing.test", "empty.test"):
        if name == "missing.test":
            flags |= NXDOMAIN
        answers, authority = 0, 1
        data = encode_name("ns.test") + encode_name("admin.test") + struct.pack("!5I", 1, 60, 60, 60, 60)
        rr = encode_name("test") + RECORD.pack(6, 1, 60, len(data)) + data
    elif kind not in (A, AAAA):
        # Distinguish an upstream lookup from an empty local rewrite.
        flags |= NXDOMAIN
        answers, rr = 0, b""
    else:
        data = socket.inet_pton(socket.AF_INET6, V6) if kind == AAAA else socket.inet_aton(address)
        rr = b"\xc0\x0c" + RECORD.pack(kind, 1, 60, len(data)) + data
    return query[:2] + struct.pack("!5H", flags, 1, answers, authority, 0) + query[12:end] + rr


def serve(tcp, udp, seen, stop, address, responses=None):
    def answer(query, stream):
        name, kind, end = question(query)
        transport = "tcp" if stream else "udp"
        seen.append((name, transport if address == ADDRESS else f"alternate {transport}"))
        if address == ADDRESS and name in ("timeout.test", "fallback.test"):
            return None
        if callable(responses):
            return responses(query, name, kind, end, stream, address)
        if responses and name in responses:
            count, records = responses[name]
            return query[:2] + struct.pack("!5H", 0x8180, 1, count, 0, 0) + query[12:end] + records
        return upstream_response(query, name, kind, end, stream, address)

    while not stop.is_set():
        for sock in select.select([tcp, udp], [], [], 0.1)[0]:
            if sock is udp:
                query, peer = udp.recvfrom(65535)
                reply = answer(query, False)
                if reply:
                    udp.sendto(reply, peer)
            else:
                with tcp.accept()[0] as conn:
                    conn.settimeout(2)
                    reply = answer(receive_frame(conn), True)
                    if reply:
                        conn.sendall(frame(reply))


class Server:
    def __init__(self, path, upstream_port, alternate_port, args):
        self.path = path / "config.yaml"
        self.list = path / "list.txt"
        self.list.write_text("||blocked.test^\n||safe.test^\n")
        allow = path / "allow.txt"
        allow.write_text("||safe.test^\n")
        with sockets() as (tcp, _):
            self.address = tcp.getsockname()
        self.seen = []
        self.alternate = f"{HOST}:{alternate_port}"
        self.config = {
            "dns": {"bind_hosts": [HOST], "port": self.address[1],
                    "upstream_dns": [f"{HOST}:{upstream_port}"],
                    "fallback_dns": [], "bootstrap_dns": [], "cache_size": 4 * 1024 * 1024,
                    "upstream_timeout": "500ms"},
            "filtering": {"protection_enabled": True, "filtering_enabled": True,
                          "blocking_mode": "nxdomain", "blocked_response_ttl": 10},
            "filters": [{"enabled": True, "id": 1, "name": "deny", "url": str(self.list)}],
            "whitelist_filters": [{"enabled": True, "id": 2, "name": "allow", "url": str(allow)}],
            "user_rules": [f"||rewrite.test^$dnsrewrite={OLD}", "@@||open.blocked.test^",
                           "192.0.2.77 hosts.test"],
        }
        if not args.bench and ipv6_available(self.address[1]):
            self.config["dns"]["bind_hosts"].append("::1")
        if args.bench:
            self.config.update(filters=[], whitelist_filters=[])
            self.config["user_rules"].append("||blocked.test^")
            self.config["user_rules"].extend(f"||domain{i}.test^" for i in range(args.rules))
        if args.reference:
            # Exercise the pinned DNS server using only our controlled upstream.
            # No lists, updates or logs are fetched or persisted outside this test.
            with sockets() as (http, _):
                web_port = http.getsockname()[1]
            self.config.update(
                schema_version=35, http={"address": f"{HOST}:{web_port}"},
                querylog={"enabled": False, "file_enabled": False},
                statistics={"enabled": False},
                clients={"runtime_sources": dict.fromkeys(
                    ("whois", "arp", "rdns", "dhcp", "hosts"), False)},
            )
            self.config["dns"].update(
                bootstrap_dns=[f"{HOST}:{upstream_port}"], ratelimit=0,
                use_private_ptr_resolvers=False, cache_enabled=True)
            self.config["filtering"]["filters_update_interval"] = 0
        self.events = queue.Queue()
        self.tail = collections.deque(maxlen=32)

    def read_log(self):
        for line in self.process.stderr:
            self.tail.append(line.rstrip())
            event = re.search(r'\bevent="([a-z_]+)"', line)
            if event and (event[1] in ("ready", "reloaded", "reload_failed")
                          or 'trigger="startup"' in line and event[1].startswith("filter_")):
                self.events.put(event[1])
        self.events.put("EOF")

    def wait(self, event):
        try:
            actual = self.events.get(timeout=15)
        except queue.Empty:
            actual = "timeout"
        check(actual == event, f"expected {event}, got {actual}\n" + "\n".join(self.tail))

    def wait_reference(self, probe):
        # Isolate any delayed startup replies from the benchmark socket.
        query = request("ready.test", 0)
        probe.settimeout(0.2)
        probe.connect(self.address)
        deadline = time.monotonic() + 15
        while self.process.poll() is None and time.monotonic() < deadline:
            try:
                probe.send(query)
                verify(probe.recv(65535), query, (ADDRESS, ALT))
                return
            except (ConnectionRefusedError, socket.timeout):
                time.sleep(0.05)
        raise RuntimeError("reference did not start\n" + "\n".join(self.tail))

    def reload(self, invalid=False, *, malformed=False, reason="invalid_configuration"):
        raw = "{" if malformed else json.dumps(self.config)
        rejected = invalid or malformed
        if rejected and any('event="reload_failed"' in line and f'reason="{reason}"' in line
                            for line in list(self.tail)):
            # Repeated rejections are silent. The single writer cannot open the
            # second FIFO until it has finished processing the first candidate.
            for candidate in (raw, "{"):
                self.path.unlink(missing_ok=True)
                os.mkfifo(self.path)
                self.process.send_signal(signal.SIGHUP)
                deadline = time.monotonic() + 5
                while True:
                    try:
                        fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
                        break
                    except OSError as error:
                        if error.errno != errno.ENXIO or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.005)
                with os.fdopen(fd, "w") as pipe:
                    os.set_blocking(fd, True)
                    pipe.write(candidate)
            self.path.unlink()
            self.path.write_text(raw)
            return
        self.path.write_text(raw)
        self.process.send_signal(signal.SIGHUP)
        self.wait("reload_failed" if rejected else "reloaded")
        if rejected:
            check(f'reason="{reason}"' in self.tail[-1], "unexpected reload failure reason")

    def exchange(self, packet, stream=False, ipv6=False):
        if stream:
            address = ("::1", self.address[1]) if ipv6 else self.address
            with socket.create_connection(address, timeout=3) as sock:
                sock.sendall(frame(packet))
                return receive_frame(sock)
        if ipv6:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
                sock.settimeout(3)
                sock.connect(("::1", self.address[1]))
                sock.send(packet)
                return sock.recv(65535)
        self.client.send(packet)
        return self.client.recv(65535)


@contextlib.contextmanager
def running(args, policy=None, *, persistent=(), responses=None, filtering=None, blocks=(), allow=None,
            configure=None, import_native=False, glinet=False, log_level="info", stderr=subprocess.PIPE):
    with tempfile.TemporaryDirectory(prefix="adwardo-") as directory, \
            sockets() as (tcp, udp), sockets() as (tcp_alt, udp_alt), \
            concurrent.futures.ThreadPoolExecutor(3) as workers, \
            socket.socket(type=socket.SOCK_DGRAM) as client, \
            socket.socket(type=socket.SOCK_DGRAM) as probe:
        # Bind before choosing the server port. Otherwise the readiness probe
        # can receive its own query while the reference process is starting.
        if args.reference or stderr != subprocess.PIPE:
            probe.bind((HOST, 0))
        client.bind((HOST, 0))
        server = Server(Path(directory), udp.getsockname()[1], udp_alt.getsockname()[1], args)
        if policy:
            mode, rules = policy
            server.config.update(filters=[], whitelist_filters=[], user_rules=rules)
            server.config["filtering"]["blocking_mode"] = mode
        # Preserve the exact bytes in the preloaded files. No update timer.
        for key, sources in (("filters", blocks), ("whitelist_filters", [(2, allow)] if allow else [])):
            for ident, source in sources:
                cache = Path(directory) / "data" / "filters"
                cache.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, cache / f"{ident}.txt")
                server.config[key].append(dict(enabled=True, id=ident, name=source.stem,
                                               url=f"http://127.0.0.1:1/{source.stem}.txt"))
        if persistent:
            server.config.setdefault("clients", {})["persistent"] = persistent
        if filtering:
            server.config["filtering"].update(filtering)
        if configure:
            configure(server)
        server.path.write_text(json.dumps(server.config))
        if import_native:
            server.source = server.path
            server.original = server.path.read_bytes()
            command = [args.binary.resolve(), "-w", directory, "--import-config", server.source]
            subprocess.run(command, check=True, capture_output=True)
            server.path = Path(directory) / "Adwardo.yaml"
            check(server.path.read_bytes() == server.original, "import changed YAML")
            check(subprocess.run(command, capture_output=True).returncode != 0, "import overwrote a file")
        client.connect(server.address)
        client.settimeout(3)
        server.client = client
        stop = threading.Event()
        cmd = [str(args.binary.resolve()), "-c", str(server.path), "-w", directory]
        if glinet:
            cmd = [str(args.binary.resolve()), "--glinet", "--no-check-update",
                   "-c", str(server.path), "-w", directory, "-l", "syslog"]
        if args.reference:
            cmd.append("--no-check-update")
        with subprocess.Popen(cmd, cwd=directory, stdout=subprocess.DEVNULL, stderr=stderr,
                              env=dict(os.environ, ADWARDO_LOG_LEVEL=log_level),
                              text=True, errors="replace") as process:
            server.process = process
            upstream = workers.submit(serve, tcp, udp, server.seen, stop, ADDRESS, responses)
            alternate = workers.submit(serve, tcp_alt, udp_alt, server.seen, stop, ALT)
            if process.stderr:
                workers.submit(server.read_log)
            try:
                if args.reference or not process.stderr:
                    server.wait_reference(probe)
                else:
                    server.wait("ready")
                yield server
                check(process.poll() is None, "unexpected exit before shutdown")
            finally:
                stop.set()
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise AssertionError("shutdown timed out")
                upstream.result()
                alternate.result()
            check(process.returncode == 0 or args.reference and process.returncode == -signal.SIGTERM,
                  f"unexpected exit {process.returncode}\n" + "\n".join(server.tail))


def offline_notice(binary):
    # A complete final mask can change a migrated policy without being invalid.
    with tempfile.TemporaryDirectory(prefix="adwardo-") as directory:
        root = Path(directory)
        source = root / "local.txt"
        config = root / "config.yaml"
        config.write_text(json.dumps({
            "dns": {"upstream_dns": [f"{HOST}:1"]},
            "filters": [{"id": 7, "enabled": True, "url": str(source)}],
            "user_rules": ["||private-inline.test^"],
        }))
        for ending in ("", "\n"):
            rules = "||blocked.test^\n@@||private.blocked.test^" + ending
            source.write_text(rules)
            result = subprocess.run([binary, "-w", root, "-c", config, "--check-config"],
                                    text=True, capture_output=True, check=True)
            check("private" not in result.stderr + result.stdout, "offline notice exposed rule text")
            notices = result.stderr.splitlines()
            check(len(notices) == (0 if ending else 1), "unexpected number of offline notices")
            if notices:
                check(notices[0].startswith("filter 7 line 2 "), "wrong list ID or line in notice")
            check(source.read_text() == rules, "offline check changed the list")
        source.write_text("! header\n||pr*te.test^$dnsrewrite=one.private.test\n"
                          r"/^\x61d\.private\.test$/" + "\n||private.invalid^$unknown\n"
                          "private.z\n||private.z^\nprivate.z*\n0.0.0.0 private.z\n")
        settings = json.loads(config.read_text())
        settings["user_rules"] = ["||private.test^$dnsrewrite=two.private.test",
                                  "||private.alias^$dnsrewrite=bücher.test",
                                  "private.zz", "_SIP._tcp.private.test"]
        config.write_text(json.dumps(settings))
        before = (source.read_bytes(), config.read_bytes())
        result = subprocess.run([binary, "-w", root, "-c", config, "--check-config"],
                                text=True, capture_output=True, check=True)
        check("configuration valid, 2 active lists" in result.stdout, "wrong list count")
        messages = result.stderr
        for secret in ("private", "bücher", "_SIP"):
            check(secret not in messages + result.stdout, "offline notice leaked text")
        bare = [line for line in messages.splitlines() if "explicit wildcard" in line]
        check([line.split(" (")[0] for line in bare] == ["filter 0 line 4", "filter 7 line 5"],
              "unexpected bare name notices")
        for expected in ["filter 0 line 1 (CNAME overlaps filter 7 line 2.",
                         "filter 0 line 2 (UTF-8 CNAME", "filter 7 line 3 (AdGuard Home may miss",
                         "filter 7 line 4 (unsupported modifier)", "filter 7 skipped 1 rules"]:
            check(messages.count(expected) == 1, f"missing or repeated notice: {expected}")
        check(before == (source.read_bytes(), config.read_bytes()), "offline check changed inputs")
        scratch = root / ".adwardo"
        scratch.chmod(0o555)
        try:
            if not os.access(scratch, os.W_OK):
                denied = subprocess.run([binary, "-w", root, "-c", config, "--check-config"],
                                        text=True, capture_output=True)
                check(denied.returncode != 0 and "cannot write to scratch directory" in denied.stderr,
                      "offline check missed an unwritable scratch directory")
        finally:
            scratch.chmod(0o700)
        check(not any(scratch.iterdir()), "offline check left scratch files")
    print("ok  offline rule notices, privacy, scratch checks and source preservation")


def tests(server):
    ident = 1234

    def ask(name, answer=ADDRESS, code=OK, via=("udp",), stream=False, kind=A, ipv6=False):
        nonlocal ident
        ident += 1
        query = request(name, ident, kind)
        before = len(server.seen)
        result = verify(server.exchange(query, stream, ipv6), query, (answer,) if answer else (), code)
        actual = server.seen[before:]
        check(actual == [(name, transport) for transport in via],
              f"{name}: expected upstream {via}, got {actual}")
        return result

    _, ttl = ask("allowed.test")
    time.sleep(1.05)
    check(ask("allowed.test", via=(), stream=True)[1] < ttl, "cache TTL did not decrease")
    ask("allowed.test", V6, kind=AAAA)
    ask("tcp.test", stream=True)
    for name, code in (("missing.test", NXDOMAIN), ("empty.test", OK)):
        ask(name, None, code)
        ask(name, None, code, via=())
    print("ok  UDP, TCP, cache IDs and TTL, AAAA, NXDOMAIN and NODATA cache")

    if "::1" in server.config["dns"]["bind_hosts"]:
        ask("ipv6.test", V6, kind=AAAA, ipv6=True)
        ask("ipv6tcp.test", stream=True, ipv6=True)
        print("ok  IPv6 UDP and TCP listeners")
    else:
        print("skip  IPv6 loopback unavailable")

    ask("www.blocked.test", None, NXDOMAIN, via=())
    ask("blocked.test", None, NXDOMAIN, via=(), stream=True)
    ask("open.blocked.test")
    ask("safe.test")
    ask("rewrite.test", OLD, via=())
    ask("hosts.test", None, NXDOMAIN, via=())
    ask("blocked.test", None, OK, via=(), kind=16)
    ask("blocked.test", None, NXDOMAIN, via=(), kind=65)
    print("ok  filter, exception, allowlist, local rewrite and upstream isolation")

    ask("truncated.test", via=("udp", "tcp"))
    ask("slow.test")
    ask("timeout.test", None, SERVFAIL)
    ask("recovered.test")
    print("ok  UDP truncation to TCP, delayed reply, upstream timeout and recovery")

    server.list.write_text("||allowed.test^\n")
    server.config["user_rules"][0] = f"||rewrite.test^$dnsrewrite={NEW}"
    server.reload()
    ask("allowed.test", None, NXDOMAIN, via=())
    ask("www.blocked.test")
    ask("rewrite.test", NEW, via=())
    server.reload(malformed=True)
    ask("allowed.test", None, NXDOMAIN, via=())
    ask("rewrite.test", NEW, via=())
    ask("still-alive.test")
    # Reject the entire candidate when its second list fails after the first changed.
    server.list.write_text("||unpublished.test^\n")
    allow = server.path.parent / "allow.txt"
    allow.write_text("! no valid rules\n")
    server.path.write_text(json.dumps(server.config))
    server.process.send_signal(signal.SIGHUP)
    server.wait("reload_failed")
    check(all(field in server.tail[-1] for field in ('trigger="sighup"', 'filter_id=2 ',
              'reason="no_usable_rules"', 'retained_previous=true')), "reload cause or retention missing")
    ask("allowed.test", None, NXDOMAIN, via=())
    ask("unpublished.test")
    allow.write_text("||safe.test^\n")
    server.list.write_text("||allowed.test^\n")
    server.config["user_rules"][0] = f"||rewrite.test^$dnsrewrite={OLD}"
    server.reload()
    ask("rewrite.test", OLD, via=())
    print("ok  SIGHUP, cached domain policy change, invalid reload rollback and recovery")

    server.list.write_text("\n".join(light_regexes()) + "\n")
    server.reload()
    ask("ad1.r0.test", None, NXDOMAIN, via=())
    ask("ad1.r255.test", None, NXDOMAIN, via=(), stream=True)
    server.list.write_text("/^x[ab]{0,500}z$/\n" * 1024)
    server.process.send_signal(signal.SIGHUP)
    server.wait("reload_failed")
    check('reason="regex_memory_limit"' in server.tail[-1], "wrong refusal reason")
    ask("ad2.r255.test", None, NXDOMAIN, via=())
    ask("xz")
    server.list.write_text("||allowed.test^\n")
    server.reload()
    ask("ad1.r255.test")
    print("ok  256 regexes, memory budget refusal, rollback and recovery")

    server.config["dns"]["upstream_dns"].append(f"[/route.test/]{server.alternate}")
    server.config["dns"]["fallback_dns"] = [server.alternate]
    server.reload()
    ask("sub.route.test", ALT, via=("alternate udp",))
    ask("notroute.test")
    ask("fallback.test", ALT, via=("udp", "alternate udp"))
    print("ok  domain routing, label boundaries and fallback after timeout")

    # Reload must invalidate cached answers. A failed override must keep the active policy.
    wide = client("Subnet", ["127.0.0.0/8"], "device_phone")
    desk = client("Desk", [HOST, "2001:db8::1"], "device_pc")
    server.config["clients"] = dict(persistent=[wide, desk])
    server.config["user_rules"].extend([
        "||by-name.test^$client=Desk", "||by-tag.test^$ctag=device_pc",
        "||192.0.2.1^$client=Desk,ctag=device_pc",
    ])
    ask("from-cache.test")
    ask("from-cache.test", via=())
    server.reload()
    ask("by-name.test", None, NXDOMAIN, via=())
    ask("by-tag.test", None, NXDOMAIN, via=(), stream=True)
    ask("from-cache.test", None, NXDOMAIN)
    if "::1" in server.config["dns"]["bind_hosts"]:
        ask("by-name.test", ipv6=True)
        ask("from-cache.test", ipv6=True)
        ask("from-cache.test", via=(), ipv6=True, stream=True)
        ask("from-cache.test", None, NXDOMAIN, stream=True)
    desk["ids"].append("127.0.0.1/32")
    server.reload(invalid=True)
    ask("by-tag.test", None, NXDOMAIN, via=())
    desk["ids"].pop()
    desk["use_global_settings"] = False
    server.reload()
    ask("by-name.test")
    ask("from-cache.test")
    ask("rewrite.test")
    print("ok  persistent client precedence, cache isolation, reload, rejected duplicate and opt-out")

    # A client can still select a resolver when filtering is off. A default
    # client resolver wins over a more specific global route.
    dns = server.config["dns"]
    primary = dns["upstream_dns"][0]
    dns.update(upstream_dns=[primary, f"[/route.test/]{primary}"], fallback_dns=[])
    desk["upstreams"] = [server.alternate, f"[/lab.test/]tcp://{primary}",
                         "[/skip.lab.test/]#", f"[/fallback.test/up.test/]{primary}"]
    server.reload()
    ask("from-cache.test", ALT, via=("alternate udp",))
    ask("from-cache.test", ALT, via=("alternate udp",), stream=True)
    ask("sub.route.test", ALT, via=("alternate udp",))
    ask("sub.lab.test", via=("tcp",))
    ask("skip.lab.test", ALT, via=("alternate udp",))
    ask("fallback.test", None, SERVFAIL, via=("udp",))
    desk.update(upstreams_cache_enabled=True, upstreams_cache_size="16KB")
    dns["fallback_dns"] = [f"tcp://{server.alternate}"]
    server.reload()
    ask("fallback.test", ALT, via=("udp", "alternate tcp"))
    ask("fallback.test", ALT, via=())
    ask("refused.up.test", None, 5)
    ask("servfail.up.test", None, SERVFAIL)
    for name, result, code in (("from-cache.test", ALT, OK), ("missing.test", None, NXDOMAIN),
                               ("empty.test", None, OK)):
        ask(name, result, code, via=("alternate udp",))
        ask(name, result, code, via=(), stream=True)
    if "::1" in dns["bind_hosts"]:
        ask("from-cache.test", ipv6=True)
        ask("from-cache.test", via=(), ipv6=True, stream=True)
        ask("from-cache.test", ALT, via=())
    print("ok  client routes, cache opt-in, negative answers, fallback and IP isolation")

    dns["bootstrap_dns"] = [primary]
    for index, (bad, reason) in enumerate([
            (f"{HOST}:{server.address[1]}", "invalid_configuration"),
            (f"resolver.endpoint.test:{server.address[1]}", "operation_failed"),
            ("missing.test:53", "io_error"), ("tcp://", "invalid_configuration")]):
        desk["upstreams"] = [bad]
        server.reload(invalid=True, reason=reason)
        ask("from-cache.test", ALT, via=())
        ask(f"retained{index}.test", ALT, via=("alternate udp",))
    desk["upstreams"] = [f"[/lab.test/]resolver.endpoint.test:{server.alternate.split(':')[1]}"]
    server.reload()
    ask("from-cache.test")
    ask("from-cache.test", via=())
    ask("sub.lab.test", ALT, via=("alternate udp",))
    print("ok  client bootstrap, loop rejection, cache rollback and successful route replacement")


def partial_import_checks(binary):
    # Unknown fields may be skipped. Known settings, listener protections and
    # local filter caches still have to pass the same offline checks.
    with tempfile.TemporaryDirectory(prefix="adwardo-import-") as work:
        root = Path(work)
        source = root / "AdGuardHome.yaml"
        output = root / "Adwardo.yaml"
        command = [binary.resolve(), "-w", root, "--import-config", source, "--allow-partial"]
        config = dict(dns=dict(upstream_dns=[f"{HOST}:1"]), extra="secret-value")
        filters = [dict(id=11, enabled=True, url="https://invalid.test/list")]
        for invalid in (
            dict(dns=dict(config["dns"], port=0)),
            dict(dns=dict(config["dns"], enable_dnssec="invalid")),
            dict(dns=dict(config["dns"], bind_hosts=["0.0.0.0", HOST])),
            dict(http=dict(address="127.0.0.1:8080")),
            dict(filters=filters),
        ):
            raw = json.dumps(dict(config, **invalid))
            source.write_text(raw)
            result = subprocess.run(command, capture_output=True, text=True, timeout=5)
            check(result.returncode != 0 and not output.exists(), "accepted invalid partial import")
            check("secret-value" not in result.stderr and source.read_text() == raw, "unsafe failure")
        config["dns"].update(bind_hosts=["0.0.0.0", "::"], port=53, upstream_dns=["1.1.1.1"])
        raw = json.dumps(dict(config, filters=filters))
        source.write_text(raw)
        cache = root / "data/filters/11.txt"
        cache.parent.mkdir(parents=True)
        cache.write_text("||partial.test^\n")
        result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=True)
        check("skipped extra" in result.stderr and "secret-value" not in result.stderr, "missing report")
        check(source.read_text() == raw and cache.read_text() == "||partial.test^\n", "modified input")
        check("secret-value" not in output.read_text(), "skipped setting persisted")
    print("ok  partial import preserves listener checks, user requirements and local cache validation")


def partial_import(binary, export):
    with tempfile.TemporaryDirectory(prefix="adwardo-partial-") as work:
        source = Path(work) / "AdGuardHome.yaml"
        output = Path(work) / "Adwardo.yaml"
        source.write_bytes(export)
        base = [binary.resolve(), "-w", work]
        strict = base + ["--import-config", source]
        partial = strict + ["--allow-partial"]

        def run(command, success=False):
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            check((result.returncode == 0) == success, "unexpected import result")
            check("$2" not in result.stderr and "fixture" not in result.stderr, "credential in report")
            return result.stderr

        run(base + ["--allow-partial"])
        run(base + ["--check-config", "-c", source])
        run(strict)
        preview = run(partial + ["--check-config"], True)
        check(not output.exists(), "strict failure or preview created the destination")
        check(source.read_bytes() == export, "preview changed the source")
        for path in ("dns.hostsfile_enabled", "http.doh.routes[0]",
                     "auth_attempts", "tls.enabled", "clients.runtime_sources.rdns"):
            check(f"skipped {path}" in preview.splitlines(), f"missing setting {path}")
        for path in ("dns.aaaa_disabled", "dns.refuse_any", "dns.enable_dnssec"):
            check(f"skipped {path}" not in preview.splitlines(), f"lost supported setting {path}")
        check(run(partial, True) == preview, "preview differed from the import report")
        check(output.stat().st_mode & 0o777 == 0o600, "import permissions changed")
        saved = output.read_bytes()
        run(partial)
        check(output.read_bytes() == saved and source.read_bytes() == export, "import clobbered files")
        check(re.search(rb'"?enable_dnssec"?\s*:\s*true', saved) and b"hostsfile_enabled" not in saved,
              "incorrect DNS import")
        run(base + ["--check-config"], True)
        count = sum(line.startswith("skipped ") for line in preview.splitlines())
        print(f"ok  AGH export, strict refusal, preview and partial import ({count} skipped paths)")
        return saved


# Synthetic loopback-only account, bcrypt cost 4.
FIXTURE_AUTH = "Basic " + base64.b64encode(b"fixture:fixture-sample").decode()
FIXTURE_HASH = "$2y$04$FXjnTIL/JflKoYT7rcJ1r.RjGMXtkPpXvn7yDaW8Js8updZty..rm"


def access_api(args, *, importer=None):
    auth = FIXTURE_AUTH
    password = FIXTURE_HASH
    initial = dict(allowed_clients=[HOST], disallowed_clients=["192.0.2.1"], blocked_hosts=["old.test"])
    changed = dict(initial, blocked_hosts=["||denied.test^", "exact.test"])
    allowed = request("old.test", 101)
    denied = request("denied.test", 102)

    def configure(s):
        with sockets() as (tcp, _):
            s.web = tcp.getsockname()
        s.config.update(http=dict(address=f"{HOST}:{s.web[1]}"), users=[dict(name="fixture", password=password)])
        s.config["dns"].update(**initial, aaaa_disabled=True, refuse_any=False, enable_dnssec=True)
        s.config["user_rules"].append("||any-local.test^$dnstype=ANY,dnsrewrite=SERVFAIL")

    def call(method="GET", body=None, status=200, *, path=None, login=True, mime="application/json"):
        endpoint = path or ("/control/access/list" if method == "GET" else "/control/access/set")
        with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=4)) as web:
            headers = {"Content-Type": mime}
            if login:
                headers["Authorization"] = auth
            if isinstance(body, dict):
                body = json.dumps(body)
            web.request(method, endpoint, body=body, headers=headers)
            reply = web.getresponse()
            data = reply.read()
            check(reply.status == status, f"{method} {endpoint} expected {status}, got {reply.status}")
            if method == "GET" and status == 200:
                return json.loads(data)
            if status == 200:
                check(not data, "expected empty access/set response")

    with running(args, ("nxdomain", [f"||old.test^$dnsrewrite={OLD}"]),
                 configure=configure, import_native=not args.reference) as server:
        native = "/api/v1/access"
        if not args.reference:
            def switch(value, event="reloaded"):
                server.config["http"]["agh_api"] = value
                server.path.write_text(json.dumps(server.config))
                server.process.send_signal(signal.SIGHUP)
                server.wait(event)

            def disabled():
                original = server.path.read_bytes()
                for path in ("/control/status", "/control/stats", "/control/access/list"):
                    call(path=path, status=404)
                call("POST", changed, 404)
                check(server.path.read_bytes() == original and call(path=native) == initial,
                      "disabled API changed policy")
                check(call(path="/api/v1/status")["agh_api"] is False, "expected native-only mode")

            disabled()
            call(path=native, status=401, login=False)
            call("PUT", changed, 401, path=native, login=False)
            call("POST", changed, 405, path=native)
            call("PUT", changed, path=native)
            check(call(path=native) == changed, "native replacement did not persist")
            verify(server.exchange(denied, stream=True), denied, (), 5)
            call("PUT", initial, path=native)
            switch(True)
            check(call(path="/api/v1/status")["agh_api"] is True, "enable failed")
            check(call(path="/control/stats")["num_dns_queries"] == call(path="/api/v1/stats")["queries"],
                  "inconsistent query counters")
            call("POST", changed)
            check(call(path=native) == changed, "native view missed AGH edit")
            call("PUT", initial, path=native)
            check(call() == initial, "AGH view missed native edit")
            switch("invalid", "reload_failed")
            check(call() == initial, "invalid reload disabled compatibility")
            # Disable the route while an authenticated request is waiting for its body.
            body = json.dumps(changed).encode()
            with socket.create_connection(server.web, timeout=4) as client:
                client.sendall(("POST /control/access/set HTTP/1.1\r\nHost: localhost\r\n"
                                f"Authorization: {auth}\r\nExpect: 100-continue\r\n"
                                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode())
                with client.makefile("rb") as stream:
                    check(stream.readline().startswith(b"HTTP/1.1 100 ") and stream.readline() == b"\r\n",
                          "expected an authenticated request waiting for its body")
                    switch(False)
                    client.sendall(body)
                    check(stream.readline().startswith(b"HTTP/1.1 409 "), "disabled route committed an edit")
            disabled()
            switch(True)
            print("ok  native control, AGH opt-in, shared writes, failed reload and in-flight disable")
        check(call() == initial, "unexpected access lists before save")
        verify(server.exchange(allowed, stream=True), allowed, (), 5)
        verify(server.exchange(denied, stream=True), denied, (ADDRESS,))
        for invalid in [dict(blocked_hosts=["dup.test", "dup.test"]),
                        dict(allowed_clients=[HOST], disallowed_clients=[HOST])]:
            call("POST", invalid, 400)
            check(call() == initial, "invalid request changed the API")
        if not args.reference:
            call("POST", changed, 401, login=False)
            call("GET", status=405, path="/control/access/set")
            call("POST", changed, 405, path="/control/access/list")
            call("POST", changed, 415, mime="text/plain")
            call("POST", "{", 400)
            call("POST", dict(blocked_hosts=["/unfinished"]), 400)
            check(call() == initial, "invalid update changed the lists")
            before = server.path.stat()
            call("POST", initial)
            after = server.path.stat()
            check((before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns),
                  "unchanged save rewrote the configuration")
            server.path.write_text("# edited externally\n" + server.path.read_text())
            call("POST", changed, 409)
            check(call() == initial and server.path.read_text().startswith("# edited"), "file conflict")
            server.process.send_signal(signal.SIGHUP)
            server.wait("reloaded")
            verify(server.exchange(denied, stream=True), denied, (ADDRESS,))
        count = len(server.seen)
        call("POST", changed)
        check(call() == changed, "access/set did not update access/list")
        verify(server.exchange(denied, stream=True), denied, (), 5)
        verify(server.exchange(allowed, stream=True), allowed, (OLD,))
        if not args.reference:
            check(len(server.seen) == count, "denial or rewrite reached upstream")
            call("POST", initial)
            verify(server.exchange(denied, stream=True), denied, (ADDRESS,))
            check(len(server.seen) == count, "access edit discarded the cached response")
            call("POST", changed)
            check(server.source.read_bytes() == server.original, "imported YAML changed")
            saved = server.path.read_bytes()
            check(saved.startswith(b"# edited externally\n"), "unrelated comment was removed")
        elif importer:
            saved = partial_import(importer, server.path.read_bytes())
        else:
            return
        print(f"ok  access API replacement and validation ({'pin' if args.reference else 'Adwardo'})")

    binary = importer or args.binary
    # Start another process with exactly the bytes from the save. No upstream
    # is needed for either the denied name or the local rewrite.
    with tempfile.TemporaryDirectory(prefix="adwardo-restart-") as work:
        for name in ("Adwardo.yaml", "AdGuardHome.yaml"):
            path = Path(work) / name
            path.write_bytes(saved)
            with subprocess.Popen([str(binary.resolve()), "-w", work, "-c", str(path)],
                                  stderr=subprocess.PIPE, text=True) as process:
                try:
                    pending = select.select([process.stderr], [], [], 5)[0]
                    check(pending and 'event="ready"' in process.stderr.readline(), "restart failed")
                    check(call(path=native) == changed, "restart lost access policy")
                    check(call(path="/api/v1/status")["agh_api"] == (not args.reference),
                          "restart or import unexpectedly changed compatibility")
                    if args.reference:
                        call(status=404)
                    else:
                        check(call() == changed, "restart lost AGH compatibility")
                    verify(server.exchange(denied, stream=True), denied, (), 5)
                    verify(server.exchange(allowed, stream=True), allowed, (OLD,))
                    for host, kind, code in (("plain.test", AAAA, OK), ("any-local.test", 255, SERVFAIL),
                                             ("denied.test", AAAA, 5)):
                        packet = request(host, 1305, kind)
                        verify(server.exchange(packet, stream=True), packet, (), code)
                    if name == "AdGuardHome.yaml":
                        call("PUT", initial, 403, path=native)
                        if not args.reference:
                            call("POST", initial, 403)
                        check(call(path=native) == changed and path.read_bytes() == saved, "modified read-only input")
                finally:
                    process.terminate()
                    process.wait(timeout=5)
    if importer:
        print("ok  imported account, ACLs, rule, AAAA and ANY settings, restart and read-only source")
    else:
        print("ok  offline import, no-op save, conflicts, cache, restart and read-only input")


def glinet_checks(args):
    def configure(s):
        with sockets() as (tcp, _):
            s.web = tcp.getsockname()
        s.config.update(schema_version=35, users=[], http=dict(address=f"0.0.0.0:{s.web[1]}"),
                        statistics=dict(enabled=True, interval="1d"),
                        querylog=dict(enabled=True, file_enabled=True))
        s.config["dns"].update(bind_hosts=["0.0.0.0"], upstream_mode="load_balance")
        s.config["filtering"].update(rewrites=[
            dict(domain="local.test", answer=OLD, enabled=True),
            dict(domain="*.internal.test", answer=NEW),
            dict(domain="skip.test", answer=OLD, enabled=False),
        ])

    with running(args, configure=configure, glinet=True) as server:
        config = server.path.read_bytes()
        files = set(server.path.parent.iterdir())
        for tcp in (False, True):
            for name, result in [("local.test", OLD), ("alias.internal.test", NEW),
                                 ("sub.local.test", ADDRESS), ("internal.test", ADDRESS),
                                 ("skip.test", ADDRESS)]:
                query = request(name, 70)
                verify(server.exchange(query, tcp), query, (result,))
            query = request("blocked.test", 71)
            verify(server.exchange(query, tcp), query, (), NXDOMAIN)
        for path, code in [("control/stats?_=1", 401), ("control/stats_info?_=2", 401),
                           ("api/v1/status", 401), ("control/access/list", 404),
                           ("control/access/set", 404)]:
            with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=3)) as web:
                web.request("GET", "/" + path)
                reply = web.getresponse()
                check(reply.status == code and not reply.read(), "GL.iNet API access")
        check(config == server.path.read_bytes(), "GL.iNet config changed")
        check(files == set(server.path.parent.iterdir()) and
              not (server.path.parent / ".adwardo").exists(), "unexpected files")
        server.config["filtering"]["parental_enabled"] = True
        server.reload(invalid=True)
        for invalid in ["bad$name", "line\n||other.test^", "a" * 64 + ".test"]:
            server.config["filtering"]["parental_enabled"] = False
            server.config["filtering"]["rewrites"][0]["domain"] = invalid
            server.reload(invalid=True)
            query = request("local.test", 72)
            verify(server.exchange(query), query, (OLD,))
        server.config["filtering"]["rewrites"][0].update(domain="local.test", answer=NEW)
        server.reload()
        verify(server.exchange(query), query, (NEW,))
    # Native credentials never replace the panel session, even with users set.
    def fixture_account(s):
        configure(s)
        s.config["users"] = [dict(name="fixture", password=FIXTURE_HASH)]

    with running(args, configure=fixture_account, glinet=True) as server:
        for path, status in [("/control/stats_info?_=1", 401), ("/control/stats?_=2", 401),
                             ("/api/v1/status", 401), ("/", 401), ("/api/v1/settings", 401), ("/control/access/list", 404)]:
            with contextlib.closing(http.client.HTTPConnection(*server.web, timeout=3)) as web:
                web.request("GET", path, headers={"Authorization": FIXTURE_AUTH})
                reply = web.getresponse()
                check(reply.status == status and not reply.read() and
                      reply.getheader("WWW-Authenticate") is None, "unexpected panel response")
    print("ok  GL.iNet flags, loopback, anonymous and Basic denial, rewrites and reload")


def encrypted_checks(args):
    # This fixture deliberately closes during the TLS handshake. It must never
    # receive a plain DNS question, and only explicit fallbacks may handle it.
    with sockets() as (tcp, udp), concurrent.futures.ThreadPoolExecutor(1) as pool:
        address = f"{HOST}:{tcp.getsockname()[1]}"
        dot = f"tls://{address}"
        doh = f"https://{address}/custom/dns?profile=home"
        tcp.settimeout(3)

        def hello():
            with tcp.accept()[0] as conn:
                conn.settimeout(3)
                data = conn.recv(4096)
                check(data.startswith(b"\x16\x03"), "expected a TLS handshake")

        def configure(server):
            server.config["dns"].update(upstream_dns=[dot], cache_enabled=False)

        with running(args, configure=configure, import_native=True) as server:
            dns = server.config["dns"]
            for index, (route, fallback, rejected) in enumerate([
                    (dot, False, False), (doh, True, False),
                    ("https://user@invalid.test/private", True, True),
                    (f"tls://{HOST}:{server.address[1]}", True, True),
                    (dot, False, False)]):
                dns.update(upstream_dns=[route], fallback_dns=[server.alternate] if fallback else [])
                if index:
                    server.reload(invalid=rejected)
                for stream in (False, True):
                    handshake = pool.submit(hello)
                    packet = request(f"encrypted-{index}.test", 740 + index)
                    reply = server.exchange(packet, stream=stream)
                    handshake.result(timeout=4)
                    verify(reply, packet, (ALT,) if fallback else (), OK if fallback else SERVFAIL)
                    check(not select.select([udp], [], [], 0)[0], "unexpected cleartext UDP retry")
            check("user@invalid" not in "\n".join(server.tail), "URL leaked to logs")
    print("ok  10 TLS handshakes, import, explicit fallback, loop rejection and reload rollback")


def dnssec_checks(args):
    # Check the upstream request separately from the answer seen by the client.
    def opt(do, payload):
        return b"\0" + RECORD.pack(41, payload, 0x8000 if do else 0, 0)

    def dnssec_ok(packet, offset):
        if not HEADER.unpack_from(packet)[5]:
            return None
        kind, _, flags, _ = RECORD.unpack_from(packet, offset + 1)
        check(kind == 41, "expected OPT")
        return bool(flags & 0x8000)

    def answer(packet, name, kind, end, stream, address):
        do = dnssec_ok(packet, end)
        observed.setdefault(name, []).append((packet[3] & 0x30, do))
        rr = b"\xc0\x0c" + RECORD.pack(A, 1, 60, 4) + socket.inet_aton(address)
        flags = 0x81a0 | (packet[3] & 0x10)
        head = packet[:2] + struct.pack("!5H", flags, 1, 1, 0, int(do is not None))
        return head + packet[12:end] + rr + (opt(do, 1232) if do is not None else b"")

    count = 0
    for cache in (False, True):
        for enabled in (False, True):
            observed = {}

            def configure(s):
                s.config["dns"].update(enable_dnssec=enabled, cache_enabled=cache)

            with running(args, ("nxdomain", []), responses=answer, configure=configure) as server:
                for tcp in (False, True):
                    for i, (bits, edns) in enumerate(((0, None), (0, False), (0, True),
                                                       (32, None), (32, False), (16, None), (16, True))):
                        name = f"flags-{int(tcp)}-{i}.test"
                        for _ in range(2):
                            count += 1
                            query = HEADER.pack(count, 0x100 | bits, 1, 0, 0, int(edns is not None))
                            query += request(name, count)[12:]
                            if edns is not None:
                                query += opt(edns, 1400)
                            reply = server.exchange(query, stream=tcp)
                            verify(reply, query, (ADDRESS,))
                            check(bool(reply[3] & 16) == bool(bits & 16), "client CD flag changed")
                            check(bool(reply[3] & 32) == bool(edns or bits & 32), "unexpected AD flag")
                            check(dnssec_ok(reply, question(reply)[2] + 16) is edns, "client OPT changed")
                        added = enabled and not bits & 16
                        forwarded = (bits, True if added else edns)
                        repeats = 1 if cache and not edns and not bits & 16 else 2
                        check(observed[name] == [forwarded] * repeats, f"upstream flags/cache for {name}")

                if not enabled:
                    continue
                dns = server.config["dns"]
                dns["enable_dnssec"] = "invalid"
                server.reload(invalid=True)
                probe = request("retained.flags.test", 900)
                verify(server.exchange(probe), probe, (ADDRESS,))
                check(observed["retained.flags.test"] == [(0, True)], "rejected reload changed DO")
                dns["enable_dnssec"] = False
                server.reload()
                verify(server.exchange(probe), probe, (ADDRESS,))
                check(observed["retained.flags.test"][-1] == (0, None), "stale DNSSEC cache or flag")
    print(f"ok  {count} DNSSEC flag replies, cache on and off, live disable and failed reload")


def query_type_checks(args):
    # The upstream returns NXDOMAIN for unconfigured non-address types.
    rules = ["||deny.test^", "||force.test^$dnsrewrite=2001:db8::33",
             "||force.test^$dnstype=ANY,dnsrewrite=SERVFAIL",
             "||explicit.test^$dnsrewrite=NXDOMAIN"]
    count = 0

    def ask(name, kind, expected=(), code=OK, *, forward=False, negative=False):
        nonlocal count
        count += 1
        query = request(name, count + 900, kind)
        before = len(server.seen)
        reply = server.exchange(query, stream=tcp)
        verify(reply, query, expected, code)
        check([n for n, _ in server.seen[before:]] == ([name] if forward else []),
              f"{name} type {kind} unexpected forwarding")
        check(HEADER.unpack_from(reply)[4] == int(negative), f"{name} type {kind} unexpected authority")
        if negative:
            start = len(query)
            owner = b"\xc0\x0c" if reply[start:start+2] == b"\xc0\x0c" else encode_name(name)
            check(reply[start:].startswith(owner), "wrong negative owner")
            record = RECORD.unpack_from(reply, start + len(owner))
            check(record[:3] == (6, 1, ttl or 3600), f"unexpected negative SOA {record}")

    for mode in ("nxdomain", "default", "refused", "null_ip"):
        for disabled, refuse, protection, ttl in [
            (False, True, True, 17), (True, False, True, 0), (True, False, False, 33),
        ]:
            def configure(s):
                s.config["dns"].update(cache_enabled=False, aaaa_disabled=disabled, refuse_any=refuse)
                s.config["filtering"].update(blocked_response_ttl=ttl, protection_enabled=protection)

            with running(args, (mode, rules), configure=configure) as server:
                for tcp in (False, True):
                    ask("plain.test", A, (ADDRESS,), forward=True)
                    if disabled:
                        for name in ("plain.test", "force.test", "deny.test"):
                            ask(name, AAAA, negative=True)
                    else:
                        ask("plain.test", AAAA, (V6,), forward=True)
                        ask("force.test", AAAA, ("2001:db8::33",))
                        ask("explicit.test", AAAA, code=NXDOMAIN)
                        ask("deny.test", 16, negative=mode != "null_ip")
                        if mode == "nxdomain":
                            ask("deny.test", AAAA, code=NXDOMAIN, negative=True)
                    if refuse:
                        for name in ("plain.test", "force.test", "deny.test"):
                            ask(name, 255, code=4)
                    else:
                        ask("plain.test", 255, code=NXDOMAIN, forward=True)
                        ask("force.test", 255, code=SERVFAIL)
                        if protection:
                            ask("deny.test", 255, negative=mode != "null_ip")
                        else:
                            ask("deny.test", 255, code=NXDOMAIN, forward=True)
    print(f"ok  {count} AAAA, ANY and negative answer checks ({'pin' if args.reference else 'Adwardo'})")


def query_type_reload(args):
    # Use distinct IPv6 addresses for the hint and the local rewrite.
    v6 = socket.inet_pton(socket.AF_INET6, V6)
    v4 = socket.inet_aton(ADDRESS)
    v6_param = struct.pack("!HH", 6, 16) + v6
    v4_param = struct.pack("!HH", 4, 4) + v4
    mandatory = struct.pack("!HHH", 0, 2, 6)

    def service(kind, priority, params):
        data = struct.pack("!HB", priority, 0) + params
        return b"\xc0\x0c" + RECORD.pack(kind, 1, 60, len(data)) + data

    optional = service(65, 1, v4_param + v6_param)
    required = service(65, 2, mandatory + v6_param)
    responses = {
        "mixed.test": (2, required + optional),
        "required.test": (1, required),
        "svcb.test": (1, service(64, 1, v4_param + v6_param)),
        "target.test": (1, optional),
    }
    rules = ["||alias.test^$dnsrewrite=target.test",
             "||local.test^$dnsrewrite=NOERROR;HTTPS;1 . ipv6hint=2001:db8::33"]

    with running(args, ("nxdomain", rules), responses=responses, import_native=True) as server:
        def check_hints(name, kind, answers, *, ipv6, forward):
            query = request(name, 1300, kind)
            before = len(server.seen)
            reply = server.exchange(query)
            check(HEADER.unpack_from(reply)[3] == answers, "unexpected service record count")
            check(v4 in reply and (v6 in reply) == ipv6, "incorrect address hints")
            check(len(server.seen) - before == forward, "service cache miss or unexpected hit")

        def check_queries(disabled):
            query = request("plain.test", 1301, AAAA)
            verify(server.exchange(query), query, () if disabled else (V6,))
            query = request("any.test", 1302, 255)
            verify(server.exchange(query), query, (), NXDOMAIN if disabled else 4)

        check_queries(False)
        check_hints("mixed.test", 65, 2, ipv6=True, forward=1)
        dns = server.config["dns"]
        dns.update(aaaa_disabled=True, refuse_any=False)
        server.reload()
        check_queries(True)
        check_hints("mixed.test", 65, 1, ipv6=False, forward=1)
        check_hints("mixed.test", 65, 1, ipv6=False, forward=0)
        check_hints("svcb.test", 64, 1, ipv6=True, forward=1)
        check_hints("alias.test", 65, 2, ipv6=False, forward=1)
        check_hints("target.test", 65, 1, ipv6=False, forward=0)
        query = request("required.test", 1303, 65)
        verify(server.exchange(query), query, ())
        local = server.exchange(request("local.test", 1304, 65))
        check(socket.inet_pton(socket.AF_INET6, "2001:db8::33") in local, "lost explicit rewrite")
        dns.update(aaaa_disabled=False, refuse_any="invalid")
        server.path.write_text(json.dumps(server.config))
        server.process.send_signal(signal.SIGHUP)
        server.wait("reload_failed")
        check_queries(True)
        dns.update(refuse_any=True)
        server.reload()
        check_queries(False)
        check_hints("mixed.test", 65, 2, ipv6=True, forward=1)
    print("ok  mandatory and optional hints, SVCB, explicit rewrites, CNAME cache and rollback")


def access_checks(args):
    # A timeout alone isn't a successful denial. Require a live TCP control,
    # check request IDs and make sure denied names never reach either upstream.
    count = 0

    def ask(name, *, blocked=False, tcp=False, v6=False, kind=A):
        nonlocal count
        count += 1
        packet = request(name, count, kind)
        seen = len(server.seen)
        if blocked and not tcp:
            family = socket.AF_INET6 if v6 else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect(("::1", server.address[1]) if v6 else server.address)
                sock.send(packet)
                check(not select.select([sock], [], [], 0.15)[0], f"unexpected UDP answer for {name}")
        else:
            answer = server.exchange(packet, stream=tcp, ipv6=v6)
            verify(answer, packet, () if blocked else (ADDRESS if kind == A else V6,), 5 if blocked else OK)
        if blocked:
            check(len(server.seen) == seen, f"denied {name} was forwarded")

    def policy(**dns):
        return running(args, ("nxdomain", [f"||rewrite.test^$dnsrewrite={OLD}"]),
                       configure=lambda s: s.config["dns"].update(dns))

    hosts = ["exact.test", "||suffix.test^", "*.child.test", "/bad[0-9]/",
             "||type.test^$dnstype=A", "||skip.test^$denyallow=ok.skip.test",
             "||disabled.test^", "||disabled.test^$badfilter", "@@||except.test^",
             "||rewrite.test^", "0.0.0.0 from-hosts.test"]
    with policy(allowed_clients=["127.0.0.0/8", "::1"], disallowed_clients=[HOST],
                blocked_hosts=hosts) as server:
        for host in ("EXACT.test", "suffix.test", "a.suffix.test", "a.child.test", "bad2.test",
                     "type.test", "skip.test", "except.test", "rewrite.test", "from-hosts.test"):
            ask(host, blocked=True, tcp=True)
        for host in ("a.exact.test", "notsuffix.test", "child.test", "bad.test", "ok.skip.test",
                     "disabled.test"):
            ask(host)
        ask("type.test", kind=AAAA)
        ask("exact.test", blocked=True)
        if "::1" in server.config["dns"]["bind_hosts"]:
            ask("suffix.test", v6=True, blocked=True)
            ask("allowed.test", v6=True, tcp=True)

    for client_policy in (dict(allowed_clients=[HOST]), dict(disallowed_clients=["::1/128"])):
        with policy(**client_policy) as server:
            ask("allowed.test")
            if "::1" in server.config["dns"]["bind_hosts"]:
                ask("denied.test", blocked=True, v6=True)
                ask("denied.test", blocked=True, tcp=True, v6=True)

    with policy(ratelimit=2, ratelimit_subnet_len_ipv4=24, ratelimit_subnet_len_ipv6=56,
                blocked_hosts=["silent.test"]) as server:
        # The reference's UDP readiness probe spends one query.
        if args.reference:
            time.sleep(1.05)
        ask("silent.test", blocked=True)
        ask("ok.test")
        ask("over.test", blocked=True)
        ask("over.test", tcp=True)
        if "::1" in server.config["dns"]["bind_hosts"]:
            ask("other.test", v6=True)
        time.sleep(1.05)
        ask("renewed.test")
    with policy(ratelimit=1, ratelimit_whitelist=[HOST]) as server:
        for _ in range(3):
            ask("exempt.test")
    print(f"ok  {count} DNS access and rate checks ({'pin' if args.reference else 'Adwardo'})")


def access_reload(server):
    query = request("access.test", 414)
    dns = server.config["dns"]
    with socket.create_connection(server.address, timeout=3) as stream:
        def check_policy(blocked):
            stream.sendall(frame(query))
            verify(receive_frame(stream), query, () if blocked else (ADDRESS,), 5 if blocked else OK)

        check_policy(False)
        dns["disallowed_clients"] = [HOST]
        server.reload()
        check_policy(True)
        dns["disallowed_clients"] = []
        dns["blocked_hosts"] = ["/unfinished"]
        server.path.write_text(json.dumps(server.config))
        server.process.send_signal(signal.SIGHUP)
        server.wait("reload_failed")
        check_policy(True)
        server.config["filtering"]["protection_enabled"] = False
        dns["blocked_hosts"] = ["access.test"]
        server.reload()
        check_policy(True)
        dns["blocked_hosts"] = []
        server.reload()
        check_policy(False)
    print("ok  live TCP access changes, protection pause and rejected reload")


def benchmark(server, args):
    print(f"UDP loopback, one outstanding query per client, 100 warmups, {args.rules} generated rules")
    print(f"{'case':<10} {'samples':>8} {'queries/s':>10} {'p50 us':>10} {'p95 us':>10} {'p99 us':>10}")
    if args.miss_clients is not None:
        # Keep the client and the controlled upstream on separate interpreters.
        # Spawning avoids inheriting sockets or worker threads from the server.
        context = multiprocessing.get_context("spawn")
        with concurrent.futures.ProcessPoolExecutor(1, mp_context=context) as pool:
            for clients in (1, args.miss_clients):
                before = len(server.seen)
                task = pool.submit(concurrent_misses, server.address, clients, args.samples)
                samples, elapsed = task.result()
                check(len(server.seen) - before == 100 + args.samples, "unexpected miss count")
                report(f"miss-{clients}", samples, elapsed)
        return
    cases = [("hit", "hit.test", (ADDRESS,), OK), ("miss", "miss{}.test", (ADDRESS,), OK),
             ("blocked", "blocked.test", (), NXDOMAIN), ("rewrite", "rewrite.test", (OLD,), OK)]
    if not args.reference:
        cases.append(("reload", "rewrite.test", (OLD, NEW), OK))
    for label, name, answers, code in cases:
        for i in range(100):
            query = request(name.format(i), i)
            verify(server.exchange(query), query, answers, code)
        before = len(server.seen)
        live = label == "reload"
        if live:
            server.config["user_rules"][0] = f"||rewrite.test^$dnsrewrite={NEW}"
            server.path.write_text(json.dumps(server.config))
        packets = [request(name.format(i), i & 65535) for i in range(100, args.samples + 100)]
        samples, replies = [], []
        published = deadline = None
        start = time.perf_counter_ns()
        # If rebuilding the filters takes longer than the planned run, keep sending
        # through publication. Include at least one query after the new policy is live.
        while len(samples) < args.samples or (live and published is None):
            i = len(samples)
            if live and i == args.samples // 2:
                deadline = time.perf_counter_ns() + 15_000_000_000
                server.process.send_signal(signal.SIGHUP)
            if live and published is None and not server.events.empty():
                server.wait("reloaded")
                published = i
            packet = packets[i % args.samples]
            sent = time.perf_counter_ns()
            reply = server.exchange(packet)
            samples.append(time.perf_counter_ns() - sent)
            replies.append(reply)
            if deadline is not None and published is None and sent > deadline:
                raise TimeoutError("no reload event while serving traffic")
        elapsed = time.perf_counter_ns() - start
        # Keep packet validation outside the timed interval.
        for i, reply in enumerate(replies):
            expected = answers
            if live and i < args.samples // 2:
                expected = (OLD,)
            if live and i >= published:
                expected = (NEW,)
            verify(reply, packets[i % args.samples], expected, code)
        count = len(server.seen) - before
        expected = args.samples if label == "miss" else 0
        check(count == expected, f"{label}: expected {expected} forwarded requests, got {count}")
        report(label, samples, elapsed)


def report(label, samples, elapsed):
    samples.sort()
    n = len(samples)
    percentiles = [samples[math.ceil(n * p / 100) - 1] / 1000 for p in (50, 95, 99)]
    print(f"{label:<10} {n:8} {n * 1e9 / elapsed:10.0f}" +
          "".join(f" {value:10.1f}" for value in percentiles))


def concurrent_misses(address, clients, count):
    # One outstanding datagram per client. Each client owns a separate UDP
    # port and each query name is unique, including the warmup requests.
    def run(sockets, phase, size):
        packets = [request(f"{phase}-{clients}-{i}.test", i & 65535) for i in range(size)]
        pending, replies, samples = {}, [], []

        def send(sock, i):
            pending[sock] = (i, time.perf_counter_ns())
            sock.send(packets[i])

        start = time.perf_counter_ns()
        for i, sock in enumerate(sockets):
            send(sock, i)
        next_query = len(sockets)
        while pending:
            ready = select.select(list(pending), [], [], 3)[0]
            check(ready, "timeout during concurrent misses")
            for sock in ready:
                reply = sock.recv(65535)
                arrived = time.perf_counter_ns()
                i, sent = pending.pop(sock)
                samples.append(arrived - sent)
                replies.append((i, reply))
                if next_query < size:
                    send(sock, next_query)
                    next_query += 1
        elapsed = time.perf_counter_ns() - start
        for i, reply in replies:
            verify(reply, packets[i], (ADDRESS,))
        check(len(replies) == size, "missing client replies")
        return samples, elapsed

    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket(type=socket.SOCK_DGRAM)) for _ in range(clients)]
        for sock in sockets:
            sock.connect(address)
        run(sockets, "warm", 100)
        return run(sockets, "miss", count)


def decisions(server, questions):
    # dig handles name compression and multi-answer records independently of both servers.
    batch = "".join(f"-q {name} -t {kind}\n" for name, kind in questions)
    replies = subprocess.check_output([
        "dig", "@" + HOST, "-p", str(server.address[1]), "+nosearch", "+noedns", "+tries=1",
        "+time=2", "+noall", "+comments", "+answer", "-f", "-",
    ], input=batch, text=True, timeout=60, stderr=subprocess.STDOUT,
        env={"HOME": str(server.path.parent), "PATH": os.environ["PATH"]})
    check("ignoring invalid type" not in replies.lower(), "dig fell back to A for an unknown type")
    results = []
    for line in replies.splitlines():
        if line.startswith(";; ->>HEADER<<"):
            results.append([re.search(r"status: (\w+)", line)[1], []])
        elif line.strip() and not line.startswith(";"):
            owner, _, cls, kind, value = line.split(maxsplit=4)
            if kind in ("CNAME", "PTR", "MX", "SRV"):
                value = value.lower()
            results[-1][1].append((owner.lower(), cls, kind, value))
    check(len(results) == len(questions), f"dig returned {len(results)} of {len(questions)} replies")
    return [(code, sorted(records)) for code, records in results]


def rewrite_cases(rules, questions):
    # Numeric names work with the older dig shipped on macOS too.
    types = {"SVCB": "TYPE64", "HTTPS": "TYPE65"}
    records = [
        ("PTR", "ptr.target.test."),
        ("MX", "10 mail.test"),
        ("TXT", r"Case Sensitive\, v=1; DATA"),
        ("SRV", "10 60 8080 service.test"),
        ("HTTPS", "1 . port=8443 alpn=h3 no-default-alpn= mandatory=alpn"),
        ("SVCB", "2 service.test ipv6hint=2001:db8::1 alpn=h2 ipv4hint=192.0.2.1"),
    ]
    for kind, data in records:
        qtype = types.get(kind, kind)
        name = f"answer-{kind.lower()}.test"
        value = f"dnsrewrite=NOERROR;{kind};{data}"
        rules.extend([
            f"||{name}^${value}",
            f"@@||cancel.{name}^$dnsrewrite",
            f"@@||select.{name}^${value}",
            f"||typed-{name}^$dnstype={kind},{value}",
            f"||mixed-answers.test^${value}",
        ])
        questions.extend([(name, qtype), (name, "A"), ("cancel." + name, qtype),
                          ("select." + name, qtype), ("typed-" + name, qtype),
                          ("typed-" + name, "A"), ("mixed-answers.test", qtype)])
    for name, kind, values in [
        ("4.3.2.1.in-addr.arpa", "PTR", ["ptr.test"]),
        ("_chat._tcp.service.test", "SRV", ["1 1 5555 chat.test", "0 0 0 ."]),
        ("multi-mx.test", "MX", ["10 mx1.test", "20 mx2.test", "10 mx1.test"]),
        ("multi-txt.test", "TXT", ["token", "Token", "token"]),
        ("empty-txt.test", "TXT", [""]),
        ("quoted-txt.test", "TXT", ['"Keep Quotes"']),
        ("long-txt.test", "TXT", ["x" * 255]),
        ("alias-https.test", "HTTPS", ["0 alias.test"]),
        ("svc-params.test", "SVCB", ["1 . dohpath=/q{?dns} ech=ABCD port=443"]),
        ("svc-unknown.test", "SVCB", ["1 svc.test future=data port=65536 alpn=h2"]),
        ("invalid-ptr.test", "PTR", ["bad_name.test."]),
        ("invalid-mx.test", "MX", ["0 mail.test."]),
        ("invalid-srv.test", "SRV", ["1 2 65536 dest.test"]),
        ("invalid-https.test", "HTTPS", ["1 target.test no-default-alpn"]),
    ]:
        rules.extend(f"||{name}^$dnsrewrite=NOERROR;{kind};{value}" for value in values)
        questions.append((name, types.get(kind, kind)))
    rules.append("@@||multi-txt.test^$dnsrewrite=NOERROR;TXT;Token")


def client(name, ids, *tags, inherit=True, enabled=False):
    return dict(name=name, ids=ids, tags=list(tags), use_global_settings=inherit,
                filtering_enabled=enabled, use_global_blocked_services=True)


def policy_cases():
    # Keep every special response scoped to its own synthetic question.
    rules, questions, responses = [], [], {}

    def record(kind, data, owner=None):
        name = encode_name(owner) if owner else b"\xc0\x0c"
        return name + RECORD.pack(kind, 1, 60, len(data)) + data

    def address(ip, owner=None):
        if ":" in ip:
            return record(AAAA, socket.inet_pton(socket.AF_INET6, ip), owner)
        return record(A, socket.inet_aton(ip), owner)

    def alias(target, owner=None):
        return record(5, encode_name(target), owner)

    def case(name, kind, *answers):
        name += ".policy.test"
        questions.append((name, kind))
        if answers:
            responses[name] = (len(answers), b"".join(answers))

    for name, selector in [
        ("client-ip", "client=127.0.0.1"), ("quoted-ip", "client='127.0.0.1'"),
        ("subnet", "client=127.0.0.0/8"), ("exclude-ip", "client=127.0.0.0/8|~127.0.0.1"),
        ("client-name", "client='Living Room'"), ("quotes", 'client="Living Room"'),
        ("case", "client='living room'"), ("excluded", "client=~'Living Room'"),
        ("mix", "client=127.0.0.1|~'Living Room'"), ("other", "client=Subnet"),
        ("tag", "ctag=device_pc"), ("tag-other", "ctag=device_phone"),
        ("tag-one", "ctag=device_pc|device_tv"), ("two", "ctag=device_pc|~user_child"),
        ("negated", "ctag=~user_child"), ("missing", "ctag=~device_phone"),
        ("both", "client='Living Room',ctag=device_pc,dnstype=A"),
        ("wrong-type", "client='Living Room',ctag=device_pc,dnstype=AAAA"),
        ("rewrite", "ctag=device_pc,dnsrewrite=192.0.2.90"),
    ]:
        rules.append(f"||{name}.policy.test^$" + selector)
        case(name, "A")

    blocked, good = "deny.target.test", "allow.target.test"
    bad_ip, safe_ip, bad_v6 = "203.0.113.91", "203.0.113.92", "2001:db8:1::bad"
    rules += [f"||{blocked}^", f"@@||{good}^", f"||{bad_ip}^", f"@@||{safe_ip}^",
              f"||{bad_v6}^", "||denied-v4.test^$dnstype=A", "||denied-alias.test^$dnstype=CNAME",
              "||except-alias.test^$dnstype=~CNAME", "||target-rewrite.test^$dnsrewrite=REFUSED",
              "||target-tag.test^$ctag=device_pc", "||target-client.test^$client='Living Room'",
              "||target-other.test^$client=Subnet", "192.0.2.99 target-host.test",
              "@@||except.policy.test^", "@@||except-ip.policy.test^"]
    for name in ("denied-v4", "denied-alias", "except-alias", "target-rewrite", "target-tag",
                 "target-client", "target-other", "target-host"):
        target = name + ".test"
        case(name, "A", alias(target), address(ADDRESS, target))
    case("v6-alias", "AAAA", alias("denied-alias.test"), address(V6, "denied-alias.test"))
    case("chain", "A", alias(good), alias(blocked, good), address(ADDRESS, blocked))
    case("allowed-first", "A", alias(good), address(bad_ip, good))
    case("rewrite-first", "A", alias("target-rewrite.test"), address(bad_ip, "target-rewrite.test"))
    case("except", "A", alias(blocked), address(bad_ip, blocked))
    case("except-ip", "A", address(bad_ip))
    case("early", "A", address(bad_ip), address(safe_ip))
    case("late", "A", address(safe_ip), address(bad_ip))
    case("permitted", "A", address(safe_ip), address(ADDRESS))
    case("v6", "AAAA", address(bad_v6))
    case("mapped", "AAAA", address("::ffff:" + bad_ip))
    for last, rule in [
        (11, "203.0.113.11"), (12, "|203.0.113.12|"), (13, "||203.0.113.13^$dnstype=A"),
        (14, "||203.0.113.14^$dnstype=AAAA"), (15, "||203.0.113.15^$client='Living Room'"),
        (16, "||203.0.113.16^$ctag=device_pc"), (17, "||203.0.113.17^$ctag=device_phone"),
        (18, "||203.0.113.18^$dnsrewrite=REFUSED"), (19, "192.0.2.90 203.0.113.19"),
        (20, r"/^203\.0\.113\.20$/"), (21, "||113.21^"), (22, "||203.0.113.22^$dnstype=HTTPS"),
        (23, "||203.0.113.23^$dnstype=SVCB"), (24, "||203.0.113.24^$dnstype=CNAME"),
    ]:
        rules.append(rule)
        case(f"ip{last}", "A", address(f"203.0.113.{last}"))
    case("cross-family", "AAAA", address("203.0.113.19"))
    rules += ["||203.0.113.64^$denyallow=skip.test", "||2001:db8:3::1^$denyallow=skip.test",
              "||target.scope.test^$denyallow=skip.test", "||safe.scope.test^$denyallow=safe.scope.test"]
    case("scoped-v4", "A", address("203.0.113.64"))
    case("scoped-v6", "AAAA", address("2001:db8:3::1"))
    case("scoped-alias", "A", alias("target.scope.test"))
    case("exempt-alias", "A", alias("safe.scope.test"))
    rules += ["||198.51.100.*^", "2001:db8:2::1", "||2001:db8:2::2^$dnstype=AAAA",
              "||2001:db8:2::3^$dnstype=A", "||2001:db8:2::*4^", "/^2001:db8:2::5$/",
              "||2001:db8:2::6^$ctag=device_pc", "||2001:db8:2::7^$dnstype=HTTPS"]
    case("wildcard", "A", address("198.51.100.84"))
    for i in range(1, 8):
        case(f"ipv6-{i}", "AAAA", address(f"2001:db8:2::{i}"))

    # Compare HTTPS hints with the same bytes in SVCB. Include secondary addresses.
    for rr in (64, 65):
        case(f"alias{rr}", f"TYPE{rr}", record(rr, b"\x00\x00" + encode_name(blocked)))
        for i, ip in enumerate([bad_ip, bad_v6, safe_ip, "203.0.113.13", "203.0.113.22",
                                "203.0.113.23", "2001:db8:2::7"]):
            key, family, first = (6, socket.AF_INET6, V6) if ":" in ip else (4, socket.AF_INET, ADDRESS)
            data = socket.inet_pton(family, first) + socket.inet_pton(family, ip)
            hint = b"\x00\x01\x00" + struct.pack("!HH", key, len(data)) + data
            case(f"hint{rr}-{i}", f"TYPE{rr}", record(rr, hint))

        # A blocked secondary hint must still be found behind earlier parameters and records.
        base = b"\x00\x01\x00"
        params = struct.pack("!HH", 1, 6) + b"\x02h2\x02h3"
        params += struct.pack("!HH", 4, 4) + socket.inet_aton(safe_ip)
        params += struct.pack("!HH", 6, 32) + socket.inet_pton(socket.AF_INET6, V6)
        params += socket.inet_pton(socket.AF_INET6, bad_v6)
        answer = record(rr, base + params)
        case(f"ordered{rr}", f"TYPE{rr}", record(rr, base), answer)
        case(f"chain{rr}", f"TYPE{rr}", alias(good), record(rr, base + params, good))
        case(f"allowed{rr}", f"TYPE{rr}", answer)
        rules.append(f"@@||allowed{rr}.policy.test^")
    for kind, rr, prefix in [("NS", 2, b""), ("PTR", 12, b""), ("MX", 15, b"\0\x0a"),
                             ("SRV", 33, struct.pack("!HHH", 1, 20, 443))]:
        case("control-" + kind.lower(), kind, record(rr, prefix + encode_name(blocked)))
    return rules, questions, responses


def hosts_cases():
    # Keep a sibling alias and a subdomain control for every type exception.
    rules, questions = [], []
    for label, ips in [
        ("v4", ["192.0.2.77"]), ("v6", ["2001:db8::77"]),
        ("dual", ["192.0.2.78", "2001:db8::78"]), ("sink", ["0.0.0.0", "::1"]),
        ("scoped", ["fe80::a%lan", "fe80::a%lan", "fe80::a%wan"]),
    ]:
        for tag, modifier in [
            ("base", ""), ("allow", "@@||{}^"), ("except4", "@@||{}^$dnstype=A"),
            ("except6", "@@||{}^$dnstype=~A"), ("block6", "||{}^$dnstype=AAAA,important"),
            ("rewrite4", "||{}^$dnstype=A,dnsrewrite=192.0.2.99"),
        ]:
            suffix = f"{label}-{tag}.hosts.test"
            alias = "alias." + suffix
            names = ["first." + suffix, alias, "last." + suffix, "sub." + alias]
            rules.extend(f"{ip}\t{names[0]}  {alias} {names[2]} # comment" for ip in ips)
            if modifier:
                rules.append(modifier.format(alias))
            questions.extend((name, kind) for name in names for kind in ("A", "AAAA", "TYPE64", "TYPE65"))
    rules.extend(["192.0.2.77 bad.hosts.test\fjoined.hosts.test valid.hosts.test",
                  "192.0.2.78\u00a0nbsp.hosts.test", "fe80::a% empty.hosts.test",
                  "192.0.2.1%zone ipv4.hosts.test"])
    questions.extend((label + ".hosts.test", "A")
                     for label in ("bad", "joined", "valid", "nbsp", "empty", "ipv4"))
    return rules, questions


def name_cases():
    # Give every mask a private suffix so the entire set can run in one process.
    rules = ["||bücher.unicode.test^", "||xn--bcher-kva.idna.test^"]
    questions = [("xn--bcher-kva.unicode.test", "A"), ("xn--bcher-kva.idna.test", "A")]

    def case(rule, names, types=("A",)):
        suffix = f"n{len(rules)}.names.test"
        for line in rule.splitlines():
            replacement = re.escape(suffix) if line.startswith("/") else suffix
            rules.append(line.replace("%", replacement))
        questions.extend((name.replace("%", suffix), kind)
                         for name in names.split() for kind in types)

    for label, alabel in [("bücher", "xn--bcher-kva"), ("例子", "xn--fsqu00a"),
                          ("пример", "xn--e1afmkfd"), ("cafe\u0301", "xn--caf-dma")]:
        names = f"{alabel}.% sub.{alabel}.% other.%"
        for host in (label, alabel):
            for form in ("@.%", "||@.%^", "|@.%|", "||*.@.%^", "0.0.0.0 @.% other.%",
                         "||%^\n@@||@.%^", r"/^@\.%$/", "||@.%^$dnstype=A"):
                case(form.replace("@", host), names, ("A", "AAAA"))
    case("192.0.2.42 first.% bad..% bücher.% last.% # after.%", "first.% last.% after.%")
    case("0.0.0.0 first.% second.%#note last.%", "first.% second.% last.%")
    case("0.0.0.0 first.% dot.%. last.%", "first.% dot.% last.%")
    for ending in ("#note", " #note", r"\#note", " # 日本語"):
        case("ad.%" + ending, "ad.% sub.ad.%")
    for mask in ("||ad.%", "|ad.%", "ad.%", "*.ad.%", "||ad*.%"):
        for end in ("^", "^|", "|", "/*", "^*", "^**", "^*|", "^^", "^/*", "*^*",
                    "/*$important", "^*$dnstype=A", "/", "/path*", "/*|", "/**"):
            case(mask + end, "ad.% sub.ad.% glad.% ad.%.tail ad.data.% ads.%")
    for options in ("", ",", "important,", ",important", "important,,dnstype=A",
                    "important,unknown", "denyallow=skip.ad.%", "denyallow=Skip.ad.%",
                    "denyallow=skip.ad.%.", "denyallow=skip.ad.%|bücher.%", "denyallow=x.a",
                    "denyallow=192.0.2.1", "denyallow=_bad.%", "denyallow=bad-.%",
                    "denyallow=x.xn--p1ai", "denyallow=x.1a", "denyallow=x.az9"):
        case("||ad.%^$" + options, "ad.% sub.ad.% skip.ad.% x.skip.ad.%", ("A", "AAAA"))

    # Give each mask a unique label before the public suffix.
    for i, deny in enumerate(("safe.@.*", "safe.@.*|@.test", "@.*|@.local", "Safe.@.*",
                              "*.@.test", "@.*|bad..test", "note_with_underscores.*|safe.@.com")):
        label = f"d{i}gate"
        rules.append(f"||{label}.$denyallow=" + deny.replace("@", label))
        for host in ("@.com", "safe.@.com", "a.safe.@.com", "unsafe.@.com", "safe.@.sub.com",
                     "safe.@.co.uk", "safe.@.com.cn", "safe.@.xn--p1ai", "safe.@.test",
                     "@.local", "safe.@.github.io", "safe.@.b.ck", "safe.@.www.ck", "other.@.org"):
            questions.extend((host.replace("@", label), kind) for kind in ("A", "AAAA"))

    for expr in (r"\Qad\E", r"\Qad.test\E", r"a[db&&b]", r"a[db~~b]", r"a[d--b]",
                 r"(?i:AD)", r"(?-i:AD)", r"(?-i:ad)", r"ad(?x)", r"ad(?R)", r"ad(?U)",
                 r"ad{0,1001}", r"ad{1,2}", r"ad++", r"ad+?", r"ad.*+", r"a(d+)+", r"a(?=d)d",
                 r"(ad)\1", r"a\144", r"a\x64", r"\x{61}d", r"[\141]d", r"\p{Latin}+",
                 r"ad\p{Nd}+", r"\P{L}+", r"\pL+", r"\p{^Greek}+", r"[\p{Letter}0-9]+",
                 r"[\P{Lu}]+", r"\p{Common}+", r"ad[[:digit:]]+", r"\bad\b", r"(?:ad|xyz)"):
        case(r"/^" + expr + r"\.%$/", "ad.% ad1.% ads.% ad.test.% adxtest.% a.% ab.% add.% xyz.% 123.%")
    for kind, prefix in [("PTR", ""), ("MX", "10 "), ("SRV", "10 20 53 "),
                         ("HTTPS", "1 "), ("SVCB", "1 ")]:
        qtype = {"HTTPS": "TYPE65", "SVCB": "TYPE64"}.get(kind, kind)
        for host in ("bücher.test", "xn--bcher-kva.test"):
            case(f"||ad.%^$dnsrewrite=NOERROR;{kind};{prefix}{host}", "ad.%", (qtype,))
    case("||ad.%^$dnsrewrite=xn--bcher-kva.test", "ad.%", ("A", "AAAA"))
    # dig's decimal escapes put raw UTF-8 bytes on the wire without IDNA conversion.
    for form in ("||%^", "||%^$important", "||*.%^", "||xn--bcher-kva.%^",
                 r"/^b\\195\\188cher\.%$/", r"/^b.*cher\.%$/"):
        case(form, r"b\195\188cher.% sub.b\195\188cher.% xn--bcher-kva.%")
    rules.extend(["$", "$,", "*$", "*$important", "**", "*^", "a*", "ad$important",
                  "*$dnsrewrite=192.0.2.55", "@@$", "@@*$important"])
    questions.extend([("ad.short-mask.test", "A"), ("other.short-mask.test", "AAAA")])
    return rules, questions


def light_regexes():
    return [rf"/^ad[0-9]+\.r{i}\.test$/" for i in range(256)]


def regex_cases():
    # The 'ok' branch distinguishes a rejected rule from a literal count
    # or class that simply cannot match the other names in the sample.
    expressions = (
        r"[--z]", r"[0-9--]", r"[0-9--z]", r"[---]", r"[a-z--b]", r"[\d--]", r"[\d-a]",
        r"[[:digit:]--z]", r"[a--z]", r"[a-\d]", r"[\--z]", r"[-0-9]", r"[--]", r"[^--]",
        r"[\x30-\x39--]", r"[\x{30}-\x{39}--]", r"[\060-\071--]", r"[\p{Nd}--z]",
        r"[a-\pL]", r"[a-[:digit:]]", r"[\w-\d]", r"[0-9a-z--]", r"[]-z]", r"[--0]",
        r"[0-9]{01,3}", r"[0-9]{0,03}", r"[0-9]{1,}", r"[0-9]{00,}?", r"[0-9]{1, 2}",
        r"[0-9]{}", r"[0-9]{x}", r"[0-9]{2}", r"[0-9]{03}", r"[0-9]{,1}", r"[0-9]{1",
        r"[0-9]{1,1001}", r"[0-9]{1,0}", r"(?:[0-9]{0,100}){0,10}", r"(?:[0-9]{0,100}){0,11}",
        r"(?:x{100}){11,}", r"\x{61}", r"\u0061", r"\U00000061", r"\Q{01}\E",
        r"\p{Latin}", r"\p{Latn}", r"\p{L_atn}", r"\p{L-atin}", r"\p{Decimal Number}",
        r"\p{Mark}", r"\p{Thai}", r"\p{Cs}", r"\P{Grek}", r"\P{Greek}", r"\P{Zyyy}",
    )
    rules = [rf"/^ad(?:{expr}|ok)\.f{i}\.test$/" for i, expr in enumerate(expressions)]
    questions = [(f"ad{part}.f{i}.test", "A") for i in range(len(rules))
                 for part in ("", "5", "a", "z", "_", "-", "0", "b", "55", "555", "ok")]
    rules.extend(light_regexes())
    questions.extend((f"ad{part}.r{i}.test", "A") for i in range(256) for part in ("5", "s"))
    return rules, questions


def modifier_cases():
    rules, questions = [], []

    def case(label, *patterns, kinds=("A", "AAAA", "TXT")):
        name = f"{label}.modifier.test"
        rules.extend(pattern.replace("%", name) for pattern in patterns)
        questions.extend((name, kind) for kind in kinds)

    block, address = "||%^", "||%^$dnsrewrite=192.0.2.4"
    options = [
        "dnstype=A,dnstype=AAAA", "dnstype=AAAA,dnstype=A", "dnstype=A|~A",
        "dnstype=BAD,dnstype=A", "dnstype=A,dnstype=BAD", "dnstype=A||AAAA",
        "client=Desk PC", "client=Desk PC|", "client=|Other", "client=~Other|",
        "client=Other,client=Desk PC", "client=Desk PC,client=Other", "client=~Desk PC",
        "client=~foo/bar", r"client='De\sk PC'", "client=~", "client=|", "client=~''",
        "client=127.0.0.1/8", "client=127.0.0.1/+8", "client=127.0.0.1/032",
        "client=0.0.0.0/00", "client=~127.0.0.1/33", "client=127.0.0.1|~Desk PC",
        "ctag=device_pc|", "ctag=~user_admin|", "ctag=~", "ctag=~Other",
        "ctag=user_admin,ctag=device_pc", "ctag=device_pc,ctag=user_admin",
        "denyallow=%,denyallow=other.test", "denyallow=other.test,denyallow=%",
        "client=Desk PC,ctag=device_pc|~user_admin,dnstype=A|~AAAA,important",
        "important,important", "important=false", "important=", "important,unknown",
    ]
    for i, option in enumerate(options):
        case(f"block-{i}", block + "$" + option)
        case(f"allow-{i}", block, "@@" + block + "$" + option)
        case(f"rewrite-{i}", address + "," + option)
        case(f"except-{i}", address, "@@" + block + "$dnsrewrite," + option)
    case("priority", block + "$important=false", "@@" + block)
    case("disable", block, block + "$badfilter,badfilter")
    case("disable-value", block, block + "$badfilter=1")
    case("last", address + ",dnsrewrite=192.0.2.5")
    for i, value in enumerate([
        "", "=", "=NOERROR", "=NOERROR;;", "=noerror;a;192.0.2.8", "=NXDOMAIN;A;bad",
        "=REFUSED;TXT;ignored", "=FOO", "=Foo", "=FORMERR", "=FORMERR;;", "=FQDN.TEST",
        r"=NoErRoR;tXt;A\123\000\255", r"=NOERROR;TXT;A\\123", r"=NOERROR;TXT;a\,b\$c",
        r"=NOERROR;TXT;a\\,b\\$c", "=NOERROR;TXT;a$b", "=NOERROR;TXT;" + r"\065" * 255,
    ]):
        case(f"value-{i}", block + "$dnsrewrite" + value)
    for i, value in enumerate(["192.0.2.4", "REFUSED", "alias.test", "NOERROR;TXT;Hello"]):
        source = block + "$dnsrewrite=" + value
        for j, cancel in enumerate(["", "=", "=NOERROR", "=NOERROR;;", "=" + value, "=192.0.2.5"]):
            exception = "@@" + block + "$dnsrewrite" + cancel
            case(f"weak-{i}-{j}", source + ",important", exception)
            case(f"strong-{i}-{j}", source + ",important", exception + ",important")
            case(f"scope-{i}-{j}", source, exception + ",dnstype=A")
    case("mixed", address + ",important", block + "$dnsrewrite=192.0.2.5", "@@" + block + "$dnsrewrite")
    case("spelling", block + r"$dnsrewrite=NOERROR;TXT;a\032b", "@@" + block + "$dnsrewrite=NOERROR;TXT;a b")

    # Use numeric dig questions even when the local resolver library has no mnemonic.
    for kind, code in [("MD", 3), ("NSAP-PTR", 23), ("NXNAME", 128), ("RESINFO", 261), ("DLV", 32769)]:
        case(f"type-{code}", block + f"$dnstype={kind},dnsrewrite=REFUSED", kinds=(f"TYPE{code}", "A"))
    case("any", block + "$dnstype=ANY,dnsrewrite=REFUSED", kinds=("TYPE65400", "TYPE23", "A"))
    for kind in ["WKS", "NSAP", "A6", "SINK", "DSYNC", "DOA", "TYPE65400"]:
        case("unsupported-" + kind.lower(), block + "$dnstype=~" + kind, kinds=("A",))
    return rules, questions


def service_cases():
    rules, questions = [], []

    def case(name, kind, *lines):
        name += ".binding.test"
        rules.extend(line.replace("%", name) for line in lines)
        questions.extend([(name, kind), (name, "A")])

    for rr, kind in [("HTTPS", "TYPE65"), ("SVCB", "TYPE64")]:
        prefix = rr.lower() + "-"
        rewrite = f"||%^$dnsrewrite=NOERROR;{rr};"
        for label, value in [
            ("alias", "0 Edge.Test"), ("root", "1 ."),
            ("last", "1 . port=80 alpn=h2 port=443 alpn=h3"),
            ("bad-last", "1 . port=443 port=bad alpn=h2"),
            ("bad-first", "1 . port=bad port=443 alpn=h2"),
            ("unknown", "1 . future=q port=8443"), ("bad-field", "1 . port=80 future=a=b"),
            ("missing", "1 . alpn=h2 no-default-alpn"), ("empty", "1 . no-default-alpn= alpn=h2"),
            ("quoted", '1 . alpn="h2"'), ("comma", r"1 . alpn=h2\,h3"),
            ("escape", r"1 . alpn=h\032 dohpath=/q\?a\,b\$c"),
            ("long", "1 . alpn=" + "a" * 255),
            ("mandatory", "1 . mandatory=alpn mandatory=port alpn=h2 port=443"),
            ("path", "1 . mandatory=dohpath dohpath=/dns-query{?dns}"),
            ("mapped", "1 . ipv4hint=::ffff:192.0.2.9"),
            ("hints", "1 . ipv6hint=2001:db8::1 ipv4hint=192.0.2.9"),
            ("multi", r"1 . ipv4hint=192.0.2.1\,192.0.2.2 alpn=h2"),
            ("ech", "1 . ech=AQI"), ("short", "1 . ech=AB"),
            ("padded", "1 . ech=AQ=="), ("invalid", "1 . ech=bad! alpn=h3"),
            ("all", "1 . port=443 mandatory=alpn alpn=h3 ipv4hint=192.0.2.1 ech=AA "
                    "ipv6hint=2001:db8::1 no-default-alpn= dohpath=/q{?dns}"),
            ("target", r"1 edge\.test"), ("trailing-dot", "1 edge.test."),
        ]:
            case(prefix + label, kind, rewrite + value)
        first, second = rewrite + "1 . alpn=h2", rewrite + "2 edge.test port=443"
        case(prefix + "combine", kind, first, second, first)
        case(prefix + "specific", kind, first, second, "@@" + first)
        case(prefix + "cancel", kind, first, second, "@@||%^$dnsrewrite")
        case(prefix + "important", kind, first + ",important", second, "@@||%^$dnsrewrite")
        case(prefix + "scope", kind, first, "@@||%^$dnsrewrite,dnstype=" + rr)
        case(prefix + "client", kind, first, "@@||%^$dnsrewrite,ctag=device_pc")
        case(prefix + "hint", kind, rewrite + "1 blocked.test ipv4hint=192.0.2.99")
    for kind, value in [("PTR", r"edge\.test"), ("MX", r"10 edge\.test"), ("SRV", r"0 1 2 edge\.test")]:
        case(kind.lower() + "-escape", kind, f"||%^$dnsrewrite=NOERROR;{kind};{value}")
    case("srv-extra", "SRV", "||%^$dnsrewrite=NOERROR;SRV;0 1 2 . extra")
    rules.extend(["||blocked.test^", "192.0.2.99"])
    return rules, questions


def conflict_cases(directory):
    first, second, custom, allow, questions = [], [], [], [], []

    def case(label, left, right, override="", permitted="", children=()):
        name = label + ".conflict.test"
        for target, rules in [(first, left), (second, right), (custom, override), (allow, permitted)]:
            target.extend(line.replace("%", name) for line in rules.splitlines())
        for host in (name, *(prefix + "." + name for prefix in children)):
            questions.extend((host, kind) for kind in ("A", "AAAA", "TXT"))

    def rewrite(value):
        return "||%^$dnsrewrite=" + value

    one, two = rewrite("one.test"), rewrite("two.test")
    ip, other = rewrite("192.0.2.10"), rewrite("192.0.2.11")
    code, empty = rewrite("REFUSED"), rewrite("NOERROR")
    case("cnames", one, two)
    case("codes", code, rewrite("NXDOMAIN"))
    case("mixed", one, code)
    case("custom", one, code, two)
    case("same-list", one + "\n" + code, "")
    case("important", one, two + ",important")
    case("specific", one, "||child.%^$dnsrewrite=REFUSED", children=["child"])
    case("addresses", ip, other, ip)
    case("both-families", ip, rewrite("2001:db8::1"))
    case("empty-address", empty, ip)
    case("empty-alias", one, empty)
    case("empty-error", empty, code)
    case("empty-txt", empty, rewrite("NOERROR;TXT;token"))
    case("cancel-one", one, code, "@@" + one)
    case("cancel-error", code, other, "@@" + code)
    case("cancel-all", one, other, "@@||%^$ctag=device_pc,dnsrewrite")
    case("cancel-type", ip, other, "@@" + ip + ",dnstype=A,client=Desk")
    case("hosts", "192.0.2.5 %", "0.0.0.0 %")
    case("allow-priority", code, "||%^$important", permitted="||%^$ctag=device_pc")
    case("allow-rewrite", "||%^", "", permitted=ip)
    case("allow-cancel", ip, "", permitted="@@||%^$dnsrewrite")
    case("allow-badfilter", "||%^", "", permitted="||%^$badfilter")
    case("block-badfilter", "||%^$important", "||%^$badfilter", permitted="||%^")
    case("rewrite-badfilter", ip, ip + ",badfilter")
    case("badfilter-type", "||%^", "||%^$dnstype=A,badfilter")
    case("badfilter-denyallow", "||%^", "||%^$badfilter,denyallow=skip.%", children=["skip"])
    case("badfilter-exception", "||%^", "@@||%^$dnstype=A", "@@||%^$badfilter")
    case("badfilter-important", "||%^$important", "||%^$badfilter")
    case("badfilter-tags", "||%^$ctag=device_pc", "||%^$ctag=user_child,badfilter")
    case("badfilter-client", "||%^$client=Desk", "||%^$badfilter,client=127.0.0.1")
    case("badfilter-net", "||%^$client=127.0.0.0/8", "||%^$badfilter,client=127.0.0.1/8")
    case("badfilter-order", "||%^$client=Desk|Other,dnstype=A,ctag=device_pc|user_child,important",
         "||%^$ctag=user_child|device_pc,important,dnstype=a,badfilter,client=Other|'Desk'")
    case("combined", "||%^$ctag=device_pc,client=Desk,denyallow=skip.%,dnstype=A,important",
         "@@||%^$ctag=user_child", children=["skip", "deep.skip"])
    case("combined-rewrite", ip + ",ctag=device_pc,client=Desk,dnstype=A",
         "@@" + ip + ",ctag=~user_admin,client=~Other")
    case("combined-denied", ip + ",ctag=device_pc|~user_child,client=Desk", other + ",client=Other")

    def write(label, rules):
        path = directory / (label + ".txt")
        path.write_text("\n".join(rules) + "\n")
        return path

    return [(19, write("first", first)), (3, write("second", second))], write("allow", allow), custom, questions


def snapshot_questions():
    from inputs import (DATA, DNS_LISTS, SNAPSHOTS, mask_probes, queries, sample_domains,
                        snapshot, verified_list)

    DATA.mkdir(parents=True, exist_ok=True)
    for name in SNAPSHOTS:
        # Reuse the standalone samples without generating the two-million-rule files.
        queries(name, snapshot(name))
        questions = [tuple(row.split("\t")) for row in (DATA / f"{name}.tsv").read_text().splitlines()]
        if name == "adguard":
            mask_probes()
            questions.extend((host, "A") for host in (DATA / "masks.tsv").read_text().splitlines())
        yield DATA / f"{name}.txt", questions

    # Use the same names to distinguish bare names from suffix masks.
    patterns = {
        "light-domains": r"([a-z0-9._-]+)",
        "light-adblock": r"\|\|([a-z0-9._-]+)\^",
        "registry-16": r"0\.0\.0\.0 ([a-z0-9._-]+)",
    }
    for label, pattern in patterns.items():
        path = verified_list(label, DNS_LISTS[label])
        names = sample_domains(path, re.compile(pattern), 1024)
        if label == "light-domains":
            bare = names
        elif label == "light-adblock":
            check(names == bare, "paired domain and Adblock samples changed")
        yield path, [(host, kind) for name in names
                     for host in (name, f"child.{name}", f"{name}.invalid") for kind in ("A", "AAAA")]

    # The first two probes for each list must block and forward respectively.
    cases = {
        "registry-7": ["hbbtv.control.de", "hbbtv.zdf.de", "sub.hbbtv.zdf.de", "hbbtv.zdf.fr",
                       "smartclip.com", "androidtvwatsonfe-pa.googleapis.com"],
        "registry-12": ["aussie-gamer.com", "www.auslogics.com", "sub.aussie-gamer.com"]
                       + [f"ww{i}.{tail}" for i in range(10, 29) for tail in ("test", "autotask.net")],
        "registry-13": ["abcdefghij.easy.co", "short.easy.co", "vg.no.other", "vg.no.cdn.cloudflare.net",
                        "norgeskosalg", "norgeskosalg.no", "skodanmarks", "skodktilbud", "sneakersnorgeshop"],
    }
    for label, names in cases.items():
        yield verified_list(label, DNS_LISTS[label]), [(name, kind) for name in names for kind in ("A", "AAAA")]


def compare(full=False):
    from run import HERE, oracle, rust

    cases = HERE / "cases"
    custom = (cases / "custom.txt").read_text().splitlines()
    rules = (cases / "block.txt").read_text().splitlines() + custom
    questions = []
    for line in (cases / "queries.tsv").read_text().splitlines():
        name, *fields = line.split("\t")
        if not fields or fields in (["A"], ["AAAA"]):
            questions.append((name, fields[0] if fields else "A"))
    list_questions = questions.copy()
    rules.extend(["||negative-alias.test^$dnsrewrite=missing.test",
                  "||empty-alias.test^$dnsrewrite=empty.test",
                  "127.0.0.1 mix.test", "0.0.0.0 mix.test", "127.0.0.1 mix.test"])
    questions.extend([("alias.test", "AAAA"), ("negative-alias.test", "A"),
                      ("empty-alias.test", "A"), ("mix.test", "A")])
    rewrite_cases(rules, questions)
    baseline = argparse.Namespace(bench=False, reference=True, binary=oracle(False, server=True))
    candidate = argparse.Namespace(bench=False, reference=False, binary=rust(False, server=True))
    access_api(baseline, importer=candidate.binary)
    access_api(candidate)
    access_checks(baseline)
    access_checks(candidate)
    query_type_checks(baseline)
    query_type_checks(candidate)
    total = 0

    def compare_group(label, mode, rules, questions, **opts):
        nonlocal total
        with running(baseline, (mode, rules), **opts) as server:
            expected = decisions(server, questions)
        if label.startswith("routes-"):
            replies = dict(zip(questions, expected))
            outside = ADDRESS if label in ("routes-inherit", "routes-scoped") else ALT
            check(replies[("outside.test", "A")][1][0][3] == outside, "reference client upstream inactive")
            if ("refused.up.test", "A") in replies:
                check(replies[("refused.up.test", "A")][0] == "REFUSED"
                      and replies[("servfail.up.test", "A")][0] == "SERVFAIL",
                      "reference retried a valid upstream error")
        if label == "lists" and mode == "nxdomain":
            # A matching pair of empty list configurations must not pass.
            codes = {q[0]: answer[0] for q, answer in zip(questions, expected)}
            check(codes["canopy.test"] == codes["custom.test"] == "NXDOMAIN"
                  and codes["white.test"] == "NOERROR", "reference did not load all three sources")
        if label in ("light-domains", "light-adblock", "registry-16"):
            child = "NXDOMAIN" if label == "light-adblock" else "NOERROR"
            codes = ["NXDOMAIN", child, "NOERROR"]
            check(all(answer[0] == codes[i // 2 % 3] for i, answer in enumerate(expected)),
                  f"unexpected reference behavior for exact, child or outside names in {label}")
        elif label.startswith("registry-"):
            check([r[0] for r in expected[:4]] == ["NXDOMAIN"] * 2 + ["NOERROR"] * 2,
                  f"reference block or exception control failed in {label}")
        if label in ("hosts", "inline-hosts") and mode == "default":
            replies = dict(zip(questions, expected))

            def addresses(name, kind):
                return [rr[3] for rr in replies[(name + ".hosts.test", kind)][1]]

            check(addresses("alias.scoped-base", "AAAA") == ["fe80::a", "fe80::a"]
                  and addresses("alias.dual-except4", "A") == [ADDRESS]
                  and addresses("alias.dual-except4", "AAAA") == ["2001:db8::78"]
                  and addresses("first.dual-except4", "A") == ["192.0.2.78"]
                  and addresses("valid", "A") == ["192.0.2.77"]
                  and addresses("joined", "A") == [ADDRESS], "reference hosts controls failed")
        if label in ("names", "inline-names"):
            replies = dict(zip(questions, expected))
            check(replies[("xn--bcher-kva.unicode.test", "A")][0] == "NOERROR"
                  and replies[("xn--bcher-kva.idna.test", "A")][0] == "NXDOMAIN",
                  "reference did not distinguish UTF-8 masks from punycode")
            check(replies[("safe.d0gate.co.uk", "A")][0] == "NOERROR"
                  and replies[("unsafe.d0gate.com", "A")][0] == "NXDOMAIN"
                  and replies[("safe.d0gate.github.io", "AAAA")][0] == "NXDOMAIN",
                  "reference did not distinguish public suffixes in denyallow")
        if label in ("regex", "inline-regex"):
            replies = dict(zip(questions, expected))
            for name in ("ad5.f0.test", "ad5.r0.test", "ad5.r128.test", "ad5.r255.test"):
                check(replies[(name, "A")][0] == "NXDOMAIN", f"missing reference rule for {name}")
            check(replies[("ads.r255.test", "A")][0] == "NOERROR", "bad regex control")
        if label in ("modifiers", "inline-modifiers"):
            replies = dict(zip(questions, expected))
            check(replies[("block-0.modifier.test", "AAAA")][0] == "REFUSED"
                  and replies[("block-0.modifier.test", "A")][0] == "NOERROR"
                  and replies[("type-23.modifier.test", "TYPE23")][0] == "REFUSED"
                  and replies[("any.modifier.test", "TYPE65400")][0] == "NXDOMAIN",
                  "reference modifier or DNS type controls failed")
        if label in ("services", "inline-services"):
            replies = dict(zip(questions, expected))
            for rr, kind in [("https", "TYPE65"), ("svcb", "TYPE64")]:
                check(replies[(rr + "-last.binding.test", kind)][1]
                      and replies[(rr + "-padded.binding.test", kind)][0] == "NXDOMAIN"
                      and replies[(rr + "-cancel.binding.test", "A")][1],
                      f"reference {rr} rewrite controls failed")
        if label in ("conflicts", "reversed"):
            replies = dict(zip(questions, expected))
            records = replies[("cnames.conflict.test", "A")][1]
            target = "one.test." if label == "conflicts" else "two.test."
            check(any(kind == "CNAME" and data == target for _, _, kind, data in records),
                  "reference did not honor blocklist order")
        total += len(expected)
        with running(candidate, (mode, rules), **opts) as server:
            actual = decisions(server, questions)
        diffs = [(q, a, b) for q, a, b in zip(questions, expected, actual) if a != b]
        print(f"{label} {mode}: {len(questions)} replies, {len(diffs)} mismatches")
        for (name, kind), a, b in diffs[:10]:
            print(f"  {name} {kind}: AGH {a}, Adwardo {b}")
        return len(diffs)

    extra_rules, extra_questions, responses = policy_cases()
    wide = client("Subnet", ["127.0.0.0/8"], "device_phone")
    desk = client("Living Room", [HOST], "device_pc", "user_child")
    errors = 0
    # Vary client and global defaults independently. Match on the rewritten
    # target's zone, and ask twice to cover cold and warm cache paths.
    route_rules = ["||block.test^", "||alias.test^$dnsrewrite=target.route.test"]
    route_probes = [(name, "A") for name in (
        "outside.test", "route.test", "child.route.test", "notroute.test", "sub.route.test",
        "leaf.sub.route.test", "skip.route.test", "alias.test", "block.test",
        "missing.test", "empty.test", "truncated.test",
    )] * 2
    for case in ("inherit", "default", "scoped", "nested", "unfiltered", "fallback"):
        def configure(server):
            dns = server.config["dns"]
            primary, alt = dns["upstream_dns"][0], server.alternate
            profile = client("Desk", [HOST], inherit=case != "unfiltered")
            dns["upstream_dns"].append(f"[/sub.route.test/]{primary}")
            profile["upstreams"] = {
                "inherit": [],
                "default": [alt],
                "scoped": [f"[/route.test/]{alt}", "[/skip.route.test/]#"],
                "nested": [alt, f"[/route.test/]{primary}", f"[/sub.route.test/]tcp://{alt}",
                           "[/skip.route.test/]#"],
                "unfiltered": [f"tcp://{alt}"],
                "fallback": [f"[/fallback.test/up.test/]{primary}", alt],
            }[case]
            if case in ("nested", "scoped", "fallback"):
                profile.update(upstreams_cache_enabled=True, upstreams_cache_size="16KB")
                dns["cache_enabled"] = False
            if case in ("inherit", "fallback"):
                dns["fallback_dns"] = [f"tcp://{alt}"]
            server.config.setdefault("clients", {})["persistent"] = [profile]

        probes = route_probes.copy()
        if case in ("inherit", "fallback"):
            probes.extend([("refused.up.test", "A"), ("servfail.up.test", "A")])
        if case == "fallback":
            probes.extend([("fallback.test", "A")] * 2)
        errors += compare_group("routes-" + case, "nxdomain", route_rules, probes, configure=configure)
    for mode in ("default", "null_ip", "nxdomain", "refused"):
        errors += compare_group("original", mode, rules, questions)
        errors += compare_group("lists", mode, custom, list_questions,
                                blocks=[(1, cases / "block.txt")], allow=cases / "allow.txt")
        errors += compare_group("policy", mode, extra_rules, extra_questions,
                                persistent=[wide, desk], responses=responses)
    # Force overlapping ranges, a name with escapes, overrides and paused protection.
    special_rules = [r"||name.test^$client='June\'s\, A\|B'", "||tag.test^$ctag=device_pc",
                     "||wide.test^$client=Subnet", "||plain.test^",
                     "||rewrite.test^$ctag=device_pc,dnsrewrite=192.0.2.90"]
    special = [(n + ".test", "A") for n in ("name", "tag", "wide", "plain", "rewrite")]
    for label, inherit, enabled, global_enabled, protection in [
        ("inherited", True, False, True, True),
        ("disabled", False, False, True, True),
        ("enabled", False, True, False, True),
        ("paused", True, False, True, False),
    ]:
        narrow = client("June's, A|B", ["127.0.0.0/24"], "device_pc", inherit=inherit, enabled=enabled)
        errors += compare_group(label, "nxdomain", special_rules, special, persistent=[narrow, wide],
                                filtering=dict(filtering_enabled=global_enabled, protection_enabled=protection))
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)
        masks, probes = hosts_cases()
        probe = path / "hosts.txt"
        probe.write_text("\n".join(masks) + "\n")
        for mode in ("default", "null_ip", "nxdomain", "refused"):
            errors += compare_group("hosts", mode, [], probes, blocks=[(33, probe)])
            errors += compare_group("inline-hosts", mode, masks, probes)
        masks, probes = name_cases()
        probe = path / "names.txt"
        probe.write_text("\n".join(masks) + "\n", encoding="utf-8")
        errors += compare_group("names", "nxdomain", [], probes, blocks=[(29, probe)])
        errors += compare_group("inline-names", "nxdomain", masks, probes)
        masks, probes = regex_cases()
        probe = path / "regex.txt"
        probe.write_text("\n".join(masks) + "\n")
        errors += compare_group("regex", "nxdomain", [], probes, blocks=[(30, probe)])
        errors += compare_group("inline-regex", "nxdomain", masks, probes)
        masks, probes = modifier_cases()
        probe = path / "modifiers.txt"
        probe.write_text("\n".join(masks) + "\n")
        profiles = [client("Desk PC", [HOST], "device_pc", "user_child")]
        errors += compare_group("modifiers", "refused", [], probes, blocks=[(31, probe)], persistent=profiles)
        errors += compare_group("inline-modifiers", "refused", masks, probes, persistent=profiles)
        masks, probes = service_cases()
        probe = path / "services.txt"
        probe.write_text("\n".join(masks) + "\n")
        errors += compare_group("services", "refused", [], probes, blocks=[(32, probe)], persistent=profiles)
        errors += compare_group("inline-services", "refused", masks, probes, persistent=profiles)
        blocks, allow, overrides, probes = conflict_cases(path)
        # Keep IDs and file contents fixed while reversing only the configuration.
        for mode in ("default", "null_ip", "nxdomain", "refused"):
            for label, order in [("conflicts", blocks), ("reversed", blocks[::-1])]:
                errors += compare_group(label, mode, overrides, probes, blocks=order, allow=allow,
                                        persistent=[client("Desk", [HOST], "device_pc", "user_child")])
        if full:
            # dig discards the reference's wrong-question SERVFAIL. Compare
            # the packet directly and require Adwardo to echo the question.
            cname = ["||alias.names.test^$dnsrewrite=NOERROR;CNAME;bücher.test"]
            query = request("alias.names.test", 9)
            replies = []
            for binary in (baseline, candidate):
                with running(binary, ("nxdomain", cname)) as server:
                    reply = server.exchange(query)
                    ident, flags, count, answers, _, _ = HEADER.unpack_from(reply)
                    check(ident == 9 and flags & 0x8000 and count == 1, "bad CNAME reply")
                    replies.append((question(reply)[:2], flags & 15, answers))
            check(replies[1] == (question(query)[:2], SERVFAIL, 0), "invalid CNAME failure")
            mismatch = int(replies[0] != replies[1])
            total += 1
            errors += mismatch
            print(f"UTF-8 CNAME: 1 reply, {mismatch} mismatches, AGH {replies[0]}, Adwardo {replies[1]}")
            # Keep raw discrepancies visible alongside equivalent spellings.
            probe = path / "escapes.txt"
            masks = [r"/^\x61d\.hex\.test$/", r"/^\141d\.oct\.test$/", r"/^\141d\.octal\.test$/",
                     r"/^(?:\x61d)\.group\.test$/", r"/^\x{61}d\.braces\.test$/",
                     r"/^\p{Latn}+\.short\.test$/", r"/^\p{Latin}+\.long\.test$/"]
            probe.write_text("\n".join(masks) + "\n")
            probes = [(f"ad.{label}.test", "A")
                      for label in ("hex", "oct", "octal", "group", "braces", "short", "long")]
            errors += compare_group("escapes", "nxdomain", [], probes, blocks=[(29, probe)])
            # An attached comment must never turn a malformed name into a different one.
            masks = ["0.0.0.0 printer.testx#note", "tv.testx#note", "0.0.0.0 valid.testx #note"]
            probes = [(label + suffix, "A") for label in ("printer", "tv", "valid")
                      for suffix in (".test", ".testx")]
            probe = path / "comments.txt"
            probe.write_text("\n".join(masks) + "\n")
            errors += compare_group("comments", "nxdomain", [], probes, blocks=[(34, probe)])
            errors += compare_group("inline-comments", "nxdomain", masks, probes)
            # Unrelated rules can change AGH's choice between these two masks.
            probe = path / "overlap.txt"
            masks = "".join(f"||st*p.code{i}.trial.test^$dnsrewrite=one.test\n"
                            f"||stop.code{i}.trial.test^$dnsrewrite=two.test\n" for i in (3, 4))
            probes = [(f"stop.code{i}.trial.test", "A") for i in (3, 4)]
            neighbors = "".join(f"||stop.code{i}.trial.test^$dnsrewrite=nothing.test\n" for i in (1, 2))
            for label, prefix in [("overlap", ""), ("neighbors", neighbors)]:
                probe.write_text(prefix + masks)
                errors += compare_group(label, "nxdomain", [], probes, blocks=[(19, probe)])
    if full:
        for path, probes in snapshot_questions():
            errors += compare_group(path.stem, "nxdomain", [], probes, blocks=[(1, path)])
    print(f"{total} replies, {errors} mismatches")
    if errors:
        raise SystemExit(1)


def memory():
    from itertools import islice
    from inputs import synthetic
    from run import HERE, IMAGE, TRIALS, rust

    binary = rust(True, server=True)
    with tempfile.TemporaryDirectory(prefix="adwardo-memory-") as directory:
        for name in ("domains-2000000", "replacement"):
            synthetic(name, 2_000_000, "||{}^", changed=name == "replacement",
                      directory=Path(directory))
        # Each successful generation fits. Force two different failures when
        # two generations would have to coexist during a live replacement.
        for label, memory_mib, tmp_mib, trials in [
            ("check", 128, 0, 1),
            ("low-space", 128, 64, 1),
            ("low-ram", 96, 96, 1),
            ("disk", 128, 0, TRIALS),
            ("tmpfs", 128, 96, TRIALS),
            ("subscription-disk", 128, 0, 1),
            ("subscription-tmpfs", 128, 96, 1),
            ("dashboard", 128, 96, 1),
            ("glinet", 128, 96, 1),
            ("last-line", 128, 96, 1),
        ]:
            if label == "last-line":
                with (Path(directory) / "domains-2000000.txt").open("rb") as source, \
                        (Path(directory) / "replacement.txt").open("wb") as target:
                    target.writelines(islice(source, 1_999_999))
                    target.write(b"||replacement.test^\n")
            limit = f"{memory_mib}m"
            mounts = (["--read-only", "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={tmp_mib}m"]
                      if tmp_mib else [])
            script = "subscriptions.sh" if label.startswith("subscription-") else "server-memory.sh"
            print(f"Scratch storage: {label}", flush=True)
            for _ in range(trials):
                subprocess.run([
                    "docker", "run", "--rm", "--network=none", "--cap-drop=ALL",
                    "--cpuset-cpus=0,1", f"--memory={limit}", f"--memory-swap={limit}", *mounts,
                    "-v", f"{binary}:/adwardo:ro", "-v", f"{directory}:/data:ro",
                    "-v", f"{HERE / script}:/memory:ro", IMAGE, "sh", "/memory", label
                ], check=True, timeout=120)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--compare", action="store_true", help="compare DNS answers with pinned AGH using dig")
    mode.add_argument("--bench", action="store_true", help="run benchmarks instead of checks")
    mode.add_argument("--memory", action="store_true", help="build and measure on Linux ARM64 Docker")
    parser.add_argument("--full", action="store_true", help="include pinned real lists in --compare")
    parser.add_argument("--miss-clients", type=int,
                        help="benchmark unique cache misses with one and then N UDP clients")
    parser.add_argument("--samples", type=int, default=2000)
    parser.add_argument("--rules", type=int, default=10000, help="extra synthetic rules for benchmarks")
    parser.add_argument("--reference", action="store_true",
                        help="benchmark the pinned AdGuard Home executable without reload")
    args = parser.parse_args()
    if args.full and not args.compare:
        parser.error("--full requires --compare")
    if args.reference and not args.bench:
        parser.error("--reference requires --bench")
    if args.samples < 1 or args.rules < 0:
        parser.error("samples must be positive and rules cannot be negative")
    if args.miss_clients is not None and (not args.bench or not 2 <= args.miss_clients <= min(100, args.samples)):
        parser.error("--miss-clients requires --bench and 2–100 clients, at most --samples")
    if args.memory or args.compare:
        if args.binary:
            parser.error("--memory and --compare build their own binaries")
        return memory() if args.memory else compare(args.full)
    if args.binary is None:
        from run import oracle, rust
        args.binary = (oracle if args.reference else rust)(False, server=True)
    if not args.bench:
        offline_notice(args.binary)
        partial_import_checks(args.binary)
        access_api(args)
        access_checks(args)
        query_type_checks(args)
        dnssec_checks(args)
        encrypted_checks(args)
        glinet_checks(args)
        query_type_reload(args)
        with running(args) as server:
            access_reload(server)
    with running(args) as server:
        if args.bench:
            benchmark(server, args)
        else:
            tests(server)
    print("ok  clean shutdown")


if __name__ == "__main__":
    main()
