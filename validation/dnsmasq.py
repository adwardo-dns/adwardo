#!/usr/bin/env python3
"""Compare direct DNS with plain dnsmasq forwarding on isolated Linux loopback."""

import argparse
import contextlib
import socket
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

from server import (A, ADDRESS, HEADER, HOST, NXDOMAIN, check, encode_name, frame,
                    question, receive_frame, request, running, sockets, verify)

PTR = 12


def exchange(source, address, packet, tcp):
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.bind((source, 0))
        sock.connect(address)
        sock.sendall(frame(packet) if tcp else packet)
        return receive_frame(sock) if tcp else sock.recv(65535)


@contextlib.contextmanager
def forwarder(server):
    with sockets() as (tcp, _):
        address = tcp.getsockname()
    # Local-only data belongs to dnsmasq. Never read the host's resolvers or leases.
    cmd = ["dnsmasq", "--no-daemon", "--conf-file=/dev/null", "--no-resolv", "--no-hosts",
           "--bind-interfaces", f"--listen-address={HOST}", f"--port={address[1]}",
           f"--server={HOST}#{server.address[1]}", "--cache-size=0", "--bogus-priv",
           "--local=/lan/", "--host-record=printer.lan,10.23.45.67"]
    with subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True) as process:
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(process.stderr.read())
                try:
                    query = request("printer.lan", 1)
                    verify(exchange(HOST, address, query, True), query, ("10.23.45.67",))
                    break
                except ConnectionRefusedError:
                    time.sleep(0.02)
            else:
                raise RuntimeError("dnsmasq startup timed out")
            yield address
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                raise


def run(binary, glinet):
    args = SimpleNamespace(bench=False, reference=False, binary=binary)
    rules = [f"||peer.test^$client=127.0.0.{i},dnsrewrite=192.0.2.{10+i}" for i in (1, 2, 3)]
    rules.append("||blocked.test^")

    def configure(server):
        if glinet:
            server.config.update(schema_version=35, users=[])
            server.config["dns"]["bind_hosts"] = ["0.0.0.0"]

    with running(args, ("nxdomain", rules), configure=configure, glinet=glinet) as server, forwarder(server) as proxy:
        original = server.path.read_bytes()
        for i in (2, 3):
            source = f"127.0.0.{i}"
            for tcp in (False, True):
                def ask(name, kind=A, *, direct=False):
                    packet = request(name, i * 10 + int(tcp), kind)
                    address = server.address if direct else proxy
                    return exchange(source, address, packet, tcp), packet

                verify(*ask("peer.test", direct=True), (f"192.0.2.{10+i}",))
                verify(*ask("peer.test"), ("192.0.2.11",))
                verify(*ask("blocked.test"), (), NXDOMAIN)
                verify(*ask("printer.lan"), ("10.23.45.67",))
                verify(*ask("absent.lan"), (), NXDOMAIN)
                reply, packet = ask("67.45.23.10.in-addr.arpa", PTR)
                check(reply[:2] == packet[:2] and question(reply) == question(packet)
                      and HEADER.unpack_from(reply)[3] == 1
                      and reply.endswith(encode_name("printer.lan")), "wrong local PTR")
                verify(*ask("68.45.23.10.in-addr.arpa", PTR), (), NXDOMAIN)
        check(not server.seen, "local or blocked question reached external upstream fixture")
        for tcp in (False, True):
            query = request(f"public-{int(tcp)}.test", 100 + int(tcp))
            verify(exchange("127.0.0.2", proxy, query, tcp), query, (ADDRESS,))
        check([name for name, _ in server.seen] == ["public-0.test", "public-1.test"],
              "unexpected upstream traffic")
        check(server.path.read_bytes() == original, "server changed the configuration")
    mode = "GL.iNet" if glinet else "native"
    print(f"ok  {mode} 30 UDP/TCP checks, two direct identities, one forwarded identity, local A/PTR and blocking")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    binary = parser.parse_args().binary
    for glinet in (False, True):
        run(binary, glinet)
