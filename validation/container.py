#!/usr/bin/env python3
"""Exercise the local Compose image with a disposable project and volume."""
import base64
import contextlib
import http.client
import json
import os
import secrets
import socket
import subprocess
from pathlib import Path

from server import HOST, NXDOMAIN, OLD, check, frame, receive_frame, request, sockets, verify


def dns(port):
    address = (HOST, port)
    for name, answers, code in [("rewrite.test", [OLD], 0), ("blocked.test", [], NXDOMAIN)]:
        packet = request(name, 100)
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            udp.sendto(packet, address)
            verify(udp.recv(65535), packet, answers, code)
        with socket.create_connection(address, timeout=3) as tcp:
            tcp.sendall(frame(packet))
            verify(receive_frame(tcp), packet, answers, code)


def run():
    root = Path(__file__).resolve().parents[1]
    project = "adwardo-check-" + secrets.token_hex(6)
    with sockets() as (dns_socket, _), sockets() as (web_socket, _):
        port = dns_socket.getsockname()[1]
        web = web_socket.getsockname()[1]
    env = dict(os.environ, ADWARDO_DNS_IP=HOST, ADWARDO_DNS_PORT=str(port),
               ADWARDO_HTTP_PORT=str(web))
    env.pop("ADWARDO_UPSTREAM", None)
    env.pop("RUSTGUARD_UPSTREAM", None)

    def compose(*args):
        command = ["docker", "compose", "--env-file", os.devnull, "-f", root / "compose.yaml",
                   "-p", project, *args]
        return subprocess.check_output(command, env=env, timeout=90)

    def inside(*args):
        return compose("exec", "-T", "adwardo", *args)

    def api(auth=None, patch=None):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = auth
        with contextlib.closing(http.client.HTTPConnection(HOST, web, timeout=5)) as http_conn:
            http_conn.request("PATCH" if patch else "GET", "/api/v1/settings",
                              json.dumps(patch) if patch else None, headers)
            reply = http_conn.getresponse()
            body = reply.read()
            check(reply.status == (200 if auth else 401), f"unexpected status {reply.status}")
            return json.loads(body) if auth and body else None

    def start():
        compose("up", "-d", "--wait", "--wait-timeout", "45", "--no-build",
                "--pull", "never", "--force-recreate")
        with contextlib.closing(http.client.HTTPConnection(HOST, web, timeout=5)) as dashboard:
            dashboard.request("GET", "/")
            page = dashboard.getresponse()
            check(page.status == 200 and b"<title>Adwardo " in page.read(), "wrong dashboard")
        api()

    try:
        start()
        machine = inside("uname", "-m").decode().strip()
        requested = env.get("DOCKER_DEFAULT_PLATFORM")
        for platform, expected in (("linux/amd64", "x86_64"), ("linux/arm64", "aarch64")):
            if requested == platform:
                check(machine == expected, f"expected {platform}, got {machine}")
        check(inside("id", "-u").strip() != b"0", "root user")
        check(inside("stat", "-c", "%a", "initial-password", "Adwardo.yaml").split()
              == [b"600", b"600"], "file permissions")
        secret = inside("cat", "initial-password").strip()
        check(len(secret) == 24 and secret not in compose("logs", "adwardo")
              and secret not in inside("cat", "Adwardo.yaml"), "password handling")
        auth = "Basic " + base64.b64encode(b"admin:" + secret).decode()
        settings = api(auth)
        check(settings["upstream_dns"] == ["1.1.1.1", "1.0.0.1"], "wrong Cloudflare defaults")
        api(auth, dict(revision=settings["revision"], blocking_mode="nxdomain",
                       user_rules=["||blocked.test^", "||rewrite.test^$dnsrewrite=" + OLD]))
        dns(port)
        saved = inside("sha256sum", "Adwardo.yaml")
        inside("rm", "initial-password")
        env["ADWARDO_UPSTREAM"] = "invalid-after-first-run"
        start()
        inside("test", "!", "-e", "initial-password")
        check(inside("sha256sum", "Adwardo.yaml") == saved, "configuration changed")
        check(api(auth)["blocking_mode"] == "nxdomain", "lost saved settings")
        dns(port)
        print(f"PASS {machine} Compose bootstrap, login, edits, UDP/TCP, volume and container recreation")
    finally:
        compose("down", "--volumes")


if __name__ == "__main__":
    run()
