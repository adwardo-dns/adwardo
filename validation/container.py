#!/usr/bin/env python3
"""Exercise the local Compose image with a disposable project and volume."""
import base64
import contextlib
import http.client
import io
import json
import os
import secrets
import socket
import subprocess
import tarfile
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
               ADWARDO_HTTP_PORT=str(web), ADWARDO_LOG_LEVEL="debug")
    env.pop("ADWARDO_UPSTREAM", None)

    def compose(*args):
        command = ["docker", "compose", "--env-file", os.devnull, "-f", root / "compose.yaml",
                   "-p", project, *args]
        return subprocess.check_output(command, env=env, timeout=90)

    def adwardo(*args):
        return compose("exec", "-T", "adwardo", "adwardo", *args)

    def data_files(container):
        # Inspect the test volume without a shell or tools in the runtime image.
        data = subprocess.check_output(["docker", "cp", f"{container}:/data", "-"], timeout=15)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            directory = archive.getmember("data")
            check(directory.isdir() and directory.mode == 0o700
                  and directory.uid == directory.gid == 65532, "data directory permissions")
            files = {}
            for entry in archive:
                if entry.name not in ("data/initial-password", "data/Adwardo.yaml"):
                    continue
                check(entry.uid == entry.gid == 65532, f"wrong owner for {entry.name}")
                check(entry.isfile() and entry.mode == 0o600, "file permissions")
                files[entry.name] = archive.extractfile(entry).read()
            return files

    def api(auth=None, patch=None, *, endpoint="settings"):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = auth
        with contextlib.closing(http.client.HTTPConnection(HOST, web, timeout=5)) as http_conn:
            http_conn.request("PATCH" if patch else "GET", f"/api/v1/{endpoint}",
                              json.dumps(patch) if patch else None, headers)
            reply = http_conn.getresponse()
            body = reply.read()
            check(reply.status == (200 if auth else 401), f"unexpected status {reply.status}")
            return json.loads(body) if auth and body else None

    def start():
        compose("up", "-d", "--wait", "--wait-timeout", "45", "--no-build",
                "--pull", "never", "--force-recreate")
        container = compose("ps", "-q", "adwardo").decode().strip()
        info, = json.loads(subprocess.check_output(["docker", "inspect", container], timeout=15))
        check(info["Config"]["User"] == "65532:65532", "wrong runtime user")
        check(info["Config"]["Entrypoint"] == ["/usr/local/bin/adwardo"], "unexpected startup flags")
        check(info["State"]["Health"]["Status"] == "healthy", "image health check failed")
        check(info["HostConfig"]["ReadonlyRootfs"], "writable root filesystem")
        adwardo("--healthcheck")
        with contextlib.closing(http.client.HTTPConnection(HOST, web, timeout=5)) as dashboard:
            dashboard.request("GET", "/")
            page = dashboard.getresponse()
            check(page.status == 200 and b"<title>Adwardo " in page.read(), "wrong dashboard")
        api()
        return container, info

    try:
        container, info = start()
        labels = info["Config"]["Labels"]
        for key in ("title", "description", "url", "documentation", "source", "licenses", "version"):
            check(labels.get(f"org.opencontainers.image.{key}"), f"missing OCI label {key}")
        version = labels["org.opencontainers.image.version"]
        check(adwardo("--version").decode().strip() == f"adwardo {version}", "wrong OCI version")
        image = info["Image"]
        # A multi-platform image ID identifies the index, not the running variant.
        variant = (info.get("ImageManifestDescriptor") or {}).get("platform")
        if variant:
            platform = f"{variant['os']}/{variant['architecture']}"
        else:
            platform = subprocess.check_output(
                ["docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image],
                timeout=15, text=True).strip()
        requested = env.get("DOCKER_DEFAULT_PLATFORM")
        if requested:
            check(platform == requested, f"expected {requested}, got {platform}")
        offline = subprocess.run(
            ["docker", "run", "--rm", "--pull", "never", "--network", "none",
             "--platform", platform, image, "--healthcheck"],
            timeout=15, capture_output=True)
        check(offline.returncode == 1 and not offline.stdout and b"Created " not in offline.stderr,
              "health check without a listener must fail without initializing the server")
        files = data_files(container)
        secret = adwardo("--show-initial-password").strip()
        check(secret == files["data/initial-password"].strip(), "wrong first-run password")
        logs = compose("logs", "--no-color", "adwardo")
        check("ADWARDO_LOG_LEVEL=debug" in info["Config"]["Env"]
              and logs.count(b'event="first_run"') == 1 and logs.count(b'event="ready"') == 1
              and b"initial-password" in logs and b"\x1b" not in logs, "missing or colored service events")
        check(len(secret) == 24 and secret not in logs
              and secret not in files["data/Adwardo.yaml"], "password handling")
        auth = "Basic " + base64.b64encode(b"admin:" + secret).decode()
        settings = api(auth)
        check(settings["upstream_dns"] == ["1.1.1.1", "1.0.0.1"], "wrong Cloudflare defaults")
        check(api(auth, endpoint="access")["allowed_clients"] ==
              ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
              "wrong default client networks")
        adwardo("--check-config")
        api(auth, dict(revision=settings["revision"], blocking_mode="nxdomain",
                       user_rules=["||blocked.test^", "||rewrite.test^$dnsrewrite=" + OLD]))
        dns(port)
        saved = data_files(container)["data/Adwardo.yaml"]
        adwardo("--remove-initial-password")
        env["ADWARDO_UPSTREAM"] = "invalid-after-first-run"
        env["ADWARDO_LOG_LEVEL"] = "error"
        container, _ = start()
        check(not compose("logs", "--no-color", "adwardo"), "error-only logging produced output")
        files = data_files(container)
        check("data/initial-password" not in files, "password file still present")
        check(files["data/Adwardo.yaml"] == saved, "configuration changed")
        check(api(auth)["blocking_mode"] == "nxdomain", "lost saved settings")
        dns(port)
        print(f"PASS {platform} health, bootstrap, login, edits, UDP/TCP, volume and container recreation")
    finally:
        compose("down", "--volumes")


if __name__ == "__main__":
    run()
