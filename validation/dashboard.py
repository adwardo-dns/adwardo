#!/usr/bin/env python3
"""Preview the embedded UI with a disposable loopback account and synthetic DNS traffic."""
import argparse
from pathlib import Path
from types import SimpleNamespace

from history import configure
from server import client, request, running


def setup(server):
    configure(server)
    server.config["history"] = dict(queries=1024, statistics=True)
    server.config["filters"][0]["name"] = "Example blocklist"
    server.config["whitelist_filters"][0]["name"] = "Local exceptions"
    server.config["clients"] = {"persistent": [
        client("Office laptop", ["192.0.2.10", "2001:db8::10"], "device_laptop"),
        client("Living room TV", ["192.0.2.12"], "device_tv", inherit=False, enabled=True),
    ]}


def preview(binary):
    args = SimpleNamespace(bench=False, reference=False, binary=binary)
    with running(args, configure=setup, import_native=True) as server:
        names = (["updates.test"] * 9 + ["api.example.test"] * 7 + ["tracker.blocked.test"] * 5
                 + ["rewrite.test"] * 4 + ["blocked.test"] * 3 + ["open.blocked.test"] * 2 + ["www.test"])
        for i in range(1250):
            server.exchange(request(names[(i * 7) % len(names)], i))
        print("Temporary dashboard at http://%s:%s/" % server.web)
        print("Use fixture / fixture-sample for this demo only.")
        try:
            input("Press Return to stop and discard the temporary configuration. ")
        except (EOFError, KeyboardInterrupt):
            pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/adwardo"))
    preview(parser.parse_args().binary)
