#!/usr/bin/env python3
"""Compare live subscription updates in fresh, matched Linux ARM64 containers."""
import argparse
import hashlib
import json
import subprocess as sp
import tempfile
from pathlib import Path

from inputs import ROOT, synthetic
from run import BASE, HERE, IMAGE, oracle, output, rust, rust_tool
from server import FIXTURE_HASH, HOST
from update_probe import STEPS

PROBE = "python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e"
ISOLATE = ["--platform=linux/arm64", "--cap-drop=ALL", "--user=65534:65534",
           "--security-opt=no-new-privileges"]


def config(agh):
    peer = HOST + ":10153"
    settings = dict(
        http=dict(address=HOST + ":12053"),
        users=[dict(name="fixture", password=FIXTURE_HASH)],
        dns=dict(bind_hosts=[HOST], port=1053, upstream_dns=[peer], fallback_dns=[],
                 bootstrap_dns=[peer], cache_enabled=False, upstream_timeout="500ms"),
        filtering=dict(protection_enabled=True, filtering_enabled=True,
                       blocking_mode="nxdomain", blocked_response_ttl=10, filters_update_interval=0),
        filters=[], whitelist_filters=[], user_rules=["||always.test^"],
    )
    if agh:
        settings["dns"].update(ratelimit=0, use_private_ptr_resolvers=False)
        settings.update(schema_version=35, querylog=dict(enabled=False, file_enabled=False),
                        statistics=dict(enabled=False), clients=dict(runtime_sources=dict.fromkeys(
                            ("whois", "arp", "rdns", "dhcp", "hosts"), False)))
    else:
        settings["http"]["agh_api"] = True
        settings["history"] = dict(queries=0, statistics=False)
    return json.dumps(settings)


def trial(args, data, engine, storage, binary):
    agh = engine == "agh"
    limit = f"{args.memory}m"
    mounts = ["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m"] if storage == "tmpfs" else []
    name = "AdGuardHome.yaml" if agh else "Adwardo.yaml"
    flags = ["--no-check-update", "-w", "/tmp", "-c", "/tmp/" + name] if agh else []
    # Only the resolver (PID 1 after exec) runs in the measured cgroup.
    container = output([
        "docker", "run", "--detach", *ISOLATE, "--network=none", "--cpuset-cpus=0,1",
        "--memory=" + limit, "--memory-swap=" + limit, *mounts, "-w", "/tmp",
        "-v", f"{binary}:/resolver:ro", "-v", f"{data / engine}:/config:ro",
        IMAGE, "sh", "-ec", f'cp /config {name}; exec /resolver "$@"', "resolver", *flags,
    ])
    try:
        # The load generator reads the resolver's procfs and cgroup mounts via
        # the shared PID namespace. It has its own CPU set and memory accounting.
        result = sp.run([
            "docker", "run", "--rm", *ISOLATE, "--read-only", "--cpuset-cpus=2,3",
            "--network=container:" + container, "--pid=container:" + container,
            "-v", f"{HERE}:/validation:ro", "-v", f"{data}:/data:ro", PROBE,
            "python", "-B", "-u", "/validation/update_probe.py", engine, storage,
            str(args.rules), str(args.rate), str(args.memory), str(args.seconds),
        ], stdout=sp.PIPE, text=True, timeout=360 + 2 * args.seconds)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        state = json.loads(output(["docker", "inspect", "-f", "{{json .State}}", container]))
        if state["OOMKilled"]:
            phase = STEPS[len(rows)][0] if len(rows) < len(STEPS) else "shutdown"
            rows.append(dict(phase=phase, error="OOMKilled", exit_code=state["ExitCode"]))
        elif result.returncode or not state["Running"] or not rows:
            sp.run(["docker", "logs", "--tail=14", container])
            raise RuntimeError(f"{engine} probe failed, exit {result.returncode}")
        return rows
    finally:
        sp.run(["docker", "rm", "-f", container], check=True, stdout=sp.DEVNULL)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=int, default=2_000_000)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--rate", type=int, default=400, help="UDP A questions per second")
    parser.add_argument("--seconds", type=int, default=12, help="minimum install and replacement observation time")
    parser.add_argument("--memory", type=int, default=2048, help="per-resolver limit in MiB, no swap")
    parser.add_argument("--storage", choices=["disk", "tmpfs", "both"], default="both")
    parser.add_argument("--out", type=Path, required=True, help="new JSON Lines result file")
    args = parser.parse_args()
    if not (2 <= args.rules <= 3_000_000 and 8 <= args.rate <= 5000 and args.rounds > 0
            and args.seconds >= 3 and args.memory >= 32):
        parser.error("check rules (2..3000000), rate (8..5000), rounds, seconds (>=3) and memory (>=32)")
    if args.out.exists():
        parser.error(f"{args.out} already exists")
    info = json.loads(output(["docker", "info", "--format", "{{json .}}"]))
    if info["Architecture"] != "aarch64" or info["NCPU"] < 4 or info["CgroupVersion"] != "2":
        parser.error("requires native ARM64 Docker, cgroup v2 and four CPUs")
    with tempfile.TemporaryDirectory(prefix="adwardo-updates-") as directory:
        root = Path(directory)
        data = root / "data"
        data.mkdir()
        binaries = {"adwardo": root / "adwardo", "agh": oracle(True, server=True)}
        sp.run([rust_tool("rust-objcopy"), "--strip-all", rust(True, server=True), binaries["adwardo"]], check=True)
        for engine in binaries:
            (data / engine).write_text(config(engine == "agh"))
        sources = {}
        for label in ("A", "B"):
            synthetic(label, args.rules, "||{}^", changed=label == "B", directory=data)
            path = data / (label + ".txt")
            sources[label] = dict(bytes=path.stat().st_size, sha256=sha(path))
        meta = dict(adwardo=output(["git", "rev-parse", "HEAD"], cwd=ROOT), agh=BASE,
                    rust=output(["rustc", "-V"]), go=output(["go", "version"]),
                    docker={k: info[k] for k in ("Architecture", "KernelVersion", "NCPU", "MemTotal", "Driver")},
                    images=[IMAGE, PROBE], binaries={k: sha(v) for k, v in binaries.items()},
                    inputs=sources, rules=args.rules, limit_mib=args.memory, rate=args.rate, seconds=args.seconds)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        failed = False
        with args.out.open("x") as report:
            print(json.dumps(meta), file=report, flush=True)
            for i in range(args.rounds):
                modes = ["disk", "tmpfs"] if args.storage == "both" else [args.storage]
                for storage in modes:
                    reverse = (i + (storage == "tmpfs")) % 2
                    for engine in (reversed(binaries) if reverse else binaries):
                        print(f"Round {i + 1} {storage} {engine}", flush=True)
                        rows = trial(args, data, engine, storage, binaries[engine])
                        for row in rows:
                            row.update(round=i + 1, storage=storage, engine=engine)
                            print(json.dumps(row), file=report, flush=True)
                            print(row["phase"], row.get("error") or f"API {row['api_ms']} ms", flush=True)
                            failed |= "error" in row
        if failed:
            raise SystemExit("Resource limit or validation failure, see " + str(args.out))


if __name__ == "__main__":
    main()
