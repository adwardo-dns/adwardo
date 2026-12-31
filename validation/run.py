"""Black-box verification and matched Linux benchmarks, separate from the crate."""
import argparse
import json
import os
import shutil
import subprocess as sp
import sys
from pathlib import Path
from statistics import median
from tempfile import NamedTemporaryFile

from inputs import DATA, OUT, ROOT, prepare

HERE = ROOT / "validation"
AGH = ROOT / "work" / "AdGuardHome"
BASE = "36a052686c3f75b4f122d61d190e04d007413aa0"
IMAGE = "alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"
MIB = 1024 * 1024
TRIALS = 5


def output(args, **kwargs):
    return sp.check_output(args, text=True, **kwargs).strip()


def oracle(linux, *, server=False):
    if output(["git", "rev-parse", "HEAD"], cwd=AGH) != BASE or output(
        ["git", "status", "--porcelain"], cwd=AGH
    ):
        raise RuntimeError("The reference checkout must be clean at " + BASE)
    env = dict(os.environ, CGO_ENABLED="0", GOWORK="off")
    if linux:
        env.update(GOOS="linux", GOARCH="arm64")
    if output(["go", "list", "-mod=readonly", "-m", "-f", "{{.Version}}",
               "github.com/AdguardTeam/urlfilter"], cwd=AGH, env=env) != "v0.23.4":
        raise RuntimeError("Expected urlfilter v0.23.4")
    OUT.mkdir(exist_ok=True, parents=True)
    if server:
        binary = OUT / ("agh-server-linux" if linux else "agh-server")
        sp.run(["go", "build", "-mod=readonly", "-buildvcs=false", "-o", binary, "."],
               env=env, cwd=AGH, check=True)
        return binary
    overlay = OUT / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {
        str(AGH / "cmd/adwardo-filter-probe/main.go"): str(HERE / "oracle/main.go")
    }}))
    binary = OUT / ("reference-linux" if linux else "reference")
    sp.run(["go", "build", "-mod=readonly", "-buildvcs=false", "-overlay", overlay,
            "-o", binary, "./cmd/adwardo-filter-probe"], env=env, cwd=AGH, check=True)
    return binary


def rust_tool(name):
    sysroot = Path(output(["rustc", "--print", "sysroot"], cwd=ROOT))
    host = next(line[6:] for line in output(["rustc", "-vV"], cwd=ROOT).splitlines()
                if line.startswith("host: "))
    return sysroot / "lib/rustlib" / host / "bin" / name


def rust(linux, *, server=False):
    selector, target = ("--bin", "adwardo") if server else ("--bench", "probe")
    args = ["cargo", "build", "--release", "--locked", selector, target,
            "--message-format=json-render-diagnostics"]
    env = os.environ.copy()
    if linux:
        args += ["--target", "aarch64-unknown-linux-musl"]
        env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"] = "rust-lld"
        if server and sys.platform == "darwin":
            # ring compiles freestanding C and assembly. Apple Clang has no musl sysroot.
            env.setdefault("CC_aarch64_unknown_linux_musl", "clang")
            if "AR_aarch64_unknown_linux_musl" not in env:
                archiver = shutil.which("llvm-ar") or rust_tool("llvm-ar")
                if not Path(archiver).is_file():
                    raise RuntimeError("Linux archives need llvm-ar. Run rustup component add llvm-tools-preview")
                env["AR_aarch64_unknown_linux_musl"] = str(archiver)
            env.setdefault("CFLAGS_aarch64_unknown_linux_musl", "-ffreestanding -U__musl__")
    for line in output(args, env=env, cwd=ROOT).splitlines():
        event = json.loads(line)
        if event.get("executable") and event["target"]["name"] == target:
            return Path(event["executable"])
    raise RuntimeError(f"missing {target} binary")


def isolated_eof_difference(go, rs, env, actual):
    """Diagnose unterminated input without changing the raw parity result."""
    with open(env["RF_LIST"], "rb") as source, NamedTemporaryFile(dir=OUT) as copy:
        source.seek(-1, os.SEEK_END)
        if source.read(1) == b"\n":
            return False
        source.seek(0)
        shutil.copyfileobj(source, copy)
        copy.write(b"\n")
        copy.flush()
        env = dict(env, RF_LIST=copy.name)
        return actual == output([go], env=env).splitlines() == output([rs], env=env).splitlines()


def check(go, rs, names):
    cases = HERE / "cases"
    inputs = {"cases": dict(RF_LIST=cases / "block.txt", RF_ALLOW=cases / "allow.txt",
                            RF_CUSTOM=cases / "custom.txt", RF_QUERIES=cases / "queries.tsv")}
    for name in names:
        inputs[name] = dict(RF_LIST=DATA / (name + ".txt"), RF_QUERIES=DATA / (name + ".tsv"))
    if "adguard" in names:
        inputs["masks"] = dict(RF_LIST=DATA / "adguard.txt", RF_QUERIES=DATA / "masks.tsv")
    total = failures = 0
    for name, paths in inputs.items():
        env = dict(os.environ, RF_MODE="check", RF_DIR=str(OUT), ADGUARD_HOME_RULELIST_STORAGE="false")
        for key in ["RF_CUSTOM", "RF_ALLOW"]:
            env.pop(key, None)
        env.update({k: str(v) for k, v in paths.items()})
        queries = paths["RF_QUERIES"].read_text().splitlines()
        expected = output([go], env=env).splitlines()
        actual = output([rs], env=env).splitlines()
        if not (len(queries) == len(expected) == len(actual) > 0):
            raise RuntimeError(f"{name}: wrong result count")
        diffs = [(q, a, b) for q, a, b in zip(queries, expected, actual) if a != b]
        for q, a, b in diffs[:10]:
            print(f"{name}: {q!r} Go={a} Rust={b}", file=sys.stderr)
        if diffs and isolated_eof_difference(go, rs, env, actual):
            print(f"{name}: adding only a final LF resolves every difference. "
                  "Rust gives the same decisions on both files.", flush=True)
        total += len(queries)
        failures += len(diffs)
        print(f"{name}: {len(queries)} cases, {len(diffs)} mismatches", flush=True)
    print(f"{total} decisions, {failures} mismatches", flush=True)
    return failures == 0


def measure(binary, mode, name, limit):
    lifecycle = mode == "lifecycle"
    settings = dict(RF_MODE=mode, RF_DIR="/tmp", LIMIT=str(limit*MIB),
                    RF_LIST=f"/data/{name}.txt", RF_QUERIES=f"/data/{name}.tsv")
    if lifecycle:
        settings.update(RF_NEXT="/data/replacement.txt", RF_ALLOW="/data/allow.txt",
                        RF_ALLOW_NEXT="/data/allow-next.txt")
    args = ["docker", "run", "--rm", "--network=none", "--cap-drop=ALL",
            "--cpuset-cpus=0,1" if lifecycle else "--cpuset-cpus=0",
            f"--memory={limit}m", f"--memory-swap={limit}m",
            "-v", f"{binary}:/probe:ro", "-v", f"{DATA}:/data:ro",
            "-v", f"{HERE / 'measure.sh'}:/measure:ro"]
    for key, value in settings.items():
        args += ["-e", f"{key}={value}"]
    stdout = output(args + [IMAGE, "sh", "/measure"], timeout=360)
    result, memory = (json.loads(row) for row in stdout.splitlines())
    if memory["oom"] or memory["swap_peak"] or memory["rss_kib"] <= 0:
        raise RuntimeError(memory)
    if lifecycle and (not result["reads_during_update"] or result["accepted"] != 2000001
                      or result["skipped"] or memory["rss_kib"] * 1024 > limit * MIB):
        raise RuntimeError(f"invalid lifecycle results {result} {memory}")
    return dict(result, **memory)


def report(records):
    def group(name, engine, mode="speed"):
        rows = [r for r in records if (r["name"], r["engine"], r["mode"]) == (name, engine, mode)]
        if len(rows) != TRIALS:
            raise RuntimeError("incomplete trial set")
        return {k: median(r[k] for r in rows) for k, v in rows[0].items()
                if isinstance(v, (int, float))}

    success = True
    for name in dict.fromkeys(r["name"] for r in records if r["mode"] == "speed"):
        go = group(name, "reference-linux")
        rs = group(name, "probe")
        rate = rs["qps"] / go["qps"]
        tail = rs["p99_ns"] / go["p99_ns"]
        ok = rate >= 1 and tail <= 1.10
        print(f"{name}: {rate:.2f}x throughput, {tail:.2f}x p99, {'PASS' if ok else 'FAIL'}")
        success &= ok
    life = group("domains-2000000", "probe", "lifecycle")
    print("Lifecycle medians:", json.dumps(life, sort_keys=True))
    return success


def suite(names):
    go, rs = oracle(True), rust(True)
    rows = []
    with (OUT / "trials.jsonl").open("w") as log:
        def record(trial, binary, name, mode, limit):
            metrics = measure(binary, mode, name, limit)
            engine = "probe" if binary == rs else "reference-linux"
            row = dict(engine=engine, mode=mode, name=name, trial=trial, limit_mib=limit, **metrics)
            rows.append(row)
            print(json.dumps(row), file=log, flush=True)
            print(trial, name, engine, mode, metrics, flush=True)

        for trial in range(1, TRIALS + 1):
            record(trial, rs, "domains-2000000", "lifecycle", 128)
            for name in names:
                for binary in ([go, rs] if trial % 2 else [rs, go]):
                    record(trial, binary, name, "speed", 2048)
    return report(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="include pinned real lists and 2M runs")
    parser.add_argument("--linux", action="store_true", help="also run full Linux ARM64 Docker suite")
    opts = parser.parse_args()
    workloads = prepare(opts.full or opts.linux)
    matched = check(oracle(False), rust(False), workloads)
    fast = suite(workloads) if opts.linux else True
    sys.exit(0 if matched and fast else 1)
