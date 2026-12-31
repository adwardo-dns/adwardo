"""Package the ARM64 router build or a locally built Docker image for an offline trial."""
import argparse
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path

from run import HERE, ROOT, output, rust, rust_tool


def dashboard_notices(stream):
    ui = ROOT / "crates/adwardo/ui"
    [project] = json.loads(output(["pnpm", "list", "--prod", "--depth", "Infinity", "--json"], cwd=ui))
    pending = [project]
    included = set()
    while pending:
        for name, info in pending.pop().get("dependencies", {}).items():
            path = Path(info["path"])
            if path in included:
                continue
            package = json.loads((path / "package.json").read_text())
            stream.write(f"\n=== {name} {package['version']} ({package['license']}) ===\n".encode())
            stream.write((path / "LICENSE").read_bytes())
            included.add(path)
            pending.append(info)
    if not included:
        raise RuntimeError("Missing dashboard dependencies")


def notices(path, target="aarch64-unknown-linux-musl"):
    metadata = json.loads(output([
        "cargo", "metadata", "--locked", "--offline", "--format-version=1",
        "--filter-platform", target,
    ], cwd=ROOT))
    # Workspace metadata includes development-only certificate generators.
    # Retain notices for the binary's normal and build dependencies.
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    pending = [next(p["id"] for p in metadata["packages"] if p["name"] == "adwardo")]
    included = set()
    while pending:
        package_id = pending.pop()
        if package_id in included:
            continue
        included.add(package_id)
        for dep in nodes[package_id]["deps"]:
            if any(kind["kind"] != "dev" for kind in dep["dep_kinds"]):
                pending.append(dep["pkg"])
    with path.open("wb") as stream:
        for package in metadata["packages"]:
            if not package["source"] or package["id"] not in included:
                continue
            directory = Path(package["manifest_path"]).parent
            files = sorted(p for p in directory.iterdir() if p.is_file() and
                           p.name.upper().startswith(("LICENSE", "NOTICE", "COPYRIGHT", "COPYING")))
            if not files:
                raise RuntimeError(f"Check license for {package['name']}")
            heading = f"{package['name']} {package['version']} ({package['license']})"
            stream.write(f"\n=== {heading} ===\n".encode())
            if package["name"] == "psl2":
                stream.write((
                    "The embedded Public Suffix List data is © Mozilla Foundation, MPL 2.0.\n"
                    "https://mozilla.org/MPL/2.0/\n"
                    f"Data source https://crates.io/crates/psl2/{package['version']}\n"
                    "https://publicsuffix.org/list/\n"
                ).encode())
            for file in files:
                stream.write(f"\n--- {file.name} ---\n".encode())
                stream.write(file.read_bytes())
        dashboard_notices(stream)


def package(docker_arch=None):
    sysroot = Path(output(["rustc", "--print", "sysroot"], cwd=ROOT))
    name = f"adwardo-docker-{docker_arch}" if docker_arch else "adwardo-linux-arm64"
    archive = ROOT / "work" / (name + ".tar.gz")
    archive.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=archive.parent) as directory:
        stage = Path(directory)
        if docker_arch:
            image = stage / "adwardo.tar"
            subprocess.run(["docker", "image", "save", "--platform", f"linux/{docker_arch}",
                            "-o", image, "adwardo:local"], check=True)
            files = [image, ROOT / "compose.yaml"]
        else:
            binary = rust(True, server=True)
            stripped = stage / "adwardo"
            subprocess.run([rust_tool("rust-objcopy"), "--strip-all", binary, stripped], check=True)
            files = [stripped, HERE / "trial.sh", HERE / "trial-lists.sh", HERE / "trial-rollback.sh",
                     ROOT / "scripts/glinet-config.sh"]
        credits = stage / "THIRD-PARTY.txt"
        cpu = "x86_64" if docker_arch == "amd64" else "aarch64"
        notices(credits, f"{cpu}-unknown-linux-musl")
        files.extend([ROOT / "LICENSE", credits, sysroot / "share/doc/rust/COPYRIGHT-library.html"])
        with tarfile.open(stage / archive.name, "w:gz") as tar:
            for file in files:
                info = tar.gettarinfo(str(file), f"{name}/{file.name}")
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode = 0o755 if file.name == "adwardo" else 0o644
                with file.open("rb") as stream:
                    tar.addfile(info, stream)
        (stage / archive.name).replace(archive)
    print(archive)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", choices=["arm64", "amd64"], help="export adwardo:local and Compose")
    package(parser.parse_args().docker)
