"""Keep the Cargo workspace and Docker image on the version selected by Changesets."""

import argparse
import json
import subprocess
import tomllib
from pathlib import Path


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--check", action="store_true", help="fail on drift without editing files")
args = parser.parse_args()

version = json.loads(Path("package.json").read_text())["version"]


def sync_line(path, prefix):
    # Preserve the rest of each file, including formatting and comments.
    lines = path.read_text().splitlines(keepends=True)
    matches = [line for line in lines if line.startswith(prefix)]
    if len(matches) != 1:
        raise SystemExit(f"Expected one version line in {path}")
    line = matches[0]
    current = json.loads(line.removeprefix(prefix))
    if current == version:
        return False
    if args.check:
        raise SystemExit(f"{path} has {current}, expected {version} from package.json")
    lines[lines.index(line)] = f"{prefix}{json.dumps(version)}\n"
    path.write_text("".join(lines))
    return True


sync_line(Path("Dockerfile"), "LABEL org.opencontainers.image.version=")
if sync_line(Path("Cargo.toml"), "version = "):
    subprocess.run(["cargo", "update", "--workspace"], check=True)

metadata = subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"])
# --no-deps avoids downloading other platforms' crates, but skips the lockfile.
locked = {
    p["name"]: p["version"]
    for p in tomllib.loads(Path("Cargo.lock").read_text())["package"]
    if "source" not in p
}
for package in json.loads(metadata)["packages"]:
    name = package["name"]
    if package["version"] != version or locked.get(name) != version:
        raise SystemExit(f"Expected {name} {version} in the workspace and Cargo.lock")
