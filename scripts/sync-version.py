"""Keep the Cargo workspace on the version selected by Changesets."""

import argparse
import json
import subprocess
import tomllib
from pathlib import Path


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--check", action="store_true", help="fail on drift without editing files")
args = parser.parse_args()

version = json.loads(Path("package.json").read_text())["version"]
manifest = Path("Cargo.toml")
text = manifest.read_text()
current = tomllib.loads(text)["workspace"]["package"]["version"]
if current != version:
    if args.check:
        raise SystemExit(f"Cargo.toml has {current}, expected {version} from package.json")
    # Preserve the rest of the manifest, including formatting and comments.
    lines = text.splitlines(keepends=True)
    line = f'version = "{current}"\n'
    if lines.count(line) != 1:
        raise SystemExit("Expected one workspace version line in Cargo.toml")
    lines[lines.index(line)] = f"version = {json.dumps(version)}\n"
    manifest.write_text("".join(lines))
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
