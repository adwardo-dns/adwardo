"""Generate repeatable local DNS workloads. No domain is resolved."""
import hashlib
import random
import re
import shutil
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "work" / "bench"
DATA = OUT / "data"
HAGEZI = "hagezi/dns-blocklists/8c91a7b252da73bbb8ab1449f8e6e377c1de55bd"
REGISTRY = "AdguardTeam/HostlistsRegistry/29803c6d4a7cc3258efeda6b5797bad3121a444b/assets"
SNAPSHOTS = {
    "tif": (f"{HAGEZI}/adblock/tif.txt", "55f26da6ff489611896096cafc411933dc6cf50b288a4cb946be9efb7b840f1a"),
    "adguard": (f"{REGISTRY}/filter_1.txt", "5616cd6585a2dc65489254286a8487c0b26b88f2d54910af70b5e8bef6ec2ede"),
}

# DNS coverage only. Keep the eight performance workloads unchanged.
DNS_LISTS = {
    "light-domains": (f"{HAGEZI}/wildcard/light-onlydomains.txt", "515a94a9038d708d613f6a1e138d8e034dc2ec0e97eeac76b5344ae7ca5c30ae"),
    "light-adblock": (f"{HAGEZI}/adblock/light.txt", "5ba49b0030289bfb4b5daf252e4d533c8844b58ceb2b9218da26d009baeea449"),
    "registry-16": (f"{REGISTRY}/filter_16.txt", "76d465740b76ecec5ebb0165cd9759c95b3e790e5afe8ae62f789ddff685d01f"),
    "registry-7": (f"{REGISTRY}/filter_7.txt", "348493292f6feb9fed3914c1fa9da73c8a051f7e83b149800cafd585a3d69633"),
    "registry-12": (f"{REGISTRY}/filter_12.txt", "e34c5f9dbf8177277f0d696d8b49c3ca51c5546975dddd07af9bcdb6b2793fa4"),
    "registry-13": (f"{REGISTRY}/filter_13.txt", "bd383442bae8490cbf93c4895aec2088fe117b4e849361828e43bd709852dac9"),
}


def verified_list(name, pin):
    uri, expected = pin
    path = DATA / (name + ".txt")
    source = path if path.exists() else path.with_suffix(".part")
    if not path.exists():
        with urllib.request.urlopen("https://raw.githubusercontent.com/" + uri, timeout=90) as r:
            with source.open("wb") as out:
                shutil.copyfileobj(r, out)
    digest = hashlib.sha256()
    with source.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(f"{name} checksum mismatch, found {digest.hexdigest()}")
    if source != path:
        source.replace(path)
    return path


def sample_domains(path, pattern, size):
    # Reservoir sampling covers the entire sorted input with fixed memory.
    rng = random.Random(351)
    sample = []
    total = 0
    with path.open() as rules:
        for rule in rules:
            m = pattern.fullmatch(rule.strip())
            if not m or not all(0 < len(s) <= 63 for s in m[1].split(".")):
                continue
            total += 1
            if len(sample) < size:
                sample.append(m[1])
            else:
                j = rng.randrange(total)
                if j < len(sample):
                    sample[j] = m[1]
    if len(sample) != size:
        raise ValueError(f"too few exact domain candidates in {path.stem}")
    return sample


def snapshot(name):
    path = verified_list(name, SNAPSHOTS[name])
    return sample_domains(path, re.compile(r"\|\|([a-z0-9][a-z0-9.-]{3,195})\^"), 10000)


def domain(i):
    # An odd multiplier permutes this range without duplicate names.
    return f"s{(i * 11400714819323198485) & ((1 << 48) - 1):012x}.test"


def synthetic(name, count, template, changed=False, directory=DATA):
    with (directory / (name + ".txt")).open("w") as f:
        f.write(template.format("replacement.test" if changed else "sentinel.test") + "\n")
        for i in range(1, count):
            f.write(template.format(domain(i + (count if changed else 0))) + "\n")


def queries(name, names, exact=False):
    # Warm mixture of 80% misses, 10% exact hits and 10% subdomain probes.
    with (DATA / (name + ".tsv")).open("w") as f:
        for i, host in enumerate(names):
            n = i % 10
            if n >= 6:
                host = f"miss{i}.outside.invalid"
            elif n >= 2:
                host = host + ".invalid"
            elif n and not exact:
                host = "sub." + host
            f.write(host + ("\tAAAA\n" if i % 3 == 0 else "\tA\n"))


def prepare(full):
    DATA.mkdir(parents=True, exist_ok=True)
    (DATA / "allow.txt").write_text("||bypass.test^\n")
    (DATA / "allow-next.txt").write_text("||bypass-next.test^\n")
    workloads = []
    for count in ([10000, 100000, 1000000, 2000000] if full else [10000]):
        name = f"domains-{count}"
        synthetic(name, count, "||{}^")
        rng = random.Random(515)
        sample = [domain(i) for i in rng.sample(range(1, count), min(10000, count-1))]
        queries(name, sample)
        workloads.append(name)
    synthetic("replacement", count, "||{}^", changed=True)
    for name, template in [("hosts", "0.0.0.0 {}"), ("bare", "{}")]:
        synthetic(name, count, template)
        queries(name, sample, exact=True)
        workloads.append(name)
    if full:
        for name in SNAPSHOTS:
            queries(name, snapshot(name))
            workloads.append(name)
        mask_probes()
    return workloads


def mask_probes():
    """Probe the less common rules the reservoir of suffix masks misses."""
    hosts = {"139.45.197.240", "139.45.197.255", "88.208.22.1", "88.208.22.7"}
    with (DATA / "adguard.txt").open() as rules:
        for rule in rules:
            text = rule.strip()
            if re.fullmatch(r"\|\|[a-z0-9._-]+\^", text) or text.startswith(("!", "/", "#")):
                continue
            mask = text.removeprefix("@@").split("$", 1)[0].strip("|^")
            mask = mask.removeprefix("://").strip(".").replace("*", "abc")
            if not re.fullmatch(r"[a-zA-Z0-9._-]+", mask):
                continue
            if len(mask) <= 235 and all(0 < len(s) <= 63 for s in mask.split(".")):
                hosts.update([mask, "sub." + mask, mask + ".outside.invalid"])
    (DATA / "masks.tsv").write_text("".join(h + "\n" for h in sorted(hosts)))
