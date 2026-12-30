"""Compare synthetic mixed DNS rules using the existing local server binaries."""
import argparse
import tempfile
from ipaddress import ip_address
from pathlib import Path

from server import A, AAAA, ADDRESS, RECORD, check, client, decisions, running


def formats():
    rules, questions = [], []

    def case(name, *lines):
        rules.extend(line.replace("%", name) for line in lines)
        questions.extend((prefix + name, kind) for prefix in ("", "sub.", "x")
                         for kind in ("A", "AAAA", "TXT"))

    case("station", "%", "%$badfilter")
    case("exact.test", "%", "%$badfilter,dnstype=A")
    case("xn--caf-dma.test", "%", "%$badfilter,denyallow=skip.test")
    case("hosts.test", "% # note", "192.0.2.77 % alias.test", "2001:db8::7 % alias.test")
    case("alias.test")
    case("reverse.test", "192.0.2.78 %", "2001:db8::8 %", "%")
    case("null.test", "%", "0.0.0.0 %", "127.0.0.1 %")
    case("mask.test", "%", "192.0.2.79 %", "||%^")
    case("disable.test", "||%^", "||%^$badfilter,dnstype=A", "192.0.2.80 %")
    case("except.test", "%", "192.0.2.81 %", "@@||%^$dnstype=A")
    case("regex.test", "%", r"@@/^(sub\.)?regex\.test$/$important")
    case("rewrite.test", "%", "192.0.2.82 %", "||%^$dnsrewrite=192.0.2.83,important",
         "@@||%^$important,dnsrewrite,dnstype=AAAA")
    case("typed.test", "%", "||%^$client='Test Desk',ctag=device_pc,dnstype=TXT,"
         "dnsrewrite=NOERROR;TXT;typed")
    case("short.test", "||%^$denyallow=xn--a.invalid")
    case("ending.test", "||%^$denyallow=site.xn--a0b0")
    case("valid.test", "||%^$denyallow=sub.valid.test|x.xn--p1ai")
    case("dot.test.org", "dot.test. # note")
    case("dash.test-x", "dash.test- # note")
    case("prefix.test", ".prefix.test\t# note")
    return rules, questions, {}, None


def hostname_replies(cases):
    rules, questions, expected = [], [], []
    for rule, names, pin_blocks, rust_blocks in cases:
        rules.append(rule)
        for name in names:
            questions.append((name, "A"))
            upstream = ("NOERROR", [(name.lower() + ".", "IN", "A", ADDRESS)])
            expected.append(tuple(("NXDOMAIN", []) if name in blocked else upstream
                                  for blocked in (pin_blocks, rust_blocks)))
    return rules, questions, {}, expected


def substring_cases():
    cases = []
    for name in ("_chat._tcp.office.test", "one.z"):
        names = [name, "sub." + name, "x" + name]
        cases.append((name, names, names, [name]))
    return hostname_replies(cases)


def one_z_cases():
    names = ["one.z", "sub.one.z", "one.zone", "stone.zone"]
    return hostname_replies([("one.z", names, names, ["one.z"])])


def spelling_cases():
    # Adwardo compares bare rule text against the lowercased query.
    short = ["one.z", "One.z", "sub.one.z", "stone.zone"]
    service = ["_sip._tcp.case.test", "_SIP._tcp.case.test", "sub._sip._tcp.case.test"]
    return hostname_replies([
        ("One.z", short, short, []),
        ("_SIP._tcp.case.test", service, service, []),
        ("PlAiN.example", ["plain.example", "PlAiN.example", "sub.plain.example"], [], []),
        ("_u", ["_u", "sub._u"], [], ["_u"]),
        ("ok.zz", ["ok.zz", "sub.ok.zz"], ["ok.zz"], ["ok.zz"]),
    ])


def hostname_cases():
    # Give each form its own name so a substring cannot hide an anchor failure.
    # True marks the bare names that the pin treats as substring masks.
    bases = [
        ("_chat%._tcp.office.test", True), ("one%.z", True), ("study%.test", False),
        ("desk%", False), ("room%a", False), ("room%.t2", True), ("room%.12", True),
        ("room%.2t", True), ("a%.xn--p1ai", False), ("floor%.b-c", False),
        ("floor%.ab_cd", True), ("lab%_name.test", True), ("a%.t-1.example", False),
        ("label%.-lab.test", True), ("site%.lab-.test", True), ("tag%.a.bz", False),
        ("a%.xn--ab", True), ("a%.t2t", False),
    ]
    cases = []
    for i, (base, pin_substring) in enumerate(bases):
        for j, form in enumerate(["%", "|%|", "||%^", "0.0.0.0 %", "%*"]):
            name = base.replace("%", f"t{i:02d}{j}q")
            substring = [pattern.replace("%", name)
                         for pattern in ("%", "sub.%", "x%", "%t", "%.test", "n%r.test")]
            names = substring + [base.replace("%", f"other{i:02d}{j}")]
            rust = {"||%^": [name, "sub." + name], "%*": substring}.get(form, [name])
            pin = substring if form == "%" and pin_substring else rust
            cases.append((form.replace("%", name), names, pin, rust))
    return hostname_replies(cases)


def ip_cases():
    rules, questions = [], []
    responses = {}

    def answer(value):
        data = ip_address(value).packed
        rr, kind = (A, "A") if len(data) == 4 else (AAAA, "AAAA")
        name = f"answer-{len(responses)}.test"
        responses[name] = (1, b"\xc0\x0c" + RECORD.pack(rr, 1, 60, len(data)) + data)
        questions.append((name, kind))

    for i, form in enumerate(["{}", "|{}|", "||{}^", "{}*", "{}$badfilter", "{} host.test"]):
        for base in (f"198.51.{100 + i}.", f"2001:db8:{20 + i}::"):
            if form.endswith("$badfilter"):
                rules.append(base + "7")
            rules.append(form.format(base + "7"))
            for suffix in ("7", "71", "8"):
                answer(base + suffix)
    rules.extend(["98.51.110.7", "::42"])
    for value in ("198.51.110.71", "198.51.110.8", "2001:db8::421", "2001:db8::43"):
        answer(value)
    questions.extend((name, "A") for name in ("a198.51.110.71.test", "a198.51.110.8.test"))
    return rules, questions, responses, None


def compare(paths, mode, cases):
    rules, questions, responses, expected = cases()
    errors = 0
    with tempfile.TemporaryDirectory(prefix="adwardo-formats-") as directory:
        path = Path(directory) / "formats.txt"
        path.write_text("\n".join(rules) + "\n")
        previous = None
        for source in ("inline", "file"):
            inline = source == "inline"
            results = []
            for ref, binary in paths:
                args = argparse.Namespace(bench=False, reference=ref, binary=binary)
                with running(args, (mode, rules if inline else []),
                             blocks=[] if inline else [(12, path)], responses=responses,
                             persistent=[client("Test Desk", ["127.0.0.1"], "device_pc")]) as server:
                    results.append(decisions(server, questions))
            label = f"{cases.__name__} {source} {mode}: {len(questions)} replies"
            pairs = list(zip(*results))
            check(len(pairs) == len(questions), f"{label}: missing replies")
            differences = [(q, a, b) for q, (a, b) in zip(questions, pairs) if a != b]
            if expected is None:
                check(previous is None or results == previous, f"{label}: inline/file discrepancy")
                previous = results
                errors += len(differences)
                print(f"{label}, {len(differences)} mismatches")
            else:
                check(len(expected) == len(questions), f"{label}: missing expectations")
                unexpected = [(q, pair, want) for q, pair, want in zip(questions, pairs, expected)
                              if pair != want]
                errors += len(unexpected)
                print(f"{label}, {len(differences)} differences, {len(unexpected)} unexpected pairs")
                for question, pair, want in unexpected[:8]:
                    print(f"  {question}: (pin, Adwardo)={pair}, expected {want}")
            for question, pin, candidate in differences[:8]:
                print(f"  {question}: pin={pin}, Adwardo={candidate}")
    return errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/adwardo"))
    parser.add_argument("--reference", type=Path, default=Path("work/bench/agh-server"))
    parser.add_argument("--full", action="store_true", help="check both engines' hostname policies")
    options = parser.parse_args()
    paths = [(True, options.reference), (False, options.binary)]
    errors = sum(compare(paths, mode, formats) for mode in ("default", "nxdomain", "null_ip", "refused"))
    errors += compare(paths, "nxdomain", ip_cases)
    if options.full:
        errors += compare(paths, "nxdomain", substring_cases)
        errors += compare(paths, "nxdomain", one_z_cases)
        errors += compare(paths, "nxdomain", spelling_cases)
        errors += compare(paths, "nxdomain", hostname_cases)
    raise SystemExit(int(errors != 0))
