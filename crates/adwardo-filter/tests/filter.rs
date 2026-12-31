#![forbid(unsafe_code)]

use adwardo_filter::{Answer, Decision, Engine, Error, ListKind, Query, RecordType, RewriteRecord};
use tempfile::TempDir;

fn fixture(rules: &str) -> (TempDir, Engine) {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    engine
        .replace(1, ListKind::Block, rules.as_bytes())
        .unwrap();
    (dir, engine)
}

fn outcome(engine: &Engine, query: Query<'_>) -> String {
    match engine.lookup(&query).unwrap() {
        Decision::None => "none".into(),
        Decision::Block(_) => "block".into(),
        Decision::Allow(_) => "allow".into(),
        Decision::Rewrite { answer, sources } => {
            assert!(!sources.is_empty());
            match answer {
                Answer::Cname(name) => name.to_string(),
                Answer::Rcode(code) => code.into(),
                Answer::Records(records) => format!("records:{records:?}"),
                Answer::Addresses(ips) => ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            }
        }
    }
}

fn ask(engine: &Engine, name: &str) -> String {
    outcome(engine, Query::new(name, RecordType::A))
}

#[test]
fn normalizes_names_and_rejects_bad_dns_labels() {
    let (_dir, engine) = fixture("||xn--caf-dma.test^\n_x._tcp.office.test\n");
    for name in [
        "XN--CAF-DMA.Test.",
        "SKU.xn--caf-dma.TEST",
        "_X._Tcp.OFFICE.test.",
    ] {
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(long.len(), 253);
    assert_eq!(ask(&engine, &format!("{long}.")), "none");
    for invalid in [
        "",
        ".",
        "..",
        ".alpha",
        "alpha..beta",
        "alpha..",
        "bad label",
        "café.test",
        "abc/path",
        &"x".repeat(64),
        &format!("{long}x"),
        &"a.".repeat(128),
    ] {
        assert!(
            matches!(
                engine.lookup(&Query::new(invalid, RecordType::A)),
                Err(Error::InvalidName)
            ),
            "{invalid}"
        );
    }
    assert!(matches!(
        "NO_RECORD".parse::<RecordType>(),
        Err(Error::InvalidRecordType)
    ));
    assert_eq!("aAaA".parse::<RecordType>().unwrap(), RecordType::AAAA);
}

#[test]
fn memory_check_preserves_candidates_and_follows_snapshot_changes() {
    let (_dir, engine) = fixture(
        "||zone.test^\n@@||safe.test^\n0.0.0.0 one.test two.test\n\
         ||ad*.mask.test^\n||v6.test^$dnstype=AAAA\n",
    );
    engine
        .replace(2, ListKind::Allow, b"allow.test".as_slice())
        .unwrap();
    for name in [
        "SUB.Zone.TEST.",
        "safe.test",
        "two.test",
        "ad9.mask.test",
        "v6.test",
        "allow.test",
    ] {
        assert!(engine.may_match(name).unwrap(), "{name}");
    }
    assert!(matches!(
        engine.may_match("bad..test"),
        Err(Error::InvalidName)
    ));
    let fork = engine.fork().unwrap();
    fork.remove(2).unwrap();
    fork.replace(1, ListKind::Block, b"||ad*.mask.test^".as_slice())
        .unwrap();
    assert!(!fork.may_match("unrelated.example").unwrap());
    assert!(fork.may_match("ad9.mask.test").unwrap());
    fork.replace(1, ListKind::Block, b"/^nope$/".as_slice())
        .unwrap();
    assert!(!fork.may_match("unrelated.example").unwrap());
    assert!(fork.may_match("nope").unwrap());
    for rule in [r"/^.*$/", "*$dnstype=A"] {
        fork.replace(1, ListKind::Block, rule.as_bytes()).unwrap();
        assert!(fork.may_match("unrelated.example").unwrap());
    }
    fork.remove(1).unwrap();
    assert!(!fork.may_match("zone.test").unwrap());
    assert!(engine.may_match("zone.test").unwrap());
}

#[test]
fn exact_domains_hosts_and_case_rules() {
    let (_dir, engine) = fixture(
        "\u{feff}# notes\r\n! banner\n[Adblock Plus 2.0]\n\nstation\nspoke.test # inline\nUPPER.test\n\
         0.0.0.0 black.test gray.test # aliases\n127.0.0.2 loop.test\n:: zero.test\n::1 local.test\n\
         192.0.2.23 pair.test dual.test\n192.0.2.22 pair.test\n2001:db8::2 dual.test\n\
         0.0.0.0 MixedHost.test\n||MIXED-MASK.test^",
    );
    for domain in [
        "station",
        "spoke.test",
        "black.test",
        "gray.test",
        "loop.test",
        "zero.test",
        "local.test",
        "mixed-mask.test",
    ] {
        assert_eq!(ask(&engine, domain), "block", "{domain}");
    }
    for domain in [
        "sub.station",
        "sub.spoke.test",
        "upper.test",
        "mixedhost.test",
        "sub.gray.test",
        "sub.pair.test",
    ] {
        assert_eq!(ask(&engine, domain), "none", "{domain}");
    }
    assert_eq!(ask(&engine, "pair.test"), "192.0.2.22,192.0.2.23");
    assert_eq!(ask(&engine, "dual.test"), "192.0.2.23");
    assert_eq!(
        outcome(&engine, Query::new("dual.test", RecordType::AAAA)),
        "2001:db8::2"
    );
    for ty in [RecordType::AAAA, RecordType::ANY, RecordType::TXT] {
        assert_eq!(outcome(&engine, Query::new("pair.test", ty)), "block");
    }
    assert_eq!(engine.stats().unwrap()[0].counts.skipped, 4);
}

#[test]
fn bare_domains_share_hosts_answers_and_ignore_badfilter() {
    use adwardo_filter::DnsDecision;
    let (_dir, engine) = fixture(
        "station\nlocal.test\ncombo.test # comment\n2001:db8::7 reverse.test\nreverse.test\nallowed.test\n\
         xn--caf-dma.test\nmask.test\n||mask.test^\n",
    );
    engine
        .replace(
            2,
            ListKind::Custom,
            b"station$badfilter\nlocal.test$badfilter,dnstype=A\n\
              xn--caf-dma.test$badfilter\n@@||allowed.test^\n\
              192.0.2.77 combo.test mask.test\n2001:db8::7 combo.test\n"
                .as_slice(),
        )
        .unwrap();
    for name in ["station", "local.test", "xn--caf-dma.test", "mask.test"] {
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
    assert_eq!(ask(&engine, "allowed.test"), "allow");
    assert_eq!(ask(&engine, "sub.combo.test"), "none");
    assert_eq!(ask(&engine, "combo.test"), "192.0.2.77");
    for (name, kind, expected) in [
        ("combo.test", RecordType::A, &["0.0.0.0", "192.0.2.77"][..]),
        ("combo.test", RecordType::AAAA, &["2001:db8::7"]),
        ("reverse.test", RecordType::AAAA, &["2001:db8::7"]),
        ("mask.test", RecordType::A, &[]),
    ] {
        let query = Query::new(name, kind);
        assert_eq!(
            engine.lookup_dns(&query).unwrap(),
            DnsDecision::Block(expected.iter().map(|ip| ip.parse().unwrap()).collect()),
            "{name} {kind:?}"
        );
    }
}

#[test]
fn comments_never_turn_malformed_domain_entries_into_masks() {
    let (_dir, engine) = fixture(
        "dot.test. # note\n.prefix.test\t# note\n-dash.test\\# note\nend.test- # note\n\
         valid.test # note\n.plain.test\n",
    );
    assert_eq!(engine.stats().unwrap()[0].counts.invalid, 4);
    for name in [
        "dot.test.org",
        "sub.prefix.test",
        "x-dash.test",
        "end.test-x",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
    assert_eq!(ask(&engine, "valid.test"), "block");
    assert_eq!(ask(&engine, "sub.plain.test"), "block");
}

#[test]
fn literal_denyallow_checks_each_encoded_label_and_the_suffix() {
    let (_dir, engine) = fixture(
        "||short.test^$denyallow=xn--a.invalid\n\
         ||ending.test^$denyallow=site.xn--a0b0\n\
         ||valid.test^$denyallow=xn--caf-dma.valid.test|x.xn--p1ai\n",
    );
    assert_eq!(engine.stats().unwrap()[0].counts.invalid, 2);
    for name in ["short.test", "ending.test", "xn--caf-dma.valid.test"] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
    assert_eq!(ask(&engine, "other.valid.test"), "block");
}

#[test]
fn hosts_keep_valid_aliases_and_do_not_map_unicode_to_punycode() {
    let rules = "192.0.2.18 left.test bücher.test bad..name.test right.test\n\
                 0.0.0.0 trailing.test. good.test attached.test#comment after.test\n\
                 0.0.0.0 xn--bcher-kva.other.test # bücher.test\n\
                 bare.test\\#comment\nadjacent.test#tail\n||bücher.test^\n";
    let (_dir, engine) = fixture(rules);
    let stats = engine.stats().unwrap().remove(0);
    assert_eq!(stats.counts.invalid, 2);
    assert_eq!(stats.indexed_names, 5);
    for name in ["left.test", "right.test"] {
        assert!(engine.may_match(name).unwrap());
        assert_eq!(ask(&engine, name), "192.0.2.18");
    }
    for name in ["good.test", "XN--BCHER-KVA.other.test.", "bare.test"] {
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
    for name in [
        "xn--bcher-kva.test",
        "trailing.test",
        "attached.test",
        "after.test",
        "adjacent.test",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
    assert_eq!(
        adwardo_filter::estimated_memory(rules.as_bytes()).unwrap(),
        adwardo_filter::estimated_memory(b"a1\na2\na3\na4\na5\n".as_slice()).unwrap()
    );
}

#[test]
fn hosts_only_split_on_spaces_and_tabs_and_never_shorten_names() {
    let (_dir, engine) = fixture(
        "192.0.2.31\tone.test \t two.test three.testx#note\n\
         192.0.2.32\u{a0}four.test five.test\n\
         192.0.2.33 six.test\u{c}seven.test eight.test\r\n\
         192.0.2.34 nine.test\rten.test last.test #ok\n\
         192.0.2.35 eleven.test\u{a0} #note\n\
         bare.testx#note\nsafe.test\\#note\n",
    );
    for name in ["one.test", "two.test"] {
        assert_eq!(ask(&engine, name), "192.0.2.31");
    }
    assert_eq!(ask(&engine, "eight.test"), "192.0.2.33");
    assert_eq!(ask(&engine, "last.test"), "192.0.2.34");
    assert_eq!(ask(&engine, "safe.test"), "block");
    for name in [
        "three.test",
        "three.testx",
        "four.test",
        "five.test",
        "six.test",
        "seven.test",
        "nine.test",
        "ten.test",
        "eleven.test",
        "bare.test",
        "bare.testx",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
}

#[test]
fn scoped_hosts_preserve_distinct_zones_and_ordinary_family_rules() {
    let rules = "fe80::a%lan box.test alias.test\n\
                 fe80::a%wan box.test\n\
                 fe80::a%lan box.test\n\
                 fe80::a% empty.test\n\
                 192.0.2.1%lan invalid.test\n\
                 ::ffff:127.0.0.7 loop.test\n\
                 ::ffff:192.0.2.33 mapped.test\n\
                 ::%eth0 zero.test\n";
    let (_dir, engine) = fixture(rules);
    let lookup = |name| outcome(&engine, Query::new(name, RecordType::AAAA));
    assert_eq!(lookup("box.test"), "fe80::a%lan,fe80::a%wan");
    assert_eq!(lookup("alias.test"), "fe80::a%lan");
    assert_eq!(ask(&engine, "alias.test"), "block");
    assert_eq!(lookup("sub.alias.test"), "none");
    assert_eq!(lookup("empty.test"), "none");
    assert_eq!(ask(&engine, "invalid.test"), "none");
    assert_eq!(lookup("loop.test"), "block");
    assert_eq!(lookup("mapped.test"), "::ffff:192.0.2.33");
    assert_eq!(lookup("zero.test"), "::%eth0");
    let report = adwardo_filter::ListChecker::default()
        .check(1, ListKind::Block, rules.as_bytes())
        .unwrap();
    assert_eq!(report.counts.invalid, 2);
    assert_eq!(report.counts, engine.stats().unwrap()[0].counts);
}

#[test]
fn scoped_rewrite_exceptions_match_the_address_and_zone() {
    let (_dir, engine) = fixture(
        "||one.test^$dnsrewrite=fe80::2%lan\n\
         @@||one.test^$dnsrewrite=NOERROR;AAAA;fe80::2%wan\n\
         @@||one.test^$dnsrewrite=fe80::2\n\
         ||two.test^$dnsrewrite=NOERROR;AAAA;fe80::2%lan\n\
         @@||two.test^$dnsrewrite=fe80:0::2%lan\n\
         ||three.test^$dnsrewrite=fe80::3%lan\n\
         @@||three.test^$dnsrewrite,dnstype=AAAA\n\
         ||bad.test^$dnsrewrite=NOERROR;A;fe80::2%lan\n\
         ||empty.test^$dnsrewrite=NOERROR;AAAA;fe80::2%\n",
    );
    let lookup = |name| outcome(&engine, Query::new(name, RecordType::AAAA));
    assert_eq!(lookup("one.test"), "fe80::2%lan");
    assert_eq!(ask(&engine, "one.test"), "NOERROR");
    assert_eq!(lookup("two.test"), "none");
    assert_eq!(lookup("three.test"), "none");
    assert_eq!(ask(&engine, "three.test"), "NOERROR");
    assert_eq!(lookup("bad.test"), "none");
    assert_eq!(lookup("empty.test"), "none");
    assert_eq!(engine.stats().unwrap()[0].counts.invalid, 2);
}

#[test]
fn escaped_wire_names_are_only_matched_by_applicable_patterns() {
    use adwardo_filter::DnsDecision;
    let (_dir, engine) = fixture(
        r"||zone.test^
||typed.test^$dnstype=A
||*.glob.test^
/^b\\195\\188cher\.rx\.test$/
||xn--bcher-kva.test^",
    );
    for name in [
        "bücher.zone.test",
        "bücher.typed.test",
        "bücher.test",
        "bücher.other.test",
    ] {
        assert!(matches!(
            engine.lookup_dns(&Query::new(name, RecordType::A)),
            Ok(DnsDecision::None)
        ));
    }
    for name in ["Bücher.RX.test.", "bücher.glob.test", "XN--BCHER-KVA.test"] {
        assert!(engine.may_match(name).unwrap());
        assert!(
            matches!(
                engine.lookup_dns(&Query::new(name, RecordType::A)),
                Ok(DnsDecision::Block(_))
            ),
            "{name}"
        );
    }
    for name in ["ü..test", "ü test", "ü/test", &"é".repeat(32)] {
        assert!(matches!(
            engine.lookup_dns(&Query::new(name, RecordType::A)),
            Err(Error::InvalidName)
        ));
        assert!(matches!(engine.may_match(name), Err(Error::InvalidName)));
    }
}

#[test]
fn terminal_separators_and_empty_options_keep_boundaries() {
    let (_dir, engine) = fixture(
        r"||suffix.test/*
|exact.test^**
||part*.wild.test^*|
||path.test/path*
||typed.test^/*$,important,,dnstype=A,
||scoped.test^$denyallow=skip.scoped.test|UP.scoped.test
||invalid.test^$denyallow=sub.invalid.test.
||nothing.test^$important,,unknown,",
    );
    for name in [
        "suffix.test",
        "deep.suffix.test",
        "exact.test",
        "part.x.wild.test",
        "typed.test",
        "up.scoped.test",
    ] {
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
    for name in [
        "asuffix.test",
        "suffix.test.extra",
        "sub.exact.test",
        "path.test",
        "x.skip.scoped.test",
        "invalid.test",
        "nothing.test",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
    assert_eq!(
        outcome(&engine, Query::new("typed.test", RecordType::AAAA)),
        "none"
    );
}

#[test]
fn dot_before_a_terminal_separator_does_not_broaden_the_mask() {
    let (_dir, engine) = fixture("||bad.^\n||suffix^\n||label.\n||wild.*^\n");
    let stats = engine.stats().unwrap();
    let counts = &stats[0].counts;
    assert_eq!(counts.accepted, 3);
    assert_eq!(counts.invalid, 1);
    assert_eq!(counts.diagnostics[0].line, 1);
    for name in [
        "suffix",
        "sub.suffix",
        "label.test",
        "sub.label.test",
        "wild.co.uk",
    ] {
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
    for name in [
        "bad",
        "sub.bad",
        "bad.test",
        "sub.bad.test",
        "suffix.test",
        "label",
        "wild",
        "xlabel.test",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
}

#[test]
fn denyallow_only_scopes_domain_matches() {
    let (_dir, engine) = fixture("*$denyallow=safe.test");
    assert_eq!(ask(&engine, "other.test"), "block");
    for key in ["safe.test", "ok.safe.test", "192.0.2.1", "2001:db8::1"] {
        assert_eq!(ask(&engine, key), "none", "{key}");
    }
    engine
        .replace(2, ListKind::Block, b"||192.0.2.1^".as_slice())
        .unwrap();
    assert_eq!(ask(&engine, "192.0.2.1"), "block");
}

#[test]
fn denyallow_wildcard_uses_the_icann_suffix_and_label_boundaries() {
    let (_dir, engine) = fixture(
        "||gate.$denyallow=trusted.gate.*|local.gate.test|gate.other.*\n\
         ||alias.$denyallow=fake_comment.*|alias.allowed.test\n\
         ||literal.$denyallow=Literal.*\n\
         ||invalid.$denyallow=*.invalid.test\n\
         ||mixed.$denyallow=mixed.*|bad..test",
    );
    for name in [
        "trusted.gate.com",
        "deep.trusted.gate.co.uk",
        "TRUSTED.GATE.COM.CN.",
        "trusted.gate.xn--p1ai",
        "local.gate.test",
        "sub.local.gate.test",
        "gate.other.net",
        "alias.allowed.test",
        "invalid.test",
        "mixed.test",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
    for name in [
        "gate.com",
        "untrusted.gate.com",
        "trusted.gate.test",
        "trusted.gate.github.io",
        "trusted.gate.co.uk.net",
        "trusted.gate.other.example",
        "alias.blocked.test",
        "literal.com",
    ] {
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
}

#[test]
fn short_masks_require_a_scope_even_with_empty_options() {
    let (_dir, engine) = fixture(
        "||keep.test^\n$\n$,\n*$\n*$important\n@@$\n@@*$important\n**\n*^\na*\n*$dnsrewrite=192.0.2.9",
    );
    assert_eq!(engine.stats().unwrap()[0].counts.invalid, 10);
    assert_eq!(ask(&engine, "keep.test"), "block");
    assert_eq!(ask(&engine, "ad.test"), "none");
    engine
        .replace(1, ListKind::Block, b"*$,dnstype=A,\n".as_slice())
        .unwrap();
    assert_eq!(ask(&engine, "ad.test"), "block");
    assert_eq!(
        outcome(&engine, Query::new("ad.test", RecordType::AAAA)),
        "none"
    );
}

#[test]
fn regex_quoting_classes_and_go_repetition_limits() {
    let (_dir, engine) = fixture(
        r"/^\Qad.test\E$/
/^\p{Latin}+\.\p{Nd}+\.class$/
/^[\p{Letter}0-9]+\.mix$/
/^\P{Lu}+\.notletter$/
/^\p{^Greek}+\.other$/
/^a[db&&b]\.set$/
/^a\144\.octal$/
/^a{1,1000}\.repeat$/
/^a{1,1001}\.too-many$/
/^a++\.nested$/
/^a(?x)\.extended$/
/^(a)\1\.reference$/
/^\p{UnknownProperty}\.invalid$/",
    );
    assert_eq!(engine.stats().unwrap()[0].counts.invalid, 5);
    for name in [
        "ad.test",
        "ab.12.class",
        "a3.mix",
        "09.notletter",
        "a.other",
        "ad.set",
        "ab.set",
        "ad.octal",
        "aa.repeat",
    ] {
        assert!(engine.may_match(name).unwrap(), "{name}");
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
    for name in [
        "adxtest",
        "a3.1.class",
        "ab.notletter",
        "ax.set",
        "a.too-many",
        "a.nested",
        "a.extended",
        "aa.reference",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
}

#[test]
fn hyphens_are_ranges_or_literals_and_never_set_subtraction() {
    let (_dir, engine) = fixture(
        r"/^ad[--z]\.range$/
/^ad[0-9--]\.digit$/
/^ad[\d-a]\.union$/
/^ad[[:digit:]--z]\.posix$/
/^ad[\x{30}-\x39--]\.hex$/
/^ad[\060-\071--]\.octal$/
/^ad[\p{Nd}--]\.prop$/
/^ad[--]\.literal$/
/^ad[^--]\.inverse$/
/^ad[a--z]\.reverse$/
/^ad[a-\d]\.bad$/
/^ad[a-\pL]\.invalid$/",
    );
    assert_eq!(engine.stats().unwrap()[0].counts.invalid, 3);
    for name in [
        "ad5.range",
        "adz.range",
        "ad-.range",
        "ad-.digit",
        "ad0.digit",
        "ad-.union",
        "ada.union",
        "ad9.union",
        "adb.posix",
        "ad9.hex",
        "ad-.octal",
        "ad1.prop",
        "ad-.literal",
        "adx.inverse",
    ] {
        assert!(engine.may_match(name).unwrap(), "{name}");
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
    for name in [
        "ad5.literal",
        "ada.digit",
        "adz.union",
        "ad-.inverse",
        "ada.reverse",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
}

#[test]
fn literal_braces_nested_counts_and_property_names() {
    let (_dir, engine) = fixture(
        r"/^ad(?:[0-9]{01,3}|ok)\.leading$/
/^ad(?:[0-9]{1,03}|ok)\.upper$/
/^ad(?:[0-9]{1, 2}|ok)\.spaces$/
/^ad(?:[0-9]{2|ok)\.open$/
/^ad(?:[0-9]{0,100}){0,10}\.limit$/
/^ad(?:[0-9]{0,100}){0,11}\.above$/
/^ad(?:[0-9]{100}){11,}\.unbounded$/
/^ad(?:a{2,1}|ok)\.reverse$/
/^ad\p{L-atin}\p{Decimal Number}\.normal$/
/^ad(?:\p{Thai}|\p{Mark}|\p{Cs}|ok)\.full$/
/^ad(?:\p{Latn}|ok)\.short$/
/^ad\P{Grek}\.short$/
/^ad\u0061\.escape$/
/^ad\U00000061\.escape$/",
    );
    assert_eq!(engine.stats().unwrap()[0].counts.invalid, 7);
    for name in [
        "adok.leading",
        "adok.upper",
        "adok.spaces",
        "adok.open",
        "ad1.limit",
        "ad.limit",
        "ada5.normal",
        "adok.full",
    ] {
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
    for name in [
        "ad1.leading",
        "ad123.upper",
        "ad12.spaces",
        "ad1.above",
        "adok.reverse",
        "adok.short",
        "ada.short",
        "ada.escape",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
}

#[test]
fn shared_regex_suffixes_keep_the_distinguishing_label_in_the_index() {
    let (_dir, engine) = fixture(
        r"/^AD[0-9]+\.r0123\.Example\.test$/
/^ad[0-9]+\.r0124\.example\.test.*$/",
    );
    let hit = "Ad2.R0123.example.TEST";
    let miss = "ad2.r0999.example.test";
    assert!(engine.may_match(hit).unwrap());
    assert_eq!(ask(&engine, hit), "block");
    assert_eq!(ask(&engine, "ad7.r0124.example.test.more"), "block");
    assert!(!engine.may_match(miss).unwrap());
    assert_eq!(ask(&engine, miss), "none");
}

#[test]
fn anchors_globs_overlapping_literals_and_regexes() {
    let (_dir, engine) = fixture(
        r"||zone.test^|
|prefix.site
||nested.site
end.target|
|seal.test|
||fx*up*.tenant.test^
://ad*.scheme.test^
|abc.foo.*.mask^|
||*.star.test^
/^Batch[0-9]+\.rx\.test$/
@@/safe.*\.tenant\.test$/
@@permit.test
.leading.test
-pixel-
||dup.zone^$dnstype=A
@@||dup.zone^$dnstype=A
",
    );
    for name in [
        "zone.test",
        "sub.zone.test",
        "prefix.site.zone",
        "y.nested.site.anything",
        "bend.target",
        "seal.test",
        "fxup.tenant.test",
        "a.fx.up.one.tenant.test",
        "ad.scheme.test",
        "ads.scheme.test",
        "abc.foo.x.y.mask",
        "a.b.star.test",
        "batch71.rx.test",
        "sub.leading.test.ext",
        "any-pixel-suffix.test",
    ] {
        assert_eq!(ask(&engine, name), "block", "{name}");
    }
    for name in [
        "badzone.test",
        "sub.prefix.site",
        "x.nestedness.site",
        "end.target.more",
        "prefix.seal.test",
        "seal.test.tail",
        "notfxup.tenant.test",
        "fx.tenant.test",
        "x.ads.scheme.test",
        "x.abc.foo.x.mask",
        "star.test",
        "batch.rx.test",
        "leading.test",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
    for name in [
        "safe.fxup.tenant.test",
        "sub.permit.test",
        "notpermit.test.ext",
        "dup.zone",
    ] {
        assert_eq!(ask(&engine, name), "allow", "{name}");
    }
}

#[test]
fn selectors_require_all_positive_groups_and_no_exclusion() {
    let (_dir, engine) = fixture(
        r"||entry.test^$dnstype=a|AAAA|~A,denyallow=public.entry.test|other.entry.test,client=192.0.2.0/24|~192.0.2.6|2001:db8:1::/48|Maple,ctag=device_tablet|~user_admin
||ipv6.test^$client=2001:db8::22
||unknown.test^$ctag=~user_child,client=~Rod
||escaped.test^$client='Maple\'s Desk\, Room\|A'
||negative.test^$dnstype=~AAAA|~CNAME
/^ring[0-9]+\.lab$/$client=10.4.0.0/16
",
    );
    let mut q = Query::new("a.entry.test", RecordType::AAAA);
    q.tags = &["device_tablet", "another"];
    for (ip, expected) in [
        ("192.0.2.4", "block"),
        ("192.0.2.6", "none"),
        ("192.0.3.4", "none"),
        ("2001:db8:1:ff::a", "block"),
        ("2001:db8:2::1", "none"),
    ] {
        q.client_ip = Some(ip.parse().unwrap());
        assert_eq!(outcome(&engine, q), expected, "{ip}");
    }
    q.client_ip = None;
    q.client_name = Some("Maple");
    assert_eq!(outcome(&engine, q), "block");
    q.client_name = Some("maple");
    assert_eq!(outcome(&engine, q), "none");
    q.client_name = Some("Maple");
    q.name = "sub.public.entry.test";
    assert_eq!(outcome(&engine, q), "none");
    q.name = "notpublic.entry.test";
    assert_eq!(outcome(&engine, q), "block");
    q.record_type = RecordType::A;
    assert_eq!(outcome(&engine, q), "none");
    q.record_type = RecordType::AAAA;
    q.tags = &["device_tablet", "user_admin"];
    assert_eq!(outcome(&engine, q), "none");
    q.name = "escaped.test";
    q.client_name = Some("Maple's Desk, Room|A");
    assert_eq!(outcome(&engine, q), "block");
    q.name = "ipv6.test";
    q.client_ip = Some("2001:db8::22".parse().unwrap());
    assert_eq!(outcome(&engine, q), "block");
    q.name = "ring52.lab";
    q.client_ip = Some("10.4.0.5".parse().unwrap());
    assert_eq!(outcome(&engine, q), "block");
    assert_eq!(ask(&engine, "unknown.test"), "block");
    assert_eq!(ask(&engine, "negative.test"), "block");
    assert_eq!(
        outcome(&engine, Query::new("negative.test", RecordType::CNAME)),
        "none"
    );
}

#[test]
fn priorities_and_disabling_rules_span_independent_lists() {
    let (_dir, engine) =
        fixture("||score.test^$important\n@@||score.test^\n||plain.test^\n@@||default.test^\n");
    assert_eq!(ask(&engine, "score.test"), "block");
    let primary = engine.stats().unwrap().remove(0);
    engine.replace(2, ListKind::Custom, b"||score.test^$badfilter,important\n||plain.test^$badfilter\n@@||default.test^$badfilter".as_slice()).unwrap();
    assert_eq!(ask(&engine, "score.test"), "allow");
    assert_eq!(ask(&engine, "plain.test"), "none");
    assert_eq!(ask(&engine, "default.test"), "none");
    assert!(engine.remove(2).unwrap());
    assert!(!engine.remove(2).unwrap());
    assert_eq!(ask(&engine, "score.test"), "block");
    assert_eq!(ask(&engine, "plain.test"), "block");
    assert_eq!(ask(&engine, "default.test"), "allow");
    engine
        .replace(2, ListKind::Custom, b"@@||score.test^$important".as_slice())
        .unwrap();
    assert_eq!(ask(&engine, "score.test"), "allow");
    engine
        .replace(
            2,
            ListKind::Custom,
            b"||score.test^$dnsrewrite=REFUSED".as_slice(),
        )
        .unwrap();
    assert_eq!(ask(&engine, "score.test"), "REFUSED");
    engine
        .replace(
            3,
            ListKind::Allow,
            b"||score.test^\n@@||other.test^".as_slice(),
        )
        .unwrap();
    assert_eq!(ask(&engine, "score.test"), "allow");
    assert_eq!(ask(&engine, "other.test"), "allow");
    assert_eq!(primary, engine.stats().unwrap()[0]);
}

#[test]
fn badfilter_selects_queries_and_stays_within_its_rule_group() {
    let (_dir, engine) = fixture(
        "||type.test^\n||client.test^$important,client=Desk|Other,ctag=device_pc|user_child\n\
         ||kept.test^$ctag=device_pc\n||white.test^\n||blocked.test^$important\n\
         ||regex.test^\n@@/^regex\\.test$/\n||never.test^\n",
    );
    let overrides = "||type.test^$dnstype=A,badfilter,denyallow=skip.type.test\n\
        ||client.test^$badfilter,client=Other|'Desk',ctag=user_child|device_pc,important\n\
        ||kept.test^$badfilter,ctag=user_child\n||blocked.test^$badfilter\n\
        @@/^regex\\.test$/$badfilter,dnstype=A";
    engine
        .replace(0, ListKind::Custom, overrides.as_bytes())
        .unwrap();
    let allow = "||white.test^$badfilter\n||blocked.test^\n||never.test^$dnsrewrite=192.0.2.3";
    engine
        .replace(2, ListKind::Allow, allow.as_bytes())
        .unwrap();
    assert_eq!(ask(&engine, "type.test"), "none");
    assert_eq!(ask(&engine, "skip.type.test"), "block");
    assert_eq!(
        outcome(&engine, Query::new("type.test", RecordType::AAAA)),
        "block"
    );
    assert_eq!(ask(&engine, "regex.test"), "block");
    assert_eq!(
        outcome(&engine, Query::new("regex.test", RecordType::AAAA)),
        "allow"
    );
    let mut q = Query::new("client.test", RecordType::A);
    q.client_name = Some("Desk");
    q.tags = &["device_pc", "user_child"];
    assert_eq!(outcome(&engine, q), "none");
    q.name = "kept.test";
    assert_eq!(outcome(&engine, q), "block");
    assert_eq!(ask(&engine, "white.test"), "block");
    assert_eq!(ask(&engine, "blocked.test"), "allow");
    assert_eq!(ask(&engine, "never.test"), "block");
    engine.remove(0).unwrap();
    q.name = "client.test";
    assert_eq!(outcome(&engine, q), "block");
}

#[test]
fn unrelated_rules_never_change_a_specific_cname_rewrite() {
    // AGH #8912. Change only the number of unrelated rules, including a
    // different name with the same CNAME target as the more specific mask.
    let wild = "||st*p.code4.trial.test^$dnsrewrite=one.test\n";
    let literal = "||stop.code4.trial.test^$dnsrewrite=two.test\n";
    let neighbors = [
        "||stop.code1.trial.test^$dnsrewrite=nothing.test\n",
        "||stop.code2.trial.test^$dnsrewrite=nothing.test\n",
        "||stop.code3.trial.test^$dnsrewrite=two.test\n",
    ];
    for (first, second) in [(wild, literal), (literal, wild)] {
        for n in 0..=neighbors.len() {
            let prefix = neighbors[..n].concat();
            let (_dir, mut engine) = fixture(&format!("{prefix}{first}{second}"));
            let verify = |engine: &Engine| {
                assert_eq!(ask(engine, "stop.code4.trial.test"), "two.test");
                assert_eq!(ask(engine, "sub.stop.code4.trial.test"), "two.test");
                assert_eq!(ask(engine, "step.code4.trial.test"), "one.test");
                assert_eq!(ask(engine, "stop.code40.trial.test"), "none");
            };
            verify(&engine);
            engine
                .replace(1, ListKind::Block, format!("{prefix}{first}").as_bytes())
                .unwrap();
            engine
                .replace(9, ListKind::Block, second.as_bytes())
                .unwrap();
            verify(&engine);
            engine.set_filter_order([9, 1]);
            verify(&engine);
            engine
                .replace(9, ListKind::Custom, second.as_bytes())
                .unwrap();
            verify(&engine);
        }
    }
}

#[test]
fn competing_rewrites_respect_order_exceptions_and_empty_answers() {
    let (_dir, mut engine) = fixture(
        "||which.test^$dnsrewrite=REFUSED\n||empty.test^$dnsrewrite=NOERROR\n\
         ||mixed.test^$dnsrewrite=one.test\n||mixed.test^$dnsrewrite=NXDOMAIN",
    );
    let rules = "||which.test^$dnsrewrite=two.test\n||empty.test^$dnsrewrite=192.0.2.5";
    engine
        .replace(9, ListKind::Block, rules.as_bytes())
        .unwrap();
    assert_eq!(ask(&engine, "which.test"), "REFUSED");
    assert_eq!(ask(&engine, "mixed.test"), "one.test");
    assert_eq!(ask(&engine, "empty.test"), "192.0.2.5");
    engine.set_filter_order([9, 1]);
    let fork = engine.fork().unwrap();
    assert_eq!(ask(&fork, "which.test"), "two.test");
    fork.replace(
        10,
        ListKind::Custom,
        b"||which.test^$dnsrewrite=custom.test".as_slice(),
    )
    .unwrap();
    assert_eq!(ask(&fork, "which.test"), "custom.test");
    fork.replace(
        10,
        ListKind::Custom,
        b"@@||which.test^$dnsrewrite=two.test".as_slice(),
    )
    .unwrap();
    assert_eq!(ask(&fork, "which.test"), "REFUSED");
    assert_eq!(ask(&engine, "which.test"), "two.test");
}

#[test]
fn rewrites_filter_family_merge_prefer_code_and_handle_exceptions() {
    let (_dir, engine) = fixture(
        "||pool.test^$dnsrewrite=192.0.2.3\n||pool.test^$dnsrewrite=NOERROR;A;192.0.2.10\n\
         ||pool.test^$dnsrewrite=NOERROR;AAAA;2001:db8::1\n||pool.test^$dnsrewrite=192.0.2.3\n\
         @@||partial.pool.test^$dnsrewrite=192.0.2.3\n@@||off.pool.test^$dnsrewrite\n\
         ||alias.pool.test^$dnsrewrite=NOERROR;CNAME;Upper.Target.test\n||stop.alias.pool.test^$dnsrewrite=NXDOMAIN;;\n\
         ||self.test^$dnsrewrite=self.test\n||empty.test^$dnsrewrite=NOERROR;;\n||rejected.test^$dnsrewrite=FORMERR;;\n\
         ||only.test^$dnsrewrite=192.0.2.10\n@@||only.test^$dnsrewrite=NOERROR;A;192.0.2.10\n\
         ||winner.test^$dnsrewrite=target.test\n@@||winner.test^$important\n\
         ||host.test^\n192.0.2.3 host.test\n@@||whitelist.test^\n::1 whitelist.test",
    );
    for (name, expected) in [
        ("pool.test", "192.0.2.3,192.0.2.10"),
        ("partial.pool.test", "192.0.2.10"),
        ("off.pool.test", "none"),
        ("alias.pool.test", "Upper.Target.test"),
        ("stop.alias.pool.test", "NXDOMAIN"),
        ("self.test", "none"),
        ("empty.test", "NOERROR"),
        ("rejected.test", "FORMERR"),
        ("only.test", "none"),
        ("winner.test", "target.test"),
        ("host.test", "block"),
        ("whitelist.test", "allow"),
    ] {
        assert_eq!(ask(&engine, name), expected, "{name}");
    }
    assert_eq!(
        outcome(&engine, Query::new("pool.test", RecordType::AAAA)),
        "2001:db8::1"
    );
    for ty in [RecordType::ANY, RecordType::HTTPS, RecordType::MX] {
        assert_eq!(outcome(&engine, Query::new("pool.test", ty)), "NOERROR");
    }
}

#[test]
fn structured_answers_keep_duplicates_sources_and_exceptions() {
    let rules = r"||mail.test^$dnsrewrite=NOERROR;MX;10 mx.test
||mail.test^$dnsrewrite=NOERROR;MX;10 mx.test
||mail.test^$dnsrewrite=NOERROR;TXT;Matching\, Case; v=1
||mail.test^$dnsrewrite=NOERROR;TXT;remove
@@||mail.test^$dnsrewrite=NOERROR;TXT;remove
@@||mail.test^$dnsrewrite=NOERROR;MX;10 mx.test
@@||skip.mail.test^$dnsrewrite
||typed.test^$dnstype=PTR,dnsrewrite=NOERROR;PTR;ptr.test.
";
    let (_dir, engine) = fixture(rules);
    let lookup = |name, kind| engine.lookup(&Query::new(name, kind)).unwrap();
    let Decision::Rewrite {
        answer: Answer::Records(mx),
        sources,
    } = lookup("mail.test", RecordType::MX)
    else {
        panic!("missing MX")
    };
    assert_eq!(mx.len(), 2);
    assert_eq!(mx[0], mx[1]);
    assert!(
        matches!(&*mx[0], RewriteRecord::Mx { preference: 10, exchange } if exchange.as_ref() == "mx.test")
    );
    assert_eq!(sources.len(), mx.len());
    assert_ne!(sources[0].offset, sources[1].offset);
    let Decision::Rewrite {
        answer: Answer::Records(txt),
        sources,
    } = lookup("mail.test", RecordType::TXT)
    else {
        panic!("missing TXT")
    };
    assert_eq!(sources.len(), 1);
    assert_eq!(txt.len(), 1);
    assert!(
        matches!(&*txt[0], RewriteRecord::Txt(value) if value.as_bytes() == b"Matching, Case; v=1")
    );
    assert_eq!(ask(&engine, "mail.test"), "NOERROR");
    assert_eq!(lookup("skip.mail.test", RecordType::MX), Decision::None);
    assert_eq!(lookup("typed.test", RecordType::A), Decision::None);
}

#[test]
fn service_parameters_use_the_last_value_in_wire_order() {
    use adwardo_filter::ServiceParam::*;

    let (_dir, engine) = fixture(
        r"||params.test^$dnsrewrite=NOERROR;HTTPS;1 . port=80 ipv6hint=::1 ech=AA alpn=h2 mandatory=port dohpath=/q\?a\,b\$c alpn=h3 port=443 ipv4hint=::ffff:192.0.2.1 ech=AQI no-default-alpn= mandatory=alpn
||omit.test^$dnsrewrite=NOERROR;SVCB;2 edge.test port=80 port=invalid ech=AA ech=bad! mandatory=dohpath alpn=h2\,h3 ipv4hint=192.0.2.1 ipv4hint=bad dohpath=/dns
||extra.test^$dnsrewrite=NOERROR;SRV;1 2 3 . extra
",
    );
    let lookup = |name, kind| {
        let Decision::Rewrite {
            answer: Answer::Records(mut records),
            ..
        } = engine.lookup(&Query::new(name, kind)).unwrap()
        else {
            panic!("missing rewrite for {name}");
        };
        assert_eq!(records.len(), 1);
        records.pop().unwrap()
    };
    let answer = lookup("params.test", RecordType::HTTPS);
    let RewriteRecord::Https(svc) = &*answer else {
        panic!("missing HTTPS")
    };
    assert_eq!(
        &*svc.params,
        &[
            Mandatory(1),
            Alpn("h3".into()),
            NoDefaultAlpn,
            Port(443),
            Ipv4Hint("192.0.2.1".parse().unwrap()),
            Ech(vec![1, 2].into()),
            Ipv6Hint("::1".parse().unwrap()),
            DohPath(r"/q\?a,b$c".into()),
        ]
    );
    let answer = lookup("omit.test", RecordType::SVCB);
    let RewriteRecord::Svcb(svc) = &*answer else {
        panic!("missing SVCB")
    };
    assert_eq!(
        &*svc.params,
        &[Alpn("h2,h3".into()), DohPath("/dns".into())]
    );
    assert!(matches!(&*lookup("extra.test", RecordType::SRV),
        RewriteRecord::Srv { priority: 1, weight: 2, port: 3, target } if target.as_ref() == "."));
}

#[test]
fn invalid_structured_rules_never_become_blocks_or_replace_an_active_list() {
    let (_dir, engine) = fixture("||keep.test^");
    let invalid = [
        "PTR;host..",
        "PTR;bad_name.test",
        "PTR;192.0.2.1",
        "MX;1 mail.test.",
        "MX;65536 mx.test",
        "MX;+1 mx.test",
        "MX;1  mx.test",
        "SRV;10 -1 443 srv.test",
        "SRV;0 1 65536 example.test",
        "SRV;1 2 3  example.test",
        r"PTR;escaped\.test",
        r"MX;10 escaped\.test",
        r"SRV;1 2 3 escaped\.test",
        r"HTTPS;1 escaped\.test",
        "HTTPS;1 . ech=AQ==",
        "SVCB;1 . unknown=a=b",
        "HTTPS;1 . port=80 port=443=8443",
        "SVCB;1 . alpn=h2 missing",
        &format!("TXT;{}", "é".repeat(128)),
    ];
    let rules = invalid
        .iter()
        .map(|value| format!("||bad.test^$dnsrewrite=NOERROR;{value}\n"))
        .collect::<String>();
    let Err(Error::EmptyList(counts)) = engine.replace(1, ListKind::Block, rules.as_bytes()) else {
        panic!("invalid replacement succeeded");
    };
    assert_eq!(counts.invalid, invalid.len() as u64);
    assert_eq!(counts.unsupported, 0);
    assert_eq!(ask(&engine, "bad.test"), "none");
    assert_eq!(ask(&engine, "keep.test"), "block");
}

#[test]
fn unusual_bare_names_match_exactly_unless_explicitly_broadened() {
    let queries = ["one.z", "sub.one.z", "one.zone", "stone.zone", "other.zone"];
    for (rule, blocked) in [
        ("one.z", 1),
        ("|one.z|", 1),
        ("0.0.0.0 one.z", 1),
        ("||one.z^", 2),
        ("one.z*", 4),
    ] {
        let (_dir, engine) = fixture(&format!("{rule}\n_chat._tcp.office.test\n"));
        for (i, name) in queries.into_iter().enumerate() {
            assert_eq!(
                ask(&engine, name),
                if i < blocked { "block" } else { "none" },
                "{rule}: {name}"
            );
        }
        assert_eq!(ask(&engine, "_chat._tcp.office.test"), "block");
        assert_eq!(ask(&engine, "sub._chat._tcp.office.test"), "none");
    }
}

#[test]
fn bare_ip_masks_match_inside_names_and_answers_but_anchors_and_hosts_stay_literal() {
    let (_dir, engine) = fixture(
        "98.51.100.7\r\n2001:DB8:20::7\n|198.51.101.7|\n||2001:db8:21::7^\n0.0.0.0 local.test\n::42",
    );
    for (name, rule) in [
        ("198.51.100.71", "98.51.100.7"),
        ("sub198.51.100.71.test", "98.51.100.7"),
        ("2001:db8:20::71", "2001:DB8:20::7"),
        ("2001:db8:20::421", "::42"),
        ("198.51.101.7", "|198.51.101.7|"),
        ("2001:db8:21::7", "||2001:db8:21::7^"),
    ] {
        assert!(engine.may_match(name).unwrap(), "{name}");
        let Decision::Block(source) = engine.lookup(&Query::new(name, RecordType::A)).unwrap()
        else {
            panic!("expected block for {name}");
        };
        assert_eq!(&*source.text, rule);
    }
    for name in [
        "198.51.100.8",
        "2001:db8:20::8",
        "198.51.101.71",
        "2001:db8:21::71",
        "10.0.0.0",
    ] {
        assert_eq!(ask(&engine, name), "none", "{name}");
    }
    assert_eq!(ask(&engine, "local.test"), "block");
    let escaped = Query::new("é.198.51.100.71.test", RecordType::A);
    assert_eq!(
        engine.lookup_dns(&escaped).unwrap(),
        adwardo_filter::DnsDecision::Block(vec![])
    );
    engine
        .replace(2, ListKind::Custom, "98.51.100.7$badfilter\n".as_bytes())
        .unwrap();
    assert_eq!(ask(&engine, "198.51.100.71"), "none");
    engine.remove(2).unwrap();
    assert_eq!(ask(&engine, "198.51.100.71"), "block");
    engine
        .replace(3, ListKind::Allow, "98.51.100.7".as_bytes())
        .unwrap();
    assert_eq!(ask(&engine, "198.51.100.71"), "allow");
}

#[test]
fn large_bare_ip_lists_keep_the_compact_index() {
    let rules: String = (0..10_000)
        .map(|i| format!("10.{}.{}.7\n", i / 256, i % 256))
        .collect();
    let (_dir, engine) = fixture(&rules);
    let stats = engine.stats().unwrap();
    assert_eq!(stats[0].indexed_names, 10_000);
    assert_eq!(stats[0].patterns, 0);
    assert!(adwardo_filter::estimated_memory(rules.as_bytes()).unwrap() < 140_000);
    assert_eq!(ask(&engine, "10.39.15.71"), "block");
    assert_eq!(ask(&engine, "10.39.16.71"), "none");
}

#[test]
fn address_probe_tracks_exact_suffix_mask_and_regex_rules_across_snapshots() {
    let (_dir, engine) =
        fixture("||ads.test^\n0.0.0.0 host.test\n||tracker*.test^$ctag=device_pc\n");
    assert!(!engine.may_match_addresses().unwrap());
    for (rule, address) in [
        ("192.0.2.18", "192.0.2.18"),
        ("||2.18^", "192.0.2.18"),
        ("0.0.0.0 192.0.2.18", "192.0.2.18"),
        ("||192.0.*^", "192.0.2.18"),
        ("2001:db8::1", "2001:db8::1"),
        ("||2001:DB8::2^", "2001:db8::2"),
        ("||2001:db8::*abc^", "2001:db8::abc"),
        ("||2001:db8::3^$dnstype=AAAA", "2001:db8::3"),
        ("/^2001:db8::[0-9]+$/", "2001:db8::4"),
        ("||*^$dnstype=AAAA", "::"),
    ] {
        let next = engine.fork().unwrap();
        next.replace(2, ListKind::Block, rule.as_bytes()).unwrap();
        assert!(next.may_match_addresses().unwrap(), "{rule}");
        assert!(next.may_match(address).unwrap(), "{rule}");
        let query = Query::new(
            address,
            if address.contains(':') {
                RecordType::AAAA
            } else {
                RecordType::A
            },
        );
        assert_eq!(outcome(&next, query), "block", "{rule}");
        next.remove(2).unwrap();
        assert!(!next.may_match_addresses().unwrap());
    }
    for bad in ["bad:address", "https://ip.test", "2001:db8::g"] {
        assert!(matches!(
            engine.lookup(&Query::new(bad, RecordType::AAAA)),
            Err(Error::InvalidName)
        ));
    }
}

#[test]
fn quoted_client_ip_still_matches_the_source_address() {
    let (_dir, engine) = fixture("||selected.test^$client='192.0.2.1'|~'Desk'\n");
    let mut q = Query::new("selected.test", RecordType::A);
    q.client_ip = Some("192.0.2.1".parse().unwrap());
    assert_eq!(outcome(&engine, q), "block");
    q.client_name = Some("Desk");
    assert_eq!(outcome(&engine, q), "none");
}

#[test]
fn repeated_modifiers_replace_their_group_after_validation() {
    let (_dir, engine) = fixture(
        "||repeat.test^$dnstype=A,dnstype=AAAA,client=Other,client=Desk PC|,ctag=user_admin,ctag=device_pc|,denyallow=repeat.test,denyallow=public.repeat.test\n\
         ||invalid.test^$dnstype=BOGUS,dnstype=A\n\
         ||flag.test^$important,important=false\n@@||flag.test^\n\
         ||disabled.test^\n||disabled.test^$badfilter=1,badfilter\n\
         ||last.test^$dnsrewrite=192.0.2.3,dnsrewrite=192.0.2.4\n",
    );
    let mut q = Query::new("repeat.test", RecordType::AAAA);
    q.client_name = Some("Desk PC");
    q.tags = &["device_pc"];
    assert_eq!(outcome(&engine, q), "block");
    assert_eq!(
        outcome(
            &engine,
            Query {
                record_type: RecordType::A,
                ..q
            }
        ),
        "none"
    );
    assert_eq!(
        outcome(
            &engine,
            Query {
                client_name: Some("Other"),
                ..q
            }
        ),
        "none"
    );
    assert_eq!(outcome(&engine, Query { tags: &[], ..q }), "none");
    assert_eq!(
        outcome(
            &engine,
            Query {
                name: "public.repeat.test",
                ..q
            }
        ),
        "none"
    );
    assert_eq!(ask(&engine, "invalid.test"), "none");
    assert_eq!(ask(&engine, "flag.test"), "block");
    assert_eq!(ask(&engine, "disabled.test"), "none");
    assert_eq!(ask(&engine, "last.test"), "192.0.2.4");
}

#[test]
fn client_prefixes_never_widen_and_literal_names_keep_their_escapes() {
    let (_dir, engine) = fixture(
        r"||names.test^$client=0.0.0.0/00|127.0.0.1/+8|127.0.0.1/032|127.0.0.1/33|a/b|D'esk|'D\esk'
||net.test^$client=127.0.0.1/8
||invalid.test^$ctag=~Other
||tags.test^$ctag=~user_admin|
",
    );
    let mut q = Query::new("names.test", RecordType::A);
    q.client_ip = Some("127.0.0.1".parse().unwrap());
    assert_eq!(outcome(&engine, q), "none");
    assert_eq!(
        outcome(
            &engine,
            Query {
                name: "net.test",
                ..q
            }
        ),
        "block"
    );
    for name in [
        "0.0.0.0/00",
        "127.0.0.1/+8",
        "127.0.0.1/032",
        "127.0.0.1/33",
        "a/b",
        "D'esk",
        r"D\esk",
    ] {
        q.client_name = Some(name);
        assert_eq!(outcome(&engine, q), "block", "{name}");
    }
    q.client_name = Some("Desk");
    assert_eq!(outcome(&engine, q), "none");
    assert_eq!(ask(&engine, "invalid.test"), "none");
    assert_eq!(ask(&engine, "tags.test"), "none");
}

#[test]
fn empty_and_important_rewrites_respect_exception_scope() {
    let (_dir, engine) = fixture(
        "||empty.test^$dnsrewrite\n\
         ||error.test^$dnsrewrite=nxdomain;A;bad\n\
         ||mixed.test^$dnsrewrite=noerror;a;192.0.2.5\n\
         ||mixed.test^$dnsrewrite=192.0.2.6,important\n\
         @@||mixed.test^$dnsrewrite=NOERROR;;\n\
         @@||cancel.mixed.test^$dnsrewrite=,important\n\
         ||strong.test^$dnsrewrite=192.0.2.7,important\n\
         @@||strong.test^$dnsrewrite=192.0.2.7\n\
         @@||cancel.strong.test^$dnsrewrite=192.0.2.7,important\n",
    );
    assert_eq!(ask(&engine, "empty.test"), "NOERROR");
    assert_eq!(ask(&engine, "error.test"), "NXDOMAIN");
    assert_eq!(ask(&engine, "mixed.test"), "192.0.2.6");
    assert_eq!(ask(&engine, "cancel.mixed.test"), "none");
    assert_eq!(ask(&engine, "strong.test"), "192.0.2.7");
    assert_eq!(ask(&engine, "cancel.strong.test"), "none");
}

#[test]
fn txt_decodes_dns_octets_but_exceptions_compare_spelling() {
    let (_dir, engine) = fixture(
        r"||octets.test^$dnsrewrite=noerror;tXt;A\000\255\123\,\$\\
||text.test^$dnsrewrite=NOERROR;TXT;a\032b
@@||text.test^$dnsrewrite=NOERROR;TXT;a b
@@||cancel.text.test^$dnsrewrite=NOERROR;TXT;a\032b
",
    );
    for (name, expected) in [
        ("octets.test", b"A\x00\xff{,$\\".as_slice()),
        ("text.test", b"a b"),
    ] {
        let q = Query::new(name, RecordType::TXT);
        let Decision::Rewrite {
            answer: Answer::Records(records),
            ..
        } = engine.lookup(&q).unwrap()
        else {
            panic!("missing TXT answer for {name}");
        };
        assert!(matches!(&*records[0], RewriteRecord::Txt(txt) if txt.as_bytes() == expected));
    }
    assert_eq!(
        outcome(&engine, Query::new("cancel.text.test", RecordType::TXT)),
        "none"
    );
}
