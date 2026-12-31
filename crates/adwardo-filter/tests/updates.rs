#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

use adwardo_filter::{
    Decision, Engine, Error, ListChecker, ListKind, Notice, Query, RecordType, estimated_memory,
};

fn ask(engine: &Engine, name: &str) -> Decision {
    engine.lookup(&Query::new(name, RecordType::A)).unwrap()
}

#[test]
fn final_exception_is_active_without_a_newline_and_outlives_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    let prefix = "! comment\r\n||yard.test^\r\n";
    let last = "@@||orchard.yard.test^";
    let text = format!("{prefix}{last}");
    let update = engine.replace(7, ListKind::Block, text.as_bytes()).unwrap();
    assert_eq!(update.stats.final_mask_without_newline, Some(3));
    let Decision::Allow(source) = ask(&engine, "orchard.yard.test") else {
        panic!("lost last rule");
    };
    assert_eq!(source.offset as usize, prefix.len());
    assert_eq!(source.generation, update.stats.generation);
    assert_eq!(source.kind, ListKind::Block);
    assert_eq!(source.id, 7);
    engine
        .replace(7, ListKind::Block, prefix.as_bytes())
        .unwrap();
    assert!(matches!(
        ask(&engine, "orchard.yard.test"),
        Decision::Block(_)
    ));
    engine.remove(7).unwrap();
    assert_eq!(ask(&engine, "orchard.yard.test"), Decision::None);
    drop(engine);
    assert_eq!(source.text.as_ref(), last);
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn offline_notice_only_marks_accepted_final_masks_in_files() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    for (kind, last, expected) in [
        (ListKind::Block, "||last.test^", Some(2)),
        (ListKind::Allow, "  ||last.test^ ", Some(2)),
        (ListKind::Block, "||last.test^$important", Some(2)),
        (ListKind::Custom, "||last.test^", None),
        (ListKind::Block, "||last.test^\r\n", None),
        (ListKind::Block, "||last.test^\n! end", None),
        (ListKind::Block, "0.0.0.0 last.test", None),
        (ListKind::Block, "||last.test^$unknown", None),
    ] {
        let input = format!("||first.test^\n{last}");
        let update = engine.replace(7, kind, input.as_bytes()).unwrap();
        assert_eq!(update.stats.final_mask_without_newline, expected, "{last}");
        assert_eq!(
            update.stats.counts.invalid,
            u64::from(last.ends_with("$unknown"))
        );
    }
}

#[test]
fn offline_bare_name_notice_tracks_only_accepted_substring_differences() {
    let input = "! header\n\
                 one.z\r\n\
                 One.z\n\
                 _chat._tcp.office.test\n\
                 room.t2\nroom.12\nroom.2t\nfloor.ab_cd\nlab_name.test\n\
                 label.-lab.test\nsite.lab-.test\na.xn--ab\n\
                 one.zz\none.zone\nPlAiN.example\ndesk\nroom4a\na.xn--p1ai\nfloor.b-c\n\
                 a.t-1.example\ntag.a.bz\na.t2t\n_u\n\
                 0.0.0.0 one.z\n127.0.0.1 one.z _sip._tcp.test\n\
                 198.51.100.7\n2001:db8::7\n\
                 |one.z|\n||one.z^\n@@||one.z^\none.z*\none.z$dnstype=A\n\
                 one.z$badfilter\n# one.z\none.z # comment\none..z\n  padded.z  ";
    for kind in [ListKind::Block, ListKind::Custom, ListKind::Allow] {
        let report = ListChecker::default()
            .check(7, kind, input.as_bytes())
            .unwrap();
        let expected = (2..=12)
            .chain([input.lines().count() as u64])
            .map(|line| (line, Notice::ExactBareName))
            .collect::<Vec<_>>();
        assert_eq!(report.notices, expected);
        assert_eq!(report.counts.invalid, 2);
        assert_eq!(
            report.estimated_memory,
            estimated_memory(input.as_bytes()).unwrap()
        );
    }
    let repeated = "one.z\n".repeat(20);
    let report = ListChecker::default()
        .check(0, ListKind::Custom, repeated.as_bytes())
        .unwrap();
    assert_eq!(report.notices.len(), 16);
    assert_eq!(report.counts.accepted, 20);
}

#[test]
fn offline_scan_agrees_with_install_and_only_warns_on_parsed_escapes() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    let text = r"! /^\141d\./
/^\x61d\.hex\.test$/
@@/^\141d\.oct\.test$/
/^\x{61}d\.braces\.test$/
/^\Q\x61\E\.quoted\.test$/
/^\\141d\.literal\.test$/
/^\x61d\.off\.test$/$badfilter
/^\xZZ\.invalid\.test$/
0.0.0.0 a b c
||last.test^";
    let report = ListChecker::default()
        .check(7, ListKind::Block, text.as_bytes())
        .unwrap();
    assert_eq!(
        report.notices,
        [(2, Notice::NumericEscape), (3, Notice::NumericEscape)]
    );
    assert_eq!(report.counts.accepted, 8);
    assert_eq!(report.counts.invalid, 1);
    assert_eq!(report.final_mask_without_newline, Some(10));
    assert_eq!(
        report.estimated_memory,
        estimated_memory(text.as_bytes()).unwrap()
    );
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    let installed = engine.replace(7, ListKind::Block, text.as_bytes()).unwrap();
    assert_eq!(report.counts, installed.stats.counts);
    assert_eq!(
        report.final_mask_without_newline,
        installed.stats.final_mask_without_newline
    );
}

#[test]
fn offline_cname_notice_uses_the_effective_target_only() {
    let text = "||unicode.test^$dnsrewrite=NOERROR;CNAME;bücher.test\n\
                ||idna.test^$dnsrewrite=xn--bcher-kva.test\n\
                ||replaced.test^$dnsrewrite=bücher.test,dnsrewrite=ascii.test\n\
                ||reverse.test^$dnsrewrite=NOERROR;PTR;bücher.test\n\
                @@||exception.test^$dnsrewrite=bücher.test\n\
                ||scoped.test^$dnstype=A,dnsrewrite=bücher.test\n\
                ||invalid.test^$dnsrewrite=bücher.test,unknown";
    let mut checker = ListChecker::default();
    let report = checker.check(0, ListKind::Custom, text.as_bytes()).unwrap();
    assert_eq!(
        report.notices,
        [(1, Notice::NonAsciiCname), (6, Notice::NonAsciiCname)]
    );
    assert_eq!(report.counts.invalid, 1);
    assert_eq!(report.final_mask_without_newline, None);
    let allow = checker.check(3, ListKind::Allow, text.as_bytes()).unwrap();
    assert!(allow.notices.is_empty());
}

#[test]
fn offline_overlaps_require_a_shared_name_and_different_targets() {
    let literal = "||stop.code4.trial.test^$dnsrewrite=two.test\n";
    let wild = "||st*p.code4.trial.test^$dnsrewrite=one.test\n";
    for (first, last) in [(literal, wild), (wild, literal)] {
        let mut checker = ListChecker::default();
        let other = format!("! input\r\n{first}");
        let a = checker.check(9, ListKind::Block, other.as_bytes()).unwrap();
        assert!(a.notices.is_empty());
        let b = checker.check(0, ListKind::Custom, last.as_bytes()).unwrap();
        assert_eq!(
            b.notices,
            [(
                1,
                Notice::CompetingCname {
                    other_id: 9,
                    other_line: 2
                }
            )]
        );
    }
    let rules = format!(
        "{literal}\
            ||stop.code3.trial.test^$dnsrewrite=one.test\n\
            ||code4.trial.test^$dnsrewrite=parent.test\n\
            ||st*p.code4.trial.test^$dnsrewrite=TWO.test\n\
            ||stop.code4.trial.test^$dnsrewrite=stop.code4.trial.test\n\
            ||st*p.code4.trial.test^$dnsrewrite=one.test,client=Desk\n\
            ||st*p.code4.trial.test^$dnsrewrite=one.test,dnstype=AAAA\n\
            @@||st*p.code4.trial.test^$dnsrewrite=one.test"
    );
    let report = ListChecker::default()
        .check(8, ListKind::Block, rules.as_bytes())
        .unwrap();
    assert!(report.notices.is_empty(), "{report:?}");
}

#[test]
fn offline_bulk_aliases_leave_room_for_later_custom_rules() {
    let rules: String = (0..1009)
        .map(|i| format!("||n{i}.test^$dnsrewrite=one.test\n"))
        .collect();
    let mut checker = ListChecker::default();
    let first = checker
        .check(59, ListKind::Block, rules.as_bytes())
        .unwrap();
    assert!(first.notices.is_empty());
    let last = checker
        .check(
            0,
            ListKind::Custom,
            b"||n100*8.test^$dnsrewrite=two.test\n".as_slice(),
        )
        .unwrap();
    assert_eq!(
        last.notices,
        [(
            1,
            Notice::CompetingCname {
                other_id: 59,
                other_line: 1009
            }
        )]
    );
    assert!(!checker.overlap_limited);
}

#[test]
fn offline_checks_bound_notices_without_losing_rejections_or_final_lines() {
    let mut checker = ListChecker::default();
    let text = format!(
        "{}{}{}||last.test^",
        "||*.ok.test^$dnsrewrite=one.test\n".repeat(129),
        "||alias.test^$dnsrewrite=bücher.test\n".repeat(25),
        "||bad.test^$unknown\n".repeat(20)
    );
    let report = checker.check(7, ListKind::Block, text.as_bytes()).unwrap();
    assert!(checker.overlap_limited);
    assert_eq!(report.notices.len(), 16);
    assert_eq!(report.counts.invalid, 20);
    assert_eq!(report.counts.diagnostics.len(), 16);
    assert_eq!(report.final_mask_without_newline, Some(175));
    let custom = checker
        .check(0, ListKind::Custom, b"/^\\x61/".as_slice())
        .unwrap();
    assert_eq!(custom.notices, [(1, Notice::NumericEscape)]);
    let mut fresh = ListChecker::default();
    let large = "||mask*.test^$dnsrewrite=one.test\n".repeat(8193);
    assert!(matches!(
        fresh.check(2, ListKind::Block, large.as_bytes()),
        Err(Error::Limit("complex rules"))
    ));
    assert!(!fresh.overlap_limited);
    let next = fresh
        .check(
            2,
            ListKind::Block,
            b"||masked.test^$dnsrewrite=two.test\n".as_slice(),
        )
        .unwrap();
    assert!(next.notices.is_empty());
}

#[test]
fn exact_comparison_covers_common_prefix_truncation_and_kind() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    let common = format!("{}fixed.test\n", "! header\n".repeat(8192));
    let full = format!("{common}changed.test\n");
    let first = engine.replace(1, ListKind::Block, full.as_bytes()).unwrap();
    let second = engine.replace(1, ListKind::Block, full.as_bytes()).unwrap();
    assert!(first.changed);
    assert!(!second.changed);
    assert_eq!(first.stats, second.stats);
    let partial = engine
        .replace(1, ListKind::Block, common.as_bytes())
        .unwrap();
    assert!(partial.changed);
    assert_eq!(ask(&engine, "changed.test"), Decision::None);
    assert!(matches!(ask(&engine, "fixed.test"), Decision::Block(_)));
    let next = engine
        .replace(1, ListKind::Allow, common.as_bytes())
        .unwrap();
    assert!(next.changed);
    assert!(matches!(ask(&engine, "fixed.test"), Decision::Allow(_)));
    let appended = engine.replace(1, ListKind::Allow, full.as_bytes()).unwrap();
    assert!(appended.changed);
    assert!(matches!(ask(&engine, "changed.test"), Decision::Allow(_)));
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

struct Failed;

impl Read for Failed {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("simulated source failure"))
    }
}

#[test]
fn failed_io_invalid_content_and_resource_limits_do_not_publish() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    let update = engine
        .replace(9, ListKind::Block, b"keeper.test".as_slice())
        .unwrap();
    let source = ask(&engine, "keeper.test");
    for id in [9, 10] {
        let partial = b"unpublished.test\n".as_slice().chain(Failed);
        assert!(matches!(
            engine.replace(id, ListKind::Block, partial),
            Err(Error::Io(_))
        ));
    }
    assert!(matches!(
        engine.replace(9, ListKind::Allow, b"! empty\n# no rules".as_slice()),
        Err(Error::EmptyList(_))
    ));
    let too_many = "x*mask.test\n".repeat(8193);
    assert!(matches!(
        engine.replace(9, ListKind::Block, too_many.as_bytes()),
        Err(Error::Limit(_))
    ));
    assert_eq!(engine.stats().unwrap(), [update.stats]);
    assert_eq!(ask(&engine, "keeper.test"), source);
    assert_eq!(ask(&engine, "unpublished.test"), Decision::None);
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn regex_budget_allows_light_lists_and_preserves_them_on_overflow() {
    use std::fmt::Write;

    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    let mut list = String::new();
    for i in 0..256 {
        writeln!(list, r"/^ad[0-9]+\.r{i}\.test$/").unwrap();
    }
    assert!(estimated_memory(list.as_bytes()).unwrap() < 32 << 20);
    let active = engine.replace(1, ListKind::Block, list.as_bytes()).unwrap();
    assert_eq!(active.stats.patterns, 256);

    let oversized = "/^x[ab]{0,500}z$/\n".repeat(1024);
    assert!(matches!(
        estimated_memory(oversized.as_bytes()),
        Err(Error::Limit("regular expression memory"))
    ));
    assert!(matches!(
        engine.replace(1, ListKind::Block, oversized.as_bytes()),
        Err(Error::Limit("regular expression memory"))
    ));
    assert_eq!(engine.stats().unwrap(), [active.stats]);
    for name in ["ad1.r0.test", "ad9.r128.test", "ad5.r255.test"] {
        assert!(matches!(ask(&engine, name), Decision::Block(_)));
    }
    assert_eq!(ask(&engine, "ads.r255.test"), Decision::None);
    assert_eq!(ask(&engine, "xz"), Decision::None);
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn rejects_whole_malformed_lines_and_bounds_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    let invalid = [
        "||unknown.test^$important,unrecognized",
        "||broken.test^$client=~",
        "||broken.test^$ctag=~BadTag",
        "||broken.test^$dnstype=A|NOTATYPE",
        "||broken.test^$denyallow=one.test|",
        "||broken.test^$dnsrewrite=FORMERR",
        "||broken.test^$dnsrewrite=NOERROR;A;2001:db8::1",
        "||broken.test^$dnsrewrite=NOERROR;AAAA;192.0.2.1",
        "||broken.test^$dnsrewrite=NOERROR;CNAME;192.0.2.1",
        "||broken.test^$dnsrewrite=NOERROR;CNAME;target.test.",
        "||broken.test^$dnsrewrite=999.0.0.77",
        "||broken.test^$dnsrewrite=NOERROR;NS;ns.test",
        "||broken.test^$dnstype=invalid,dnstype=A",
        "||bad..label^",
        "0.0.0.0 bad..name.test café.test",
        "/[/",
        "/a{100000000}/",
        "/unclosed",
        "||foo.trail.test.^",
        "*",
        "@@*",
    ];
    let mut input = invalid.join("\n").into_bytes();
    input.extend_from_slice(b"\n\xff\xfe\n");
    input.extend(std::iter::repeat_n(b'a', 1024 * 1024));
    input.extend_from_slice(b"oversized.test\n");
    let expected = invalid.len() as u64 + 2;
    let Err(Error::EmptyList(counts)) = engine.replace(2, ListKind::Block, input.as_slice()) else {
        panic!("expected zero usable rules");
    };
    assert_eq!(counts.invalid, expected);
    assert_eq!(counts.unsupported, 2);
    assert_eq!(counts.diagnostics.len(), 16);
    assert_eq!(counts.diagnostics[0].line, 1);
    assert_eq!(counts.diagnostics[15].line, 16);
    assert!(engine.stats().unwrap().is_empty());
    input.extend_from_slice(b"# comment\n\ngood.test\n");
    let stats = engine
        .replace(2, ListKind::Block, input.as_slice())
        .unwrap()
        .stats;
    assert_eq!(stats.counts.invalid, expected);
    assert_eq!(stats.counts.unsupported, 2);
    assert_eq!(stats.counts.skipped, 2);
    assert_eq!(stats.counts.accepted, 1);
    assert!(matches!(ask(&engine, "good.test"), Decision::Block(_)));
    for host in [
        "alias.test",
        "broken.test",
        "unknown.test",
        "oversized.test",
    ] {
        assert_eq!(ask(&engine, host), Decision::None);
    }
}

#[test]
fn positional_reads_recover_long_alias_lines_and_ignore_input_file_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path().join("scratch")).unwrap();
    let path = dir.path().join("caller-owned");
    let names = (0..200)
        .map(|i| format!("name{i}.test"))
        .collect::<Vec<_>>()
        .join(" ");
    let text = format!("0.0.0.0 {names}\nnext.test");
    std::fs::write(&path, &text).unwrap();
    let update = engine
        .replace(1, ListKind::Block, std::fs::File::open(&path).unwrap())
        .unwrap();
    let fork = engine.fork().unwrap();
    std::fs::write(&path, "other.test").unwrap();
    assert_eq!(update.stats.indexed_names, 201);
    let Decision::Block(source) = ask(&engine, "name199.test") else {
        panic!("long hosts line truncated");
    };
    assert_eq!(source.text.as_ref(), text.lines().next().unwrap());
    assert_eq!(ask(&fork, "name199.test"), Decision::Block(source));
    assert!(matches!(ask(&engine, "next.test"), Decision::Block(_)));
    assert_eq!(ask(&engine, "other.test"), Decision::None);
    assert_eq!(ask(&fork, "other.test"), Decision::None);
}

#[test]
fn discarding_a_failed_group_preserves_live_lists_and_retained_sources() {
    let dir = tempfile::tempdir().unwrap();
    let live = Engine::open(dir.path()).unwrap();
    live.replace(1, ListKind::Block, b"old.test".as_slice())
        .unwrap();
    live.replace(2, ListKind::Allow, b"keep.test".as_slice())
        .unwrap();
    let before = live.stats().unwrap();
    let old = ask(&live, "old.test");
    let fork = live.fork().unwrap();
    let changed = fork
        .replace(1, ListKind::Block, b"new.test".as_slice())
        .unwrap();
    assert!(fork.remove(2).unwrap());
    assert_eq!(ask(&fork, "old.test"), Decision::None);
    assert_eq!(ask(&fork, "keep.test"), Decision::None);
    let Decision::Block(source) = ask(&fork, "new.test") else {
        panic!("missing replacement");
    };
    assert!(matches!(
        fork.replace(3, ListKind::Custom, b"! empty".as_slice()),
        Err(Error::EmptyList(_))
    ));
    drop(fork);

    assert_eq!(live.stats().unwrap(), before);
    assert_eq!(ask(&live, "old.test"), old);
    assert_eq!(ask(&live, "new.test"), Decision::None);
    assert!(matches!(ask(&live, "keep.test"), Decision::Allow(_)));
    let retry = live.fork().unwrap();
    let next = retry
        .replace(1, ListKind::Block, b"retry.test".as_slice())
        .unwrap();
    assert!(next.stats.generation > changed.stats.generation);
    assert_eq!(source.generation, changed.stats.generation);
    assert_eq!(&*source.text, "new.test");
}

#[test]
fn disabling_and_reenabling_shared_rules_is_local_to_each_fork() {
    let dir = tempfile::tempdir().unwrap();
    let live = Engine::open(dir.path()).unwrap();
    let rules = b"||plain.test^\n||pattern.test^$important";
    live.replace(1, ListKind::Block, rules.as_slice()).unwrap();
    let disabled = live.fork().unwrap();
    let overrides = b"||plain.test^$badfilter\n||pattern.test^$important,badfilter";
    disabled
        .replace(2, ListKind::Custom, overrides.as_slice())
        .unwrap();
    let restored = disabled.fork().unwrap();
    assert!(restored.remove(2).unwrap());
    for name in ["plain.test", "pattern.test"] {
        let original = ask(&live, name);
        assert!(matches!(original, Decision::Block(_)));
        assert_eq!(ask(&disabled, name), Decision::None);
        assert_eq!(ask(&restored, name), original);
    }
}

struct Pause {
    entered: Sender<()>,
    resume: Receiver<()>,
}

impl Read for Pause {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.entered.send(()).unwrap();
        self.resume.recv_timeout(Duration::from_secs(10)).unwrap();
        Ok(0)
    }
}

#[test]
fn readers_and_forks_see_the_old_snapshot_until_the_new_list_is_ready() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    engine
        .replace(1, ListKind::Block, b"first.test".as_slice())
        .unwrap();
    let (entered, waiting) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    thread::scope(|scope| {
        let input = b"second.test".as_slice().chain(Pause { entered, resume });
        let writer = scope.spawn(|| engine.replace(1, ListKind::Block, input).unwrap());
        waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(matches!(ask(&engine, "first.test"), Decision::Block(_)));
        assert_eq!(ask(&engine, "second.test"), Decision::None);
        let fork = engine.fork().unwrap();
        assert_eq!(ask(&fork, "first.test"), ask(&engine, "first.test"));
        let other = fork
            .replace(1, ListKind::Block, b"third.test".as_slice())
            .unwrap();
        release.send(()).unwrap();
        let update = writer.join().unwrap();
        assert!(update.changed);
        assert_ne!(update.stats.generation, other.stats.generation);
        assert_eq!(ask(&fork, "second.test"), Decision::None);
        assert!(matches!(ask(&fork, "third.test"), Decision::Block(_)));
        assert_eq!(ask(&engine, "third.test"), Decision::None);
    });
    assert!(matches!(ask(&engine, "second.test"), Decision::Block(_)));
    assert_eq!(ask(&engine, "first.test"), Decision::None);
    for i in 0..64 {
        engine
            .replace(1, ListKind::Block, format!("next{i}.test").as_bytes())
            .unwrap();
    }
    assert_eq!(engine.stats().unwrap().len(), 1);
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn short_and_extended_reads_stop_at_the_rule_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    let base = "0.0.0.0 boundary.test #";
    for len in [319, 320, 321, 8191, 8192] {
        let line = format!("{base}{}", "x".repeat(len - base.len()));
        for rest in ["", "\nnext.test"] {
            if len == 8192 && !rest.is_empty() {
                continue;
            }
            engine
                .replace(1, ListKind::Block, format!("{line}{rest}").as_bytes())
                .unwrap();
            let Decision::Block(source) = ask(&engine, "boundary.test") else {
                panic!("missing rule of length {len}");
            };
            assert_eq!(source.text.as_ref(), line);
        }
    }
}
