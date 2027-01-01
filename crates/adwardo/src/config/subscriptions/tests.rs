use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, symlink};
use std::thread;

use super::*;
use crate::config::{Paths, check, prepare};
use adwardo_filter::{Decision, Query, RecordType};

const TAG: &str = "ETag: \"abc\"\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n";

fn ok(body: &str) -> String {
    format!(
        "200 OK\r\n{TAG}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

struct Fixture {
    _dir: tempfile::TempDir,
    paths: Paths,
    listener: TcpListener,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            platform: crate::vendors::Platform::Native,
            config: dir.path().join("Adwardo.yaml"),
            scratch: dir.path().join("scratch"),
            work: dir.path().to_owned(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fixture = Self {
            _dir: dir,
            paths,
            listener,
        };
        fixture.configure("");
        fixture
    }

    fn configure(&self, extra: &str) {
        let url = format!(
            "http://{}/rules?private-token",
            self.listener.local_addr().unwrap()
        );
        fs::write(&self.paths.config, format!(
            "dns:\n  upstream_dns: [127.0.0.1:5353]\nfilters:\n  - id: 1\n    enabled: true\n    subscribe: true\n    url: '{url}'\n{extra}"
        ).replace("$URL", &url)).unwrap();
    }

    fn reply(&self, responses: Vec<String>) -> thread::JoinHandle<Vec<String>> {
        let listener = self.listener.try_clone().unwrap();
        thread::spawn(move || {
            responses
                .into_iter()
                .map(|response| {
                    let (mut client, _) = listener.accept().unwrap();
                    let mut head = String::new();
                    let mut reader = BufReader::new(&client);
                    while reader.read_line(&mut head).unwrap() > 0 && !head.ends_with("\r\n\r\n") {}
                    write!(client, "HTTP/1.1 {response}").unwrap();
                    head.to_ascii_lowercase()
                })
                .collect()
        })
    }

    fn dir(&self) -> PathBuf {
        self.paths.scratch.join("subscriptions")
    }

    fn files(&self) -> BTreeMap<String, u64> {
        fs::read_dir(self.dir())
            .unwrap()
            .map(|file| {
                let file = file.unwrap();
                (
                    file.file_name().into_string().unwrap(),
                    file.metadata().unwrap().ino(),
                )
            })
            .collect()
    }
}

fn lookup(engine: &Engine, name: &str) -> Decision {
    engine.lookup(&Query::new(name, RecordType::A)).unwrap()
}

#[tokio::test]
async fn glinet_requires_all_missing_filters_before_starting_and_preserves_stock_files() {
    let mut f = Fixture::new();
    let host = f.listener.local_addr().unwrap();
    let yaml = format!(
        "schema_version: 35\ndns: {{upstream_dns: [127.0.0.1:5353]}}\n\
         filters: [{{id: 1, enabled: true, url: 'http://{host}/block'}}]\n\
         whitelist_filters: [{{id: 2, enabled: true, url: 'http://{host}/allow?private-token'}}]\n"
    );
    fs::write(&f.paths.config, &yaml).unwrap();
    assert!(check(&f.paths).is_err());
    f.paths.platform = crate::vendors::Platform::GlInet;
    assert!(check(&f.paths).unwrap().lists.is_empty());
    assert!(!f.dir().exists());

    let requests = f.reply(vec![ok("blocked.test\n"), "503 Unavailable\r\n\r\n".into()]);
    let error = prepare(&f.paths, None).err().unwrap().to_string();
    assert!(
        error.contains("filter 2") && error.contains("503") && !error.contains("private-token")
    );
    requests.join().unwrap();
    assert!(f.files().is_empty());

    let requests = f.reply(vec![ok("blocked.test\n"), ok("allowed.test\n")]);
    let mut live = prepare(&f.paths, None).unwrap();
    requests.join().unwrap();
    live.commit().await.unwrap();
    assert!(matches!(
        lookup(&live.engine, "blocked.test"),
        Decision::Block(_)
    ));
    assert!(matches!(
        lookup(&live.engine, "allowed.test"),
        Decision::Allow(_)
    ));
    assert!(!f.paths.work.join("data").exists());
    assert_eq!(fs::read_to_string(&f.paths.config).unwrap(), yaml);

    // A stock cache added before SIGHUP takes precedence.
    let cache = f.paths.work.join("data/filters");
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("1.txt"), "firmware.test\n").unwrap();
    let requests = f.reply(vec!["304 Not Modified\r\n\r\n".into()]);
    let mut next = prepare(&f.paths, Some(&live)).unwrap();
    assert!(requests.join().unwrap()[0].starts_with("get /allow?"));
    next.commit().await.unwrap();
    assert!(!manifest(&f.dir()).unwrap().contains_key(&1));
    assert!(matches!(
        lookup(&next.engine, "firmware.test"),
        Decision::Block(_)
    ));
    assert_eq!(lookup(&next.engine, "blocked.test"), Decision::None);
    assert_eq!(
        fs::read_to_string(cache.join("1.txt")).unwrap(),
        "firmware.test\n"
    );
    assert!(!cache.join("2.txt").exists());
}

#[test]
fn glinet_rejects_bad_or_unavailable_offline_sources() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths {
        platform: crate::vendors::Platform::GlInet,
        config: dir.path().join("config.yaml"),
        scratch: dir.path().join("scratch"),
        work: dir.path().to_owned(),
    };
    let write = |source: &str| {
        fs::write(
            &paths.config,
            format!(
                "schema_version: 35\ndns: {{upstream_dns: [127.0.0.1:5353]}}\n\
                 filters: [{{id: 1, enabled: true, {source}}}]\n"
            ),
        )
        .unwrap();
    };
    for source in [
        "url: missing.txt",
        "url: 'http://lists.invalid/block'",
        "url: 'https://lists.invalid/block', subscribe: false",
        "url: 'https://lists.invalid/block', subscribe: null",
    ] {
        write(source);
        assert!(check(&paths).is_err(), "{source}");
    }
    write("url: 'https://lists.invalid/block'");
    assert!(check(&paths).unwrap().lists.is_empty());
    let cache = paths.work.join("data/filters");
    fs::create_dir_all(&cache).unwrap();
    symlink("missing.txt", cache.join("1.txt")).unwrap();
    assert!(check(&paths).is_err());
}

#[test]
fn rejects_unsafe_sources_and_bad_pins_offline() {
    for url in [
        "http://example.test/a",
        "http://localhost/b",
        "http://127.0.0.1@outside.test/",
        "https://user:pass@example.test/rules",
        "https://host:0",
        "file:///list",
        "https://host/#frag",
    ] {
        assert!(
            Source::new(1, ListKind::Block, url.into(), None).is_err(),
            "{url}"
        );
    }
    for url in ["https://example.test/rules?token", "http://[::1]:8080/a"] {
        Source::new(1, ListKind::Allow, url.into(), None).unwrap();
        assert!(Source::new(1, ListKind::Allow, url.into(), Some("g".repeat(64))).is_err());
    }
}

#[tokio::test]
async fn offline_check_restart_and_no_writes_on_unchanged_200_and_304() {
    let f = Fixture::new();
    assert!(check(&f.paths).unwrap().lists.is_empty());
    assert!(!f.dir().exists());

    let request = f.reply(vec![ok("ads.test\n")]);
    let mut live = prepare(&f.paths, None).unwrap();
    assert_eq!(live.interval.unwrap().as_secs(), 86400);
    assert!(!live.startup_refresh);
    assert!(live.list_times[&1].last_checked_ms.is_some());
    let updated = live.list_times[&1].last_updated_ms.unwrap();
    assert!(!request.join().unwrap()[0].contains("if-none-match"));
    assert!(!f.dir().join(CURRENT).exists());
    live.commit().await.unwrap();
    let initial = f.files();
    assert_eq!(initial.len(), 2);
    let meta = fs::read_to_string(f.dir().join(CURRENT)).unwrap();
    assert!(!meta.contains("private-token"));
    for response in ["304 Not Modified\r\n\r\n".to_owned(), ok("ads.test\n")] {
        let cached = prepare(&f.paths, None).unwrap();
        assert!(cached.startup_refresh);
        assert_eq!(cached.list_times[&1].last_checked_ms, None);
        let request = f.reply(vec![response]);
        let checked = cached.refresh(true).unwrap();
        assert!(std::sync::Arc::ptr_eq(&cached.engine, &checked.engine));
        assert_eq!(checked.list_times[&1].last_updated_ms, Some(updated));
        assert!(checked.list_times[&1].last_checked_ms.is_some());
        let headers = request.join().unwrap().remove(0);
        assert!(headers.contains("if-none-match: \"abc\""));
        assert!(headers.contains("if-modified-since: sun, 06 nov 1994 08:49:37 gmt"));
        assert_eq!(f.files(), initial);
    }
    drop(f.listener);
    assert_eq!(check(&f.paths).unwrap().lists[&1].counts.accepted, 1);
    let restarted = prepare(&f.paths, None).unwrap();
    assert!(matches!(
        lookup(&restarted.engine, "ads.test"),
        Decision::Block(_)
    ));
}

#[tokio::test]
async fn startup_rechecks_only_cached_subscriptions_and_respects_refresh_settings() {
    let f = Fixture::new();
    f.configure("filtering: {refresh_on_startup: false}\n");
    let request = f.reply(vec![ok("old.test\n")]);
    let mut live = prepare(&f.paths, None).unwrap();
    request.join().unwrap();
    live.commit().await.unwrap();
    let cached = prepare(&f.paths, None).unwrap();
    assert!(!cached.startup_refresh);
    assert!(cached.interval.is_some());
    for setting in ["filters_update_interval: 0", "protection_enabled: false"] {
        f.configure(&format!("filtering: {{{setting}}}\n"));
        let cached = prepare(&f.paths, None).unwrap();
        assert!(!cached.startup_refresh);
        assert!(cached.interval.is_none());
    }

    f.configure(
        "whitelist_filters:\n  - {id: 2, enabled: true, subscribe: true, url: '$URL/allow'}\n",
    );
    let request = f.reply(vec![ok("allowed.test\n"), ok("new.test\n")]);
    let mut mixed = prepare(&f.paths, None).unwrap();
    mixed.commit().await.unwrap();
    assert!(mixed.startup_refresh);
    let mut next = mixed.refresh(true).unwrap();
    next.commit().await.unwrap();
    let requests = request.join().unwrap();
    assert!(!requests[0].contains("if-none-match"));
    assert!(requests[1].contains("if-none-match"));
    assert_eq!(manifest(&f.dir()).unwrap().len(), 2);
    assert_eq!(lookup(&next.engine, "old.test"), Decision::None);
    assert!(matches!(
        lookup(&next.engine, "new.test"),
        Decision::Block(_)
    ));
    assert!(matches!(
        lookup(&next.engine, "allowed.test"),
        Decision::Allow(_)
    ));
}

#[tokio::test]
async fn failed_settings_publish_preserves_the_previous_offline_sources() {
    let f = Fixture::new();
    f.configure("  - {id: 2, enabled: true, subscribe: true, url: '$URL-second'}\nhttp: {address: 127.0.0.1:31080}\nusers: [{name: demo, password: '$HASH'}]\n");
    let raw = fs::read_to_string(&f.paths.config)
        .unwrap()
        .replace("$HASH", &bcrypt::hash("demo", 4).unwrap());
    fs::write(&f.paths.config, &raw).unwrap();
    let publisher = f.reply(vec![ok("first.test\n"), ok("second.test\n")]);
    let mut live = prepare(&f.paths, None).unwrap();
    publisher.join().unwrap();
    live.commit().await.unwrap();
    let cache = f.dir().join(CURRENT);
    let before = fs::metadata(&cache).unwrap().ino();
    drop(f.listener);
    let revision = live.revision.unwrap();
    let patch = serde_json::json!({
        "revision": crate::config::editor::token(revision),
        "source": {"action":"remove","index":0}
    });
    let (mut candidate, updated) =
        crate::config::stage_edit(&f.paths, &live, patch.to_string().as_bytes())
            .unwrap()
            .unwrap();
    candidate.commit().await.unwrap();
    fs::write(&f.paths.config, format!("{raw}\n")).unwrap();
    assert_eq!(
        crate::config::publish_edit(&f.paths, revision, &updated),
        Err(crate::config::EditError::Conflict)
    );
    let restored = prepare(&f.paths, None).unwrap();
    for domain in ["first.test", "second.test"] {
        assert!(matches!(
            lookup(&restored.engine, domain),
            Decision::Block(_)
        ));
    }
    assert_eq!(fs::metadata(&cache).unwrap().ino(), before);
}

#[tokio::test]
async fn offline_check_compares_cached_rules_with_custom_rules_without_refreshing() {
    let f = Fixture::new();
    f.configure("user_rules: ['||stop.cname.test^$dnsrewrite=literal.test']\n");
    let request = f.reply(vec![ok(
        "! comment\n||st*p.cname.test^$dnsrewrite=wild.test\n",
    )]);
    let mut live = prepare(&f.paths, None).unwrap();
    request.join().unwrap();
    live.commit().await.unwrap();
    let files = f.files();
    let reports = check(&f.paths).unwrap();
    assert_eq!(
        reports.lists[&1].notices,
        [(
            2,
            adwardo_filter::Notice::CompetingCname {
                other_id: 0,
                other_line: 1
            }
        )]
    );
    assert_eq!(files, f.files());
}

#[tokio::test]
async fn multi_list_failure_keeps_both_old_files_and_reclaims_interrupted_writes() {
    let f = Fixture::new();
    f.configure("whitelist_filters:\n  - id: 2\n    enabled: true\n    subscribe: true\n    url: '$URL/allow'\nfiltering:\n  filters_update_interval: 0\n");
    let requests = f.reply(vec![ok("old.test\n"), ok("allowed.test\n")]);
    let mut live = prepare(&f.paths, None).unwrap();
    requests.join().unwrap();
    assert_eq!(live.interval, None);
    live.commit().await.unwrap();
    let initial = f.files();
    assert_eq!(initial.len(), 3);

    for bad in [
        "200 OK\r\nContent-Length: 100\r\n\r\nshort.test\n".to_owned(),
        ok("! empty\n"),
    ] {
        let requests = f.reply(vec![ok("new.test\n"), bad]);
        assert!(prepare(&f.paths, Some(&live)).is_err());
        requests.join().unwrap();
        assert_eq!(f.files(), initial);
        assert_eq!(lookup(&live.engine, "new.test"), Decision::None);
    }
    for prefix in ["meta-", "list-"] {
        temporary(&f.dir(), prefix).unwrap().keep().unwrap();
    }
    let unrelated = f.dir().join("list-keep");
    fs::write(&unrelated, "unrelated").unwrap();
    let restarted = prepare(&f.paths, None).unwrap();
    assert_eq!(f.files().len(), initial.len() + 1);
    assert!(unrelated.exists());
    assert!(matches!(
        lookup(&restarted.engine, "old.test"),
        Decision::Block(_)
    ));
    assert!(matches!(
        lookup(&restarted.engine, "allowed.test"),
        Decision::Allow(_)
    ));

    // A scheduled update must not absorb uncommitted YAML edits.
    fs::write(&f.paths.config, "broken").unwrap();
    let requests = f.reply(vec![ok("new.test\n"), ok("new-allow.test\n")]);
    let mut next = live.refresh(false).unwrap();
    requests.join().unwrap();
    next.commit().await.unwrap();
    assert_eq!(f.files().len(), 4);
    assert!(matches!(
        lookup(&live.engine, "old.test"),
        Decision::Block(_)
    ));
    assert_eq!(lookup(&next.engine, "old.test"), Decision::None);
    assert!(matches!(
        lookup(&next.engine, "new.test"),
        Decision::Block(_)
    ));
    assert!(matches!(
        lookup(&next.engine, "new-allow.test"),
        Decision::Allow(_)
    ));
}

#[tokio::test]
async fn validates_download_pin_and_cached_integrity() {
    let f = Fixture::new();
    let body = b"ads.test\n";
    let pin = hex(digest::digest(&SHA256, body)).to_uppercase();
    f.configure(&format!("    sha256: '{pin}'\n"));
    let request = f.reply(vec![
        "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nads.test\n\r\n0\r\n\r\n".to_owned(),
    ]);
    let mut live = prepare(&f.paths, None).unwrap();
    request.join().unwrap();
    live.commit().await.unwrap();
    let files = f.files();
    let request = f.reply(vec![ok("changed.test\n")]);
    assert!(
        live.refresh(false)
            .err()
            .unwrap()
            .to_string()
            .contains("SHA-256")
    );
    request.join().unwrap();
    assert_eq!(files, f.files());
    drop(live);
    let path = f.dir().join(&manifest(&f.dir()).unwrap()[&1].file);
    fs::write(&path, "tampered.test\n").unwrap();
    assert!(
        check(&f.paths)
            .err()
            .unwrap()
            .to_string()
            .contains("SHA-256")
    );
    fs::remove_file(&path).unwrap();
    let other = f.paths.work.join("other");
    fs::write(&other, body).unwrap();
    symlink(other, path).unwrap();
    assert!(check(&f.paths).is_err());
}

#[test]
fn rejects_incomplete_unconditional_or_unusable_responses_without_leaking_urls() {
    let f = Fixture::new();
    for response in [
        "304 Not Modified\r\n\r\n",
        "302 Found\r\nLocation: http://127.0.0.1:1\r\nContent-Length: 0\r\n\r\n",
        "206 Partial Content\r\nContent-Length: 9\r\n\r\nads.test\n",
        "200 OK\r\nContent-Length: 67108865\r\n\r\n",
        "200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: 9\r\n\r\nads.test\n",
        "200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 9\r\n\r\nads.test\n",
        "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nads.test\n\r\n",
        "200 OK\r\nConnection: close\r\n\r\nads.test\n",
    ] {
        let request = f.reply(vec![response.into()]);
        let error = prepare(&f.paths, None)
            .err()
            .unwrap_or_else(|| panic!("accepted {response}"));
        request.join().unwrap();
        assert!(!error.to_string().contains("private-token"));
        assert!(f.files().is_empty());
    }
}

#[tokio::test]
async fn failed_manifest_switch_discards_staging_and_excludes_another_writer() {
    let f = Fixture::new();
    let request = f.reply(vec![ok("ads.test\n")]);
    let mut next = prepare(&f.paths, None).unwrap();
    request.join().unwrap();
    let error = prepare(&f.paths, None).err().unwrap();
    assert!(error.to_string().contains("lock subscription"));
    fs::create_dir(f.dir().join(CURRENT)).unwrap();
    assert!(next.commit().await.is_err());
    assert_eq!(f.files().keys().collect::<Vec<_>>(), [CURRENT]);
}

#[tokio::test]
async fn interval_preserves_resolver_on_304_then_publishes_changes() {
    use std::sync::{Arc, RwLock};
    use std::time::Duration;
    use tokio::signal::unix::{SignalKind, signal};

    let f = Fixture::new();
    let requests = f.reply(vec![
        ok("old.test\n"),
        "304 Not Modified\r\n\r\n".into(),
        ok("new.test\n"),
    ]);
    let mut initial = prepare(&f.paths, None).unwrap();
    initial.commit().await.unwrap();
    initial.interval = Some(Duration::from_millis(25));
    let stats = Arc::default();
    let old = crate::build_resolver(&initial, &stats).await.unwrap();
    let (tx, edits) = tokio::sync::mpsc::channel(1);
    let control = Arc::new(crate::Control::new(
        initial.bind.clone(),
        initial.policy.clone(),
        stats,
        tx,
    ));
    let active = Arc::new(RwLock::new(old.clone()));
    let signal = signal(SignalKind::user_defined1()).unwrap();
    let job = tokio::spawn(crate::reloads(
        signal,
        f.paths.clone(),
        active.clone(),
        initial,
        control,
        edits,
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while Arc::ptr_eq(&old, &active.read().unwrap()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    job.abort();
    assert_eq!(check(&f.paths).unwrap().lists[&1].counts.accepted, 1);
    let next = prepare(&f.paths, None).unwrap();
    assert!(matches!(
        lookup(&next.engine, "new.test"),
        Decision::Block(_)
    ));
    assert_eq!(requests.join().unwrap().len(), 3);
}

#[tokio::test]
async fn paused_protection_reuses_verified_files_only_for_the_same_subscription() {
    let f = Fixture::new();
    let request = f.reply(vec![ok("||device.test^$dnsrewrite=192.0.2.7\n")]);
    let mut live = prepare(&f.paths, None).unwrap();
    request.join().unwrap();
    live.commit().await.unwrap();
    let initial = f.files();
    let pause = "filtering:\n  protection_enabled: false\n";
    f.configure(pause);
    let same = prepare(&f.paths, Some(&live)).unwrap();
    assert!(same.interval.is_none());
    assert_eq!(same.engine.stats().unwrap(), live.engine.stats().unwrap());
    f.configure(&format!("    sha256: '{}'\n{pause}", "0".repeat(64)));
    let changed = prepare(&f.paths, Some(&same)).unwrap();
    assert!(changed.engine.stats().unwrap().is_empty());
    assert_eq!(f.files(), initial);
}
