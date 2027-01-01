use super::*;
use crate::config::{self, EditError::ReadOnly, Prepared, publish_edit as publish, stage_edit};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

const CURRENT: &str = "schema_version: 35
http:
  address: 0.0.0.0:3000
  vendor: unchanged
dns:
  bind_hosts: [0.0.0.0]
  port: 3053
  upstream_dns: ['127.0.0.1:5353']
  cache_enabled: false
filtering: {rewrites: [{domain: example.test, answer: 192.0.2.1}]}
filters: [{id: 42, enabled: false, name: Builtin, url: 'https://example.test/hidden'}]
";
const LEGACY: &str = "schema_version: 14
bind_host: 0.0.0.0
bind_port: 3000
dns: {upstream_dns: ['127.0.0.1:5353'], statistics_interval: 1, cache_enabled: false}
";

fn fixture(text: &str) -> (tempfile::TempDir, Paths) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths {
        platform: crate::vendors::Platform::GlInet,
        config: dir.path().join("config.yaml"),
        work: dir.path().into(),
        scratch: dir.path().join("scratch"),
    };
    fs::write(&paths.config, text).unwrap();
    fs::set_permissions(&paths.config, fs::Permissions::from_mode(0o644)).unwrap();
    (dir, paths)
}

fn change(
    paths: &Paths,
    live: &Prepared,
    mut body: Value,
) -> Result<Option<(Prepared, String)>, EditError> {
    body["revision"] = editor::token(live.revision.unwrap()).into();
    stage_edit(paths, live, body.to_string().as_bytes())
}

#[test]
fn firmware_api_stays_separate_from_optional_compatibility() {
    let text = CURRENT.replace("  vendor: unchanged", "  agh_api: true");
    let (_dir, paths) = fixture(&text);
    let live = config::prepare(&paths, None).unwrap();
    assert!(live.policy.agh.is_none());
    assert!(!live.bind.web.requires_local_login());
}

#[tokio::test]
async fn explicit_saves_round_trip_on_both_layouts() {
    for text in [CURRENT, LEGACY] {
        let (_dir, paths) = fixture(text);
        let path = &paths.config;
        let original = config::prepare(&paths, None).unwrap();
        let rev = original.revision.unwrap();
        let output: Value = serde_json::from_slice(&settings(&paths, rev, false).unwrap()).unwrap();
        assert_eq!(output["cache_size"], 0);
        assert_eq!(output["refresh_on_startup"], true);
        assert_eq!(output["user_rules"], json!([]));
        assert!(!output.to_string().contains("hidden"));
        assert!(
            change(&paths, &original, json!({"protection_enabled":true}))
                .unwrap()
                .is_none()
        );
        assert_eq!(fs::read_to_string(path).unwrap(), text);
        let patch = json!({
            "cache_size":4096, "blocked_response_ttl":31, "user_rules":["||example.org^"],
            "history":{"queries":8}, "refresh_on_startup":false
        });
        let (mut candidate, raw) = change(&paths, &original, patch).unwrap().unwrap();
        assert!(raw.contains("adwardo:"));
        assert_eq!(
            decode(&raw, false, false).unwrap().1.refresh_on_startup,
            Some(false)
        );
        if text == CURRENT {
            assert!(raw.contains("  address: 0.0.0.0:3000\n  vendor: unchanged"));
            assert!(raw.contains("  bind_hosts: [0.0.0.0]\n  port: 3053\n"));
            assert!(raw.contains("rewrites: [{domain: example.test, answer: 192.0.2.1}]"));
        } else {
            assert!(raw.contains("bind_port: 3000\n"));
            assert!(!raw.contains("filtering:"));
        }
        assert_eq!(fs::read_to_string(path).unwrap(), text);
        candidate.commit().await.unwrap();
        publish(&paths, rev, &raw).unwrap();
        let before = fs::metadata(path).unwrap();
        assert_eq!(before.mode() & 0o777, 0o600);
        let files = fs::read_dir(&paths.work)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|file| file.is_file())
            .collect::<Vec<_>>();
        assert_eq!(files, std::slice::from_ref(path));
        let active = config::prepare(&paths, None).unwrap();
        assert_eq!(active.settings.cache_size, 4096);
        assert_eq!(active.settings.blocked_response_ttl, 31);
        assert!(active.policy.history.is_some());
        assert_eq!(
            active.revision.unwrap().as_ref(),
            candidate.revision.unwrap().as_ref()
        );
        assert!(config::check(&paths).is_ok());
        assert!(
            change(&paths, &active, json!({"cache_size":4096}))
                .unwrap()
                .is_none()
        );
        assert_eq!(fs::metadata(path).unwrap().ino(), before.ino());
        assert!(matches!(
            change(&paths, &active, json!({"upstream_dns":[]})),
            Err(Invalid)
        ));
        assert_eq!(fs::read_to_string(path).unwrap(), raw);
        assert!(matches!(settings(&paths, rev, false), Err(Conflict)));
        let reset = json!({
            "cache_size": 0, "blocked_response_ttl": 10, "user_rules": [],
            "history": {"queries": 0}
        });
        let (_, reset) = change(&paths, &active, reset).unwrap().unwrap();
        assert!(!reset.contains("example.org"));
        publish(&paths, active.revision.unwrap(), &reset).unwrap();
        assert_eq!(
            config::prepare(&paths, None).unwrap().settings.cache_size,
            0
        );
        assert_eq!(fs::read_to_string(path).unwrap(), reset);
        assert!(
            config::prepare(&paths, None)
                .unwrap()
                .policy
                .history
                .is_none()
        );
    }
}

fn save(paths: &Paths, changes: Value) -> String {
    let live = config::prepare(paths, None).unwrap();
    let (next, raw) = change(paths, &live, changes).unwrap().unwrap();
    publish(paths, live.revision.unwrap(), &raw).unwrap();
    let restarted = config::prepare(paths, None).unwrap();
    assert_eq!(
        next.revision.unwrap().as_ref(),
        restarted.revision.unwrap().as_ref()
    );
    raw
}

#[test]
fn factory_edit_preserves_the_port_lines_unknown_fields_and_list_cache() {
    let input = include_str!("../../../../../../validation/cases/glinet14.yaml").replace(
        "  id: 2",
        "  id: 2\n  vendor: {last: yesterday} # leave intact",
    );
    let (_dir, paths) = fixture(&input);
    let cache = paths.work.join("data/filters");
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("1.txt"), "||fixture.test^\n").unwrap();
    let raw = save(
        &paths,
        json!({
            "source":{"action":"update","index":1,"name":"New name"},
            "protection_enabled":false, "enable_dnssec":true,
            "blocked_response_ttl":45, "upstream_dns":["127.0.0.1:5353"]
        }),
    );
    for unchanged in [
        "bind_port: 3000\n",
        "  port: 3053\n",
        "  bind_hosts: [0.0.0.0]\n",
        "  vendor: {last: yesterday} # leave intact\n",
        "  querylog_file_enabled: false\n",
        "  url: https://example.invalid/disabled.txt\n",
        "  protection_enabled: false\n",
        "  blocked_response_ttl: 45\n",
    ] {
        assert!(raw.contains(unchanged), "{unchanged}");
    }
    assert!(!raw.contains("filtering:") && !raw.contains("adwardo:"));
    assert_eq!(
        fs::read_to_string(cache.join("1.txt")).unwrap(),
        "||fixture.test^\n"
    );
    let raw = save(&paths, json!({"source":{"action":"remove","index":0}}));
    assert!(raw.contains("vendor: {last: yesterday}"));
    assert!(!raw.contains("block.txt"));
}

#[test]
fn client_changes_preserve_unknown_values_and_untouched_profiles() {
    let first = "name: Desk, ids: [192.0.2.1], upstreams: ['127.0.0.1:5355'], vendor: {flag: true}, tags: [device_pc]";
    let other = "{name: Phone, ids: [192.0.2.2], uid: second, extra: [1, 2]}";
    for profiles in [
        format!("[{{{first}}}, {other}]\n"),
        format!(
            "\n    - {}\n    - {other}\n",
            first.replace(", ", "\n      ")
        ),
        format!("\r\n  - {{{first}}}\r\n  - {other}\r\n"),
    ] {
        let input = format!(
            "{CURRENT}clients:\n  runtime_sources: {{vendor: true}}\n  persistent: {profiles}tail: keep\n"
        );
        let (_dir, paths) = fixture(&input);
        let renamed = save(
            &paths,
            json!({"client":{"action":"save","index":0,
            "name":"Office","ids":["192.0.2.1"],"tags":[],"filtering":"on"}}),
        );
        assert!(renamed.contains(other));
        assert!(renamed.contains("vendor: {flag: true}"));
        assert!(renamed.contains("upstreams: ['127.0.0.1:5355']"));
        assert!(!renamed.contains("device_pc"));
        let added = save(
            &paths,
            json!({"client":{"action":"save","name":"New",
            "ids":["192.0.2.3"],"tags":[],"filtering":"inherit"}}),
        );
        assert!(added.contains(other) && added.contains("Office"));
        for index in [2, 0, 0] {
            let removed = save(&paths, json!({"client":{"action":"remove","index":index}}));
            assert!(removed.contains("runtime_sources: {vendor: true}"));
            assert!(removed.ends_with("tail: keep\n"));
        }
    }
}

#[test]
fn new_subscription_metadata_stays_in_adwardo_and_is_removed_with_the_source() {
    let input = CURRENT
        .replace("rewrites:", "filtering_enabled: false, rewrites:")
        .replace("id: 42", "id: 42, vendor: 'keep'");
    let (_dir, paths) = fixture(&input);
    let pin = "f".repeat(64);
    for allow in [true, false] {
        let added = save(
            &paths,
            json!({"source":{"action":"add","name":"New",
            "url":"https://list.test/deny","sha256":pin,"allowlist":allow},"history":{"queries":7}}),
        );
        let cfg = project(&added, false, false).unwrap();
        let list = if allow {
            &cfg.whitelist_filters[0]
        } else {
            &cfg.filters[1]
        };
        assert_eq!(list.subscribe, Some(true));
        assert_eq!(list.sha256.as_ref(), Some(&pin));
        assert!(!added.contains("\"subscribe\""));
        assert!(added.contains("vendor: 'keep'"));
        let removed = save(&paths, json!({"source":{"action":"remove","index":1}}));
        assert!(!removed.contains(&pin) && !removed.contains("list.test"));
        assert!(removed.contains("vendor: 'keep'"));
        assert_eq!(project(&removed, false, false).unwrap().history.queries, 7);
    }
    let renamed = save(
        &paths,
        json!({"source":{"action":"update","index":0,"name":"Renamed"}}),
    );
    assert!(renamed.contains("vendor: 'keep'"));
    assert!(renamed.contains("url: 'https://example.test/hidden'"));
}

#[test]
fn access_saves_and_refresh_detect_external_edits_even_to_unknown_settings() {
    let (_dir, paths) = fixture(CURRENT);
    let live = config::prepare(&paths, None).unwrap();
    let rev = live.revision.unwrap();
    let body = br#"{"blocked_hosts":["one.test"]}"#;
    let (_, raw) = change(&paths, &live, json!({"cache_size":4096}))
        .unwrap()
        .unwrap();
    let other = CURRENT.replace("unchanged", "changed");
    fs::write(&paths.config, &other).unwrap();
    assert_eq!(publish(&paths, rev, &raw), Err(Conflict));
    let save = |rev, body: &[u8]| config::save_access(paths.platform, &paths.config, rev, body);
    assert!(matches!(save(rev, body), Err(Conflict)));
    assert!(matches!(
        config::refresh_lists(&paths, &live, None),
        Err(Conflict)
    ));
    assert!(matches!(
        change(&paths, &live, json!({"cache_size":0})),
        Err(Conflict)
    ));
    assert_eq!(fs::read_to_string(&paths.config).unwrap(), other);
    fs::write(&paths.config, CURRENT).unwrap();
    save(rev, body).unwrap().unwrap();
    let active = config::prepare(&paths, None).unwrap();
    let access: Value = serde_json::from_slice(&active.policy.access_list).unwrap();
    assert_eq!(access["blocked_hosts"], json!(["one.test"]));
    assert!(save(active.revision.unwrap(), body).unwrap().is_none());
    save(active.revision.unwrap(), b"{}").unwrap().unwrap();
    let reset = fs::read_to_string(&paths.config).unwrap();
    assert!(reset.contains("vendor: unchanged"));
    assert!(
        project(&reset, false, false)
            .unwrap()
            .dns
            .blocked_hosts
            .is_empty()
    );
}

#[test]
fn invalid_extensions_and_ambiguous_subscription_ids_fail_closed() {
    for section in [
        "history: {queries: 7}",
        "adwardo: {unknown: true}",
        "adwardo: {history: {unknown: true}}",
        "adwardo: {history: {queries: 5000}}",
        "adwardo: {subscriptions: [{id: 2}]}",
        "adwardo: {subscriptions: [{id: 42}, {id: 42}]}",
        "adwardo: {subscriptions: [{id: 42}]}\nwhitelist_filters: [{id: 42, enabled: false, url: local}]",
    ] {
        let (_dir, paths) = fixture(&format!("{CURRENT}{section}\n"));
        assert!(config::prepare(&paths, None).is_err(), "{section}");
    }
}

#[test]
fn unsafe_targets_and_oversize_changes_never_replace_the_original() {
    let (_dir, mut paths) = fixture(CURRENT);
    let live = config::prepare(&paths, None).unwrap();
    let rev = live.revision.unwrap();
    let path = paths.config.clone();
    let other = paths.work.join("other.yaml");
    fs::rename(&path, &other).unwrap();
    for hard in [true, false] {
        if hard {
            fs::hard_link(&other, &path).unwrap();
        } else {
            symlink(&other, &path).unwrap();
        }
        assert_eq!(publish(&paths, rev, "bad"), Err(ReadOnly));
        fs::remove_file(&path).unwrap();
    }
    paths.config = other.clone();
    assert_eq!(publish(&paths, rev, "bad"), Err(ReadOnly));
    fs::rename(other, &path).unwrap();
    paths.config = path.clone();
    for mode in [0o400, 0o666] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(publish(&paths, rev, "bad"), Err(ReadOnly));
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), CURRENT);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let padded = format!(
        "{CURRENT}#{}",
        "x".repeat(MAX_CONFIG as usize - CURRENT.len() - 1)
    );
    fs::write(&path, &padded).unwrap();
    let live = config::prepare(&paths, None).unwrap();
    assert!(matches!(
        change(&paths, &live, json!({"history":{"queries":8}})),
        Err(Invalid)
    ));
    assert_eq!(fs::read_to_string(&path).unwrap(), padded);
}
