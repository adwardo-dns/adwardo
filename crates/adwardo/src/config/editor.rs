//! Native settings readout and revision-checked edits. The caller validates and
//! activates the entire candidate before serving queries with its settings.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hyper::body::Bytes;
use ring::digest::Digest;
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};

use super::{Client, Config, EditError, List, MAX_CONFIG, Source, parse, persistence};
use EditError::{Conflict, Invalid};

mod profiles;
pub(super) use profiles::output as client_output;
pub use profiles::read as read_clients;

pub(crate) fn token(revision: Digest) -> String {
    revision
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn current(path: &Path, revision: Digest) -> Result<(String, Config), EditError> {
    let raw = persistence::current(path, revision)?;
    let config = parse(&raw).map_err(|_| Conflict)?;
    Ok((raw, config))
}

fn lines(values: &[String]) -> Option<&[String]> {
    values
        .iter()
        .all(|line| !line.contains(['\n', '\r']))
        .then_some(values)
}

// A custom DoH path or query can contain a token. Hide the whole field so
// editing a visible subset cannot accidentally discard the remaining routes.
fn visible(servers: &[String]) -> Option<&[String]> {
    lines(servers)?
        .iter()
        .all(|value| {
            let value = value.trim();
            let address = value
                .strip_prefix("[/")
                .and_then(|s| s.split_once("/]"))
                .map_or(value, |(_, address)| address);
            !value.starts_with(['#', '!'])
                && (address == "#" || !address.contains(['#', '?', '@']))
                && address
                    .strip_prefix("https://")
                    .and_then(|s| s.split_once('/'))
                    .is_none_or(|(_, path)| path == "dns-query")
        })
        .then_some(servers)
}

#[derive(Serialize)]
pub(crate) struct ListKey {
    id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_text: Option<String>,
}

impl From<u64> for ListKey {
    fn from(id: u64) -> Self {
        // Keep the numeric API and give browsers a lossless key for large imported IDs.
        Self {
            id,
            id_text: (id >= 1 << 53).then(|| id.to_string()),
        }
    }
}

#[derive(Serialize)]
struct Filter {
    #[serde(flatten)]
    key: ListKey,
    name: String,
    enabled: bool,
    allowlist: bool,
}

#[derive(Serialize)]
struct Output<'a> {
    revision: String,
    protection_enabled: bool,
    filtering_enabled: bool,
    refresh_on_startup: bool,
    filters_update_interval: u32,
    blocking_mode: &'a str,
    blocked_response_ttl: u32,
    history: crate::history::Settings,
    user_rules: Option<&'a [String]>,
    upstream_dns: Option<&'a [String]>,
    fallback_dns: Option<&'a [String]>,
    bootstrap_dns: Option<&'a [String]>,
    enable_dnssec: bool,
    aaaa_disabled: bool,
    refuse_any: bool,
    cache_size: usize,
    filters: Vec<Filter>,
    client_count: usize,
}

// Imported labels can repeat the private source or checksum.
pub(crate) fn visible_name(list: &List) -> &str {
    let Some(s) = list.name.as_deref() else {
        return "";
    };
    if !valid_label(s)
        || s.trim() == list.url.trim()
        || list
            .sha256
            .as_ref()
            .is_some_and(|pin| s.trim().eq_ignore_ascii_case(pin))
    {
        return "";
    }
    s
}

pub fn read(path: &Path, revision: Digest) -> Result<Bytes, EditError> {
    output(current(path, revision)?.1, revision)
}

pub(super) fn output(config: Config, revision: Digest) -> Result<Bytes, EditError> {
    let dns = config.dns;
    let filtering = config.filtering;
    let mut filters = Vec::with_capacity(config.filters.len() + config.whitelist_filters.len());
    for (allowlist, lists) in [(false, config.filters), (true, config.whitelist_filters)] {
        for list in lists {
            let visible = !visible_name(&list).is_empty();
            filters.push(Filter {
                key: list.id.into(),
                name: list.name.filter(|_| visible).unwrap_or_default(),
                enabled: list.enabled,
                allowlist,
            });
        }
    }
    // Serialize the borrowed rule list directly instead of duplicating every rule in a JSON tree.
    let result = Output {
        revision: token(revision),
        protection_enabled: filtering.protection_enabled.unwrap_or(true),
        filtering_enabled: filtering.filtering_enabled.unwrap_or(true),
        refresh_on_startup: filtering.refresh_on_startup.unwrap_or(true),
        filters_update_interval: filtering.filters_update_interval.unwrap_or(24),
        blocking_mode: filtering.blocking_mode.as_deref().unwrap_or("default"),
        blocked_response_ttl: filtering.blocked_response_ttl.unwrap_or(10),
        history: config.history,
        user_rules: lines(&config.user_rules),
        upstream_dns: visible(&dns.upstream_dns),
        fallback_dns: visible(&dns.fallback_dns),
        bootstrap_dns: visible(&dns.bootstrap_dns),
        enable_dnssec: dns.enable_dnssec,
        aaaa_disabled: dns.aaaa_disabled,
        refuse_any: dns.refuse_any.unwrap_or(true),
        cache_size: if dns.cache_enabled == Some(false) {
            0
        } else {
            dns.cache_size.unwrap_or(4 * 1024 * 1024)
        },
        filters,
        client_count: config.clients.persistent.len(),
    };
    serde_json::to_vec(&result)
        .map(Bytes::from)
        .map_err(|_| EditError::Storage)
}

// A field may be omitted. An explicit null is never a request to reset it.
struct Field<T>(Option<T>);

impl<T> Default for Field<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Field<T> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        T::deserialize(input).map(|value| Self(Some(value)))
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Input {
    revision: String,
    source: Field<SourceEdit>,
    client: Field<profiles::Edit>,
    protection_enabled: Field<bool>,
    filtering_enabled: Field<bool>,
    refresh_on_startup: Field<bool>,
    blocking_mode: Field<String>,
    blocked_response_ttl: Field<u32>,
    #[serde(deserialize_with = "history")]
    history: History,
    user_rules: Field<Vec<String>>,
    upstream_dns: Field<Vec<String>>,
    fallback_dns: Field<Vec<String>>,
    bootstrap_dns: Field<Vec<String>>,
    enable_dnssec: Field<bool>,
    aaaa_disabled: Field<bool>,
    refuse_any: Field<bool>,
    cache_size: Field<usize>,
}

// Index into the exact revision returned by read(), blocklists first.
// Disabled lists can share IDs and some imported IDs exceed JS integer precision.
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum SourceEdit {
    Add {
        name: String,
        url: String,
        allowlist: bool,
        sha256: Option<String>,
    },
    Update {
        index: usize,
        #[serde(default)]
        enabled: Field<bool>,
        #[serde(default)]
        name: Field<String>,
    },
    Remove {
        index: usize,
    },
}

fn valid_label(name: &str) -> bool {
    !name.trim().is_empty() && !name.chars().any(char::is_control) && !name.contains("://")
}

fn list_name(name: String) -> Result<String, EditError> {
    if !valid_label(&name) {
        return Err(Invalid);
    }
    Ok(name)
}

// Native YAML owns entire rows. A firmware writer must preserve unknown fields.
pub(super) trait Rows {
    fn source(
        &mut self,
        key: &'static str,
        lists: &[List],
        change: SourceChange,
    ) -> Result<(), EditError>;
    fn client(&mut self, clients: &[Client], change: ClientChange<'_>) -> Result<(), EditError>;
}

pub(super) enum SourceChange {
    Added,
    Updated(usize, Changes),
    Removed(usize, u64),
}

pub(super) enum ClientChange<'a> {
    Added,
    Updated(usize, &'a Client),
    Removed(usize),
}

#[derive(Default)]
struct NativeRows {
    root: Changes,
    clients: Changes,
}

impl Rows for NativeRows {
    fn source(
        &mut self,
        key: &'static str,
        lists: &[List],
        _: SourceChange,
    ) -> Result<(), EditError> {
        self.root.record(key, &lists)
    }
    fn client(&mut self, clients: &[Client], _: ClientChange<'_>) -> Result<(), EditError> {
        self.clients.record("persistent", &clients)
    }
}

fn edit_source(
    config: &mut Config,
    edit: SourceEdit,
    rows: &mut dyn Rows,
) -> Result<(), EditError> {
    let split = config.filters.len();
    let allowlist = match &edit {
        SourceEdit::Add { allowlist, .. } => *allowlist,
        SourceEdit::Update { index, .. } | SourceEdit::Remove { index } => *index >= split,
    };
    let (key, lists, other, start) = if allowlist {
        (
            "whitelist_filters",
            &mut config.whitelist_filters,
            &config.filters,
            split,
        )
    } else {
        ("filters", &mut config.filters, &config.whitelist_filters, 0)
    };
    let change = match edit {
        SourceEdit::Add {
            name, url, sha256, ..
        } => {
            let mut ids = BTreeSet::new();
            for list in lists.iter().chain(other) {
                if list.url == url {
                    return Err(Invalid);
                }
                ids.insert(list.id);
            }
            let id = (1..).find(|id| !ids.contains(id)).ok_or(Invalid)?;
            // Validate even when protection is paused and no download occurs.
            Source::validate(&url, sha256.as_deref()).map_err(|_| Invalid)?;
            lists.push(List {
                id,
                url,
                enabled: true,
                name: Some(list_name(name)?),
                subscribe: Some(true),
                sha256,
            });
            SourceChange::Added
        }
        SourceEdit::Update {
            index,
            enabled,
            name,
        } => {
            let list = lists.get_mut(index - start).ok_or(Invalid)?;
            let name = name.0.map(list_name).transpose()?;
            if enabled.0.is_none() && name.is_none() {
                return Err(Invalid);
            }
            let mut fields = Changes::default();
            fields.set("enabled", &mut list.enabled, enabled)?;
            fields.set("name", &mut list.name, Field(name.map(Some)))?;
            if fields.0.is_empty() {
                return Ok(());
            }
            SourceChange::Updated(index - start, fields)
        }
        SourceEdit::Remove { index } => {
            if index - start >= lists.len() {
                return Err(Invalid);
            }
            let removed = lists.remove(index - start);
            SourceChange::Removed(index - start, removed.id)
        }
    };
    rows.source(key, lists, change)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct History {
    queries: Field<usize>,
    max_age_seconds: Field<u32>,
    statistics: Field<bool>,
}

// Serde also accepts positional arrays for structs. Only named history keys
// may change retention and opt users into logging.
fn history<'de, D: Deserializer<'de>>(input: D) -> Result<History, D::Error> {
    struct Object;
    impl<'de> Visitor<'de> for Object {
        type Value = History;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("history object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            History::deserialize(MapAccessDeserializer::new(map))
        }
    }
    input.deserialize_map(Object)
}

#[derive(Default)]
pub(super) struct Changes(pub(super) BTreeMap<&'static str, String>);

impl Changes {
    pub(super) fn record(
        &mut self,
        key: &'static str,
        value: &impl Serialize,
    ) -> Result<(), EditError> {
        self.0
            .insert(key, serde_json::to_string(value).map_err(|_| Invalid)?);
        Ok(())
    }

    fn set<T: Serialize + PartialEq>(
        &mut self,
        name: &'static str,
        old: &mut T,
        new: Field<T>,
    ) -> Result<(), EditError> {
        if let Some(value) = new.0
            && *old != value
        {
            self.record(name, &value)?;
            *old = value;
        }
        Ok(())
    }

    fn option<T: Serialize + PartialEq>(
        &mut self,
        name: &'static str,
        old: &mut Option<T>,
        default: T,
        new: Field<T>,
    ) -> Result<(), EditError> {
        if let Some(value) = new.0
            && old.as_ref().unwrap_or(&default) != &value
        {
            self.record(name, &value)?;
            *old = Some(value);
        }
        Ok(())
    }
}

pub(super) fn patch(
    path: &Path,
    revision: Digest,
    body: &[u8],
) -> Result<Option<(Config, String)>, EditError> {
    let (mut raw, mut config) = current(path, revision)?;
    let mut rows = NativeRows::default();
    let changes = apply(&mut config, revision, body, &mut rows)?;
    if rows.root.0.is_empty()
        && rows.clients.0.is_empty()
        && changes.iter().all(|(_, set)| set.0.is_empty())
    {
        return Ok(None);
    }
    for (name, changes) in [("", rows.root), ("clients", rows.clients)]
        .into_iter()
        .chain(changes)
    {
        persistence::patch(&mut raw, name, changes.0)?;
    }
    if raw.len() as u64 > MAX_CONFIG {
        return Err(Invalid);
    }
    if parse(&raw).map_err(|_| Conflict)? != config {
        return Err(Conflict);
    }
    Ok(Some((config, raw)))
}

pub(super) fn apply(
    config: &mut Config,
    revision: Digest,
    body: &[u8],
    rows: &mut dyn Rows,
) -> Result<[(&'static str, Changes); 4], EditError> {
    if body.len() as u64 > MAX_CONFIG
        || body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
    {
        return Err(Invalid);
    }
    let input: Input = serde_json::from_slice(body).map_err(|_| Invalid)?;
    if input.revision.len() != 64 || !input.revision.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Invalid);
    }
    if input.revision != token(revision) {
        return Err(Conflict);
    }
    for entries in [
        &input.user_rules,
        &input.upstream_dns,
        &input.fallback_dns,
        &input.bootstrap_dns,
    ] {
        if entries
            .0
            .as_ref()
            .is_some_and(|values| lines(values).is_none())
        {
            return Err(Invalid);
        }
    }
    // A settings save must not silently skip a typo in newly edited rules.
    if let Some(rules) = &input.user_rules.0
        && !rules.is_empty()
        && *rules != config.user_rules
    {
        let report = adwardo_filter::ListChecker::default()
            .check(
                super::USER_RULES,
                adwardo_filter::ListKind::Custom,
                rules.join("\n").as_bytes(),
            )
            .map_err(|_| Invalid)?;
        if report.counts.invalid != 0 || report.counts.unsupported != 0 {
            return Err(Invalid);
        }
    }
    let mut root = Changes::default();
    if let Some(edit) = input.source.0 {
        edit_source(config, edit, rows)?;
    }
    root.set("user_rules", &mut config.user_rules, input.user_rules)?;

    if let Some(edit) = input.client.0 {
        edit.apply(&mut config.clients.persistent, rows)?;
    }

    let mut logging = Changes::default();
    let h = &mut config.history;
    logging.set("queries", &mut h.queries, input.history.queries)?;
    logging.set(
        "max_age_seconds",
        &mut h.max_age_seconds,
        input.history.max_age_seconds,
    )?;
    logging.set("statistics", &mut h.statistics, input.history.statistics)?;
    h.validate().map_err(|_| Invalid)?;

    let mut filtering = Changes::default();
    let f = &mut config.filtering;
    filtering.option(
        "protection_enabled",
        &mut f.protection_enabled,
        true,
        input.protection_enabled,
    )?;
    filtering.option(
        "filtering_enabled",
        &mut f.filtering_enabled,
        true,
        input.filtering_enabled,
    )?;
    filtering.option(
        "refresh_on_startup",
        &mut f.refresh_on_startup,
        true,
        input.refresh_on_startup,
    )?;
    filtering.option(
        "blocking_mode",
        &mut f.blocking_mode,
        "default".into(),
        input.blocking_mode,
    )?;
    filtering.option(
        "blocked_response_ttl",
        &mut f.blocked_response_ttl,
        10,
        input.blocked_response_ttl,
    )?;

    let mut dns = Changes::default();
    let d = &mut config.dns;
    dns.set("upstream_dns", &mut d.upstream_dns, input.upstream_dns)?;
    dns.set("fallback_dns", &mut d.fallback_dns, input.fallback_dns)?;
    dns.set("bootstrap_dns", &mut d.bootstrap_dns, input.bootstrap_dns)?;
    dns.set("enable_dnssec", &mut d.enable_dnssec, input.enable_dnssec)?;
    dns.set("aaaa_disabled", &mut d.aaaa_disabled, input.aaaa_disabled)?;
    dns.option("refuse_any", &mut d.refuse_any, true, input.refuse_any)?;
    if let Some(size) = input.cache_size.0
        && (size != 0 || d.cache_enabled != Some(false))
    {
        dns.option(
            "cache_enabled",
            &mut d.cache_enabled,
            true,
            Field(Some(true)),
        )?;
        dns.option(
            "cache_size",
            &mut d.cache_size,
            4 * 1024 * 1024,
            Field(Some(size)),
        )?;
    }

    Ok([
        ("", root),
        ("history", logging),
        ("filtering", filtering),
        ("dns", dns),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FILE_NAME;
    use persistence::revision;
    use serde_json::{Value, json};
    use std::fs;

    const BASE: &str = "dns:\n  upstream_dns: [127.0.0.1:5353]\n";

    fn patch(path: &Path, revision: Digest, body: &[u8]) -> Result<Option<String>, EditError> {
        Ok(super::patch(path, revision, body)?.map(|(_, raw)| raw))
    }

    fn body(raw: &str, mut input: Value) -> Vec<u8> {
        input["revision"] = token(revision(raw)).into();
        serde_json::to_vec(&input).unwrap()
    }

    #[test]
    fn read_reports_effective_values_without_credentials_paths_or_private_routes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(FILE_NAME);
        let raw = r#"
dns:
  upstream_dns: ["127.0.0.1", " [/lab.test/]https://dns.test/secret?token=secret "]
  fallback_dns: ["https://backup.test/dns-query"]
  bootstrap_dns: ["192.0.2.1"]
  cache_enabled: false
  cache_size: 4096
filters:
  - {id: 1, name: "Deny", url: /secret/path, enabled: true}
whitelist_filters:
  - {id: 2, name: 'Feed https://secret/list', url: 'https://secret/list', enabled: false, sha256: secret}
  - {id: 3, name: '/secret/file', url: '/secret/file', enabled: false}
  - {id: 4, name: secret, url: 'https://example.test/list', enabled: false, sha256: secret}
clients:
  persistent: [{name: secret, ids: ["192.0.2.123"]}]
users: [{name: secret, password: secret}]
user_rules: ["! comment", "||deny.test^"]
"#;
        fs::write(&path, raw).unwrap();
        let bytes = read(&path, revision(raw)).unwrap();
        assert!(!str::from_utf8(&bytes).unwrap().contains("secret"));
        let data: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            data,
            json!({
                "revision": token(revision(raw)),
                "protection_enabled": true, "filtering_enabled": true, "blocking_mode": "default",
                "refresh_on_startup":true, "filters_update_interval":24,
                "blocked_response_ttl": 10, "history": {"queries":0, "max_age_seconds":3600, "statistics":false},
                "upstream_dns":null, "fallback_dns":["https://backup.test/dns-query"],
                "bootstrap_dns":["192.0.2.1"], "enable_dnssec":false, "aaaa_disabled":false,
                "refuse_any":true, "cache_size":0, "client_count":1,
                "user_rules":["! comment", "||deny.test^"],
                "filters":[{"id":1, "name":"Deny", "enabled":true, "allowlist":false},
                           {"id":2, "name":"", "enabled":false, "allowlist":true},
                           {"id":3, "name":"", "enabled":false, "allowlist":true},
                           {"id":4, "name":"", "enabled":false, "allowlist":true}]
            })
        );
        for private in [
            " # secret",
            " ! secret",
            "https://host/dns-query?secret",
            " https://host/secret ",
            "[/zone/]https://host/secret",
            "1.1.1.1\n# secret",
        ] {
            assert!(visible(&[private.into()]).is_none(), "{private}");
        }
        assert!(
            visible(&[
                "[/zone/]#".into(),
                " [/test/]https://host/dns-query ".into()
            ])
            .is_some()
        );
        assert_eq!(
            patch(&path, revision(raw), &body(raw, json!({"cache_size":0}))).unwrap(),
            None
        );
        let next = patch(&path, revision(raw), &body(raw, json!({"cache_size":4096})))
            .unwrap()
            .unwrap();
        assert_eq!(
            next,
            raw.replace("cache_enabled: false", "cache_enabled: true")
        );
        assert_eq!(fs::read_to_string(path).unwrap(), raw);
    }

    #[test]
    fn client_edit_preserves_hidden_routes_and_metadata_without_returning_them() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(FILE_NAME);
        let raw = format!(
            "{BASE}clients:\n  persistent:\n    - name: Desk\n      ids: [192.0.2.7]\n      uid: hidden-id\n      use_global_blocked_services: true\n      upstreams_cache_size: 64KB\n      upstreams: ['https://dns.test/hidden-token']\n# retain\nusers: []\n"
        );
        fs::write(&path, &raw).unwrap();
        let rev = revision(&raw);
        let json = read_clients(&path, rev).unwrap();
        assert!(!str::from_utf8(&json).unwrap().contains("hidden"));
        let data: Value = serde_json::from_slice(&json).unwrap();
        let client = &data["clients"][0];
        assert_eq!(client["filtering"], "off");
        assert_eq!(client["upstreams_cache_size"], 65536);
        assert_eq!(client.get("upstreams"), Some(&Value::Null));
        let mut edit = json!({"action":"save", "name":"New desk", "index":0,
            "ids":["192.0.2.8"], "filtering":"inherit", "tags":["device_pc"]});
        let apply = |input| patch(&path, rev, &body(&raw, json!({"client": input})));
        let next = apply(edit.clone()).unwrap().unwrap();
        assert!(next.ends_with("# retain\nusers: []\n"));
        let cfg = parse(&next).unwrap();
        let changed = &cfg.clients.persistent[0];
        assert_eq!(changed.name, "New desk");
        assert_eq!(changed._uid.as_deref(), Some("hidden-id"));
        assert_eq!(changed._use_global_blocked_services, Some(true));
        assert_eq!(changed.upstreams, ["https://dns.test/hidden-token"]);
        assert!(changed.use_global_settings);
        edit["upstreams"] = json!([]);
        assert_eq!(apply(edit), Err(Invalid));
        assert_eq!(fs::read_to_string(path).unwrap(), raw);
    }

    #[test]
    fn source_edits_preserve_private_settings_and_choose_distinct_ids() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(FILE_NAME);
        let raw = format!(
            "{BASE}filters:\n  - {{id: 1, url: local.txt, enabled: true}}\nwhitelist_filters:\n  - id: 3\n    name: old\n    url: 'https://private.test/secret'\n    sha256: '{}'\n    subscribe: true\n    enabled: false\n# unrelated\nusers: []\n",
            "a".repeat(64)
        );
        let edit = |s: &str, source: Value| {
            fs::write(&path, s).unwrap();
            patch(&path, revision(s), &body(s, json!({"source":source})))
        };
        let add = json!({"action":"add", "name":"New", "url":"https://list.test/deny", "allowlist":false});
        let added = edit(&raw, add.clone()).unwrap().unwrap();
        let cfg = parse(&added).unwrap();
        assert_eq!(cfg.filters[0].subscribe, None);
        assert_eq!(cfg.filters[1].id, 2);
        assert_eq!(cfg.filters[1].subscribe, Some(true));
        assert!(added.ends_with(raw.split_once("whitelist_filters:").unwrap().1));
        let rename = json!({"action":"update", "index":2, "enabled":true, "name":"New name"});
        let updated = edit(&added, rename.clone()).unwrap().unwrap();
        let cfg = parse(&updated).unwrap();
        let list = &cfg.whitelist_filters[0];
        assert!(list.enabled);
        assert_eq!(list.name.as_deref(), Some("New name"));
        assert_eq!(list.url, "https://private.test/secret");
        assert_eq!(list.sha256, Some("a".repeat(64)));
        assert_eq!(edit(&updated, rename).unwrap(), None);
        for invalid in [
            add,
            json!({"action":"add","name":"Name","url":"/private/path","allowlist":true}),
            json!({"action":"add","name":"Name","url":"https://a.test/","sha256":"xyz","allowlist":false}),
            json!({"action":"remove","index":3}),
            json!({"action":"update","index":0,"url":"https://new.test/"}),
            json!({"action":"update","index":0,"enabled":null}),
            json!({"action":"update","index":0,"name":"https://secret.test"}),
            json!({"action":"update","index":0}),
            Value::Null,
        ] {
            assert_eq!(edit(&updated, invalid), Err(Invalid));
        }
        let removed = edit(&updated, json!({"action":"remove","index":2}))
            .unwrap()
            .unwrap();
        assert!(parse(&removed).unwrap().whitelist_filters.is_empty());
        assert!(removed.ends_with("# unrelated\nusers: []\n"));
    }

    #[test]
    fn edits_only_requested_fields_across_block_flow_and_json_documents() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(FILE_NAME);
        let edits = json!({
            "protection_enabled":false,"filtering_enabled":false,"blocking_mode":"nxdomain",
            "blocked_response_ttl":30, "history":{"queries":42, "statistics":true},
            "upstream_dns":["tcp://127.0.0.1:5354"], "fallback_dns":["192.0.2.1"],
            "bootstrap_dns":["192.0.2.2"], "aaaa_disabled":true, "enable_dnssec":true,
            "refuse_any":false, "cache_size":0,
            "user_rules":["||ads.test^", "!! quoted: \" # [a] \\ yes", "010"]
        });
        for raw in [
            BASE,
            "---\r\n# heading\r\ndns:\r\n  upstream_dns: [1.1.1.1]\r\n...\r\n",
            "dns: {upstream_dns: [1.1.1.1], cache_size: 20}\nhistory: {}\nfiltering: {}\n",
            "dns:\r\n  upstream_dns:\r\n    - 1.1.1.1\r\n  enable_dnssec: false\r\nuser_rules: [old.test]\r\n",
            r#"{"dns":{"upstream_dns":["1.1.1.1"],"refuse_any":true},"filtering":{"blocking_mode":"refused"},"user_rules":[]}"#,
            "# ü\nhistory: {max_age_seconds: 900, statistics: false}\ndns:\n  upstream_dns: [1.1.1.1] # keep\nfiltering:\n  blocking_mode: 'refused'\n  filters_update_interval: 0 # untouched\nusers: [{name: a, password: 'secret'}]\nuser_rules:\n  - old.test\n# end\n",
        ] {
            fs::write(&path, raw).unwrap();
            let next = patch(&path, revision(raw), &body(raw, edits.clone()))
                .unwrap_or_else(|e| panic!("{raw} {e:?}"))
                .unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), raw);
            if raw.starts_with('{') {
                serde_json::from_str::<Value>(&next).unwrap();
            }
            if raw.contains("\r\n") {
                assert!(!next.replace("\r\n", "").contains('\n'));
            }
            if raw.starts_with("# ü") {
                assert!(next.starts_with("# ü\n") && next.ends_with("# end\n"));
                assert!(next.contains("# keep\n"));
                assert!(next.contains("  filters_update_interval: 0 # untouched\nusers: [{name: a, password: 'secret'}]\n"));
                assert_eq!(parse(&next).unwrap().history.max_age_seconds, 900);
            }
            fs::write(&path, &next).unwrap();
            let actual: Value =
                serde_json::from_slice(&read(&path, revision(&next)).unwrap()).unwrap();
            for (key, value) in edits.as_object().unwrap() {
                if key == "history" {
                    assert_eq!(actual[key]["queries"], 42);
                    assert_eq!(actual[key]["statistics"], true);
                } else {
                    assert_eq!(&actual[key], value, "{key}");
                }
            }
            assert_eq!(
                patch(&path, revision(&next), &body(&next, edits.clone())).unwrap(),
                None
            );
        }
    }

    #[test]
    fn strict_sparse_edits_require_a_matching_revision_and_preserve_defaults() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(FILE_NAME);
        fs::write(&path, BASE).unwrap();
        let rev = revision(BASE);
        let defaults = json!({"protection_enabled": true, "filtering_enabled": true,
            "blocking_mode":"default", "blocked_response_ttl": 10, "refuse_any":true,
            "cache_size":4194304, "history":{"queries":0, "statistics":false},
            "enable_dnssec":false, "user_rules":[]});
        assert_eq!(patch(&path, rev, &body(BASE, defaults)).unwrap(), None);
        assert_eq!(patch(&path, rev, b"{}"), Err(Invalid));
        assert_eq!(patch(&path, rev, &body("stale", json!({}))), Err(Conflict));
        for part in [
            r#""protection_enabled":null"#,
            r#""history":null"#,
            r#""history":{"queries":2,"queries":3}"#,
            r#""history":[10,20,true]"#,
            r#""history":{"max_age_seconds":0}"#,
            r#""history":{"queries":4097}"#,
            r#""history":{"statistics":1}"#,
            r#""history":{"unknown":true}"#,
            r#""aaaa_disabled":true,"aaaa_disabled":false"#,
            r#""user_rules":["a\nb"]"#,
            r#""user_rules":["a\rb"]"#,
            r#""upstream_dns":[1]"#,
            r#""filters":[]"#,
            r#""users":[]"#,
            r#""http":{}"#,
            r#""dns":{"port":53}"#,
            r#""cache_size":-1"#,
        ] {
            let input = format!("{{\"revision\":\"{}\",{part}}}", token(rev));
            assert_eq!(patch(&path, rev, input.as_bytes()), Err(Invalid), "{part}");
        }
        let request = body(BASE, json!({"history":{"statistics":true}}));
        for name in ["AdGuardHome.yaml", "Adwardo.example.yaml"] {
            let other = temp.path().join(name);
            fs::write(&other, BASE).unwrap();
            assert_eq!(read(&other, rev), Err(EditError::ReadOnly));
            assert_eq!(patch(&other, rev, &request), Err(EditError::ReadOnly));
        }
        fs::write(&path, format!("{BASE}# pending manual save\n")).unwrap();
        assert_eq!(read(&path, rev), Err(Conflict));
        assert_eq!(patch(&path, rev, &request), Err(Conflict));
    }

    #[test]
    fn refuses_ambiguous_alias_edits_and_oversized_input_or_output() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(FILE_NAME);
        let aliased = "dns:\n  upstream_dns: &servers [127.0.0.1]\n  fallback_dns: *servers\n";
        fs::write(&path, aliased).unwrap();
        assert!(parse(aliased).is_ok());
        for field in ["upstream_dns", "fallback_dns"] {
            let edit = body(aliased, json!({field:["192.0.2.2"]}));
            assert_eq!(patch(&path, revision(aliased), &edit), Err(Conflict));
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), aliased);
        let full = format!(
            "{BASE}#{}",
            "x".repeat(MAX_CONFIG as usize - BASE.len() - 1)
        );
        fs::write(&path, &full).unwrap();
        let revision = revision(&full);
        let mut edit = body(&full, json!({"user_rules":["new.test"]}));
        assert_eq!(patch(&path, revision, &edit), Err(Invalid));
        edit.resize(MAX_CONFIG as usize + 1, b' ');
        assert_eq!(patch(&path, revision, &edit), Err(Invalid));
        assert_eq!(fs::read_to_string(&path).unwrap(), full);
    }
}
