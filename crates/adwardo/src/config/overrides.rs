//! Persist the user's differences from the firmware config, never the projected
//! config itself. Re-read both inputs to detect edits between preview and save.
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;

use hyper::body::Bytes;
use ring::digest::{Context, Digest, SHA256};
use serde::{Deserialize, Serialize};

use super::{
    Client, Config, EditError, List, MAX_CONFIG, Mode, Paths, Prepared, editor, glinet, load,
    persistence, read,
};
use EditError::{Conflict, Invalid, Storage};

const FILE: &str = "Adwardo.overrides.json";
const LEGACY_FILE: &str = "RustGuard.overrides.json";

// The same allowlist drives loading and saving. Listener, account, and process
// settings are always owned by GL.iNet.
macro_rules! overrides {
    ($patch:ident for $target:ident {
        $($name:ident: $type:ty => $($field:ident).+),+ $(,)?
    } $($group:ident: $edit:ty => $($items:ident).+ [$diff:ident, $apply:ident]),* $(,)?) => {
        #[derive(Default, Deserialize, Serialize)]
        #[serde(default, deny_unknown_fields)]
        struct $patch {
            $(
                #[serde(skip_serializing_if = "Option::is_none")]
                $name: Option<$type>,
            )+
            $(
                #[serde(skip_serializing_if = "Vec::is_empty")]
                $group: Vec<$edit>,
            )*
        }

        impl $patch {
            fn apply(self, config: &mut $target) -> Result<(), EditError> {
                $(if let Some(value) = self.$name { config.$($field).+ = value; })+
                $($apply(&mut config.$($items).+, self.$group)?;)*
                Ok(())
            }

            fn changes(base: &$target, config: $target) -> Self {
                Self {
                    $($name: (config.$($field).+ != base.$($field).+).then_some(config.$($field).+),)+
                    $($group: $diff(&base.$($items).+, config.$($items).+),)*
                }
            }
        }
    };
}

overrides! { Overrides for Config {
    protection_enabled: Option<bool> => filtering.protection_enabled,
    filtering_enabled: Option<bool> => filtering.filtering_enabled,
    blocking_mode: Option<String> => filtering.blocking_mode,
    blocked_response_ttl: Option<u32> => filtering.blocked_response_ttl,
    user_rules: Vec<String> => user_rules,
    upstream_dns: Vec<String> => dns.upstream_dns,
    fallback_dns: Vec<String> => dns.fallback_dns,
    bootstrap_dns: Vec<String> => dns.bootstrap_dns,
    enable_dnssec: bool => dns.enable_dnssec,
    aaaa_disabled: bool => dns.aaaa_disabled,
    refuse_any: Option<bool> => dns.refuse_any,
    cache_size: Option<usize> => dns.cache_size,
    allowed_clients: Vec<String> => dns.allowed_clients,
    disallowed_clients: Vec<String> => dns.disallowed_clients,
    blocked_hosts: Vec<String> => dns.blocked_hosts,
    queries: usize => history.queries,
    max_age_seconds: u32 => history.max_age_seconds,
    statistics: bool => history.statistics,
}
    filters: ListEdit => filters [list_edits, apply_lists],
    whitelist_filters: ListEdit => whitelist_filters [list_edits, apply_lists],
    clients: ClientEdit => clients.persistent [client_edits, apply_clients],
}

overrides! { Profile for Client {
    name: String => name,
    ids: Vec<String> => ids,
    tags: Vec<String> => tags,
    upstreams: Vec<String> => upstreams,
    upstreams_cache_enabled: bool => upstreams_cache_enabled,
    upstreams_cache_size: usize => upstreams_cache_size,
    use_global_settings: bool => use_global_settings,
    filtering_enabled: bool => filtering_enabled,
}}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ClientEdit {
    Add { client: Client },
    Remove { key: String },
    Update { key: String, patch: Profile },
}

// Firmware can reorder profiles between boots. Older profiles have no UID.
fn client_key(client: &Client) -> String {
    match client._uid.as_deref() {
        Some(uid) if !uid.is_empty() => format!("uid:{uid}"),
        _ => format!("name:{}", client.name),
    }
}

fn client_edits(original: &[Client], current: Vec<Client>) -> Vec<ClientEdit> {
    if original == current {
        return Vec::new();
    }
    let mut retained = vec![false; original.len()];
    let mut edits = Vec::new();
    for client in current {
        let Some(index) = client.firmware_index else {
            edits.push(ClientEdit::Add { client });
            continue;
        };
        let i = index.get() - 1;
        retained[i] = true;
        let base = &original[i];
        if base != &client {
            edits.push(ClientEdit::Update {
                key: client_key(base),
                patch: Profile::changes(base, client),
            });
        }
    }
    for (client, kept) in original.iter().zip(retained) {
        if !kept {
            edits.push(ClientEdit::Remove {
                key: client_key(client),
            });
        }
    }
    edits
}

fn apply_clients(clients: &mut Vec<Client>, edits: Vec<ClientEdit>) -> Result<(), EditError> {
    if edits.is_empty() {
        return Ok(());
    }
    let mut changes = BTreeMap::new();
    let mut added = Vec::new();
    for edit in edits {
        let (key, patch) = match edit {
            ClientEdit::Add { client } => {
                added.push(client);
                continue;
            }
            ClientEdit::Remove { key } => (key, None),
            ClientEdit::Update { key, patch } => (key, Some(patch)),
        };
        if changes.insert(key, Some(patch)).is_some() {
            return Err(Invalid);
        }
    }
    if !changes.is_empty() {
        for client in clients.iter_mut() {
            if let Some(change) = changes.get_mut(&client_key(client)) {
                // A missing or ambiguous key must never change another device.
                match change.take().ok_or(Conflict)? {
                    Some(fields) => fields.apply(client)?,
                    None => client.firmware_index = None,
                }
            }
        }
        if changes.values().any(Option::is_some) {
            return Err(Conflict);
        }
        clients.retain(|client| client.firmware_index.is_some());
    }
    clients.extend(added);
    Ok(())
}

// Changing a built-in list must not copy its potentially private URL or pin.
#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ListEdit {
    Add {
        list: List,
    },
    Remove {
        id: u64,
    },
    Update {
        id: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
}

fn list_edits(original: &[List], current: Vec<List>) -> Vec<ListEdit> {
    if original == current {
        return Vec::new();
    }
    let mut old: BTreeMap<_, _> = original.iter().map(|list| (list.id, list)).collect();
    let mut edits = Vec::new();
    let mut added = Vec::new();
    for list in current {
        let id = list.id;
        if let Some(base) = old.get(&id)
            && base.url == list.url
            && base.subscribe == list.subscribe
            && base.sha256 == list.sha256
        {
            if base.enabled != list.enabled || base.name != list.name {
                edits.push(ListEdit::Update {
                    id,
                    enabled: (base.enabled != list.enabled).then_some(list.enabled),
                    name: list.name.filter(|name| Some(name) != base.name.as_ref()),
                });
            }
            old.remove(&id);
        } else {
            added.push(ListEdit::Add { list });
        }
    }
    edits.extend(old.into_keys().map(|id| ListEdit::Remove { id }));
    edits.extend(added);
    edits
}

fn apply_lists(lists: &mut Vec<List>, edits: Vec<ListEdit>) -> Result<(), EditError> {
    if edits.is_empty() {
        return Ok(());
    }
    let mut changes = BTreeMap::new();
    let mut added = Vec::new();
    for edit in edits {
        match edit {
            ListEdit::Add { list } => {
                if list.subscribe != Some(true) {
                    return Err(Invalid);
                }
                super::Source::validate(&list.url, list.sha256.as_deref()).map_err(|_| Invalid)?;
                added.push(list);
            }
            ListEdit::Update { id, .. } | ListEdit::Remove { id } => {
                if changes.insert(id, edit).is_some() {
                    return Err(Invalid);
                }
            }
        }
    }
    let mut ids = std::collections::BTreeSet::new();
    if !lists.iter().all(|list| ids.insert(list.id)) {
        return Err(Conflict);
    }
    lists.retain_mut(|list| match changes.remove(&list.id) {
        Some(ListEdit::Remove { .. }) => false,
        Some(ListEdit::Update { enabled, name, .. }) => {
            if let Some(value) = enabled {
                list.enabled = value;
            }
            if name.is_some() {
                list.name = name;
            }
            true
        }
        _ => true,
    });
    lists.extend(added);
    ids.clear();
    if !changes.is_empty() || !lists.iter().all(|l| ids.insert(l.id)) {
        return Err(Conflict);
    }
    Ok(())
}

fn base(raw: &str, check: bool, warn: bool) -> crate::Result<Config> {
    let mut cfg = glinet::project(raw, check, warn)?;
    for (index, client) in cfg.clients.persistent.iter_mut().enumerate() {
        client.firmware_index = std::num::NonZeroUsize::new(index + 1);
    }
    if cfg.history != crate::history::Settings::default() {
        return Err("configure Adwardo history through the router dashboard".into());
    }
    // Normalize omitted defaults so setting a value back removes its override.
    let f = &mut cfg.filtering;
    f.protection_enabled.get_or_insert(true);
    f.filtering_enabled.get_or_insert(true);
    f.blocking_mode.get_or_insert_with(|| "default".into());
    f.blocked_response_ttl.get_or_insert(10);
    cfg.dns.refuse_any.get_or_insert(true);
    cfg.dns.cache_size = Some(if cfg.dns.cache_enabled == Some(false) {
        0
    } else {
        cfg.dns.cache_size.unwrap_or(4 * 1024 * 1024)
    });
    cfg.dns.cache_enabled = Some(true);
    Ok(cfg)
}

fn saved(paths: &Paths) -> Result<Option<String>, EditError> {
    use rustix::fs::{OFlags, open};

    let path = super::data_path(&paths.work, FILE, LEGACY_FILE);
    if paths.config == path {
        return Err(Conflict);
    }
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = match open(&path, flags, rustix::fs::Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Ok(fd) => std::fs::File::from(fd),
        Err(_) => return Err(Conflict),
    };
    let meta = file.metadata().map_err(|_| Storage)?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || meta.uid() != paths.work.metadata().map_err(|_| Storage)?.uid()
    {
        return Err(Conflict);
    }
    super::read_config(file).map(Some).map_err(|_| Storage)
}

fn revision(raw: &str, saved: Option<&str>) -> Digest {
    let mut ctx = Context::new(&SHA256);
    ctx.update(&(raw.len() as u64).to_le_bytes());
    ctx.update(raw.as_bytes());
    if let Some(text) = saved {
        ctx.update(text.as_bytes());
    }
    ctx.finish()
}

pub(super) fn prepare(
    paths: &Paths,
    raw: &str,
    check: bool,
    warn: bool,
) -> crate::Result<(Config, Digest)> {
    let mut cfg = base(raw, check, warn)?;
    let saved = saved(paths).map_err(|_| "cannot read private Adwardo.overrides.json")?;
    if let Some(text) = &saved {
        let changes: Overrides =
            serde_json::from_str(text).map_err(|_| "invalid Adwardo.overrides.json")?;
        changes
            .apply(&mut cfg)
            .map_err(|_| "overrides do not match firmware settings")?;
    }
    Ok((cfg, revision(raw, saved.as_deref())))
}

fn current(paths: &Paths, expected: Digest) -> Result<(String, Config), EditError> {
    let raw = read(&paths.config).map_err(|_| Storage)?;
    let (config, actual) = prepare(paths, &raw, false, false).map_err(|_| Conflict)?;
    if actual.as_ref() != expected.as_ref() {
        return Err(Conflict);
    }
    Ok((raw, config))
}

pub fn settings(paths: &Paths, expected: Digest, clients: bool) -> Result<Bytes, EditError> {
    let (_, config) = current(paths, expected)?;
    if clients {
        editor::client_output(config, expected)
    } else {
        editor::output(config, expected)
    }
}

pub fn edit(
    paths: &Paths,
    live: &Prepared,
    body: &[u8],
    access: bool,
) -> Result<Option<(Prepared, String)>, EditError> {
    let expected = live.revision.ok_or(EditError::ReadOnly)?;
    let (raw, mut config) = current(paths, expected)?;
    if access {
        if persistence::apply_access(&mut config.dns, body)?.is_empty() {
            return Ok(None);
        }
    } else if editor::apply(&mut config, expected, body)?
        .iter()
        .all(|(_, set)| set.is_empty())
    {
        return Ok(None);
    }
    let mut original = base(&raw, false, false).map_err(|_| Conflict)?;
    let changes = Overrides::changes(&original, config);
    let text = serde_json::to_string(&changes).map_err(|_| Invalid)?;
    if text.len() as u64 > MAX_CONFIG {
        return Err(Invalid);
    }
    let next = revision(&raw, Some(&text));
    drop(raw);
    changes.apply(&mut original)?;
    let candidate =
        load(paths, original, Some(next), Some(live), None, Mode::Edit).map_err(|_| Invalid)?;
    Ok(Some((candidate, text)))
}

pub fn refresh(paths: &Paths, live: &Prepared) -> Result<Prepared, EditError> {
    let expected = live.revision.ok_or(EditError::ReadOnly)?;
    let (_, config) = current(paths, expected)?;
    load(
        paths,
        config,
        Some(expected),
        Some(live),
        None,
        Mode::Refresh(None),
    )
    .map_err(|_| Storage)
}

pub fn publish(paths: &Paths, expected: Digest, text: &str) -> Result<(), EditError> {
    let path = super::data_path(&paths.work, FILE, LEGACY_FILE);
    persistence::publish_checked(&path, text, || {
        if super::data_path(&paths.work, FILE, LEGACY_FILE) != path {
            return Err(Conflict);
        }
        let raw = read(&paths.config).map_err(|_| Storage)?;
        let saved = saved(paths)?;
        if revision(&raw, saved.as_deref()).as_ref() != expected.as_ref() {
            return Err(Conflict);
        }
        Ok(saved.is_some())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use serde_json::{Value, json};
    use std::fs;

    const CURRENT: &str = "schema_version: 35
http: {address: '0.0.0.0:3000'}
dns: {upstream_dns: ['127.0.0.1:5353'], cache_enabled: false}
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
            glinet: true,
            container: false,
            config: dir.path().join("config.yaml"),
            work: dir.path().into(),
            scratch: dir.path().join("scratch"),
        };
        fs::write(&paths.config, text).unwrap();
        (dir, paths)
    }

    fn change(
        paths: &Paths,
        live: &Prepared,
        mut body: Value,
    ) -> Result<Option<(Prepared, String)>, EditError> {
        body["revision"] = editor::token(live.revision.unwrap()).into();
        edit(paths, live, body.to_string().as_bytes(), false)
    }

    #[tokio::test]
    async fn save_only_differences_and_restore_defaults_on_both_layouts() {
        for text in [CURRENT, LEGACY] {
            let (_dir, paths) = fixture(text);
            let path = paths.work.join(FILE);
            let original = config::prepare(&paths, None).unwrap();
            let rev = original.revision.unwrap();
            let output: Value =
                serde_json::from_slice(&settings(&paths, rev, false).unwrap()).unwrap();
            assert_eq!(output["cache_size"], 0);
            assert_eq!(output["user_rules"], json!([]));
            assert!(!output.to_string().contains("hidden"));
            assert!(
                change(&paths, &original, json!({"protection_enabled":true}))
                    .unwrap()
                    .is_none()
            );
            assert!(!path.exists());
            let patch = json!({"cache_size":4096,"blocked_response_ttl":31,"user_rules":["||example.org^"],"history":{"queries":8}});
            let (mut candidate, raw) = change(&paths, &original, patch).unwrap().unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&raw).unwrap(),
                json!({
                    "cache_size":4096,"blocked_response_ttl":31,"user_rules":["||example.org^"],"queries":8
                })
            );
            assert!(!path.exists());
            candidate.commit().await.unwrap();
            publish(&paths, rev, &raw).unwrap();
            let before = fs::metadata(&path).unwrap();
            assert_eq!(before.mode() & 0o777, 0o600);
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
            assert_eq!(fs::metadata(&path).unwrap().ino(), before.ino());
            assert!(matches!(
                change(&paths, &active, json!({"upstream_dns":[]})),
                Err(Invalid)
            ));
            assert_eq!(fs::read_to_string(&path).unwrap(), raw);
            assert!(matches!(settings(&paths, rev, false), Err(Conflict)));
            let reset = json!({
                "cache_size": 0, "blocked_response_ttl": 10, "user_rules": [],
                "history": {"queries": 0}
            });
            let (_, reset) = change(&paths, &active, reset).unwrap().unwrap();
            assert_eq!(reset, "{}");
            publish(&paths, active.revision.unwrap(), &reset).unwrap();
            assert_eq!(
                config::prepare(&paths, None).unwrap().settings.cache_size,
                0
            );
            assert_eq!(fs::read_to_string(&paths.config).unwrap(), text);
        }
    }

    #[test]
    fn client_edits_follow_the_profile_and_preserve_unedited_firmware_fields() {
        let clients = "clients:
  persistent:
    - {name: Desk, ids: [192.0.2.1], upstreams: ['127.0.0.1:5355']}
    - {name: Phone, ids: [192.0.2.2]}
";
        let original = format!("{CURRENT}{clients}");
        let (_dir, paths) = fixture(&original);
        let live = config::prepare(&paths, None).unwrap();
        let rename = json!({"client":{"action":"save","index":0,"name":"Office",
            "ids":["192.0.2.1"],"tags":[],"filtering":"off"}});
        let (_, text) = change(&paths, &live, rename).unwrap().unwrap();
        assert!(text.contains("Office"));
        for unchanged in [
            "Phone",
            "192.0.2.",
            "upstreams",
            "5355",
            "filtering_enabled",
        ] {
            assert!(!text.contains(unchanged), "{unchanged}");
        }
        publish(&paths, live.revision.unwrap(), &text).unwrap();
        let updated = original.replace("5355", "5356").replace(
            "  persistent:\n",
            "  persistent:\n    - {name: Extra, ids: [192.0.2.3]}\n",
        );
        fs::write(&paths.config, &updated).unwrap();
        let live = config::prepare(&paths, None).unwrap();
        let output: Value =
            serde_json::from_slice(&settings(&paths, live.revision.unwrap(), true).unwrap())
                .unwrap();
        let profiles = &output["clients"];
        assert_eq!(profiles[0]["name"], "Extra");
        assert_eq!(profiles[1]["name"], "Office");
        assert_eq!(profiles[1]["upstreams"], json!(["127.0.0.1:5356"]));
        assert_eq!(profiles[2]["name"], "Phone");
        let undo = json!({"client":{"action":"save","index":1,"name":"Desk",
            "ids":["192.0.2.1"],"tags":[],"filtering":"off"}});
        assert_eq!(change(&paths, &live, undo).unwrap().unwrap().1, "{}");
        fs::write(&paths.config, CURRENT).unwrap();
        assert!(config::prepare(&paths, None).is_err());
    }

    #[test]
    fn profile_additions_and_removals_survive_restart_and_require_unique_keys() {
        let firmware = format!(
            "{CURRENT}clients:\n  persistent: [{{name: Desk, uid: first, ids: [192.0.2.1]}}]\n"
        );
        let (_dir, paths) = fixture(&firmware);
        let save = |edit| {
            let live = config::prepare(&paths, None).unwrap();
            let (_, text) = change(&paths, &live, json!({"client":edit}))
                .unwrap()
                .unwrap();
            publish(&paths, live.revision.unwrap(), &text).unwrap();
            text
        };
        let add = json!({"action":"save","name":"Server","ids":["192.0.2.3"],
            "tags":["os_linux"],"filtering":"inherit"});
        let remove = json!({"action":"remove","index":0});
        assert!(!save(add).contains("Desk"));
        let both = save(remove.clone());
        assert!(both.contains("Server") && both.contains("uid:first"));
        fs::write(&paths.config, firmware.replace("Desk", "New")).unwrap();
        let removed = save(remove);
        assert!(!removed.contains("Server"));
        assert!(config::prepare(&paths, None).is_ok());
        let ambiguous = firmware.replace(
            "[{name: Desk",
            "[{name: Phone, uid: first, ids: [192.0.2.2]}, {name: Desk",
        );
        fs::write(&paths.config, ambiguous).unwrap();
        assert!(config::prepare(&paths, None).is_err());
        assert_eq!(fs::read_to_string(paths.work.join(FILE)).unwrap(), removed);
    }

    #[test]
    fn existing_router_overrides_stay_in_place() {
        let (_dir, paths) = fixture(CURRENT);
        let old = paths.work.join(LEGACY_FILE);
        persistence::publish(&old, "{}", None).unwrap();
        let original = config::prepare(&paths, None).unwrap();
        let (_, text) = change(&paths, &original, json!({"cache_size":4096}))
            .unwrap()
            .unwrap();
        publish(&paths, original.revision.unwrap(), &text).unwrap();
        assert_eq!(fs::read_to_string(old).unwrap(), text);
        assert!(!paths.work.join(FILE).exists());
    }

    #[test]
    fn private_overrides_reject_links_wrong_modes_and_oversize_input() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let (_dir, paths) = fixture(CURRENT);
        let file = paths.work.join(FILE);
        let other = paths.work.join("other");
        fs::write(&other, "{}").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&other, &file).unwrap();
        assert_eq!(saved(&paths), Err(Conflict));
        fs::remove_file(&file).unwrap();
        fs::hard_link(&other, &file).unwrap();
        assert_eq!(saved(&paths), Err(Conflict));
        fs::remove_file(other).unwrap();
        assert_eq!(saved(&paths).unwrap().as_deref(), Some("{}"));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(saved(&paths), Err(Conflict));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::File::create(&file)
            .unwrap()
            .set_len(MAX_CONFIG + 1)
            .unwrap();
        assert_eq!(saved(&paths), Err(Storage));
    }

    #[test]
    fn lists_access_and_external_conflicts() {
        let (_dir, paths) = fixture(CURRENT);
        let original = config::prepare(&paths, None).unwrap();
        let rev = original.revision.unwrap();
        let (_, edited) = change(
            &paths,
            &original,
            json!({"source":{"action":"update","index":0,"name":"Renamed"}}),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&edited).unwrap(),
            json!({"filters":[{"action":"update","id":42,"name":"Renamed"}]})
        );
        fs::write(&paths.config, format!("{CURRENT}\n")).unwrap();
        assert_eq!(publish(&paths, rev, &edited), Err(Conflict));
        fs::write(&paths.config, CURRENT).unwrap();
        publish(&paths, rev, &edited).unwrap();
        let live = config::prepare(&paths, None).unwrap();
        let (_, acl) = edit(&paths, &live, br#"{"blocked_hosts":["one.test"]}"#, true)
            .unwrap()
            .unwrap();
        let revision = live.revision.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&settings(&paths, revision, false).unwrap()).unwrap()["filters"]
                [0]["name"],
            "Renamed"
        );
        assert!(!acl.contains("hidden"));
        assert!(acl.contains("one.test"));
        publish(&paths, revision, &acl).unwrap();
        let active = config::prepare(&paths, None).unwrap();
        let access: Value = serde_json::from_slice(&active.policy.access_list).unwrap();
        assert_eq!(access["blocked_hosts"], json!(["one.test"]));
        let (_, reset) = edit(&paths, &active, b"{}", true).unwrap().unwrap();
        assert_eq!(reset, edited);
        fs::write(paths.work.join(FILE), "{}").unwrap();
        assert_eq!(
            publish(&paths, active.revision.unwrap(), &reset),
            Err(Conflict)
        );
        fs::write(
            paths.work.join(FILE),
            r#"{"http":{"address":"0.0.0.0:8888"}}"#,
        )
        .unwrap();
        assert!(config::prepare(&paths, None).is_err());
        assert_eq!(fs::read_to_string(&paths.config).unwrap(), CURRENT);
    }
}
