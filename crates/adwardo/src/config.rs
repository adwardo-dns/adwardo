use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Bytes;
use rustdns::Settings;
use rustfilter::{Counts, Engine, ListKind};
use serde::Deserialize;

use crate::Result;

pub mod editor;
mod glinet;
pub mod overrides;
mod partial;
mod persistence;
pub use persistence::{EditError, first_run, import, initialize, preview, save_access};
mod storage;
mod subscriptions;
use storage::{Checks, Input, Plan};
use subscriptions::{Batch, Mode, Source};

pub const FILE_NAME: &str = "Adwardo.yaml";
const LEGACY_NAME: &str = "RustGuard.yaml";
pub const MAX_CONFIG: u64 = 2 * 1024 * 1024;
const USER_RULES: u64 = 0;

pub fn missing(path: &Path) -> bool {
    path.symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

// Keep existing trial volumes editable in place. A dangling symlink or an
// unreadable file must never trigger first-run setup under another name.
pub fn data_path(work: &Path, name: &str, old_name: &str) -> PathBuf {
    let path = work.join(name);
    if missing(&path) {
        let old = work.join(old_name);
        if !missing(&old) {
            return old;
        }
    }
    path
}

pub fn native_config(work: &Path) -> PathBuf {
    data_path(work, FILE_NAME, LEGACY_NAME)
}

fn native_name(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some(FILE_NAME | LEGACY_NAME)
    )
}

#[derive(Clone)]
pub struct Paths {
    pub glinet: bool,
    pub container: bool,
    pub config: PathBuf,
    pub work: PathBuf,
    pub scratch: PathBuf,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(skip)]
    panel: Option<glinet::Panel>,
    #[serde(skip)]
    firmware_rules: Vec<String>,
    #[serde(default)]
    history: crate::history::Settings,
    dns: Dns,
    #[serde(default)]
    clients: Clients,
    #[serde(default)]
    filtering: Filtering,
    #[serde(default)]
    filters: Vec<List>,
    #[serde(default)]
    whitelist_filters: Vec<List>,
    #[serde(default)]
    user_rules: Vec<String>,
    http: Option<Http>,
    #[serde(default)]
    users: Vec<User>,
    #[serde(rename = "schema_version")]
    _schema: Option<u32>,
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Clients {
    #[serde(default)]
    persistent: Vec<Client>,
}

#[derive(Clone, Default, Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Client {
    // Tracks a firmware profile through a rename or removal during a single edit.
    #[serde(skip)]
    firmware_index: Option<std::num::NonZeroUsize>,
    name: String,
    ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    upstreams: Vec<String>,
    #[serde(default)]
    upstreams_cache_enabled: bool,
    #[serde(default, deserialize_with = "cache_bytes")]
    upstreams_cache_size: usize,
    #[serde(default)]
    use_global_settings: bool,
    #[serde(default)]
    filtering_enabled: bool,
    #[serde(
        rename = "use_global_blocked_services",
        skip_serializing_if = "Option::is_none"
    )]
    _use_global_blocked_services: Option<bool>,
    #[serde(rename = "uid", skip_serializing_if = "Option::is_none")]
    _uid: Option<String>,
}

// AGH serializes persistent clients' cache sizes as quantities such as "0B".
fn cache_bytes<'de, D: serde::Deserializer<'de>>(input: D) -> std::result::Result<usize, D::Error> {
    use serde::de::Error;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Size {
        Bytes(usize),
        Text(String),
    }
    let text = match Size::deserialize(input)? {
        Size::Bytes(n) => return Ok(n),
        Size::Text(text) => text,
    };
    let text = text.trim();
    let (value, units) = text.split_at(text.bytes().take_while(u8::is_ascii_digit).count());
    let scale = match units.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" => 1024,
        "MB" => 1024 * 1024,
        "GB" => 1024 * 1024 * 1024,
        _ => return Err(D::Error::custom("invalid client cache size unit")),
    };
    value
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .ok_or_else(|| D::Error::custom("invalid client cache size"))
}

impl Clients {
    // Use the documented AGH vocabulary so queries can borrow tags directly.
    const TAGS: &[&str] = &[
        "device_audio",
        "device_camera",
        "device_gameconsole",
        "device_laptop",
        "device_nas",
        "device_pc",
        "device_phone",
        "device_printer",
        "device_securityalarm",
        "device_tablet",
        "device_tv",
        "device_other",
        "os_android",
        "os_ios",
        "os_linux",
        "os_macos",
        "os_windows",
        "os_other",
        "user_admin",
        "user_regular",
        "user_child",
    ];

    fn build(self, global: bool) -> Result<rustdns::Clients> {
        let mut names = BTreeSet::new();
        let mut clients = rustdns::Clients::new(global);
        for client in self.persistent {
            if !names.insert(client.name.clone()) {
                return Err("duplicate persistent client name".into());
            }
            let mut tags = Vec::new();
            for tag in client.tags {
                let tag = Self::TAGS
                    .iter()
                    .copied()
                    .find(|&known| known == tag)
                    .ok_or("unsupported persistent client tag")?;
                if !tags.contains(&tag) {
                    tags.push(tag);
                }
            }
            let enabled = if client.use_global_settings {
                global
            } else {
                client.filtering_enabled
            };
            let cache_size = match (client.upstreams_cache_enabled, client.upstreams_cache_size) {
                (false, _) => 0,
                (true, 0) => 64 * 1024,
                (true, bytes) => bytes,
            };
            clients.add_with_upstreams(
                client.name,
                &client.ids,
                tags.into_boxed_slice(),
                enabled,
                client.upstreams,
                cache_size,
            )?;
        }
        Ok(clients)
    }
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Dns {
    bind_hosts: Option<Vec<IpAddr>>,
    #[serde(default)]
    aaaa_disabled: bool,
    #[serde(default)]
    enable_dnssec: bool,
    refuse_any: Option<bool>,
    #[serde(default)]
    allowed_clients: Vec<String>,
    #[serde(default)]
    disallowed_clients: Vec<String>,
    #[serde(default)]
    blocked_hosts: Vec<String>,
    ratelimit: Option<u32>,
    ratelimit_subnet_len_ipv4: Option<u8>,
    ratelimit_subnet_len_ipv6: Option<u8>,
    #[serde(default)]
    ratelimit_whitelist: Vec<IpAddr>,
    port: Option<u16>,
    upstream_dns: Vec<String>,
    #[serde(default)]
    fallback_dns: Vec<String>,
    #[serde(default)]
    bootstrap_dns: Vec<String>,
    upstream_timeout: Option<String>,
    cache_enabled: Option<bool>,
    cache_size: Option<usize>,
}

impl Dns {
    fn access(&self) -> Result<Arc<rustdns::Access>> {
        let lan = self
            .bind_hosts
            .as_ref()
            .is_some_and(|ips| ips.iter().any(|ip| !ip.is_loopback()));
        let access = Arc::new(rustdns::Access::new(
            &self.allowed_clients,
            &self.disallowed_clients,
            &self.blocked_hosts,
            self.ratelimit.unwrap_or(if lan { 20 } else { 0 }),
            (
                self.ratelimit_subnet_len_ipv4.unwrap_or(24),
                self.ratelimit_subnet_len_ipv6.unwrap_or(56),
            ),
            &self.ratelimit_whitelist,
        )?);
        if lan && !access.restricted() {
            return Err(
                "private DNS listeners require allowed_clients without catch-all networks".into(),
            );
        }
        Ok(access)
    }
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Filtering {
    protection_enabled: Option<bool>,
    filtering_enabled: Option<bool>,
    filters_update_interval: Option<u32>,
    blocking_mode: Option<String>,
    blocked_response_ttl: Option<u32>,
}

#[derive(Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct List {
    id: u64,
    enabled: bool,
    url: String,
    #[serde(
        default,
        deserialize_with = "subscriptions::parse_flag",
        skip_serializing_if = "Option::is_none"
    )]
    subscribe: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Http {
    address: SocketAddr,
    #[serde(default)]
    agh_api: bool,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub name: String,
    pub password: String,
}

// Listener and credential changes require restarting both services together.
#[derive(PartialEq)]
pub struct Bind {
    pub panel: Option<glinet::Panel>,
    pub dns: Vec<SocketAddr>,
    pub http: Option<SocketAddr>,
    pub users: Vec<User>,
}

/// Only retain a serialized list when the control API is enabled. Responses
/// share the bytes, including across scheduled subscription refreshes.
#[derive(Clone)]
pub struct Policy {
    pub history: Option<Arc<crate::history::History>>,
    pub protection: bool,
    pub filtering: bool,
    pub(crate) agh: Option<Arc<editor::agh::Catalog>>,
    pub access_list: Bytes,
}

impl Policy {
    fn new(dns: &Dns, filtering: &Filtering, http: Option<&Http>) -> Result<Self> {
        #[derive(serde::Serialize)]
        struct AccessList<'a> {
            allowed_clients: &'a [String],
            disallowed_clients: &'a [String],
            blocked_hosts: &'a [String],
        }
        let access_list = if http.is_some() {
            serde_json::to_vec(&AccessList {
                allowed_clients: &dns.allowed_clients,
                disallowed_clients: &dns.disallowed_clients,
                blocked_hosts: &dns.blocked_hosts,
            })?
            .into()
        } else {
            Bytes::new()
        };
        Ok(Self {
            history: None,
            protection: filtering.protection_enabled.unwrap_or(true),
            filtering: filtering.filtering_enabled.unwrap_or(true),
            agh: None,
            access_list,
        })
    }
}

pub struct Prepared {
    pub revision: Option<ring::digest::Digest>,
    pub policy: Policy,
    pub bind: Arc<Bind>,
    pub settings: Settings,
    pub engine: Arc<Engine>,
    pub interval: Option<Duration>,
    subscriptions: Arc<[Source]>,
    batch: Option<Batch>,
}

impl Prepared {
    // Scheduled updates use only the last accepted configuration, even if a
    // partially edited YAML file or a rejected SIGHUP is now on disk.
    pub fn refresh(&self) -> Result<Option<Self>> {
        let engine = self.engine.fork()?;
        let mut plan = Plan::default();
        let batch = Batch::prepare(&self.subscriptions, Mode::Refresh(None), &engine, &mut plan)?;
        if plan.is_empty() && batch.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            revision: self.revision,
            bind: self.bind.clone(),
            policy: self.policy.clone(),
            engine: Arc::new(plan.install(engine)?),
            settings: self.settings.clone(),
            interval: self.interval,
            subscriptions: self.subscriptions.clone(),
            batch,
        }))
    }

    pub async fn commit(&mut self) -> Result<()> {
        if let Some(batch) = self.batch.take() {
            tokio::task::spawn_blocking(move || batch.commit()).await??;
        }
        Ok(())
    }
}

fn duration(s: &str) -> Result<Duration> {
    let ms = if let Some(ms) = s.strip_suffix("ms") {
        ms.parse::<u64>()?
    } else if let Some(seconds) = s.strip_suffix('s') {
        seconds.parse::<u64>()?.saturating_mul(1000)
    } else {
        return Err("upstream_timeout needs an integer with ms or s".into());
    };
    if !(1..=30_000).contains(&ms) {
        return Err("upstream_timeout must be between 1ms and 30s".into());
    }
    Ok(Duration::from_millis(ms))
}

fn bootstrap(address: &str) -> Result<SocketAddr> {
    address
        .parse()
        .or_else(|_| address.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| "bootstrap_dns requires IP addresses with optional ports".into())
}

fn read(path: &Path) -> Result<String> {
    let file = File::open(path)
        .map_err(|e| format!("cannot open configuration {} ({e})", path.display()))?;
    read_config(file)
}

fn read_config(file: File) -> Result<String> {
    let mut raw = String::new();
    file.take(MAX_CONFIG + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_CONFIG {
        return Err("configuration exceeds 2 MiB. Use external files for large lists".into());
    }
    Ok(raw)
}

fn parse(raw: &str) -> Result<Config> {
    // YAML snippets may contain credentials. Only report field names and positions.
    serde_saphyr::from_str(raw).map_err(|e| {
        use serde_saphyr::Error;
        let problem = match e.original_error() {
            Error::SerdeUnknownField { field, .. } => format!("unsupported setting {field:?}"),
            Error::SerdeMissingField { field, .. } => format!("missing setting {field:?}"),
            _ => "invalid YAML or setting value".to_owned(),
        };
        match e.location() {
            Some(loc) => {
                format!("{problem} at line {}, column {}", loc.line(), loc.column()).into()
            }
            None => problem.into(),
        }
    })
}

fn validate_bind(bind: &Bind, container: bool) -> Result<()> {
    if bind.dns.is_empty() || bind.dns.len() > 8 {
        return Err("expected 1 to 8 DNS listen addresses".into());
    }
    let mut unique = BTreeSet::new();
    let wildcard = |ip: IpAddr| container && ip == Ipv4Addr::UNSPECIFIED;
    for addr in &bind.dns {
        let local = match addr.ip() {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
            IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
        };
        if addr.port() == 0 || !(local || wildcard(addr.ip())) || !unique.insert(*addr) {
            return Err("DNS needs unique loopback or private addresses and a nonzero port".into());
        }
        if wildcard(addr.ip()) && bind.dns.len() != 1 {
            return Err("use the container DNS wildcard as the only bind address".into());
        }
    }
    if let Some(addr) = bind.http {
        let overlap = bind.dns.iter().any(|dns| {
            dns.port() == addr.port()
                && (dns.ip() == addr.ip() || wildcard(dns.ip()) || wildcard(addr.ip()))
        });
        if !(addr.ip().is_loopback() || wildcard(addr.ip())) || addr.port() == 0 || overlap {
            return Err("http.address must be a distinct loopback socket".into());
        }
        if bind.users.is_empty() && bind.panel.is_none() {
            return Err("http.address requires at least one authenticated user".into());
        }
    }
    let mut names = BTreeSet::new();
    for user in &bind.users {
        if user.name.is_empty() || user.name.contains(':') || !names.insert(&user.name) {
            return Err("invalid or duplicate user name".into());
        }
        let hash = user
            .password
            .parse::<bcrypt::HashParts>()
            .map_err(|_| "user password must be a bcrypt hash")?;
        if !(4..=15).contains(&hash.get_cost()) {
            return Err("bcrypt cost must be between 4 and 15".into());
        }
    }
    Ok(())
}

pub fn check(paths: &Paths) -> Result<Checks> {
    check_input(paths, &read(&paths.config)?)
}

fn check_input(paths: &Paths, raw: &str) -> Result<Checks> {
    let mut checks = Checks::default();
    let config = if paths.glinet {
        overrides::prepare(paths, raw, true, false)?.0
    } else {
        parse(raw)?
    };
    load(paths, config, None, None, Some(&mut checks), Mode::Check)?;
    for (&id, report) in &checks.lists {
        skipped(id, &report.counts);
    }
    Ok(checks)
}

pub fn prepare(paths: &Paths, previous: Option<&Prepared>) -> Result<Prepared> {
    let raw = read(&paths.config)?;
    let (config, revision) = if paths.glinet {
        overrides::prepare(paths, &raw, false, true)?
    } else {
        (parse(&raw)?, persistence::revision(&raw))
    };
    let revision = config.http.as_ref().map(|_| revision);
    drop(raw);
    let mode = if previous.is_some() {
        Mode::Refresh(None)
    } else {
        Mode::Startup
    };
    load(paths, config, revision, previous, None, mode)
}

/// Reuse verified subscriptions during settings edits. Refreshes are explicit.
pub fn stage_edit(
    paths: &Paths,
    live: &Prepared,
    body: &[u8],
) -> std::result::Result<Option<(Prepared, String)>, EditError> {
    let expected = live.revision.ok_or(EditError::ReadOnly)?;
    let Some(raw) = editor::patch(&paths.config, expected, body)? else {
        return Ok(None);
    };
    let config = parse(&raw).map_err(|_| EditError::Invalid)?;
    let next = load(
        paths,
        config,
        Some(persistence::revision(&raw)),
        Some(live),
        None,
        Mode::Edit,
    )
    .map_err(|_| EditError::Invalid)?;
    Ok(Some((next, raw)))
}

pub fn publish_edit(
    path: &Path,
    expected: ring::digest::Digest,
    raw: &str,
) -> std::result::Result<(), EditError> {
    persistence::publish(path, raw, Some(expected))
}

/// A list refresh must not accidentally activate an unrelated external YAML edit.
pub fn refresh_lists(
    paths: &Paths,
    live: &Prepared,
    kind: Option<ListKind>,
) -> std::result::Result<Prepared, EditError> {
    let expected = live.revision.ok_or(EditError::ReadOnly)?;
    let raw = read(&paths.config).map_err(|_| EditError::Storage)?;
    if persistence::revision(&raw).as_ref() != expected.as_ref() {
        return Err(EditError::Conflict);
    }
    let config = parse(&raw).map_err(|_| EditError::Invalid)?;
    load(
        paths,
        config,
        Some(expected),
        Some(live),
        None,
        Mode::Refresh(kind),
    )
    .map_err(|_| EditError::Storage)
}

fn skipped(id: u64, counts: &Counts) {
    if counts.invalid != 0 {
        eprintln!(
            "filter {id} skipped {} rules ({} unsupported, {} invalid)",
            counts.invalid,
            counts.unsupported,
            counts.invalid - counts.unsupported
        );
    }
}

fn load(
    paths: &Paths,
    config: Config,
    revision: Option<ring::digest::Digest>,
    previous: Option<&Prepared>,
    checks: Option<&mut Checks>,
    mode: Mode,
) -> Result<Prepared> {
    let Config {
        panel,
        history,
        dns,
        clients,
        filtering,
        filters,
        whitelist_filters,
        mut user_rules,
        firmware_rules,
        users,
        http,
        ..
    } = config;
    user_rules.extend(firmware_rules);
    history.validate()?;
    let mut policy = Policy::new(
        &dns,
        &filtering,
        http.as_ref().filter(|_| revision.is_some()),
    )?;
    let hours = filtering.filters_update_interval.unwrap_or(24);
    if !paths.glinet && revision.is_some() && http.as_ref().is_some_and(|h| h.agh_api) {
        policy.agh = Some(Arc::new(editor::agh::Catalog::new(
            hours,
            history,
            &filters,
            &whitelist_filters,
        )));
    }
    let protection = policy.protection;
    if checks.is_none() {
        policy.history = history.prepare(previous.and_then(|p| p.policy.history.as_deref()));
    }
    let port = dns.port.unwrap_or(1053);
    let access = dns.access()?;
    let bind = Bind {
        panel,
        dns: dns
            .bind_hosts
            .unwrap_or_else(|| vec![Ipv4Addr::LOCALHOST.into()])
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect(),
        http: http.map(|http| http.address),
        users,
    };
    validate_bind(&bind, paths.container)?;
    if previous.is_some_and(|old| *old.bind != bind) {
        return Err("listener or user changes require a restart".into());
    }
    let settings = Settings {
        access,
        protection_enabled: protection,
        aaaa_disabled: dns.aaaa_disabled,
        enable_dnssec: dns.enable_dnssec,
        refuse_any: dns.refuse_any.unwrap_or(true),
        clients: Arc::new(clients.build(policy.filtering)?),
        upstream_dns: dns.upstream_dns,
        fallback_dns: dns.fallback_dns,
        bootstrap_dns: dns
            .bootstrap_dns
            .iter()
            .map(|s| bootstrap(s))
            .collect::<Result<_>>()?,
        timeout: duration(dns.upstream_timeout.as_deref().unwrap_or("2s"))?,
        cache_size: if dns.cache_enabled == Some(false) {
            0
        } else {
            dns.cache_size.unwrap_or(4 * 1024 * 1024)
        },
        blocking_mode: filtering.blocking_mode.unwrap_or_else(|| "default".into()),
        blocked_response_ttl: filtering.blocked_response_ttl.unwrap_or(10),
    };
    rustdns::validate(&settings, &bind.dns)?;
    let mut engine = match previous {
        Some(live) => live.engine.fork()?,
        None => Engine::open(&paths.scratch)?,
    };
    let mut keep = BTreeSet::new();
    let mut subscriptions = Vec::new();
    let mut plan = Plan::new(checks);
    // Explicit rewrites stay active during a protection pause.
    if settings.clients.any_enabled() {
        engine.set_filter_order(filters.iter().filter(|l| l.enabled).map(|l| l.id));
        for (kind, lists) in [
            (ListKind::Block, filters),
            (ListKind::Allow, whitelist_filters),
        ] {
            for list in lists.into_iter().filter(|l| l.enabled) {
                if list.id == USER_RULES || !keep.insert(list.id) {
                    return Err("enabled filters require unique nonzero IDs".into());
                }
                if list.sha256.is_some() && list.subscribe != Some(true) {
                    return Err("sha256 requires subscribe: true".into());
                }
                let remote = list.url.starts_with("https://") || list.url.starts_with("http://");
                let path = if remote {
                    // An imported AGH URL refers to its existing local file by default.
                    paths.work.join(format!("data/filters/{}.txt", list.id))
                } else {
                    paths.work.join(&list.url)
                };
                // Only a missing firmware cache permits an implicit download.
                // Unreadable files and broken symlinks still fail validation.
                let subscribe = match list.subscribe {
                    Some(enabled) => enabled,
                    None if paths.glinet && remote => path
                        .symlink_metadata()
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                    None => false,
                };
                if subscribe {
                    subscriptions.push(
                        Source::new(list.id, kind, list.url, list.sha256)
                            .map_err(|e| format!("filter {} ({e})", list.id))?,
                    );
                    continue;
                }
                if !mode.includes(kind) {
                    continue;
                }
                let input = Input::open(&path)
                    .map_err(|e| format!("cannot open filter {} ({e})", list.id))?;
                plan.add(&engine, list.id, kind, input)
                    .map_err(|e| format!("filter {} ({e})", list.id))?;
            }
        }
        if !user_rules.is_empty() {
            keep.insert(USER_RULES);
            plan.add(
                &engine,
                USER_RULES,
                ListKind::Custom,
                Input::Custom(std::io::Cursor::new(user_rules.join("\n"))),
            )
            .map_err(|e| format!("filter {USER_RULES} ({e})"))?;
        }
    }
    let interval = (protection && hours > 0 && !subscriptions.is_empty())
        .then(|| Duration::from_secs(u64::from(hours) * 3600));
    let mode = if protection { mode } else { Mode::Check };
    let batch = Batch::prepare(&subscriptions, mode, &engine, &mut plan)?;
    let engine = plan.install(engine)?;
    for list in engine.stats()? {
        if !keep.contains(&list.id) {
            engine.remove(list.id)?;
        } else {
            skipped(list.id, &list.counts);
        }
    }
    Ok(Prepared {
        revision,
        policy,
        bind: Arc::new(bind),
        interval,
        subscriptions: subscriptions.into(),
        batch,
        engine: Arc::new(engine),
        settings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const BASE: &str = "dns:\n  upstream_dns: ['127.0.0.1:5353']\n";

    fn paths(dir: &tempfile::TempDir) -> Paths {
        Paths {
            glinet: false,
            container: false,
            work: dir.path().into(),
            config: dir.path().join("input.yaml"),
            scratch: dir.path().join("lists"),
        }
    }

    #[test]
    fn container_keeps_dns_and_dashboard_restricted() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = paths(&dir);
        let yaml = format!(
            "{BASE}  bind_hosts: ['0.0.0.0']\n  allowed_clients: ['172.16.0.0/12']\n\
             http: {{address: '0.0.0.0:3000'}}\nusers: [{{name: admin, password: '{}'}}]\n",
            bcrypt::hash("sample", 4).unwrap()
        );
        assert!(check_input(&paths, &yaml).is_err());
        assert!(check_input(&paths, &yaml.replace("['0.0.0.0']", "['127.0.0.1']")).is_err());
        paths.container = true;
        check_input(&paths, &yaml).unwrap();
        for bad in [
            yaml.replace("172.16.0.0/12", "0.0.0.0/0"),
            yaml.replace("['172.16.0.0/12']", "[]"),
            yaml.replace("['0.0.0.0']", "['0.0.0.0', '127.0.0.1']"),
            yaml.replace("0.0.0.0:3000", "127.0.0.1:1053"),
            yaml.replace("0.0.0.0:3000", "192.0.2.1:3000"),
            yaml.replace("127.0.0.1:5353", "127.0.0.1:1053"),
            yaml.split_once("users:").unwrap().0.to_owned(),
        ] {
            assert!(check_input(&paths, &bad).is_err());
        }
    }

    #[test]
    fn private_listeners_require_explicit_client_networks() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(&dir);
        let yaml = format!("{BASE}  bind_hosts: ['192.168.10.1', 'fd12::1']\n");
        for acl in [
            "",
            "  disallowed_clients: ['192.168.10.2']\n",
            "  allowed_clients: ['::/0']\n",
            "  allowed_clients: ['0.0.0.0/0']\n",
            "  allowed_clients: ['::ffff:0.0.0.0/96']\n",
        ] {
            fs::write(&paths.config, format!("{yaml}{acl}")).unwrap();
            let err = prepare(&paths, None).err().unwrap().to_string();
            assert!(err.contains("allowed_clients"), "{err}");
        }
        let allow = "  allowed_clients: ['192.168.10.0/24', 'fd12::/64']\n";
        for ip in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "2001:db8::1",
            "192.0.2.1",
            "::ffff:192.168.10.1",
        ] {
            fs::write(
                &paths.config,
                format!("{BASE}  bind_hosts: ['{ip}']\n{allow}"),
            )
            .unwrap();
            assert!(check(&paths).is_err());
        }
        fs::write(&paths.config, format!("{yaml}{allow}")).unwrap();
        check(&paths).unwrap();
        let live = prepare(&paths, None).unwrap();
        assert!(live.policy.access_list.is_empty());
        fs::write(&paths.config, yaml).unwrap();
        assert!(prepare(&paths, Some(&live)).is_err());
    }

    #[test]
    fn control_snapshot_includes_only_access_lists() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(&dir);
        let yaml = format!(
            "{BASE}  allowed_clients: ['127.0.0.1']\n  blocked_hosts: ['||example.test^']\n\
            http: {{address: '127.0.0.1:8080'}}\nusers: [{{name: admin, password: '{}'}}]\n",
            bcrypt::hash("sample", 4).unwrap()
        );
        fs::write(&paths.config, &yaml).unwrap();
        let live = prepare(&paths, None).unwrap();
        assert!(live.policy.agh.is_none());
        let data: serde_json::Value = serde_json::from_slice(&live.policy.access_list).unwrap();
        assert_eq!(
            data,
            serde_json::json!({
                "allowed_clients": ["127.0.0.1"], "disallowed_clients": [], "blocked_hosts": ["||example.test^"]
            })
        );
        fs::write(
            &paths.config,
            yaml.replace("127.0.0.1:8080", "192.168.10.1:8080"),
        )
        .unwrap();
        assert!(prepare(&paths, None).is_err());
    }

    #[test]
    fn reads_agh_files_without_changing_the_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(&dir);
        let yaml = format!(
            "{BASE}  upstream_timeout: 750ms\n  bootstrap_dns: ['::1']\n\
            filters:\n  - id: 8\n    enabled: true\n    url: 'https://unused.invalid/list'\n\
            user_rules: ['||tracker.test^']\n"
        );
        fs::write(&paths.config, &yaml).unwrap();
        fs::create_dir_all(dir.path().join("data/filters")).unwrap();
        fs::write(dir.path().join("data/filters/8.txt"), "sponsor.test\n").unwrap();
        let live = prepare(&paths, None).unwrap();
        assert_eq!(live.settings.timeout, Duration::from_millis(750));
        assert_eq!(
            live.settings.bootstrap_dns,
            ["[::1]:53".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            live.bind.dns,
            ["127.0.0.1:1053".parse::<SocketAddr>().unwrap()]
        );
        let stats = live.engine.stats().unwrap();
        assert_eq!(stats.len(), 2);
        let same = prepare(&paths, Some(&live)).unwrap();
        assert_eq!(same.engine.stats().unwrap(), stats);
        assert_eq!(fs::read_to_string(&paths.config).unwrap(), yaml);
        fs::write(
            &paths.config,
            format!("{BASE}filtering:\n  protection_enabled: false\n"),
        )
        .unwrap();
        let disabled = prepare(&paths, Some(&live)).unwrap();
        assert!(!disabled.settings.protection_enabled);
        assert!(disabled.engine.stats().unwrap().is_empty());
        assert_eq!(live.engine.stats().unwrap(), stats);
    }

    #[test]
    fn reordering_unchanged_files_switches_only_the_new_snapshot() {
        use rustfilter::{Answer, DnsDecision, Query, RecordType};
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(&dir);
        for (id, code) in [(19, "REFUSED"), (3, "NXDOMAIN")] {
            fs::write(
                paths.work.join(format!("{id}.txt")),
                format!("||order.test^$dnsrewrite={code}\n"),
            )
            .unwrap();
        }
        let configure = |ids: [u64; 2]| {
            let mut config = format!("{BASE}filters:\n");
            for id in ids {
                config.push_str(&format!("  - {{id: {id}, url: {id}.txt, enabled: true}}\n"));
            }
            fs::write(&paths.config, config).unwrap();
        };
        let answer = |server: &Prepared| {
            server
                .engine
                .lookup_dns(&Query::new("order.test", RecordType::A))
                .unwrap()
        };
        configure([19, 3]);
        let live = prepare(&paths, None).unwrap();
        configure([3, 19]);
        let next = prepare(&paths, Some(&live)).unwrap();
        assert_eq!(live.engine.stats().unwrap(), next.engine.stats().unwrap());
        assert_eq!(
            answer(&next),
            DnsDecision::Rewrite(Answer::Rcode("NXDOMAIN"))
        );
        assert_eq!(
            answer(&live),
            DnsDecision::Rewrite(Answer::Rcode("REFUSED"))
        );
    }

    #[test]
    fn rejects_unsupported_yaml_without_echoing_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(&dir);
        fs::write(
            &paths.config,
            format!("{BASE}  unsupported_option: secret-passphrase"),
        )
        .unwrap();
        let error = prepare(&paths, None).err().unwrap().to_string();
        assert!(error.contains("unsupported_option"), "{error}");
        assert!(!error.contains("secret-passphrase"));
        for suffix in [
            "  cache_size: 999999999\n",
            "  ratelimit: -1\n",
            "  ratelimit_subnet_len_ipv4: 33\n",
            "  ratelimit_subnet_len_ipv6: 129\n",
            "  ratelimit_whitelist: ['127.0.0.0/8']\n",
            "  allowed_clients: ['secret-passphrase']\n",
            "  allowed_clients: ['127.0.0.1']\n  disallowed_clients: ['192.0.2.0/33']\n",
            "  blocked_hosts: ['/secret-passphrase']\n",
            "  upstream_timeout: 0s\n",
            "  bind_hosts: ['0.0.0.0']\n",
            "  port: 0\n",
            "  upstream_dns: []\n",
            "  port: 5353\n",
            "http: {address: '127.0.0.1:8080'}\n",
            "users: [{name: admin, password: secret-passphrase}]\n",
            "filters: [{id: 0, url: 'list.txt', enabled: true}]\n",
        ] {
            fs::write(&paths.config, format!("{BASE}{suffix}")).unwrap();
            let error = prepare(&paths, None).err().unwrap().to_string();
            assert!(!error.contains("secret-passphrase"));
        }
    }

    #[test]
    fn client_upstreams_are_checked_offline_and_counted_once_per_client() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(&dir);
        let write = |address: &str, size: &str| {
            let yaml = format!(
                "{BASE}  bootstrap_dns: ['127.0.0.1:1']
  cache_size: 4194304
clients:
  persistent:
    - name: Desk
      ids: [127.0.0.1, '::1']
      upstreams: ['{address}']
      upstreams_cache_enabled: true
      upstreams_cache_size: {size}
"
            );
            fs::write(&paths.config, yaml).unwrap();
        };
        for size in ["0B", "0", "4096", "'4096B'", "'4 KB'", "60MB", "62914560"] {
            write("[/home.test/]tcp://resolver.test:53", size);
            check(&paths).unwrap();
        }
        for size in [
            "62914561",
            "61MB",
            "1.5MB",
            "-1",
            "unknown",
            "'18446744073709551615MB'",
        ] {
            write("192.0.2.1", size);
            assert!(check(&paths).is_err(), "{size}");
        }
        for value in [
            "127.0.0.1:1053",
            "[/zone.test/]tcp://[::ffff:127.0.0.1]:1053",
            "tcp://",
            "127.0.0.1:0",
        ] {
            write(value, "0B");
            assert!(check(&paths).is_err(), "{value}");
        }
    }

    #[test]
    fn rejects_ambiguous_or_unsupported_clients_without_logging_identity() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(&dir);
        for entries in [
            "{name: Private, ids: []}",
            "{name: '', ids: ['192.0.2.1']}",
            "{name: Private, ids: ['client-id']}",
            "{name: Private, ids: ['10.0.0.1/33']}",
            "{name: Private, ids: ['10.0.0.1'], tags: [device_unknown]}",
            "{name: Private, ids: ['10.0.0.1','10.0.0.1/32']}",
            "{name: Private, ids: ['10.0.0.1']}, {name: Private, ids: ['10.0.0.2']}",
            "{name: Private, ids: ['10.0.0.1/24']}, {name: Other, ids: ['10.0.0.0/24']}",
            "{name: Private, ids: ['::ffff:10.0.0.1']}, {name: Other, ids: ['10.0.0.1']}",
        ] {
            fs::write(
                &paths.config,
                format!("{BASE}clients:\n  persistent: [{entries}]\n"),
            )
            .unwrap();
            let error = check(&paths).err().unwrap().to_string();
            assert!(
                !error.contains("Private") && !error.contains("10.0.0.1"),
                "{error}"
            );
        }
    }

    #[test]
    fn listener_change_requires_restart() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(&dir);
        fs::write(&paths.config, BASE).unwrap();
        let live = prepare(&paths, None).unwrap();
        fs::write(&paths.config, format!("{BASE}  port: 2053\n")).unwrap();
        let error = prepare(&paths, Some(&live)).err().unwrap();
        assert!(error.to_string().contains("restart"));
    }
}
