//! Atomic configuration writes. Targeted edits preserve unrelated
//! YAML, including rule spelling, comments and user credentials.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::auth::local::PASSWORD_BYTES;
use crate::logging::Failure;
use base64::prelude::*;
use granit_parser::{Event, Parser};
use ring::digest::{self, Digest, SHA256};
use serde::Deserialize;
use tempfile::NamedTempFile;

use super::{MAX_CONFIG, Paths, Platform, Policy, Purpose, check_input, read};

const NATIVE_DEFAULTS: &str = include_str!("defaults.yaml");
const PASSWORD_FILE: &str = "initial-password";

pub(crate) fn revision(raw: &str) -> Digest {
    digest::digest(&SHA256, raw.as_bytes())
}

fn directory(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(super) fn publish(
    path: &Path,
    text: &str,
    previous: Option<(Platform, Digest)>,
) -> Result<(), EditError> {
    let dir = directory(path);
    let lock = File::open(dir).map_err(EditError::io("open_directory"))?;
    lock.try_lock().map_err(|_| EditError::Conflict)?;
    let mut temp = NamedTempFile::new_in(dir).map_err(EditError::io("create_temp"))?;
    temp.write_all(text.as_bytes())
        .map_err(EditError::io("write_config"))?;
    temp.as_file()
        .sync_all()
        .map_err(EditError::io("sync_config"))?;
    // Recheck after the potentially slow write, while holding the directory lock.
    if let Some((platform, expected)) = previous {
        current_file(platform, path, expected)?;
        temp.persist(path)
    } else {
        temp.persist_noclobber(path)
    }
    .map_err(|e| EditError::Failed(Failure::io("publish_config", &e.error)))?;
    // A rename has committed. Keep DNS consistent with the visible file even
    // if directory durability cannot be confirmed.
    if let Err(error) = lock.sync_all() {
        if tracing::dispatcher::has_been_set() {
            Failure::io("sync_config_directory", &error).published();
        } else {
            eprintln!("configuration saved, directory sync failed");
        }
    }
    Ok(())
}

pub fn preview(
    paths: &Paths,
    source: &Path,
    allow_partial: bool,
) -> crate::Result<(String, super::Checks)> {
    let mut raw = read(source)?;
    if allow_partial
        && let Some(projected) = super::partial::project(&raw, std::io::stderr().lock())?
    {
        raw = projected;
    }
    let checks = check_input(paths, &raw)?;
    Ok((raw, checks))
}

pub fn import(paths: &Paths, source: &Path, allow_partial: bool) -> crate::Result<()> {
    if !super::missing(&paths.config) {
        return Err(format!(
            "{} already exists, refusing to overwrite it",
            paths.config.display()
        )
        .into());
    }
    let (raw, _) = preview(paths, source, allow_partial)?;
    create(&paths.config, &raw)
}

fn create(path: &Path, text: &str) -> crate::Result<()> {
    publish(path, text, None).map_err(|e| {
        e.diagnostic("cannot create Adwardo.yaml without overwriting an existing file")
    })?;
    Ok(())
}

pub fn first_run(paths: &Paths) -> crate::Result<PathBuf> {
    let upstream = match std::env::var_os("ADWARDO_UPSTREAM") {
        Some(value) => Some(
            value
                .into_string()
                .map_err(|_| "invalid ADWARDO_UPSTREAM")?,
        ),
        None => None,
    };
    let defaults = Path::new("/etc/adwardo/defaults.yaml");
    let raw = if super::missing(defaults) {
        NATIVE_DEFAULTS.to_owned()
    } else {
        read(defaults)?
    };
    let (raw, password) = initial_config(paths, raw, upstream.as_deref())?;
    let path = paths.work.join(PASSWORD_FILE);
    // Publish the login first so a crash cannot leave an inaccessible dashboard.
    publish(&path, &format!("{password}\n"), None)
        .map_err(|e| e.diagnostic("cannot create initial-password, check for an existing file or unwritable work directory"))?;
    if let Err(error) = create(&paths.config, &raw) {
        let _ = std::fs::remove_file(&path);
        return Err(error);
    }
    Ok(path)
}

pub fn initial_password(work: &Path, remove: bool) -> crate::Result<()> {
    use rustix::fs::{Mode, OFlags};

    let path = work.join(PASSWORD_FILE);
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut file = File::from(
        rustix::fs::open(&path, flags, Mode::empty())
            .map_err(|_| "cannot open initial-password in the current directory")?,
    );
    let info = file.metadata()?;
    let mut bytes = [0; PASSWORD_BYTES * 4 / 3 + 1];
    if !info.is_file()
        || info.nlink() != 1
        || info.mode() & 0o077 != 0
        || info.len() != bytes.len() as u64
    {
        return Err("expected a private initial-password file".into());
    }
    file.read_exact(&mut bytes)?;
    let Some(password) = bytes.strip_suffix(b"\n") else {
        return Err("invalid initial-password file".into());
    };
    if BASE64_URL_SAFE_NO_PAD
        .decode_slice(password, &mut [0; PASSWORD_BYTES])
        .is_err()
    {
        return Err("invalid initial-password file".into());
    }
    if remove {
        std::fs::remove_file(path)?;
    } else {
        std::io::stdout().lock().write_all(&bytes)?;
    }
    Ok(())
}

pub fn initialize(paths: &Paths, upstream: Option<&str>) -> crate::Result<String> {
    let (raw, password) = initial_config(paths, NATIVE_DEFAULTS.to_owned(), upstream)?;
    create(&paths.config, &raw)?;
    Ok(password)
}

fn initial_config(
    paths: &Paths,
    mut raw: String,
    upstream: Option<&str>,
) -> crate::Result<(String, String)> {
    use std::os::unix::fs::DirBuilderExt;

    if let Some(value) = upstream {
        if value.is_empty()
            || value.trim() != value
            || value.starts_with("[/")
            || value.chars().any(char::is_control)
        {
            return Err("setup requires one unscoped DNS upstream".into());
        }
        let changes = BTreeMap::from([("upstream_dns", serde_json::to_string(&[value])?)]);
        patch(&mut raw, "dns", changes).map_err(|_| "cannot set upstream in defaults")?;
    }
    let (password, hash) = crate::auth::local::new_password()?;
    let users = format!("[{{name: admin, password: '{hash}'}}]");
    patch(&mut raw, "", BTreeMap::from([("users", users)]))
        .map_err(|_| "cannot set admin account in defaults")?;
    if raw.len() as u64 > MAX_CONFIG {
        return Err("initial configuration exceeds 2 MiB".into());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&paths.work)?;
    check_input(paths, &raw)?;
    Ok((raw, password))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditError {
    Invalid,
    Conflict,
    ReadOnly,
    Storage,
    Failed(Failure),
    // A validated edit can still fail while loading a requested filter.
    // Keep the existing 400 response for these requests.
    Rejected(Failure),
}

impl EditError {
    pub(super) fn io(stage: &'static str) -> impl FnOnce(std::io::Error) -> Self {
        move |e| Self::Failed(Failure::io(stage, &e))
    }

    pub fn rejected(stage: &'static str, error: crate::Error) -> Self {
        Failure::identify(stage, error.as_ref()).map_or(Self::Invalid, Self::Rejected)
    }

    pub fn storage(error: crate::Error) -> Self {
        Self::Failed(Failure::at("storage", error.as_ref()))
    }

    pub fn failure(&self) -> Option<Failure> {
        match self {
            Self::Failed(failure) | Self::Rejected(failure) => Some(*failure),
            Self::Storage => Some(Failure::new("management", "internal_error")),
            Self::Invalid | Self::ReadOnly | Self::Conflict => None,
        }
    }

    fn diagnostic(self, message: &'static str) -> crate::Error {
        match self.failure() {
            Some(failure) => failure.diagnostic(message),
            None => message.into(),
        }
    }
}

pub struct AccessChange {
    pub policy: Policy,
    pub access: Arc<adwardo_dns::Access>,
    pub revision: Digest,
}

pub(super) fn current(path: &Path, expected: Digest) -> Result<String, EditError> {
    current_file(Platform::Native, path, expected)
}

pub(super) fn current_file(
    platform: Platform,
    path: &Path,
    expected: Digest,
) -> Result<String, EditError> {
    if path
        .file_name()
        .is_none_or(|name| name != platform.file_name())
    {
        return Err(EditError::ReadOnly);
    }
    let stat = path.symlink_metadata().map_err(|_| EditError::Conflict)?;
    if !stat.is_file() || stat.nlink() != 1 || stat.mode() & 0o222 == 0 {
        return Err(EditError::ReadOnly);
    }
    platform.check_target(&stat, directory(path))?;
    let raw = read(path).map_err(|_| EditError::Conflict)?;
    if revision(&raw).as_ref() != expected.as_ref() {
        return Err(EditError::Conflict);
    }
    Ok(raw)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessList {
    allowed_clients: Option<Vec<String>>,
    disallowed_clients: Option<Vec<String>>,
    blocked_hosts: Option<Vec<String>>,
}

pub(super) fn apply_access(
    dns: &mut super::Dns,
    body: &[u8],
) -> Result<BTreeMap<&'static str, String>, EditError> {
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(EditError::Invalid);
    }
    let input: AccessList = serde_json::from_slice(body).map_err(|_| EditError::Invalid)?;
    let mut changes = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (name, old, new) in [
        (
            "allowed_clients",
            &mut dns.allowed_clients,
            input.allowed_clients,
        ),
        (
            "disallowed_clients",
            &mut dns.disallowed_clients,
            input.disallowed_clients,
        ),
        ("blocked_hosts", &mut dns.blocked_hosts, input.blocked_hosts),
    ] {
        let new = new.unwrap_or_default();
        if *old != new {
            changes.insert(
                name,
                serde_json::to_string(&new).map_err(|_| EditError::Invalid)?,
            );
            *old = new;
        }
        // Clients must also be unique across the allowlist and denylist.
        if name == "blocked_hosts" {
            seen.clear();
        }
        if old.iter().any(|entry| !seen.insert(entry.as_str())) {
            return Err(EditError::Invalid);
        }
    }
    drop(seen);
    Ok(changes)
}

pub fn save_access(
    platform: Platform,
    path: &Path,
    expected: Digest,
    body: &[u8],
) -> Result<Option<AccessChange>, EditError> {
    let mut raw = current_file(platform, path, expected)?;
    let mut config = platform
        .decode(&raw, Purpose::Read)
        .map_err(|_| EditError::Conflict)?;
    let changes = apply_access(&mut config.dns, body)?;
    let dns = &config.dns;
    if changes.is_empty() {
        return Ok(None);
    }
    let access = dns.access().map_err(|_| EditError::Invalid)?;
    let policy = Policy::new(dns, &config.filtering, config.http.as_ref())
        .map_err(|_| EditError::Invalid)?;
    patch(&mut raw, "dns", changes)?;
    if raw.len() as u64 > MAX_CONFIG {
        return Err(EditError::Invalid);
    }
    // Never silently change other settings or save a document we cannot reload.
    if platform
        .decode(&raw, Purpose::Read)
        .map_err(|_| EditError::Conflict)?
        != config
    {
        return Err(EditError::Conflict);
    }
    drop(config);
    let revision = revision(&raw);
    publish(path, &raw, Some((platform, expected)))?;
    Ok(Some(AccessChange {
        policy,
        access,
        revision,
    }))
}

// Use the same YAML parser as serde-saphyr. JSON values are valid YAML flow
// values. An empty section name selects the root mapping.
pub(super) fn patch(
    raw: &mut String,
    section: &str,
    mut changes: BTreeMap<&str, String>,
) -> Result<(), EditError> {
    if changes.is_empty() {
        return Ok(());
    }
    let target = if section.is_empty() { 1 } else { 2 };
    let mut depth = 0usize;
    let mut key: Option<(std::borrow::Cow<'_, str>, usize)> = None;
    let mut root = None;
    let mut insert = None;
    let mut empty = true;
    let mut collection: Option<(std::ops::Range<usize>, String)> = None;
    let mut replacements = Vec::new();
    for result in Parser::new_from_str(raw) {
        let (event, span) = result.map_err(|_| EditError::Conflict)?;
        let range = span.byte_range().ok_or(EditError::Conflict)?;
        match event {
            Event::Scalar { value, .. } if depth == target && insert.is_some() => {
                if let Some((name, _)) = key.take() {
                    if let Some(new) = changes.remove(name.as_ref()) {
                        replacements.push((range, new));
                    }
                } else {
                    empty = false;
                    key = Some((value, range.start));
                }
            }
            Event::Scalar { value, .. } if depth == 1 => key = Some((value, range.start)),
            Event::MappingStart { .. }
                if depth == 0
                    || depth == 1
                        && target == 2
                        && key.take().is_some_and(|(k, _)| k == section) =>
            {
                let flow = !range.is_empty();
                let separator = if flow {
                    ", ".to_owned()
                } else {
                    let before = raw.get(..range.start).ok_or(EditError::Conflict)?;
                    let indent = before.rsplit('\n').next().unwrap_or_default();
                    if !indent.trim().is_empty() {
                        return Err(EditError::Conflict);
                    }
                    let newline = if raw.contains("\r\n") { "\r\n" } else { "\n" };
                    format!("{newline}{indent}")
                };
                if depth == 0 && target == 2 {
                    root = Some((range.end, separator));
                } else {
                    insert = Some((range.end, separator));
                }
                depth += 1;
            }
            Event::MappingEnd { .. } if depth == target && insert.is_some() => break,
            Event::MappingStart { .. } | Event::SequenceStart { .. } => {
                if depth == target
                    && insert.is_some()
                    && let Some((name, start)) = key.take()
                    && let Some(value) = changes.remove(name.as_ref())
                {
                    collection = Some((start..range.end, format!("\"{name}\": {value}")));
                }
                depth += 1;
            }
            Event::MappingEnd { .. } | Event::SequenceEnd { .. } => {
                // A nested flow collection may close after the last scalar.
                if let Some((source, _)) = &mut collection
                    && !range.is_empty()
                {
                    source.end = range.end;
                }
                depth -= 1;
                if depth == target
                    && let Some(value) = collection.take()
                {
                    replacements.push(value);
                }
            }
            Event::Alias { .. } if depth == target && insert.is_some() => {
                if key
                    .take()
                    .is_none_or(|(name, _)| changes.contains_key(name.as_ref()))
                {
                    return Err(EditError::Conflict);
                }
            }
            Event::Scalar { .. } | Event::Alias { .. } => {
                if let Some((source, _)) = &mut collection {
                    source.end = range.end;
                }
            }
            _ => {}
        }
    }
    let (at, separator) = match insert {
        Some(location) => location,
        None => {
            let (at, separator) = root.ok_or(EditError::Conflict)?;
            let fields = changes
                .iter()
                .map(|(key, value)| format!("\"{key}\": {value}"))
                .collect::<Vec<_>>()
                .join(", ");
            if separator.starts_with(',') {
                raw.insert_str(at, &format!("\"{section}\": {{{fields}}}{separator}"));
            } else {
                raw.insert_str(at, &format!("{section}: {{{fields}}}{separator}"));
            }
            return Ok(());
        }
    };
    for (range, value) in replacements.into_iter().rev() {
        raw.get(range.clone()).ok_or(EditError::Conflict)?;
        raw.replace_range(range, &value);
    }
    for (name, value) in changes.into_iter().rev() {
        let suffix = if empty { "" } else { &separator };
        raw.insert_str(at, &format!("\"{name}\": {value}{suffix}"));
        empty = false;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FILE_NAME;
    use crate::config::parse;
    use std::fs;
    use std::os::unix::fs::symlink;

    const BASE: &str = "dns:\n  upstream_dns: ['127.0.0.1:5353']\n";
    const EDIT: &[u8] = br#"{"allowed_clients":["127.0.0.1","::1"],"disallowed_clients":["192.0.2.1"],"blocked_hosts":["||new.test^","/a\\d+/"]}"#;

    #[test]
    fn new_configs_default_to_cloudflare() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            platform: crate::vendors::Platform::Native,
            config: dir.path().join(FILE_NAME),
            scratch: dir.path().join("lists"),
            work: dir.path().to_owned(),
        };
        initialize(&paths, None).unwrap();
        let config = parse(&contents(&paths.config)).unwrap();
        assert_eq!(config.dns.upstream_dns, ["1.1.1.1", "1.0.0.1"]);
        assert!(!paths.work.join("initial-password").exists());
    }

    #[test]
    fn setup_checks_upstreams_and_creates_only_private_native_settings() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("private");
        let paths = Paths {
            platform: crate::vendors::Platform::Native,
            config: work.join(FILE_NAME),
            scratch: work.join("lists"),
            work,
        };
        for invalid in ["", "[/zone.test/]192.0.2.1", "127.0.0.1:1053"] {
            assert!(initialize(&paths, Some(invalid)).is_err());
            assert!(!paths.config.exists());
        }
        let password = initialize(&paths, Some("https://192.0.2.2/dns-query")).unwrap();
        let raw = contents(&paths.config);
        assert_eq!(paths.work.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(paths.config.metadata().unwrap().mode() & 0o777, 0o600);
        assert!(!raw.contains(&password));
        let active = super::super::prepare(&paths, None).unwrap();
        assert_eq!(
            active.settings.upstream_dns,
            ["https://192.0.2.2/dns-query"]
        );
        assert_eq!(
            active.bind.dns,
            ["127.0.0.1:1053".parse::<std::net::SocketAddr>().unwrap()]
        );
        assert_eq!(active.bind.http, Some("127.0.0.1:3000".parse().unwrap()));
        assert!(active.policy.history.is_none());
        assert!(active.policy.agh.is_none());
        assert_eq!(active.bind.web, crate::vendors::Web::Standalone);
        let users = &active.bind.users;
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].name, "admin");
        assert!(bcrypt::non_truncating_verify(password, &users[0].password).unwrap());
        assert!(initialize(&paths, Some("127.0.0.1")).is_err());
        assert_eq!(contents(&paths.config), raw);
    }

    #[test]
    fn import_is_validated_private_and_never_replaces_either_input() {
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths {
            platform: crate::vendors::Platform::Native,
            work: temp.path().into(),
            config: temp.path().join(FILE_NAME),
            scratch: temp.path().join("lists"),
        };
        let original = temp.path().join("AdGuardHome.yaml");
        fs::write(&original, format!("{BASE}  unknown_option: true\n")).unwrap();
        assert!(import(&paths, &original, false).is_err());
        assert!(!paths.config.exists());
        fs::write(&original, BASE).unwrap();
        import(&paths, &original, false).unwrap();
        assert_eq!(contents(&paths.config), BASE);
        assert_eq!(paths.config.metadata().unwrap().mode() & 0o777, 0o600);
        assert!(matches!(
            save_access(Platform::Native, &original, revision(BASE), EDIT),
            Err(EditError::ReadOnly)
        ));
        assert!(
            save_access(Platform::Native, &paths.config, revision(BASE), EDIT)
                .unwrap()
                .is_some()
        );
        let saved = contents(&paths.config);
        assert!(import(&paths, &original, false).is_err());
        assert_eq!(contents(&paths.config), saved);
        assert_eq!(contents(&original), BASE);
        assert!(
            crate::config::prepare(&paths, None)
                .unwrap()
                .settings
                .access
                .restricted()
        );
    }

    fn contents(path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn only_list_values_change_and_repeat_saves_do_not_touch_disk() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(FILE_NAME);
        for source in [
            BASE,
            "# ü\nuser_rules: ['on', '010']\ndns:\n  allowed_clients:\n    - '192.0.2.1' # old\n  upstream_dns: [127.0.0.1:5353] # preserve\n  blocked_hosts:\n  - example.test\n# end\n",
            "dns:\r\n  blocked_hosts: [old.test]\r\n  upstream_dns: ['127.0.0.1:5353']\r\n",
            "dns: {allowed_clients: [], upstream_dns: ['127.0.0.1:5353']}",
            r#"{"dns":{"upstream_dns":["127.0.0.1:5353"],"blocked_hosts":["old.test"]}}"#,
            "dns:\n  upstream_dns: [127.0.0.1:5353]\n  blocked_hosts:\n    - old.test",
        ] {
            fs::write(&path, source).unwrap();
            let saved = save_access(Platform::Native, &path, revision(source), EDIT)
                .unwrap()
                .unwrap();
            let after = contents(&path);
            if source.starts_with("# ü") {
                assert!(after.starts_with("# ü\nuser_rules: ['on', '010']\n"));
                assert!(after.contains("upstream_dns: [127.0.0.1:5353] # preserve"));
                assert!(after.ends_with("# end\n"));
            }
            if source.starts_with('{') {
                serde_json::from_str::<serde_json::Value>(&after).unwrap();
            }
            let before = path.metadata().unwrap();
            assert!(
                save_access(Platform::Native, &path, saved.revision, EDIT)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(path.metadata().unwrap().ino(), before.ino());
            assert_eq!(
                path.metadata().unwrap().modified().unwrap(),
                before.modified().unwrap()
            );
            assert_eq!(contents(&path), after);
            let cleared = save_access(
                Platform::Native,
                &path,
                saved.revision,
                br#"{"blocked_hosts":null}"#,
            )
            .unwrap()
            .unwrap();
            assert!(!cleared.access.restricted());
            let empty = parse(&contents(&path)).unwrap().dns;
            assert!(
                empty.allowed_clients.is_empty()
                    && empty.disallowed_clients.is_empty()
                    && empty.blocked_hosts.is_empty()
            );
        }
    }

    #[test]
    fn bad_requests_external_edits_and_writer_conflicts_preserve_the_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(FILE_NAME);
        fs::write(&path, BASE).unwrap();
        for body in [
            "{",
            "[[],[],[]]",
            r#"{"typo":[]}"#,
            r#"{"allowed_clients":["bad"]}"#,
            r#"{"allowed_clients":["::1"],"disallowed_clients":["::1"]}"#,
            r#"{"blocked_hosts":["x.test","x.test"]}"#,
            r#"{"blocked_hosts":["/unfinished"]}"#,
            r#"{"allowed_clients":[],"allowed_clients":[]}"#,
        ] {
            assert!(
                matches!(
                    save_access(Platform::Native, &path, revision(BASE), body.as_bytes()),
                    Err(EditError::Invalid)
                ),
                "{body}"
            );
        }
        let lock = File::open(temp.path()).unwrap();
        lock.try_lock().unwrap();
        assert!(matches!(
            save_access(Platform::Native, &path, revision(BASE), EDIT),
            Err(EditError::Conflict)
        ));
        drop(lock);
        assert_eq!(contents(&path), BASE);
        let other = format!("{BASE}# pending manual update\n");
        fs::write(&path, &other).unwrap();
        assert!(matches!(
            save_access(Platform::Native, &path, revision(BASE), EDIT),
            Err(EditError::Conflict)
        ));
        assert_eq!(contents(&path), other);
        let lan =
            format!("{BASE}  bind_hosts: ['192.168.10.1']\n  allowed_clients: ['192.168.10.2']\n");
        fs::write(&path, &lan).unwrap();
        assert!(matches!(
            save_access(
                Platform::Native,
                &path,
                revision(&lan),
                br#"{"allowed_clients":["bad"]}"#
            ),
            Err(EditError::Invalid)
        ));
        assert_eq!(contents(&path), lan);
        let cleared = save_access(Platform::Native, &path, revision(&lan), b"{}")
            .unwrap()
            .unwrap();
        assert!(!cleared.access.restricted());
        assert!(
            parse(&contents(&path))
                .unwrap()
                .dns
                .allowed_clients
                .is_empty()
        );
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[test]
    fn native_name_cannot_redirect_changes_to_another_file() {
        for hard in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join(FILE_NAME);
            let source = temp.path().join("AdGuardHome.yaml");
            fs::write(&source, BASE).unwrap();
            if hard {
                fs::hard_link(&source, &path).unwrap();
            } else {
                symlink(&source, &path).unwrap();
            }
            assert!(matches!(
                save_access(Platform::Native, &path, revision(BASE), EDIT),
                Err(EditError::ReadOnly)
            ));
            assert_eq!(contents(&source), BASE);
        }
    }
}
