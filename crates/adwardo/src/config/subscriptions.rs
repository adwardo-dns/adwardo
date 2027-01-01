//! Immutable list files and a single atomic manifest for a whole configuration.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use adwardo_filter::{Engine, ListKind};
use ring::digest::{self, Context, SHA256};
use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile, TempPath};

use super::ListTimes;
use super::storage::Plan;
use crate::{Result, logging::Failure};

mod download;

const MAX_LIST: u64 = 64 << 20;
const MAX_MANIFEST: u64 = 1 << 20;
const CURRENT: &str = "current.json";
const RANDOM: usize = 16;

// Only an omitted flag delegates to the launch mode. A null value must not opt in.
pub(super) fn parse_flag<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<bool>, D::Error> {
    bool::deserialize(input).map(Some)
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mode {
    Check,
    Startup,
    StartupRefresh,
    Edit,
    Refresh(Option<ListKind>),
}

impl Mode {
    pub(super) fn includes(self, kind: ListKind) -> bool {
        !matches!(self, Self::Refresh(Some(selected)) if selected != kind)
    }
}

pub(super) struct Source {
    id: u64,
    kind: ListKind,
    url: String,
    pin: Option<String>,
}

impl Source {
    pub fn new(id: u64, kind: ListKind, url: String, pin: Option<String>) -> Result<Self> {
        Self::validate(&url, pin.as_deref())?;
        Ok(Self {
            id,
            kind,
            url,
            pin: pin.map(|s| s.to_ascii_lowercase()),
        })
    }

    pub fn validate(url: &str, pin: Option<&str>) -> Result<()> {
        let uri = url
            .parse::<ureq::http::Uri>()
            .map_err(|_| "invalid list URL")?;
        let authority = uri.authority().ok_or("missing list host")?;
        let host = authority.host();
        let port = authority
            .as_str()
            .strip_prefix(host)
            .ok_or("invalid list authority")?;
        if host.is_empty()
            || url.contains('#')
            || authority.as_str().contains('@')
            || (!port.is_empty() && authority.port_u16().unwrap_or(0) == 0)
        {
            return Err("invalid list host, port or credentials".into());
        }
        let loopback = host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        match uri.scheme_str() {
            Some("https") => (),
            Some("http") if loopback => (),
            _ => {
                return Err(
                    "subscriptions require HTTPS or a literal HTTP loopback address".into(),
                );
            }
        }
        if pin.is_some_and(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err("sha256 needs exactly 64 hexadecimal digits".into());
        }
        Ok(())
    }
}

fn hex(hash: digest::Digest) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for b in hash.as_ref() {
        write!(result, "{b:02x}").unwrap();
    }
    result
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entry {
    file: String,
    url_hash: String,
    digest: String,
    etag: Option<String>,
    modified: Option<String>,
}

type Manifest = BTreeMap<u64, Entry>;

fn millis(time: SystemTime) -> Option<u64> {
    let elapsed = time.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    elapsed.as_millis().try_into().ok()
}

fn managed(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|s| s.len() == RANDOM && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn temporary(dir: &Path, prefix: &str) -> io::Result<NamedTempFile> {
    Builder::new()
        .prefix(prefix)
        .rand_bytes(RANDOM)
        .tempfile_in(dir)
}

fn open(path: &Path, max: u64) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let stat = file.metadata()?;
    if !stat.is_file() || stat.len() > max {
        return Err("invalid subscription file or size".into());
    }
    Ok(file)
}

fn manifest(dir: &Path) -> Result<Manifest> {
    let path = dir.join(CURRENT);
    if let Err(e) = path.symlink_metadata() {
        if e.kind() == io::ErrorKind::NotFound {
            return Ok(Manifest::new());
        }
        return Err(e.into());
    }
    let mut data = Vec::new();
    open(&path, MAX_MANIFEST)?
        .take(MAX_MANIFEST + 1)
        .read_to_end(&mut data)?;
    let current: Manifest =
        serde_json::from_slice(&data).map_err(|_| "invalid subscription manifest")?;
    if data.len() as u64 > MAX_MANIFEST || current.values().any(|e| !managed(&e.file, "list-")) {
        return Err("invalid subscription manifest entries".into());
    }
    Ok(current)
}

fn verified(dir: &Path, entry: &Entry) -> Result<File> {
    let mut file = open(&dir.join(&entry.file), MAX_LIST)?;
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0; 32768];
    let mut reader = (&mut file).take(MAX_LIST + 1);
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    if reader.limit() == 0 || hex(hash.finish()) != entry.digest {
        return Err(Failure::new("verify_cache", "checksum_mismatch")
            .diagnostic("cached list failed SHA-256 verification"));
    }
    file.rewind()?;
    Ok(file)
}

// A crash before or after rename can leave unreferenced private files.
// Never follow paths from the manifest or remove unrelated files.
fn cleanup(dir: &Path, current: &Manifest) -> io::Result<()> {
    let keep: BTreeSet<_> = current.values().map(|e| e.file.as_str()).collect();
    for file in fs::read_dir(dir)? {
        let file = file?;
        let name = file.file_name();
        let Some(name) = name.to_str() else { continue };
        if (managed(name, "meta-") || managed(name, "list-") && !keep.contains(name))
            && file.file_type()?.is_file()
        {
            fs::remove_file(file.path())?;
        }
    }
    Ok(())
}

pub(super) struct Batch {
    dir: PathBuf,
    next: Manifest,
    staged: Vec<TempPath>,
    // Drop the lock last, after uncommitted TempPaths are removed.
    lock: File,
}

impl Batch {
    pub fn prepare(
        sources: &[Source],
        mode: Mode,
        engine: &Engine,
        plan: &mut Plan,
        list_times: &mut BTreeMap<u64, ListTimes>,
    ) -> Result<Option<Self>> {
        let dir = engine.scratch_dir().join("subscriptions");
        if sources.is_empty() && (matches!(mode, Mode::Check | Mode::Edit) || !dir.try_exists()?) {
            return Ok(None);
        }
        if mode == Mode::Check && !dir.try_exists()? {
            for source in sources {
                pending(engine, source.id)?;
            }
            return Ok(None);
        }
        if mode != Mode::Check {
            match DirBuilder::new().mode(0o700).create(&dir) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                result => result?,
            }
        }
        let stat = dir.symlink_metadata()?;
        if !stat.is_dir() || stat.permissions().mode() & 0o077 != 0 {
            return Err("subscriptions requires a private directory (mode 0700)".into());
        }
        let lock = File::open(&dir)?;
        lock.try_lock()
            .map_err(|_| "cannot lock subscription directory")?;
        let current = manifest(&dir)?;
        if mode != Mode::Check {
            cleanup(&dir, &current)?;
        }
        let mut batch = Self {
            dir,
            next: Manifest::new(),
            staged: Vec::new(),
            lock,
        };
        let mut agent = None;
        for source in sources {
            let id = source.id;
            // Preserve unselected lists and those already fetched during this boot.
            if !mode.includes(source.kind)
                || (mode == Mode::StartupRefresh
                    && list_times
                        .get(&id)
                        .is_some_and(|times| times.last_checked_ms.is_some()))
            {
                if let Some(entry) = current.get(&id) {
                    batch.next.insert(id, entry.clone());
                }
                continue;
            }
            let url_hash = hex(digest::digest(&SHA256, source.url.as_bytes()));
            let entry = current.get(&id).filter(|e| {
                e.url_hash == url_hash && source.pin.as_ref().is_none_or(|pin| pin == &e.digest)
            });
            let cached = entry
                .map(|e| verified(&batch.dir, e).map(|file| (e, file)))
                .transpose()
                .map_err(|e| Failure::filter(id, "verify_cache", e))?;
            let (entry, file, staged) = match cached {
                Some((entry, file)) if !matches!(mode, Mode::Refresh(_) | Mode::StartupRefresh) => {
                    (entry.clone(), file, None)
                }
                None if mode == Mode::Check => {
                    list_times.remove(&id);
                    pending(engine, id)?;
                    continue;
                }
                cached => {
                    let agent = agent.get_or_insert_with(download::agent);
                    let result = download::fetch(
                        agent,
                        source,
                        url_hash,
                        cached,
                        &batch.dir,
                        plan.download_limit(engine)
                            .map_err(|e| Failure::filter(id, "storage_check", e))?,
                    )
                    .map_err(|e| Failure::filter(id, "download", e))?;
                    list_times.entry(id).or_default().last_checked_ms = millis(SystemTime::now());
                    result
                }
            };
            list_times.entry(id).or_default().last_updated_ms = file
                .metadata()
                .and_then(|stat| stat.modified())
                .ok()
                .and_then(millis);
            plan.add_stored(engine, id, source.kind, file, staged.is_some())
                .map_err(|e| Failure::filter(id, "read_filter", e))?;
            batch.next.insert(id, entry);
            batch.staged.extend(staged);
        }
        // Settings publish after the manifest. A failed YAML write must leave
        // every old subscription available for an offline restart. Reclaim
        // inactive entries on the next accepted refresh or startup.
        if mode == Mode::Edit {
            for (&id, entry) in &current {
                batch.next.entry(id).or_insert_with(|| entry.clone());
            }
        }
        Ok((mode != Mode::Check && current != batch.next).then_some(batch))
    }

    pub fn commit(mut self) -> Result<()> {
        let data = serde_json::to_vec(&self.next)?;
        if data.len() as u64 > MAX_MANIFEST {
            return Err("subscription manifest exceeds 1 MiB".into());
        }
        let mut manifest = temporary(&self.dir, "meta-")?;
        manifest.write_all(&data)?;
        manifest.as_file().sync_all()?;
        // Avoid forcing writes for a rejected candidate. Flush all blobs before
        // making any of their paths durable or switching the manifest.
        for path in &self.staged {
            open(path, MAX_LIST)?.sync_all()?;
        }
        self.lock.sync_all()?;
        manifest.persist(self.dir.join(CURRENT))?;
        for file in &mut self.staged {
            file.disable_cleanup(true);
        }
        // Past the commit point. If durability is uncertain, keep both generations.
        if let Err(error) = self.lock.sync_all() {
            Failure::io("sync_manifest_directory", &error).published();
        } else if let Err(error) = cleanup(&self.dir, &self.next) {
            Failure::io("cleanup_subscriptions", &error).published();
        }
        Ok(())
    }
}

fn pending(engine: &Engine, id: u64) -> Result<()> {
    // A paused reload can reuse an ID for a different URL or checksum.
    engine.remove(id)?;
    if tracing::dispatcher::has_been_set() {
        tracing::debug!(target: "adwardo", event = "filter_pending", filter_id = id,
            "Filter pending first download");
    } else {
        eprintln!("filter {id} pending first download, content not checked offline");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
