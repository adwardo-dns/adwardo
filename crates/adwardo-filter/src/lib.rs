#![forbid(unsafe_code)]
//! In-process DNS filtering. Each immutable list owns a private scratch file
//! and index, released when the last engine using that list retires it.

mod blocked_hosts;
mod check;
mod decision;
mod pattern;
mod records;
mod regexp;
mod rule;
mod store;

use std::collections::BTreeMap;
use std::fmt;
use std::hash::RandomState;
use std::io::{self, Read, Seek};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub use blocked_hosts::BlockedHosts;
pub use check::{ListChecker, ListReport, Notice};
pub use decision::{Answer, Decision, DnsDecision, Source};
pub use records::{RewriteRecord, ServiceBinding, ServiceParam, Txt};
pub use rule::RuleAddress;
use store::List;
pub use store::estimated_memory;

pub type ListId = u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListKind {
    Block,
    Allow,
    Custom,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    pub line: u64,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub accepted: u64,
    /// Comments, blank lines and list headers.
    pub skipped: u64,
    /// Total rejected rules, including unsupported syntax.
    pub invalid: u64,
    /// Rejected rules with unknown modifiers or unsupported rewrite types.
    pub unsupported: u64,
    /// First 16 invalid lines. Input text is never included.
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListStats {
    pub id: ListId,
    pub kind: ListKind,
    pub generation: u64,
    pub bytes: u32,
    pub counts: Counts,
    pub indexed_names: usize,
    pub patterns: usize,
    /// A final anchored mask or exception that some file readers can miss.
    /// The filter engine applies it normally, so this is separate from invalid rules.
    pub final_mask_without_newline: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Update {
    pub changed: bool,
    pub stats: ListStats,
}

#[derive(Debug)]
pub enum Error {
    InvalidName,
    InvalidRecordType,
    EmptyList(Counts),
    Limit(&'static str),
    Io(io::Error),
    Poisoned,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("invalid ASCII DNS name"),
            Self::InvalidRecordType => f.write_str("unknown DNS record type"),
            Self::EmptyList(counts) => write!(f, "no usable rules ({counts:?})"),
            Self::Limit(resource) => write!(f, "resource limit exceeded for {resource}"),
            Self::Io(error) => error.fmt(f),
            Self::Poisoned => f.write_str("filter lock poisoned"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

macro_rules! dns_types {
    ($($name:ident = $code:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum RecordType { $($name,)+ NsapPtr, Unknown }

        impl RecordType {
            /// Match the wire type directly, including types without a transport enum variant.
            pub fn from_code(code: u16) -> Self {
                match code {
                    $($code => Self::$name,)+
                    23 => Self::NsapPtr,
                    _ => Self::Unknown,
                }
            }
        }

        impl FromStr for RecordType {
            type Err = Error;
            fn from_str(s: &str) -> Result<Self> {
                match s.to_ascii_uppercase().as_str() {
                    $(stringify!($name) => Ok(Self::$name),)+
                    "NSAP-PTR" => Ok(Self::NsapPtr),
                    _ => Err(Error::InvalidRecordType),
                }
            }
        }
    };
}

// IANA DNS parameters, Resource Record (RR) TYPEs. Keep the enum compact.
dns_types!(
    A = 1,
    NS = 2,
    MD = 3,
    MF = 4,
    CNAME = 5,
    SOA = 6,
    MB = 7,
    MG = 8,
    MR = 9,
    NULL = 10,
    WKS = 11,
    PTR = 12,
    HINFO = 13,
    MINFO = 14,
    MX = 15,
    TXT = 16,
    RP = 17,
    AFSDB = 18,
    X25 = 19,
    ISDN = 20,
    RT = 21,
    NSAP = 22,
    SIG = 24,
    KEY = 25,
    PX = 26,
    GPOS = 27,
    AAAA = 28,
    LOC = 29,
    NXT = 30,
    EID = 31,
    NIMLOC = 32,
    SRV = 33,
    ATMA = 34,
    NAPTR = 35,
    KX = 36,
    CERT = 37,
    A6 = 38,
    DNAME = 39,
    SINK = 40,
    OPT = 41,
    APL = 42,
    DS = 43,
    SSHFP = 44,
    IPSECKEY = 45,
    RRSIG = 46,
    NSEC = 47,
    DNSKEY = 48,
    DHCID = 49,
    NSEC3 = 50,
    NSEC3PARAM = 51,
    TLSA = 52,
    SMIMEA = 53,
    HIP = 55,
    NINFO = 56,
    RKEY = 57,
    TALINK = 58,
    CDS = 59,
    CDNSKEY = 60,
    OPENPGPKEY = 61,
    CSYNC = 62,
    ZONEMD = 63,
    SVCB = 64,
    HTTPS = 65,
    DSYNC = 66,
    SPF = 99,
    UINFO = 100,
    UID = 101,
    GID = 102,
    UNSPEC = 103,
    NID = 104,
    L32 = 105,
    L64 = 106,
    LP = 107,
    EUI48 = 108,
    EUI64 = 109,
    NXNAME = 128,
    TKEY = 249,
    TSIG = 250,
    IXFR = 251,
    AXFR = 252,
    MAILB = 253,
    MAILA = 254,
    ANY = 255,
    URI = 256,
    CAA = 257,
    AVC = 258,
    DOA = 259,
    AMTRELAY = 260,
    RESINFO = 261,
    TA = 32768,
    DLV = 32769,
);

#[derive(Clone, Copy, Debug)]
pub struct Query<'a> {
    pub name: &'a str,
    pub record_type: RecordType,
    pub client_ip: Option<IpAddr>,
    pub client_name: Option<&'a str>,
    pub tags: &'a [&'a str],
}

impl<'a> Query<'a> {
    pub fn new(name: &'a str, record_type: RecordType) -> Self {
        Self {
            name,
            record_type,
            client_ip: None,
            client_name: None,
            tags: &[],
        }
    }
}

const MAX_NAME: usize = 253;

fn domain(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > MAX_NAME {
        return None;
    }
    let mut label = 0;
    for b in name.bytes() {
        match b {
            b'.' if (1..=63).contains(&label) => label = 0,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' => label += 1,
            _ => return None,
        }
    }
    (1..=63).contains(&label).then_some(name)
}

// Raw UTF-8 wire labels are distinct from IDNA A-labels. DNS length
// limits count octets before presentation escaping.
fn wire_domain(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    (name.len() <= MAX_NAME
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '-' | '_')
                        || !c.is_ascii() && !c.is_control() && !c.is_whitespace()
                })
        }))
    .then_some(name)
}

#[cold]
fn escaped_name(name: &str) -> Result<String> {
    use std::fmt::Write;
    let name = wire_domain(name).ok_or(Error::InvalidName)?;
    let mut text = String::with_capacity(name.len());
    for byte in name.bytes() {
        if byte.is_ascii() {
            text.push(byte.to_ascii_lowercase() as char);
        } else {
            write!(text, "\\{byte:03}").unwrap();
        }
    }
    Ok(text)
}

// A response can supply an IPv6 literal. Keep DNS-only validation for
// rewrite targets and the other fields which must be domain names.
fn filter_key(name: &str) -> Option<&str> {
    domain(name).or_else(|| name.parse::<std::net::Ipv6Addr>().ok().map(|_| name))
}

fn lowercase<'a>(name: &'a str, buffer: &'a mut [u8; MAX_NAME]) -> &'a str {
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return name;
    }
    let bytes = &mut buffer[..name.len()];
    bytes.copy_from_slice(name.as_bytes());
    bytes.make_ascii_lowercase();
    str::from_utf8(bytes).expect("ASCII domain")
}

type Lists = BTreeMap<ListId, Arc<List>>;

pub struct Engine {
    directory: PathBuf,
    writer: Mutex<()>,
    generation: Arc<AtomicU64>,
    lists: RwLock<Lists>,
    rewrite_order: BTreeMap<ListId, usize>,
    hashes: RandomState,
}

impl Engine {
    /// Create an empty engine. No previous engine's files are adopted.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self> {
        std::fs::create_dir_all(&directory)?;
        Ok(Self {
            directory: directory.as_ref().canonicalize()?,
            writer: Mutex::new(()),
            generation: Arc::new(AtomicU64::new(0)),
            lists: RwLock::new(BTreeMap::new()),
            rewrite_order: BTreeMap::new(),
            hashes: RandomState::new(),
        })
    }

    /// Take an independent snapshot, sharing the current files and indexes.
    /// Stage changes on the fork and publish it only if every update succeeds.
    /// Changed lists reserve unique generations across forks. Failed builds
    /// and discarded forks can leave gaps in the sequence.
    pub fn fork(&self) -> Result<Self> {
        let lists = self.lists.read().map_err(|_| Error::Poisoned)?.clone();
        Ok(Self {
            directory: self.directory.clone(),
            writer: Mutex::new(()),
            generation: Arc::clone(&self.generation),
            lists: RwLock::new(lists),
            rewrite_order: self.rewrite_order.clone(),
            hashes: self.hashes.clone(),
        })
    }

    /// Set blocklist precedence for competing rewrites on this snapshot.
    /// Custom rules come first. Unlisted IDs retain ascending numeric order.
    pub fn set_filter_order(&mut self, ids: impl IntoIterator<Item = ListId>) {
        self.rewrite_order = ids.into_iter().enumerate().map(|(i, id)| (id, i)).collect();
    }

    /// Canonical path used to stage new files, shared by all forks.
    pub fn scratch_dir(&self) -> &Path {
        &self.directory
    }

    /// Compare a proposed input with a snapshot without allocating scratch space.
    /// Use a private fork to keep the result valid while planning a group update.
    pub fn matches_bytes(&self, id: ListId, kind: ListKind, reader: impl Read) -> Result<bool> {
        let lists = self.lists.read().map_err(|_| Error::Poisoned)?;
        let Some(old) = lists.get(&id).filter(|list| list.stats.kind == kind) else {
            return Ok(false);
        };
        old.matches_bytes(reader)
    }

    /// Build and validate a replacement before publishing it. Identical bytes
    /// and kind preserve the old generation, index and file.
    pub fn replace(&self, id: ListId, kind: ListKind, reader: impl Read) -> Result<Update> {
        let _writer = self.writer.lock().map_err(|_| Error::Poisoned)?;
        let lists = self.lists.read().map_err(|_| Error::Poisoned)?;
        let old = lists.get(&id).filter(|list| list.stats.kind == kind);
        let Some(stage) = store::stage(&self.directory, reader, old.map(Arc::as_ref))? else {
            return Ok(Update {
                changed: false,
                stats: lists[&id].stats.clone(),
            });
        };
        drop(lists);
        self.publish(id, kind, stage)
    }

    /// Check the identity of an immutable file that the caller has verified.
    /// The open snapshot keeps the inode alive for the duration of this check.
    pub fn uses_file(&self, id: ListId, kind: ListKind, file: &std::fs::File) -> Result<bool> {
        let lists = self.lists.read().map_err(|_| Error::Poisoned)?;
        let Some(old) = lists.get(&id).filter(|list| list.stats.kind == kind) else {
            return Ok(false);
        };
        Ok(old.uses_file(file)?)
    }

    /// Index an already validated private file without writing a second copy.
    /// The caller must own the file and keep its contents immutable across
    /// snapshots. Replace or unlink its directory entry instead of editing it.
    /// This always creates a generation. Use `uses_file` to check for reuse.
    pub fn install_file(
        &self,
        id: ListId,
        kind: ListKind,
        mut file: std::fs::File,
    ) -> Result<Update> {
        let _writer = self.writer.lock().map_err(|_| Error::Poisoned)?;
        file.rewind()?;
        self.publish(id, kind, store::Stage::from_file(file))
    }

    fn publish(
        &self,
        id: ListId,
        kind: ListKind,
        stage: store::Stage<impl Read>,
    ) -> Result<Update> {
        // The list lock handles publication. Only uniqueness needs to span forks.
        let next = self
            .generation
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Limit("generations"))?
            + 1;
        let list = List::build(stage, id, kind, next, &self.hashes)?;
        let stats = list.stats.clone();
        let retired = self
            .lists
            .write()
            .map_err(|_| Error::Poisoned)?
            .insert(id, Arc::new(list));
        drop(retired);
        Ok(Update {
            changed: true,
            stats,
        })
    }

    pub fn remove(&self, id: ListId) -> Result<bool> {
        let _writer = self.writer.lock().map_err(|_| Error::Poisoned)?;
        let retired = self.lists.write().map_err(|_| Error::Poisoned)?.remove(&id);
        Ok(retired.is_some())
    }

    pub fn stats(&self) -> Result<Vec<ListStats>> {
        let lists = self.lists.read().map_err(|_| Error::Poisoned)?;
        Ok(lists.values().map(|list| list.stats.clone()).collect())
    }

    /// Normalize and filter one name locally. Returned sources own their rule
    /// text and remain valid after replacement, removal, or engine shutdown.
    pub fn lookup(&self, query: &Query<'_>) -> Result<Decision> {
        let mut matches = decision::Matches::default();
        self.collect(query, &mut matches, false)?;
        Ok(matches.finish(query.record_type))
    }

    /// False rules out all matches against canonical IP text on this snapshot.
    /// A resolver can skip formatting and checking address answers in that case.
    pub fn may_match_addresses(&self) -> Result<bool> {
        let lists = self.lists.read().map_err(|_| Error::Poisoned)?;
        Ok(lists.values().any(|list| list.addresses))
    }

    /// False rules out a match for every query type and client on this snapshot.
    /// True requires a full lookup, including exact verification of hash hits.
    /// Only skip a lookup if the engine stays unchanged between the two calls.
    /// Never reads a list file, waits for a writer, or runs a regex.
    pub fn may_match(&self, name: &str) -> Result<bool> {
        let mut buffer = [0; MAX_NAME];
        let Some(key) = filter_key(name) else {
            // Escaped wire names need the full DNS pattern lookup.
            return if !name.is_ascii() && wire_domain(name).is_some() {
                Ok(true)
            } else {
                Err(Error::InvalidName)
            };
        };
        let name = lowercase(key, &mut buffer);
        let lists = match self.lists.try_read() {
            Ok(lists) => lists,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(true),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(Error::Poisoned),
        };
        Ok(lists
            .values()
            .any(|list| list.may_match(&self.hashes, name)))
    }

    /// Keep all hosts addresses for the selected family, including loopback and
    /// null addresses. The DNS server applies its blocking mode to the result.
    /// Raw UTF-8 labels use escaped DNS presentation text for pattern rules.
    pub fn lookup_dns(&self, query: &Query<'_>) -> Result<DnsDecision> {
        let mut matches = decision::Matches::default();
        self.collect(query, &mut matches, true)?;
        Ok(matches.finish_dns(query.record_type))
    }

    // Collect and finish in place. Moving the whole match state through
    // Result adds measurable overhead even on the common no-match path.
    fn collect(&self, query: &Query<'_>, matches: &mut decision::Matches, dns: bool) -> Result<()> {
        let mut buffer = [0; MAX_NAME];
        let escaped;
        let (name, indexed_name) = match filter_key(query.name) {
            Some(key) => (lowercase(key, &mut buffer), true),
            None if dns && !query.name.is_ascii() => {
                escaped = escaped_name(query.name)?;
                (escaped.as_str(), false)
            }
            None => return Err(Error::InvalidName),
        };
        let lists = self.lists.read().map_err(|_| Error::Poisoned)?;
        for list in lists.values() {
            list.collect(&self.hashes, indexed_name, &lists, name, query, matches)?;
        }
        drop(lists);
        matches.order_rewrites(&self.rewrite_order);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_check_falls_back_during_publication() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(dir.path()).unwrap();
        assert!(!engine.may_match("test").unwrap());
        let _writer = engine.lists.write().unwrap();
        assert!(engine.may_match("test").unwrap());
    }

    #[test]
    fn no_op_fork_shares_storage_until_the_last_owner_retires_it() {
        let dir = tempfile::tempdir().unwrap();
        let live = Engine::open(dir.path()).unwrap();
        let data = b"||shared.test^".as_slice();
        let initial = live.replace(1, ListKind::Block, data).unwrap();
        let list = Arc::downgrade(&live.lists.read().unwrap()[&1]);

        // Any attempt to stage a scratch file now would fail.
        dir.close().unwrap();
        let fork = live.fork().unwrap();
        let update = fork.replace(1, ListKind::Block, data).unwrap();
        assert!(!update.changed);
        assert_eq!(update.stats, initial.stats);
        assert_eq!(list.strong_count(), 2);

        assert!(live.remove(1).unwrap());
        let query = Query::new("x.shared.test", RecordType::A);
        let Decision::Block(source) = fork.lookup(&query).unwrap() else {
            panic!("lost shared rule");
        };
        drop(fork);
        assert!(list.upgrade().is_none());
        assert_eq!(source.generation, initial.stats.generation);
        assert_eq!(source.text.as_bytes(), data);
    }

    #[test]
    fn exhausted_generations_do_not_wrap_or_prevent_no_ops() {
        let dir = tempfile::tempdir().unwrap();
        let live = Engine::open(dir.path()).unwrap();
        live.generation.store(u64::MAX - 1, Ordering::Relaxed);
        let data = b"last.test".as_slice();
        let last = live.replace(1, ListKind::Block, data).unwrap();
        assert_eq!(last.stats.generation, u64::MAX);
        let fork = live.fork().unwrap();
        assert!(matches!(
            fork.replace(1, ListKind::Allow, data),
            Err(Error::Limit("generations"))
        ));
        assert!(!fork.replace(1, ListKind::Block, data).unwrap().changed);
        assert_eq!(fork.stats().unwrap(), [last.stats]);
    }
}
