use std::collections::HashMap;
use std::fs::File;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::sync::Arc;

use crate::pattern::{MAX_COMPLEX, Pattern, Patterns, RegexBudget};

use crate::decision::{Matches, Source};
use crate::rule::{self, Conditions, Rule};
use crate::{
    Counts, Diagnostic, Error, ListId, ListKind, ListStats, Lists, MAX_NAME, Query, Result,
    lowercase,
};

pub(crate) const MAX_LINE: usize = 8192;
const MAX_ENTRIES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_COMPLEX_BYTES: usize = 1024 * 1024;

// Index a new list from the same stream that populates its private file.
// Existing lists still need a full byte comparison before any index work.
pub(crate) struct Stage<R> {
    file: File,
    incoming: Option<R>,
}

impl Stage<io::Empty> {
    pub fn from_file(file: File) -> Self {
        Self {
            file,
            incoming: None,
        }
    }
}

impl<R: Read> Read for Stage<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(input) = &mut self.incoming else {
            return self.file.read(buf);
        };
        let n = input.read(buf)?;
        self.file.write_all(&buf[..n])?;
        Ok(n)
    }
}

pub(crate) fn stage<R: Read>(
    directory: &Path,
    mut reader: R,
    old: Option<&List>,
) -> Result<Option<Stage<R>>> {
    let Some(old) = old else {
        return Ok(Some(Stage {
            file: tempfile::tempfile_in(directory)?,
            incoming: Some(reader),
        }));
    };
    let mut input = [0; 32768];
    let mut previous = [0; 32768];
    let mut offset = 0u64;
    let size = u64::from(old.stats.bytes);
    loop {
        let n = match reader.read(&mut input) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        let end = offset + n as u64;
        checked_size(end)?;
        if n == 0 && size == offset {
            return Ok(None);
        }
        if n > 0 && end <= size {
            old.file.read_exact_at(&mut previous[..n], offset)?;
            if input[..n] == previous[..n] {
                offset = end;
                continue;
            }
        }
        let mut file = tempfile::tempfile_in(directory)?;
        let mut pos = 0;
        while pos < offset {
            let len = (offset - pos).min(previous.len() as u64) as usize;
            old.file.read_exact_at(&mut previous[..len], pos)?;
            file.write_all(&previous[..len])?;
            pos += len as u64;
        }
        file.write_all(&input[..n])?;
        if n != 0 {
            let remaining = u64::from(u32::MAX) - end;
            let copied = io::copy(&mut reader.take(remaining + 1), &mut file)?;
            checked_size(end + copied)?;
        }
        file.rewind()?;
        return Ok(Some(Stage {
            file,
            incoming: None,
        }));
    }
}

fn checked_size(size: u64) -> Result<u32> {
    u32::try_from(size).map_err(|_| Error::Limit("32-bit file offset"))
}

// Keep the same line limits and diagnostics in the planning and indexing passes.
fn read_line(reader: &mut impl BufRead, raw: &mut Vec<u8>) -> io::Result<usize> {
    raw.clear();
    let mut n = reader.take(MAX_LINE as u64 + 1).read_until(b'\n', raw)?;
    if n > MAX_LINE && !raw.ends_with(b"\n") {
        n += reader.skip_until(b'\n')?;
    }
    Ok(n)
}

fn parse_line<'a>(raw: &'a [u8], line: u64, counts: &mut Counts) -> Option<(&'a str, Rule<'a>)> {
    let parsed = if raw.len() > MAX_LINE {
        Err("line too long")
    } else {
        clean(raw).and_then(|text| rule::parse(text).map(|rule| (text, rule)))
    };
    match parsed {
        Ok(pair) => Some(pair),
        Err(reason) => {
            counts.invalid += 1;
            if matches!(
                reason,
                rule::UNSUPPORTED_MODIFIER | rule::UNSUPPORTED_REWRITE
            ) {
                counts.unsupported += 1;
            }
            if counts.diagnostics.len() < 16 {
                counts.diagnostics.push(Diagnostic { line, reason });
            }
            None
        }
    }
}

/// Estimate additional index and pattern memory before writing a local list.
/// Parsing one line at a time also catches excessive name counts early.
/// Pattern compiler costs are estimates, not hard ceilings.
pub fn estimated_memory(input: impl Read) -> Result<u64> {
    scan(input, |_, _| {}).map(|(bytes, _, _)| bytes)
}

pub(crate) enum Inspected<'a> {
    Simple(&'a [u8]),
    Pattern(Pattern, Conditions),
}

// The offline checker shares the streaming preflight, without constructing
// an index, a scratch file or a second copy of the input.
pub(crate) fn scan(
    input: impl Read,
    mut inspect: impl FnMut(u64, Inspected<'_>),
) -> Result<(u64, Counts, Option<u64>)> {
    let mut reader = BufReader::with_capacity(65536, input.take(u64::from(u32::MAX) + 1));
    let mut raw = Vec::new();
    let mut names = 0usize;
    let mut patterns = 0usize;
    let mut complex_bytes = 0usize;
    let mut complex = 0u64;
    let mut regex_budget = RegexBudget::default();
    let mut counts = Counts::default();
    let mut line = 0;
    let mut last_mask = None;
    while read_line(&mut reader, &mut raw)? != 0 {
        line += 1;
        if raw.ends_with(b"\n") && rule::single_name(&raw).is_some() {
            names += 1;
            inspect(line, Inspected::Simple(&raw));
        } else {
            let Some((text, rule)) = parse_line(&raw, line, &mut counts) else {
                continue;
            };
            match rule {
                Rule::Skip => {
                    counts.skipped += 1;
                    continue;
                }
                Rule::Simple(simple) => {
                    names += simple.names().count();
                    inspect(line, Inspected::Simple(&raw));
                }
                Rule::IpMask(_) => names += 1,
                Rule::Pattern(pattern, conditions) => {
                    patterns += 1;
                    complex_bytes += text.len();
                    complex += regex_budget.charge(&pattern, text.len())?;
                    inspect(line, Inspected::Pattern(pattern, conditions));
                }
                Rule::Disable(..) => {
                    patterns += 1;
                    complex_bytes += text.len();
                    complex += 512 + 64 * text.len() as u64;
                }
            }
            if unterminated_mask(&raw, text) {
                last_mask = Some(line);
            }
        }
        counts.accepted += 1;
        if names > MAX_ENTRIES {
            return Err(Error::Limit("indexed names"));
        }
        if patterns > MAX_COMPLEX || complex_bytes > MAX_COMPLEX_BYTES {
            return Err(Error::Limit("complex rules"));
        }
    }
    if reader.into_inner().limit() == 0 {
        return Err(Error::Limit("32-bit file offset"));
    }
    if names == 0 && complex_bytes == 0 {
        return Err(Error::EmptyList(counts));
    }
    Ok((index_bytes(names) + complex, counts, last_mask))
}

fn unterminated_mask(raw: &[u8], text: &str) -> bool {
    !raw.ends_with(b"\n") && (text.starts_with('|') || text.starts_with("@@"))
}

fn index_bytes(names: usize) -> u64 {
    let entries = names.max(4).next_power_of_two() as u64;
    entries * 8 + (buckets(names) as u64 + 1) * 4
}

fn buckets(names: usize) -> usize {
    (names / 16).next_power_of_two().clamp(2, 1 << 16)
}

#[derive(Default)]
struct Index {
    // High 32 bits are a candidate hash. Low 32 bits locate the original line.
    entries: Vec<u64>,
    directory: Vec<u32>,
    shift: u32,
    suffixes: bool,
    ips: rule::IpMasks,
}

impl Index {
    fn add(&mut self, hash: u32, offset: u32) -> Result<()> {
        if self.entries.len() >= MAX_ENTRIES {
            return Err(Error::Limit("indexed names"));
        }
        self.entries
            .try_reserve(1)
            .map_err(|_| Error::Limit("index allocation"))?;
        self.entries.push(u64::from(hash) << 32 | u64::from(offset));
        Ok(())
    }

    fn sort(&mut self) {
        self.entries.sort_unstable();
        let buckets = buckets(self.entries.len());
        self.shift = 32 - buckets.ilog2();
        self.directory = vec![0; buckets + 1];
        for &entry in &self.entries {
            let hash = (entry >> 32) as u32;
            self.directory[(hash >> self.shift) as usize + 1] += 1;
        }
        for i in 1..self.directory.len() {
            self.directory[i] += self.directory[i - 1];
        }
    }

    fn candidates<'a>(&self, name: &'a str) -> impl Iterator<Item = &'a str> {
        std::iter::successors((!self.entries.is_empty()).then_some(name), |candidate| {
            if self.suffixes {
                candidate.split_once('.').map(|(_, rest)| rest)
            } else {
                None
            }
        })
    }

    // Tag masks so ordinary exact-name probes rarely read address lines.
    // Both kinds still require verification against the file.
    fn ip_hash(hashes: &RandomState, mask: &str) -> u32 {
        hashes.hash_one((b'i', mask)) as u32
    }

    fn ip_hits<'a>(
        &'a self,
        hashes: &'a RandomState,
        name: &'a str,
    ) -> impl Iterator<Item = (&'a str, u32)> {
        self.ips.candidates(name).flat_map(move |part| {
            self.offsets(Self::ip_hash(hashes, part))
                .map(move |offset| (part, offset))
        })
    }

    fn offsets(&self, hash: u32) -> impl Iterator<Item = u32> + '_ {
        let bucket = (hash >> self.shift) as usize;
        let lo = self.directory[bucket] as usize;
        let hi = self.directory[bucket + 1] as usize;
        let entries = &self.entries[lo..hi];
        let key = u64::from(hash) << 32;
        let start = entries.partition_point(|entry| *entry < key);
        entries[start..]
            .iter()
            .take_while(move |entry| (**entry >> 32) as u32 == hash)
            .map(|&entry| entry as u32)
    }
}

pub(crate) struct List {
    pub stats: ListStats,
    pub addresses: bool,
    file: File,
    index: Index,
    disabled: HashMap<Box<str>, Vec<Conditions>>,
    patterns: Patterns,
}

fn numeric_labels(name: &str) -> bool {
    name.as_bytes().last().is_some_and(u8::is_ascii_digit)
        && name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

pub(crate) fn clean(bytes: &[u8]) -> std::result::Result<&str, &'static str> {
    let text = str::from_utf8(bytes).map_err(|_| "invalid UTF-8")?;
    Ok(text.trim_start_matches('\u{feff}').trim())
}

impl List {
    pub fn uses_file(&self, file: &File) -> io::Result<bool> {
        let old = self.file.metadata()?;
        let new = file.metadata()?;
        Ok(old.dev() == new.dev() && old.ino() == new.ino())
    }

    pub fn matches_bytes(&self, mut reader: impl Read) -> Result<bool> {
        let mut input = [0; 32768];
        let mut previous = [0; 32768];
        let mut offset = 0;
        while offset < u64::from(self.stats.bytes) {
            let count = (u64::from(self.stats.bytes) - offset).min(input.len() as u64) as usize;
            if let Err(e) = reader.read_exact(&mut input[..count]) {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    return Ok(false);
                }
                return Err(e.into());
            }
            self.file.read_exact_at(&mut previous[..count], offset)?;
            if input[..count] != previous[..count] {
                return Ok(false);
            }
            offset += count as u64;
        }
        Ok(reader.read(&mut input[..1])? == 0)
    }

    pub fn build(
        mut stage: Stage<impl Read>,
        id: ListId,
        kind: ListKind,
        generation: u64,
        hashes: &RandomState,
    ) -> Result<Self> {
        let mut reader =
            BufReader::with_capacity(65536, (&mut stage).take(u64::from(u32::MAX) + 1));
        let mut index = Index::default();
        let mut addresses = false;
        let mut patterns = Patterns::default();
        let mut disabled = HashMap::<Box<str>, Vec<Conditions>>::new();
        let mut disable_count = 0;
        let mut counts = Counts::default();
        let mut raw = Vec::new();
        let mut position = 0;
        let mut line = 0;
        let mut complex_bytes = 0;
        let mut normalized = [0; MAX_NAME];
        let mut final_mask_without_newline = None;
        loop {
            let offset = checked_size(position)?;
            let n = read_line(&mut reader, &mut raw)?;
            if n == 0 {
                break;
            }
            position += n as u64;
            line += 1;
            // Parse the one unterminated line below so the offline check can
            // distinguish valid masks from comments, hosts and rejected rules.
            if raw.ends_with(b"\n")
                && let Some((name, suffix)) = rule::single_name(&raw)
            {
                let name = lowercase(name, &mut normalized);
                index.suffixes |= suffix;
                // The fast path accepts DNS labels only. IPv4 suffix rules may
                // match part of an address, including a single numeric label.
                addresses = addresses || numeric_labels(name);
                index.add(hashes.hash_one(name) as u32, offset)?;
                counts.accepted += 1;
                continue;
            }
            let Some((text, rule)) = parse_line(&raw, line, &mut counts) else {
                continue;
            };
            match rule {
                Rule::Skip => {
                    counts.skipped += 1;
                    continue;
                }
                Rule::Simple(simple) => {
                    index.suffixes |= simple.suffix;
                    for name in simple.names() {
                        let name = lowercase(name, &mut normalized);
                        addresses = addresses || numeric_labels(name) || name.contains(':');
                        index.add(hashes.hash_one(name) as u32, offset)?;
                    }
                }
                Rule::IpMask(ip) => {
                    addresses = true;
                    index.ips.insert(ip);
                    index.add(
                        Index::ip_hash(hashes, lowercase(ip, &mut normalized)),
                        offset,
                    )?;
                }
                Rule::Disable(mask, conditions) => {
                    complex_bytes += text.len();
                    disable_count += 1;
                    disabled.entry(mask.into()).or_default().push(conditions);
                }
                Rule::Pattern(pattern, conditions) => {
                    complex_bytes += text.len();
                    let source = Source {
                        id,
                        kind,
                        generation,
                        offset,
                        text: Arc::from(text),
                    };
                    addresses |= pattern.may_match_address();
                    patterns.add(source, pattern, conditions)?;
                }
            }
            if patterns.len() + disable_count > MAX_COMPLEX || complex_bytes > MAX_COMPLEX_BYTES {
                return Err(Error::Limit("complex rules"));
            }
            if kind != ListKind::Custom && unterminated_mask(&raw, text) {
                final_mask_without_newline = Some(line);
            }
            counts.accepted += 1;
        }
        let file = stage.file;
        let bytes = checked_size(file.metadata()?.len())?;
        if position != u64::from(bytes) {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        if counts.accepted == 0 {
            return Err(Error::EmptyList(counts));
        }
        index.sort();
        patterns.compile()?;
        let stats = ListStats {
            id,
            kind,
            generation,
            bytes,
            counts,
            indexed_names: index.entries.len(),
            patterns: patterns.len(),
            final_mask_without_newline,
        };
        Ok(Self {
            stats,
            addresses,
            file,
            index,
            disabled,
            patterns,
        })
    }

    fn line(&self, offset: u32) -> Result<Arc<str>> {
        // Most entries fit one short read. Only initialize the large buffer
        // for longer hosts aliases or comments.
        let mut first = [0; 320];
        let count = ((self.stats.bytes - offset) as usize).min(MAX_LINE);
        let len = count.min(first.len());
        self.file
            .read_exact_at(&mut first[..len], u64::from(offset))?;
        let mut extended;
        let line = if let Some(end) = first[..len].iter().position(|&b| b == b'\n') {
            &first[..end]
        } else if len == count {
            &first[..len]
        } else {
            extended = [0; MAX_LINE];
            extended[..len].copy_from_slice(&first);
            let tail = &mut extended[len..count];
            self.file
                .read_exact_at(tail, u64::from(offset) + len as u64)?;
            let end = tail.iter().position(|&b| b == b'\n').unwrap_or(tail.len());
            &extended[..len + end]
        };
        clean(line)
            .map(Arc::from)
            .map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason).into())
    }

    pub fn may_match(&self, hashes: &RandomState, name: &str) -> bool {
        self.patterns.may_match(name)
            || self.index.candidates(name).any(|candidate| {
                self.index
                    .offsets(hashes.hash_one(candidate) as u32)
                    .next()
                    .is_some()
            })
            || (!self.index.ips.is_empty() && self.index.ip_hits(hashes, name).next().is_some())
    }

    pub fn collect(
        &self,
        hashes: &RandomState,
        indexed_name: bool,
        lists: &Lists,
        name: &str,
        query: &Query<'_>,
        matches: &mut Matches,
    ) -> Result<()> {
        let enabled = |mask: &str, rule: Option<&Conditions>| {
            !lists.values().any(|list| {
                (list.stats.kind == ListKind::Allow) == (self.stats.kind == ListKind::Allow)
                    && list.disabled.get(mask).is_some_and(|targets| {
                        targets.iter().any(|t| t.disables(rule, name, query))
                    })
            })
        };
        let source = |offset, text| Source {
            id: self.stats.id,
            kind: self.stats.kind,
            generation: self.stats.generation,
            offset,
            text,
        };
        // The literal domain index only applies to ordinary DNS keys.
        if indexed_name {
            for candidate in self.index.candidates(name) {
                let mut previous = None;
                for offset in self.index.offsets(hashes.hash_one(candidate) as u32) {
                    if previous == Some(offset) {
                        continue;
                    }
                    previous = Some(offset);
                    let text = self.line(offset)?;
                    let rule = match rule::parse(&text) {
                        Ok(Rule::Simple(rule)) => rule,
                        Ok(Rule::IpMask(_)) => continue,
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "index and file disagree",
                            )
                            .into());
                        }
                    };
                    if (rule.suffix || candidate == name)
                        && rule.matches(candidate, text.starts_with(['|', '@']))
                        && (rule.host.is_some() || enabled(&text, None) || rule::domain_only(&text))
                    {
                        let (exception, host) = (rule.exception, rule.host);
                        matches.simple(source(offset, text), exception, host)?;
                    }
                }
            }
        }
        if !self.index.ips.is_empty() {
            for (part, offset) in self.index.ip_hits(hashes, name) {
                let text = self.line(offset)?;
                if let Ok(Rule::IpMask(ip)) = rule::parse(&text)
                    && ip.eq_ignore_ascii_case(part)
                    && enabled(ip, None)
                {
                    matches.choose(source(offset, text), false, false);
                    break;
                }
            }
        }
        self.patterns.visit(name, |source, conditions| {
            if conditions.applies(name, query)
                && (conditions.rewrite.is_some()
                    || enabled(
                        &source.text[..usize::from(conditions.mask_len)],
                        Some(conditions),
                    ))
            {
                matches.pattern(source.clone(), conditions, name)?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Decision, RecordType};

    #[test]
    fn forced_collision_checks_each_candidate_against_disk() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"||wrong.test^\nright.test\n";
        let staged = stage(dir.path(), bytes.as_slice(), None).unwrap().unwrap();
        let hashes = RandomState::new();
        let mut list = List::build(staged, 8, ListKind::Block, 1, &hashes).unwrap();
        for (domain, found) in [
            ("right.test", true),
            ("sub.right.test", false),
            ("miss.test", false),
        ] {
            let key = hashes.hash_one(domain) as u32;
            list.index.entries.clear();
            list.index.add(key, 0).unwrap();
            list.index.add(key, 14).unwrap();
            list.index.sort();
            assert!(list.may_match(&hashes, domain));
            let mut matches = Matches::default();
            let query = Query::new(domain, RecordType::A);
            list.collect(&hashes, true, &Lists::new(), domain, &query, &mut matches)
                .unwrap();
            assert_eq!(
                matches!(matches.finish(RecordType::A), Decision::Block(_)),
                found
            );
        }
    }

    #[test]
    fn colliding_address_masks_and_domains_never_broaden_anchored_rules() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"198.51.100.8\n|198.51.100.7|\n";
        let staged = stage(dir.path(), bytes.as_slice(), None).unwrap().unwrap();
        let hashes = RandomState::new();
        let mut list = List::build(staged, 8, ListKind::Block, 1, &hashes).unwrap();
        let name = "198.51.100.71";
        let key = Index::ip_hash(&hashes, "198.51.100.7");
        list.index.entries.clear();
        list.index.add(key, 0).unwrap();
        list.index.add(key, 13).unwrap();
        list.index.sort();
        assert!(list.may_match(&hashes, name));
        let mut matches = Matches::default();
        let query = Query::new(name, RecordType::A);
        list.collect(&hashes, true, &Lists::new(), name, &query, &mut matches)
            .unwrap();
        assert_eq!(matches.finish(RecordType::A), Decision::None);
    }

    #[test]
    fn preflight_counts_aliases_and_keeps_the_two_million_rule_budget() {
        let input = "0.0.0.0 a b c d e f g h\nlast.test";
        assert_eq!(estimated_memory(input.as_bytes()).unwrap(), index_bytes(9));
        let generation = 44_000_000u64.next_multiple_of(4096) + index_bytes(2_000_000);
        assert!(generation * 2 + (8 << 20) < 128 << 20);
        let masks = "mask*.test\n".repeat(MAX_COMPLEX + 1);
        assert!(matches!(
            estimated_memory(masks.as_bytes()),
            Err(Error::Limit("complex rules"))
        ));
    }

    #[test]
    fn preflight_preserves_line_numbers_and_rejects_empty_candidates() {
        let input = format!(
            "! skip\n{}\n||test^$unknown\n||test^$dnsrewrite=NOERROR;NS;host",
            "x".repeat(MAX_LINE + 1)
        );
        let Err(Error::EmptyList(counts)) = estimated_memory(input.as_bytes()) else {
            panic!("expected rejection before staging");
        };
        assert_eq!(
            (counts.skipped, counts.invalid, counts.unsupported),
            (1, 3, 2)
        );
        assert_eq!(counts.diagnostics[2].line, 4);
        assert_eq!(counts.diagnostics[2].reason, "unsupported rewrite type");
    }

    #[test]
    fn offsets_never_wrap() {
        assert_eq!(checked_size(u32::MAX as u64).unwrap(), u32::MAX);
        assert!(matches!(checked_size(1 << 32), Err(Error::Limit(_))));
    }
}
