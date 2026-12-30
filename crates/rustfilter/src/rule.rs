use std::cell::OnceCell;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use ipnet::IpNet;

use crate::pattern::{Pattern, anchored};
use crate::records::{RewriteRecord, hostname};

use crate::{Query, RecordType, domain, filter_key};

type Parsed<T> = Result<T, &'static str>;

/// Address in a hosts file or DNS rewrite. Zones identify distinct rule
/// values, even though only the address bytes go into an AAAA record.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RuleAddress {
    Ip(IpAddr),
    ScopedV6(Ipv6Addr, Arc<str>),
}

impl RuleAddress {
    pub fn ip(&self) -> IpAddr {
        match self {
            Self::Ip(ip) => *ip,
            Self::ScopedV6(ip, _) => IpAddr::V6(*ip),
        }
    }

    fn parse(text: &str) -> Option<Self> {
        if let Ok(ip) = text.parse() {
            return Some(Self::Ip(ip));
        }
        let (ip, zone) = text.split_once('%')?;
        if zone.is_empty() {
            return None;
        }
        Some(Self::ScopedV6(ip.parse().ok()?, zone.into()))
    }
}

impl fmt::Display for RuleAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::ScopedV6(ip, zone) => write!(f, "{ip}%{zone}"),
        }
    }
}

pub(crate) enum Rule<'a> {
    Skip,
    Simple(Simple<'a>),
    IpMask(&'a str),
    Disable(&'a str, Conditions),
    Pattern(Pattern, Conditions),
}

// Each list only probes substring lengths it actually contains. IP text is
// at most 45 bytes, including an IPv4 tail in an IPv6 literal.
#[derive(Default)]
pub(crate) struct IpMasks {
    v4: u16,
    v6: u64,
}

impl IpMasks {
    pub fn insert(&mut self, ip: &str) {
        if ip.contains(':') {
            self.v6 |= 1 << ip.len();
        } else {
            self.v4 |= 1 << ip.len();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4 == 0 && self.v6 == 0
    }

    pub fn candidates<'a>(&self, name: &'a str) -> impl Iterator<Item = &'a str> {
        let ipv6 = self.v6 != 0 && name.contains(':');
        let mut lengths = if ipv6 { self.v6 } else { 0 };
        if self.v4 != 0 && name.bytes().filter(|&b| b == b'.').nth(2).is_some() {
            lengths |= u64::from(self.v4);
        }
        std::iter::from_fn(move || {
            if lengths == 0 {
                return None;
            }
            let len = lengths.trailing_zeros() as usize;
            lengths &= lengths - 1;
            Some(len)
        })
        .flat_map(move |len| {
            name.as_bytes()
                .windows(len)
                .enumerate()
                .filter_map(move |(i, part)| {
                    let possible =
                        ipv6 || (part[0].is_ascii_digit() && part[len - 1].is_ascii_digit());
                    possible.then(|| &name[i..i + len])
                })
        })
    }
}

pub(crate) struct Simple<'a> {
    names: &'a str,
    pub suffix: bool,
    pub exception: bool,
    pub host: Option<RuleAddress>,
}

impl Simple<'_> {
    pub fn matches(&self, candidate: &str, fold_case: bool) -> bool {
        // Most entries have just one name. Verify it directly before scanning aliases.
        if fold_case {
            self.names.eq_ignore_ascii_case(candidate)
        } else {
            self.names == candidate || self.host.is_some() && self.names().any(|d| d == candidate)
        }
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        // A bad hosts alias must not drop its valid neighbors. Use the same
        // iterator for sizing, indexing and verifying a disk hit.
        self.names.split([' ', '\t']).filter(move |name| {
            self.host.is_none() || (!name.ends_with('.') && filter_key(name).is_some())
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Rewrite {
    Code(&'static str),
    Cname(Arc<str>),
    Address(RuleAddress),
    Record(Arc<RewriteRecord>),
}

#[derive(Default)]
pub(crate) struct Conditions {
    pub mask_len: u16,
    pub literal_len: u16,
    pub exception: bool,
    pub important: bool,
    pub rewrite: Option<Rewrite>,
    types: Vec<(bool, RecordType)>,
    clients: Vec<(bool, Client)>,
    tags: Vec<(bool, String)>,
    deny: Vec<DenyDomain>,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum Client {
    Network(IpNet),
    Name(String),
}

fn selects<T>(items: &[(bool, T)], matches: impl Fn(&T) -> bool) -> bool {
    let mut positive = false;
    let mut found = false;
    for (exclude, value) in items {
        positive |= !exclude;
        if matches(value) {
            if *exclude {
                return false;
            }
            found = true;
        }
    }
    !positive || found
}

enum DenyDomain {
    Suffix(Box<str>),
    BeforePublicSuffix(Box<str>),
}

fn without_icann_suffix(name: &str) -> Option<&str> {
    let domain = psl2::lookup(name).filter(psl2::Domain::is_icann)?;
    name.strip_suffix(domain.suffix())?.strip_suffix('.')
}

fn at_or_below(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix)
        .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
}

impl Conditions {
    pub fn unscoped(&self) -> bool {
        self.types.is_empty()
            && self.clients.is_empty()
            && self.tags.is_empty()
            && self.deny.is_empty()
    }

    // The mask (including @@), priority and client selectors identify the
    // target. Each rule's dnstype and denyallow constrain where it applies.
    pub fn disables(&self, target: Option<&Self>, name: &str, query: &Query<'_>) -> bool {
        let same = match target {
            Some(rule) => {
                self.important == rule.important
                    && self.clients == rule.clients
                    && self.tags == rule.tags
            }
            None => !self.important && self.clients.is_empty() && self.tags.is_empty(),
        };
        same && self.applies(name, query)
    }

    pub fn applies(&self, name: &str, query: &Query<'_>) -> bool {
        if !self.deny.is_empty() {
            // A returned address still goes through independent IP rules.
            if name.parse::<IpAddr>().is_ok() {
                return false;
            }
            // Only wildcard exclusions need the suffix list. Share one lookup per rule.
            let stem = OnceCell::new();
            if self.deny.iter().any(|d| match d {
                DenyDomain::Suffix(s) => at_or_below(name, s),
                DenyDomain::BeforePublicSuffix(s) => stem
                    .get_or_init(|| without_icann_suffix(name))
                    .is_some_and(|name| at_or_below(name, s)),
            }) {
                return false;
            }
        }
        selects(&self.types, |t| *t == query.record_type)
            && selects(&self.clients, |client| client.matches(query))
            && selects(&self.tags, |tag| query.tags.contains(&tag.as_str()))
    }
}

impl Client {
    fn matches(&self, query: &Query<'_>) -> bool {
        match (self, query.client_ip) {
            (Self::Name(name), _) => query.client_name == Some(name.as_str()),
            (Self::Network(net), Some(ip)) => net.contains(&ip),
            _ => false,
        }
    }

    fn parse(value: &str) -> Option<Self> {
        let quoted = value
            .chars()
            .next()
            .filter(|&c| matches!(c, '\'' | '"') && value.len() > 1 && value.ends_with(c));
        let name = if quoted.is_some() {
            &value[1..value.len() - 1]
        } else {
            value
        };
        if let Ok(ip) = name.parse::<IpAddr>() {
            return Some(Self::Network(ip.into()));
        }
        // Noncanonical prefixes are literal client names. Parsing +8 or 00
        // as a prefix could apply a rule to an entire network.
        if let Some((ip, bits)) = name.split_once('/')
            && !bits.starts_with('+')
            && (bits == "0" || !bits.starts_with('0'))
            && let (Ok(ip), Ok(bits)) = (ip.parse(), bits.parse())
            && let Ok(net) = IpNet::new(ip, bits)
        {
            return Some(Self::Network(net.trunc()));
        }
        let mut chars = name.chars().peekable();
        let mut decoded = String::with_capacity(name.len());
        while let Some(c) = chars.next() {
            if c == '\\'
                && let Some(next) =
                    chars.next_if(|&n| matches!(n, ',' | '|' | '$') || Some(n) == quoted)
            {
                decoded.push(next);
            } else {
                decoded.push(c);
            }
        }
        (!decoded.is_empty()).then_some(Self::Name(decoded))
    }
}

fn code(value: &str) -> Option<&'static str> {
    const CODES: &[&str] = &[
        "NOERROR",
        "FORMERR",
        "SERVFAIL",
        "NXDOMAIN",
        "NOTIMP",
        "REFUSED",
        "YXDOMAIN",
        "YXRRSET",
        "NXRRSET",
        "NOTAUTH",
        "NOTZONE",
        "BADVERS",
        "BADSIG",
        "BADKEY",
        "BADTIME",
        "BADMODE",
        "BADNAME",
        "BADALG",
        "BADTRUNC",
        "BADCOOKIE",
    ];
    CODES
        .iter()
        .copied()
        .find(|&c| c.eq_ignore_ascii_case(value))
}

pub(crate) const UNSUPPORTED_MODIFIER: &str = "unsupported modifier";
pub(crate) const UNSUPPORTED_REWRITE: &str = "unsupported rewrite type";
const INVALID_REWRITE: &str = "invalid rewrite";

fn cname(value: &str) -> Parsed<Rewrite> {
    Ok(Rewrite::Cname(
        hostname(value).ok_or(INVALID_REWRITE)?.into(),
    ))
}

fn rewrite(value: &str) -> Parsed<Rewrite> {
    let Some((status, rest)) = value.split_once(';') else {
        if value.is_empty() {
            return Ok(Rewrite::Code("NOERROR"));
        }
        if value.bytes().all(|b| b.is_ascii_uppercase()) {
            return code(value)
                .filter(|&c| matches!(c, "NOERROR" | "SERVFAIL" | "NXDOMAIN" | "REFUSED"))
                .map(Rewrite::Code)
                .ok_or(INVALID_REWRITE);
        }
        if let Some(ip) = RuleAddress::parse(value) {
            return Ok(Rewrite::Address(ip));
        }
        return cname(value);
    };
    let rcode = code(status).ok_or(INVALID_REWRITE)?;
    let (rr, data) = rest.split_once(';').ok_or(INVALID_REWRITE)?;
    if rcode != "NOERROR" || (rr.is_empty() && data.is_empty()) {
        return Ok(Rewrite::Code(rcode));
    }
    if rr.is_empty() {
        return Err(INVALID_REWRITE);
    }
    let upper;
    let rr = if rr.bytes().any(|b| b.is_ascii_lowercase()) {
        upper = rr.to_ascii_uppercase();
        &upper
    } else {
        rr
    };
    match rr {
        "A" | "AAAA" => RuleAddress::parse(data)
            .filter(|addr| addr.ip().is_ipv4() == (rr == "A"))
            .map(Rewrite::Address)
            .ok_or(INVALID_REWRITE),
        "CNAME" => cname(data),
        "PTR" | "MX" | "TXT" | "SRV" | "HTTPS" | "SVCB" => {
            let record = RewriteRecord::parse(rr, data).ok_or(INVALID_REWRITE)?;
            Ok(Rewrite::Record(Arc::new(record)))
        }
        _ => Err(UNSUPPORTED_REWRITE),
    }
}

fn split(text: &str, separator: char) -> impl Iterator<Item = &str> {
    let mut escape = false;
    text.split(move |c| {
        let separated = c == separator && !escape;
        escape = c == '\\';
        separated
    })
}

fn selectors<'a, T>(
    items: impl Iterator<Item = &'a str>,
    parse: impl Fn(&str) -> Option<T>,
) -> Parsed<Vec<(bool, T)>> {
    items
        .map(|item| {
            let exclude = item.starts_with('~');
            let item = item.strip_prefix('~').unwrap_or(item);
            let value = parse(item).ok_or("invalid selector")?;
            Ok((exclude, value))
        })
        .collect()
}

// A domain-only line and a literal denyallow value have stricter labels
// than a DNS lookup key or a hosts alias.
fn valid_domain(name: &str) -> bool {
    let tld = name.rsplit('.').next().unwrap();
    name.is_ascii()
        && hostname(name).is_some()
        && tld.len() >= 2
        && tld.starts_with(|c: char| c.is_ascii_alphabetic())
        && tld.ends_with(|c: char| c.is_ascii_alphabetic())
        && name
            .split('.')
            .all(|label| !label.starts_with("xn--") || label.len() >= 8)
}

fn deny_domain(value: &str) -> Parsed<DenyDomain> {
    // The pin treats everything before a terminal .* literally, including underscores.
    if let Some(prefix) = value.strip_suffix(".*") {
        return Ok(DenyDomain::BeforePublicSuffix(prefix.into()));
    }
    if !valid_domain(value) {
        return Err("invalid denyallow domain");
    }
    // Only the query is folded by the reference matcher.
    Ok(DenyDomain::Suffix(value.into()))
}

fn type_selector(value: &str) -> Option<RecordType> {
    use RecordType::*;
    // Known wire types that the pinned DNS filter rejects as selectors.
    match value.parse().ok()? {
        WKS | NSAP | A6 | SINK | DSYNC | DOA => None,
        kind => Some(kind),
    }
}

fn options(text: &str, conditions: &mut Conditions) -> Parsed<bool> {
    if text
        .match_indices('$')
        .any(|(i, _)| !text[..i].ends_with('\\'))
    {
        return Err("unescaped modifier separator");
    }
    let mut disabled = false;
    // Validate every occurrence before replacing the previous value.
    for option in split(text, ',').filter(|field| !field.is_empty()) {
        let (key, value) = option.split_once('=').unwrap_or((option, ""));
        match key {
            "badfilter" => disabled = true,
            "important" => conditions.important = true,
            "dnsrewrite" => conditions.rewrite = Some(rewrite(value)?),
            "denyallow" => {
                conditions.deny = value.split('|').map(deny_domain).collect::<Parsed<_>>()?;
            }
            "dnstype" => {
                conditions.types = selectors(value.split('|'), type_selector)?;
            }
            "client" if !value.is_empty() => {
                let items = split(value, '|').filter(|item| !item.is_empty());
                conditions.clients = selectors(items, Client::parse)?;
                conditions.clients.sort_unstable();
                conditions.clients.dedup();
            }
            "ctag" if !value.is_empty() => {
                conditions.tags = selectors(value.split('|'), |t| {
                    t.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                        .then(|| t.to_owned())
                })?;
                conditions.tags.sort_unstable();
                conditions.tags.dedup();
            }
            "client" | "ctag" | "" => return Err("malformed modifier"),
            _ => return Err(UNSUPPORTED_MODIFIER),
        }
    }
    Ok(disabled)
}

/// Fast path for the three common single-name index entries. Only the name
/// and suffix bit are needed here. Lookups still verify the complete rule.
pub(crate) fn single_name(line: &[u8]) -> Option<(&str, bool)> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let text = str::from_utf8(line.strip_suffix(b"\r").unwrap_or(line)).ok()?;
    if let Some(name) = text.strip_prefix("||") {
        let name = name.strip_suffix('^')?;
        if name.ends_with('.') {
            return None;
        }
        return Some((domain(name)?, true));
    }
    if text.ends_with('.') {
        return None;
    }
    if let Some(name) = text
        .strip_prefix("0.0.0.0 ")
        .or_else(|| text.strip_prefix("127.0.0.1 "))
        .or_else(|| text.strip_prefix(":: "))
        .or_else(|| text.strip_prefix("::1 "))
    {
        return Some((domain(name)?, false));
    }
    if let Some((ip, name)) = text.split_once(' ') {
        ip.parse::<IpAddr>().ok()?;
        return Some((domain(name)?, false));
    }
    if text.len() <= 1 || text.starts_with('-') || text.ends_with('-') || bare_ipv4(text) {
        return None;
    }
    Some((domain(text)?, false))
}

// IPv6 already falls outside the fast path's DNS label grammar.
fn bare_ipv4(text: &str) -> bool {
    text.as_bytes().last().is_some_and(u8::is_ascii_digit)
        && text.parse::<std::net::Ipv4Addr>().is_ok()
}

// Only a space, tab or \# separates a comment from a name. Drop a
// malformed alias as a unit so an attached '#' cannot shorten it.
fn before_comment(text: &str) -> &str {
    let Some((head, _)) = text.split_once('#') else {
        return text;
    };
    if let Some(name) = head.strip_suffix('\\') {
        return name.trim_end_matches([' ', '\t']);
    }
    head.rsplit_once([' ', '\t'])
        .map_or("", |(words, _)| words.trim_end_matches([' ', '\t']))
}

pub(crate) fn domain_only(text: &str) -> bool {
    valid_domain(before_comment(text))
}

pub(crate) fn parse(text: &str) -> Parsed<Rule<'_>> {
    if text.is_empty()
        || text.starts_with(['#', '!'])
        || text.starts_with("[Adblock") && text.ends_with(']')
    {
        return Ok(Rule::Skip);
    }
    if !text.starts_with(['|', '@', '/'])
        && let Some((head, tail)) = text.split_once([' ', '\t'])
        && !head.contains('#')
        && let Some(ip) = RuleAddress::parse(head)
    {
        let entry = Simple {
            names: before_comment(tail),
            suffix: false,
            exception: false,
            host: Some(ip),
        };
        if entry.names().next().is_none() {
            return Err("invalid hosts entry");
        }
        return Ok(Rule::Simple(entry));
    }
    let text = if let Some((head, _)) = text.split_once('#')
        && !head.contains(['$', '*', '|', '^', '/', '@'])
    {
        let name = before_comment(text);
        if !valid_domain(name) {
            return Err("invalid domain");
        }
        name
    } else {
        text
    };
    let exception = text.starts_with("@@");
    let rule = text.strip_prefix("@@").unwrap_or(text);
    if rule.is_empty() {
        return Err("missing mask");
    }
    let (mask, modifiers) = if rule.starts_with('/') {
        let end = rule
            .find("/$")
            .or_else(|| rule.rfind('/'))
            .filter(|&i| i > 0)
            .ok_or("unterminated regex")?
            + 1;
        let (mask, rest) = rule.split_at(end);
        let modifiers = if rest.is_empty() {
            None
        } else {
            Some(rest.strip_prefix('$').ok_or("invalid regex suffix")?)
        };
        (mask, modifiers)
    } else {
        rule.split_once('$')
            .map_or((rule, None), |(m, opts)| (m, Some(opts)))
    };
    if !mask.is_ascii() && !mask.starts_with('/') {
        return Err("non-ASCII domain mask, use punycode");
    }
    if modifiers.is_none() {
        let suffix = mask.starts_with("||");
        let body = mask.strip_prefix("||").or_else(|| mask.strip_prefix('|'));
        if let Some(d) = body.and_then(anchored)
            && !d.contains('*')
        {
            if d.ends_with('.') {
                return Err("trailing dot in anchored domain");
            }
            filter_key(d).ok_or("invalid anchored domain or address")?;
            return Ok(Rule::Simple(Simple {
                names: d,
                suffix,
                exception,
                host: None,
            }));
        }
        if !exception
            && !mask.contains(['|', '^', '*', '/'])
            && !mask.starts_with(['.', '-'])
            && !mask.ends_with(['.', '-'])
        {
            if mask.len() <= 1 || mask == "::" {
                return Err("bare name too short");
            }
            if bare_ipv4(mask) || mask.contains(':') && mask.parse::<Ipv6Addr>().is_ok() {
                return Ok(Rule::IpMask(mask));
            }
            filter_key(mask).ok_or("invalid domain")?;
            return Ok(Rule::Simple(Simple {
                names: mask,
                suffix: false,
                exception,
                host: None,
            }));
        }
    }
    if mask.len() > 2048 {
        return Err("pattern too long");
    }
    let mut conditions = Conditions {
        mask_len: (mask.len() + if exception { 2 } else { 0 }) as u16,
        exception,
        ..Conditions::default()
    };
    let pattern = Pattern::parse(mask)?;
    if let Some(opts) = modifiers
        && options(opts, &mut conditions)?
        && conditions.rewrite.is_none()
    {
        if mask.is_empty() && opts.trim_matches(',') == "badfilter" {
            return Err("missing badfilter target");
        }
        return Ok(Rule::Disable(
            &text[..usize::from(conditions.mask_len)],
            conditions,
        ));
    }
    // Short network masks require an actual scope. A dangling '$', empty
    // options or priority alone must never turn into a match-all rule.
    if mask.len() < 3 && conditions.unscoped() {
        return Err("unqualified short mask");
    }
    Ok(Rule::Pattern(pattern, conditions))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_single_name_index_matches_full_grammar() {
        for form in [
            "{}",
            "||{}^",
            "0.0.0.0 {}",
            "127.0.0.1 {}",
            ":: {}",
            "::1 {}",
            "192.0.2.1 {}",
            "2001:db8::1 {}",
        ] {
            for name in [
                "Foo.test",
                "_chat._tcp.test",
                "x",
                "trailing.test.",
                "a-b.test",
            ] {
                let text = form.replace("{}", name);
                let parsed = parse(&text);
                let full = match &parsed {
                    Ok(Rule::Simple(rule)) => Some((rule.names().next().unwrap(), rule.suffix)),
                    _ => None,
                };
                for ending in ["", "\n", "\r\n"] {
                    assert_eq!(
                        single_name(format!("{text}{ending}").as_bytes()),
                        full,
                        "{text}"
                    );
                }
            }
        }
        for other in [
            "||*.test^",
            "198.51.100.7",
            "2001:db8::7",
            "@@||safe.test^",
            "||ad.test^$important",
            "||a..b^",
            "||end.test.^",
            "0.0.0.0 a b",
            "foo bar",
            "! note",
            "#",
            "a#comment",
            "/re/",
            ".mask",
            "-left",
            "right-",
        ] {
            assert_eq!(single_name(other.as_bytes()), None, "{other}");
        }
    }
}
