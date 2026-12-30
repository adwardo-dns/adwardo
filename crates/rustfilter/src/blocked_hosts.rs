use std::collections::HashMap;
use std::io;

use crate::pattern::{MAX_COMPLEX, Patterns};
use crate::rule::{self, Conditions, Rule};
use crate::store::{MAX_COMPLEX_BYTES, MAX_LINE};
use crate::{
    Error, ListKind, MAX_NAME, Query, RecordType, Result, Source, escaped_name, filter_key,
    lowercase,
};

struct Scoped {
    suffix: bool,
    mask: Box<str>,
}

/// A block-only policy for the DNS access check. This small configuration
/// stays in memory and never opens a filter file or produces a rewrite.
#[derive(Default)]
pub struct BlockedHosts {
    names: HashMap<Box<str>, bool>,
    ip_lengths: rule::IpMasks,
    ips: HashMap<Box<str>, Vec<Box<str>>>,
    scoped: HashMap<Box<str>, Vec<Scoped>>,
    disabled: HashMap<Box<str>, Vec<Conditions>>,
    patterns: Patterns,
}

impl BlockedHosts {
    pub fn parse(lines: &[String]) -> Result<Self> {
        let mut hosts = Self::default();
        let mut complex = 0;
        let mut bytes = 0;
        let mut simple = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            if line.len() > MAX_LINE || line.contains(['\n', '\r']) {
                return Err(Error::Limit("blocked_hosts line"));
            }
            let text = line.trim_start_matches('\u{feff}').trim();
            let rule = rule::parse(text).map_err(|why| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid blocked_hosts entry {} ({why})", index + 1),
                )
            })?;
            if matches!(rule, Rule::Disable(..) | Rule::Pattern(..)) {
                complex += 1;
                bytes += text.len();
                if complex > MAX_COMPLEX || bytes > MAX_COMPLEX_BYTES {
                    return Err(Error::Limit("complex blocked_hosts rules"));
                }
            }
            match rule {
                Rule::Skip => {}
                Rule::Simple(item) => simple.push((text, item)),
                Rule::Disable(mask, conditions) => {
                    hosts
                        .disabled
                        .entry(mask.into())
                        .or_default()
                        .push(conditions);
                }
                Rule::IpMask(ip) => {
                    hosts.ip_lengths.insert(ip);
                    hosts
                        .ips
                        .entry(ip.to_ascii_lowercase().into())
                        .or_default()
                        .push(ip.into());
                }
                Rule::Pattern(pattern, conditions) if conditions.rewrite.is_none() => {
                    hosts.patterns.add(
                        Source {
                            id: 0,
                            kind: ListKind::Block,
                            generation: 0,
                            offset: index as u32,
                            text: text.into(),
                        },
                        pattern,
                        conditions,
                    )?;
                }
                Rule::Pattern(..) => {}
            }
        }
        // Only a badfilter targeting a literal requires retaining its original mask.
        for (text, item) in simple {
            for name in item.names() {
                let key = name.to_ascii_lowercase().into_boxed_str();
                if item.host.is_none()
                    && hosts.disabled.contains_key(text)
                    && !rule::domain_only(text)
                {
                    hosts.scoped.entry(key).or_default().push(Scoped {
                        suffix: item.suffix,
                        mask: text.into(),
                    });
                } else {
                    *hosts.names.entry(key).or_default() |= item.suffix;
                }
            }
        }
        hosts.patterns.compile()?;
        Ok(hosts)
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
            && self.ips.is_empty()
            && self.scoped.is_empty()
            && self.patterns.len() == 0
    }

    pub fn blocks(&self, name: &str, kind: RecordType) -> Result<bool> {
        let mut buffer = [0; MAX_NAME];
        let escaped;
        let name = match filter_key(name) {
            Some(key) => lowercase(key, &mut buffer),
            None => {
                escaped = escaped_name(name)?;
                &escaped
            }
        };
        let query = Query::new(name, kind);
        let enabled = |mask: &str, rule: Option<&Conditions>| {
            !self
                .disabled
                .get(mask)
                .is_some_and(|targets| targets.iter().any(|t| t.disables(rule, name, &query)))
        };
        if !self.names.is_empty() || !self.scoped.is_empty() {
            let mut candidate = name;
            loop {
                if self
                    .names
                    .get(candidate)
                    .is_some_and(|&suffix| suffix || candidate == name)
                    || self.scoped.get(candidate).is_some_and(|rules| {
                        rules.iter().any(|rule| {
                            (rule.suffix || candidate == name) && enabled(&rule.mask, None)
                        })
                    })
                {
                    return Ok(true);
                }
                let Some((_, rest)) = candidate.split_once('.') else {
                    break;
                };
                candidate = rest;
            }
        }
        if !self.ips.is_empty()
            && self.ip_lengths.candidates(name).any(|part| {
                self.ips
                    .get(part)
                    .is_some_and(|masks| masks.iter().any(|mask| enabled(mask, None)))
            })
        {
            return Ok(true);
        }
        let mut blocked = false;
        if self.patterns.may_match(name) {
            self.patterns.visit(name, |source, conditions| {
                let mask = &source.text[..usize::from(conditions.mask_len)];
                blocked |= conditions.applies(name, &query) && enabled(mask, Some(conditions));
                Ok(())
            })?;
        }
        Ok(blocked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RecordType::{A, AAAA};

    #[test]
    fn bare_ip_masks_use_substrings_and_respect_disabled_types() {
        let hosts = BlockedHosts::parse(&[
            "198.51.100.7".into(),
            "198.51.100.7$badfilter,dnstype=AAAA".into(),
            "2001:DB8::7".into(),
        ])
        .unwrap();
        assert!(!hosts.is_empty());
        assert!(hosts.blocks("x198.51.100.71.test", A).unwrap());
        assert!(!hosts.blocks("x198.51.100.71.test", AAAA).unwrap());
        assert!(hosts.blocks("2001:db8::71", AAAA).unwrap());
        assert!(!hosts.blocks("198.51.100.8", A).unwrap());
    }

    #[test]
    fn block_only_matches_and_disabled_masks() {
        let hosts = BlockedHosts::parse(
            &[
                "EXACT.test",
                "bare.test",
                "bare.test$badfilter",
                "0.0.0.0 hosts.test alias.test",
                "||suffix.test^",
                "@@||except.test^",
                "*.child.test",
                "/bad[0-9]/",
                "||type.test^$dnstype=A",
                "||suffix.test^$badfilter,dnstype=AAAA",
                "||skip.test^$denyallow=ok.skip.test",
                "||rewrite.test^$dnsrewrite=192.0.2.1",
                "||client.test^$client=127.0.0.1",
                "||off.test^$dnstype=A",
                "||off.test^$badfilter",
            ]
            .map(String::from),
        )
        .unwrap();
        for name in [
            "exact.test.",
            "bare.test",
            "ALIAS.test",
            "sub.suffix.test",
            "except.test",
            "a.child.test",
            "bad2.test",
            "type.test",
            "skip.test",
        ] {
            assert!(hosts.blocks(name, A).unwrap(), "{name}");
        }
        for name in [
            "a.exact.test",
            "child.test",
            "bad.test",
            "ok.skip.test",
            "rewrite.test",
            "client.test",
            "off.test",
            "notsuffix.test",
        ] {
            assert!(!hosts.blocks(name, A).unwrap(), "{name}");
        }
        assert!(!hosts.blocks("type.test", AAAA).unwrap());
        assert!(!hosts.blocks("suffix.test", AAAA).unwrap());
    }

    #[test]
    fn bounds_and_parse_errors_are_fatal() {
        for lines in [
            vec!["/unfinished".into()],
            vec!["two.test\nrules.test".into()],
            vec!["a".repeat(MAX_LINE + 1)],
            vec!["*.test".into(); MAX_COMPLEX + 1],
        ] {
            assert!(BlockedHosts::parse(&lines).is_err());
        }
    }
}
