use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::rule::{Conditions, Rewrite, domain_only};
use crate::{Error, ListId, ListKind, RecordType, Result, RewriteRecord, RuleAddress};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Source {
    pub id: ListId,
    pub kind: ListKind,
    pub generation: u64,
    /// Byte offset in the supplied list, before trimming whitespace.
    pub offset: u32,
    pub text: Arc<str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Answer {
    Rcode(&'static str),
    Cname(Arc<str>),
    Addresses(Vec<RuleAddress>),
    Records(Vec<Arc<RewriteRecord>>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    None,
    Allow(Source),
    Block(Source),
    Rewrite {
        answer: Answer,
        sources: Vec<Source>,
    },
}

/// DNS transport policy. Hosts addresses obey the server's blocking mode.
/// Explicit rewrite answers keep their original multiplicity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DnsDecision {
    None,
    Allow,
    Block(Vec<IpAddr>),
    Rewrite(Answer),
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Priority {
    Bare,
    Block,
    Allow,
    ImportantBlock,
    ImportantAllow,
    AllowList,
}

struct MatchedRewrite {
    value: Rewrite,
    source: Source,
    literal_len: u16,
    important: bool,
}

#[derive(Default)]
pub(crate) struct Matches {
    best: Option<(Priority, Source)>,
    hosts: Vec<(RuleAddress, Source)>,
    rewrites: Vec<MatchedRewrite>,
    exceptions: Vec<(Rewrite, bool)>,
}

fn family_matches(record_type: RecordType, ip: IpAddr) -> bool {
    match record_type {
        RecordType::A => ip.is_ipv4(),
        RecordType::AAAA => ip.is_ipv6(),
        _ => false,
    }
}

fn addresses(items: impl Iterator<Item = (RuleAddress, Source)>) -> Decision {
    let (ips, sources) = items.unzip();
    Decision::Rewrite {
        answer: Answer::Addresses(ips),
        sources,
    }
}

impl Matches {
    pub fn choose(&mut self, source: Source, exception: bool, important: bool) {
        let rank = if source.kind == ListKind::Allow {
            Priority::AllowList
        } else {
            match (important, exception) {
                (true, true) => Priority::ImportantAllow,
                (true, false) => Priority::ImportantBlock,
                (false, true) => Priority::Allow,
                (false, false) => Priority::Block,
            }
        };
        if self.best.as_ref().is_none_or(|(prev, _)| rank > *prev) {
            self.best = Some((rank, source));
        }
    }

    fn check_size(&self) -> Result<()> {
        let bare = matches!(self.best, Some((Priority::Bare, _)));
        if self.hosts.len() + self.rewrites.len() + self.exceptions.len() + usize::from(bare)
            >= 4096
        {
            return Err(Error::Limit("answers per lookup"));
        }
        Ok(())
    }

    pub fn simple(
        &mut self,
        source: Source,
        exception: bool,
        host: Option<RuleAddress>,
    ) -> Result<()> {
        if let Some(ip) = host
            && source.kind != ListKind::Allow
        {
            self.check_size()?;
            self.hosts.push((ip, source));
        } else if source.kind != ListKind::Allow && !source.text.starts_with(['|', '@']) {
            if self.best.is_none() {
                self.check_size()?;
                self.best = Some((Priority::Bare, source));
            }
        } else {
            self.choose(source, exception, false);
        }
        Ok(())
    }

    pub fn pattern(&mut self, source: Source, rule: &Conditions, name: &str) -> Result<()> {
        if let Some(value) = &rule.rewrite {
            if source.kind == ListKind::Allow {
                return Ok(());
            }
            self.check_size()?;
            if rule.exception {
                // Among the structured records, the pin only supports
                // value-specific cancellation for PTR and TXT.
                if !matches!(value, Rewrite::Record(rr) if !matches!(**rr, RewriteRecord::Ptr(_) | RewriteRecord::Txt(_)))
                {
                    self.exceptions.push((value.clone(), rule.important));
                }
            } else if !matches!(value, Rewrite::Cname(target) if target.eq_ignore_ascii_case(name))
            {
                self.rewrites.push(MatchedRewrite {
                    value: value.clone(),
                    source,
                    literal_len: rule.literal_len,
                    important: rule.important,
                });
            }
        } else {
            self.choose(source, rule.exception, rule.important);
        }
        Ok(())
    }

    pub fn order_rewrites(&mut self, order: &BTreeMap<ListId, usize>) {
        if self.rewrites.len() < 2 {
            return;
        }
        // A more specific domain wins. Ties follow custom rules, configured
        // list order, then file order. Sorting only affects competing rewrites.
        self.rewrites.sort_unstable_by_key(|rule| {
            let source = &rule.source;
            (
                Reverse(rule.literal_len),
                source.kind != ListKind::Custom,
                order.get(&source.id).copied().unwrap_or(usize::MAX),
                source.id,
                source.offset,
            )
        });
    }

    fn rewritten(&mut self, record_type: RecordType) -> Option<Decision> {
        // A bare exception and an explicit NOERROR both cancel every value.
        // Important rewrites only yield to important exceptions.
        self.rewrites.retain(|rule| {
            !self.exceptions.iter().any(|(value, important)| {
                (*important || !rule.important)
                    && (*value == Rewrite::Code("NOERROR") || *value == rule.value)
            })
        });
        let first = &self.rewrites.first()?.source;
        let mut ips = Vec::new();
        let mut records = Vec::new();
        let mut sources = Vec::new();
        for MatchedRewrite { value, source, .. } in &self.rewrites {
            match value {
                Rewrite::Code("NOERROR") => continue,
                Rewrite::Code(code) => {
                    return Some(Decision::Rewrite {
                        answer: Answer::Rcode(code),
                        sources: vec![source.clone()],
                    });
                }
                Rewrite::Cname(target) => {
                    return Some(Decision::Rewrite {
                        answer: Answer::Cname(target.clone()),
                        sources: vec![source.clone()],
                    });
                }
                Rewrite::Address(addr) if family_matches(record_type, addr.ip()) => {
                    ips.push(addr.clone());
                    sources.push(source.clone());
                }
                Rewrite::Record(record) if record.record_type() == record_type => {
                    records.push(record.clone());
                    sources.push(source.clone());
                }
                _ => {}
            }
        }
        let answer = if !ips.is_empty() {
            Answer::Addresses(ips)
        } else if !records.is_empty() {
            Answer::Records(records)
        } else {
            sources.push(first.clone());
            Answer::Rcode("NOERROR")
        };
        Some(Decision::Rewrite { answer, sources })
    }

    fn primary(&mut self, record_type: RecordType) -> Decision {
        let best = self.best.take();
        if let Some((Priority::AllowList, source)) = best {
            return Decision::Allow(source);
        }
        if !self.rewrites.is_empty()
            && let Some(result) = self.rewritten(record_type)
        {
            return result;
        }
        match best {
            // A domain-only line contributes a null IPv4 hosts answer. Only
            // materialize it if it actually competes with a hosts entry.
            Some((Priority::Bare, source))
                if !self.hosts.is_empty() && domain_only(&source.text) =>
            {
                self.hosts
                    .push((RuleAddress::Ip(Ipv4Addr::UNSPECIFIED.into()), source));
                Decision::None
            }
            Some((Priority::Bare | Priority::Block | Priority::ImportantBlock, source)) => {
                Decision::Block(source)
            }
            Some((_, source)) => Decision::Allow(source),
            None => Decision::None,
        }
    }

    pub fn finish_dns(&mut self, record_type: RecordType) -> DnsDecision {
        match self.primary(record_type) {
            Decision::Allow(_) => DnsDecision::Allow,
            Decision::Block(_) => DnsDecision::Block(Vec::new()),
            Decision::Rewrite { answer, .. } => DnsDecision::Rewrite(answer),
            Decision::None if self.hosts.is_empty() => DnsDecision::None,
            Decision::None => {
                // The same address on distinct interfaces is two hosts entries.
                self.hosts.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                self.hosts.dedup_by(|a, b| a.0 == b.0);
                let ips = self
                    .hosts
                    .drain(..)
                    .map(|(addr, _)| addr.ip())
                    .filter(|&ip| family_matches(record_type, ip))
                    .collect();
                DnsDecision::Block(ips)
            }
        }
    }

    pub fn finish(&mut self, record_type: RecordType) -> Decision {
        let mut decision = self.primary(record_type);
        if matches!(decision, Decision::None) {
            decision = self.host_decision(record_type);
        }
        if let Decision::Rewrite {
            answer: Answer::Addresses(ips),
            ..
        } = &mut decision
        {
            ips.sort_unstable();
            ips.dedup();
        }
        decision
    }

    fn host_decision(&mut self, record_type: RecordType) -> Decision {
        let Some((_, first)) = self.hosts.first() else {
            return Decision::None;
        };
        let fallback = self
            .hosts
            .iter()
            .find(|(addr, _)| family_matches(record_type, addr.ip()))
            .map_or(first, |(_, source)| source)
            .clone();
        self.hosts.retain(|(addr, _)| {
            let ip = addr.ip();
            family_matches(record_type, ip)
                && !ip.to_canonical().is_loopback()
                && !matches!(addr, RuleAddress::Ip(ip) if ip.is_unspecified())
        });
        if self.hosts.is_empty() {
            return Decision::Block(fallback);
        }
        addresses(self.hosts.drain(..))
    }
}
