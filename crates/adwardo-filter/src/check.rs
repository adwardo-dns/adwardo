//! Offline compatibility notices for accepted rules.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;

use crate::pattern::{Pattern, Start, glob};
use crate::rule::{Conditions, Rewrite, domain_only};
use crate::store::Inspected;
use crate::{Counts, ListId, ListKind, MAX_NAME, Result, domain, store};

const MAX_NOTICES: usize = 16;
const MAX_NAMES: usize = 2048;
const MAX_WILDCARDS: usize = 128;

#[derive(Debug, Eq, PartialEq)]
pub enum Notice {
    ExactBareName,
    NumericEscape,
    NonAsciiCname,
    CompetingCname { other_id: ListId, other_line: u64 },
}

// Only accepted simple entries reach this check. Hosts and explicit masks
// contain non-name bytes. The pin ignores masks shorter than three bytes.
fn exact_bare_name(raw: &[u8]) -> bool {
    store::clean(raw)
        .is_ok_and(|text| text.len() >= 3 && domain(text).is_some() && !domain_only(text))
}

#[derive(Debug)]
pub struct ListReport {
    pub estimated_memory: u64,
    pub counts: Counts,
    pub final_mask_without_newline: Option<u64>,
    /// First 16 compatibility notices with one-based line numbers.
    pub notices: Vec<(u64, Notice)>,
}

struct Alias {
    id: ListId,
    line: u64,
    target: Arc<str>,
}

impl Alias {
    fn conflict(&self, target: &str) -> Option<Notice> {
        (!self.target.eq_ignore_ascii_case(target)).then_some(Notice::CompetingCname {
            other_id: self.id,
            other_line: self.line,
        })
    }
}

/// Check each enabled list once, using a fresh checker per configuration.
/// Literal names and wildcard masks have separate limits. Only compare
/// concrete names against wildcards, never pairs of arbitrary globs.
#[derive(Default)]
pub struct ListChecker {
    names: BTreeMap<String, Alias>,
    wildcards: Vec<(String, Start, Alias)>,
    pub overlap_limited: bool,
}

impl ListChecker {
    /// Stream one list without storing the input or building lookup indexes.
    pub fn check(&mut self, id: ListId, kind: ListKind, input: impl Read) -> Result<ListReport> {
        let mut notices = Vec::new();
        let limited = self.overlap_limited;
        let (estimated_memory, counts, last_mask) = store::scan(input, |line, entry| {
            if notices.len() < MAX_NOTICES {
                match &entry {
                    Inspected::Simple(raw) if exact_bare_name(raw) => {
                        notices.push((line, Notice::ExactBareName));
                    }
                    Inspected::Pattern(
                        Pattern::Regex {
                            numeric_escape: true,
                            ..
                        },
                        _,
                    ) => {
                        notices.push((line, Notice::NumericEscape));
                    }
                    _ => {}
                }
            }
            if let Inspected::Pattern(pattern, rule) = entry
                && kind != ListKind::Allow
                && !rule.exception
                && let Some(notice) = self.cname(id, line, pattern, rule)
                && notices.len() < MAX_NOTICES
            {
                notices.push((line, notice));
            }
        })
        .inspect_err(|_| {
            self.names.retain(|_, alias| alias.id != id);
            self.wildcards.retain(|(_, _, alias)| alias.id != id);
            self.overlap_limited = limited;
        })?;
        Ok(ListReport {
            estimated_memory,
            counts,
            final_mask_without_newline: last_mask.filter(|_| kind != ListKind::Custom),
            notices,
        })
    }

    fn cname(
        &mut self,
        id: ListId,
        line: u64,
        pattern: Pattern,
        rule: Conditions,
    ) -> Option<Notice> {
        let unscoped = rule.unscoped();
        let Some(Rewrite::Cname(target)) = rule.rewrite else {
            return None;
        };
        if !target.is_ascii() {
            return Some(Notice::NonAsciiCname);
        }
        let Pattern::Mask {
            body,
            start,
            end: true,
        } = pattern
        else {
            return None;
        };
        if !unscoped || body.len() > MAX_NAME {
            return None;
        }
        let alias = Alias { id, line, target };
        if body.contains('*') {
            if self.wildcards.len() == MAX_WILDCARDS {
                self.overlap_limited = true;
                return None;
            }
            let conflict = self.names.iter().find_map(|(name, prior)| {
                let notice = prior.conflict(&alias.target)?;
                (!alias.target.eq_ignore_ascii_case(name) && glob(name, &body, start, true))
                    .then_some(notice)
            });
            self.wildcards.push((body, start, alias));
            return conflict;
        }
        if start == Start::Anywhere
            || domain(&body)? != body
            || alias.target.eq_ignore_ascii_case(&body)
        {
            return None;
        }
        if let Some(prior) = self.names.get(&body) {
            return prior.conflict(&alias.target);
        }
        if self.names.len() == MAX_NAMES {
            self.overlap_limited = true;
            return None;
        }
        let conflict = self.wildcards.iter().find_map(|(mask, start, prior)| {
            let notice = prior.conflict(&alias.target)?;
            (!prior.target.eq_ignore_ascii_case(&body) && glob(&body, mask, *start, true))
                .then_some(notice)
        });
        self.names.insert(body, alias);
        conflict
    }
}
