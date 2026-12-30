use std::borrow::Cow;

use aho_corasick::{AhoCorasick, AhoCorasickKind};

use crate::regexp;
use crate::rule::Conditions;
use crate::{Error, Result, Source};

pub const MAX_COMPLEX: usize = 8192;
const WORDS: usize = MAX_COMPLEX / 64;
// Preserve the former per-list allowance of 128 x 256 KiB. Charge
// individual matchers by size instead of reserving the worst case for each.
const MAX_REGEX_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct RegexBudget(u64);

impl RegexBudget {
    pub fn charge(&mut self, pattern: &Pattern, text_len: usize) -> Result<u64> {
        let Pattern::Regex { compiled, .. } = pattern else {
            return Ok(512 + 64 * text_len as u64);
        };
        let bytes = (compiled.estimated_bytes + text_len) as u64;
        self.0 += bytes;
        if self.0 > MAX_REGEX_BYTES {
            return Err(Error::Limit("regular expression memory"));
        }
        Ok(bytes)
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Start {
    Anywhere,
    Label,
    Name,
}

pub(crate) enum Pattern {
    Regex {
        compiled: Box<regexp::Compiled>,
        numeric_escape: bool,
    },
    Mask {
        body: String,
        start: Start,
        end: bool,
    },
}

fn address_mask(body: &str) -> bool {
    body.bytes()
        .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'*'))
}

// A DNS name ends at a separator. A final separator can be followed by
// redundant separators or stars, but a path or a literal must never be lost.
pub(crate) fn anchored(body: &str) -> Option<&str> {
    if let Some(name) = body.strip_suffix("/*") {
        return Some(name.trim_end_matches('^'));
    }
    let (body, bar) = body.strip_suffix('|').map_or((body, false), |b| (b, true));
    let end = body.trim_end_matches('*');
    if end.ends_with('^') {
        Some(end.trim_end_matches('^'))
    } else {
        bar.then_some(body)
    }
}

impl Pattern {
    pub fn may_match_address(&self) -> bool {
        match self {
            Self::Regex { .. } => true,
            Self::Mask { body, .. } => address_mask(body),
        }
    }

    pub fn parse(mask: &str) -> std::result::Result<Self, &'static str> {
        if let Some(body) = mask.strip_prefix('/') {
            let expression = body.strip_suffix('/').ok_or("unterminated regex")?;
            if expression.is_empty() {
                return Err("empty regex");
            }
            let (compiled, numeric_escape) = regexp::compile(expression)?;
            return Ok(Self::Regex {
                compiled: Box::new(compiled),
                numeric_escape,
            });
        }
        let (start, body) = if let Some(body) = mask.strip_prefix("||") {
            (Start::Label, body)
        } else if let Some(body) = mask.strip_prefix('|').or_else(|| mask.strip_prefix("://")) {
            (Start::Name, body)
        } else {
            (Start::Anywhere, mask)
        };
        let tail = anchored(body);
        let end = tail.is_some();
        let body = tail.unwrap_or(body);
        let valid = if body.contains(':') {
            if body.contains('*') {
                address_mask(body)
            } else {
                body.parse::<std::net::Ipv6Addr>().is_ok()
            }
        } else {
            body.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'_' | b'.'))
        };
        if (body.is_empty() && !mask.is_empty()) || body.contains("..") || !valid {
            return Err("invalid mask");
        }
        Ok(Self::Mask {
            body: body.to_ascii_lowercase(),
            start: if body.starts_with('*') {
                Start::Anywhere
            } else {
                start
            },
            end: end && !body.ends_with('*'),
        })
    }

    fn literal(&self) -> Option<&str> {
        match self {
            Self::Regex { .. } => None,
            Self::Mask { body, .. } => body
                .split('*')
                .filter(|s| !s.is_empty())
                .max_by_key(|s| s.len()),
        }
    }

    fn matches(&self, name: &str) -> Result<bool> {
        Ok(match self {
            Self::Regex { compiled, .. } => compiled.is_match(name)?,
            Self::Mask { body, start, end } => {
                // A fixed ||domain mask with options uses the same domain
                // semantics as its indexed counterpart for escaped labels.
                glob(name, body, *start, *end)
                    && (*start != Start::Label
                        || body.trim_end_matches('*').contains('*')
                        || !name.contains('\\'))
            }
        })
    }
}

// Stars can consume arbitrarily many labels. Take each required literal at
// its earliest legal position, reserving an anchored final one for the end.
pub(super) fn glob(mut name: &str, body: &str, mut start: Start, end: bool) -> bool {
    let mut parts = body.split('*').filter(|s| !s.is_empty()).peekable();
    while let Some(piece) = parts.next() {
        if end && parts.peek().is_none() {
            return name.strip_suffix(piece).is_some_and(|before| {
                before.is_empty()
                    || start == Start::Anywhere
                    || start == Start::Label && before.ends_with('.')
            });
        }
        if start == Start::Label {
            while !name.starts_with(piece) {
                let Some((_, rest)) = name.split_once('.') else {
                    return false;
                };
                name = rest;
            }
        }
        let rest = if start == Start::Anywhere {
            name.split_once(piece).map(|(_, rest)| rest)
        } else {
            name.strip_prefix(piece)
        };
        let Some(rest) = rest else { return false };
        name = rest;
        start = Start::Anywhere;
    }
    true
}

#[derive(Default)]
pub(crate) struct Patterns {
    rules: Vec<(Source, Pattern, Conditions)>,
    regex_budget: RegexBudget,
    literals: Option<AhoCorasick>,
    literal_ids: Vec<usize>,
    unconditional: Vec<usize>,
}

impl Patterns {
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn add(&mut self, source: Source, pattern: Pattern, conditions: Conditions) -> Result<()> {
        self.regex_budget.charge(&pattern, source.text.len())?;
        self.rules.push((source, pattern, conditions));
        Ok(())
    }

    pub fn compile(&mut self) -> Result<()> {
        let mut keys = Vec::new();
        for (i, (_, pattern, conditions)) in self.rules.iter_mut().enumerate() {
            let start = keys.len();
            match pattern {
                Pattern::Regex { compiled, .. } => keys.extend(
                    std::mem::take(&mut compiled.keys)
                        .into_iter()
                        .map(Cow::Owned),
                ),
                Pattern::Mask { .. } => {
                    if let Some(key) = pattern.literal() {
                        conditions.literal_len = key.len() as u16;
                        keys.push(Cow::Borrowed(key.as_bytes()));
                    }
                }
            }
            if keys.len() == start {
                self.unconditional.push(i);
            } else {
                self.literal_ids.resize(keys.len(), i);
            }
        }
        if !keys.is_empty() {
            self.literals = Some(
                AhoCorasick::builder()
                    .kind(Some(AhoCorasickKind::ContiguousNFA))
                    .build(keys)
                    .map_err(|_| Error::Limit("mask index"))?,
            );
        }
        Ok(())
    }

    pub fn may_match(&self, name: &str) -> bool {
        !self.unconditional.is_empty()
            || self
                .literals
                .as_ref()
                .is_some_and(|index| index.is_match(name))
    }

    pub fn visit(
        &self,
        name: &str,
        mut visit: impl FnMut(&Source, &Conditions) -> Result<()>,
    ) -> Result<()> {
        if self.rules.is_empty() {
            return Ok(());
        }
        // Overlapping hits can nominate a rule more than once. Walk this
        // bounded bitmap in input order to retain rewrite precedence.
        let mut candidates = [0u64; WORDS];
        let mut mark = |i: usize| candidates[i / 64] |= 1 << (i % 64);
        for &i in &self.unconditional {
            mark(i);
        }
        if let Some(index) = &self.literals {
            for hit in index.find_overlapping_iter(name) {
                mark(self.literal_ids[hit.pattern().as_usize()]);
            }
        }
        for (chunk, &word) in candidates[..self.rules.len().div_ceil(64)]
            .iter()
            .enumerate()
        {
            let mut selected = word;
            while selected != 0 {
                let i = chunk * 64 + selected.trailing_zeros() as usize;
                selected &= selected - 1;
                let (source, pattern, conditions) = &self.rules[i];
                if pattern.matches(name)? {
                    visit(source, conditions)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ListKind;

    #[test]
    fn regex_candidates_cover_every_full_match() {
        let expressions = [
            r"^foo\..*(?:test|invalid)$",
            r"^bar|abc$",
            r"^(?:foo)?bar$",
            r"foo|",
            r"(?i)Foo",
            r"^.{2,5}\.abc$",
            r"^[^0-9]+$",
            r"^.*(?:bar|foo)\.abc$",
            r"(^foo|a[bc]c)$",
            r"^([a-z0-9]+\.)?example\.test$",
            r"^[a-z]{3}$",
            r"(?:^|\.)(foo|abc)\.",
            r"^2001:db8::[0-9a-f]+$",
            r"\bbar\b",
            r".*",
            r"^\d{1,3}\.0\.2\.(1|2|3)$",
            r"(?-i:foo)abc",
            r"[\x61-\x7a]+\.test",
            r"^\Qfoo.\E\p{L}+$",
            r"^\p{Latin}+\.\P{Nd}+$",
            r"^[\p{Latin}\p{Nd}]+\.test$",
            r"^[fb&&z]oo\.test$",
            r"^\146oo\.\pL+$",
            r"^[--z]oo\.test$",
            r"^.*foo\.test.*$",
            r"(?:foo|abc).*example\.test.*",
            r".*(?:optional)?(bar|foo).*",
            r"^[0-9--]+\.foo$",
            r"^(?:f{01,3}|foo)\.abc$",
            r"^[\x{61}-\x7a--]+\.abc$",
        ];
        for expression in expressions {
            let rule = format!("/{expression}/");
            let direct = Pattern::parse(&rule).unwrap();
            let mut patterns = Patterns::default();
            let source = Source {
                id: 1,
                generation: 1,
                kind: ListKind::Block,
                offset: 0,
                text: rule.as_str().into(),
            };
            patterns
                .add(
                    source,
                    Pattern::parse(&rule).unwrap(),
                    Conditions::default(),
                )
                .unwrap();
            patterns.compile().unwrap();
            let mut hits = 0;
            for a in ["", "foo.", "foo", "a.", "12.", "x.", "www.", "test."] {
                for b in [
                    "abc",
                    "foo",
                    "bar",
                    "test",
                    "example.test",
                    "abc.invalid",
                    "0.2.1",
                    "2001:db8::b",
                ] {
                    let name = format!("{a}{b}");
                    let expected = direct.matches(&name).unwrap();
                    let mut matched = false;
                    patterns
                        .visit(&name, |_, _| {
                            matched = true;
                            Ok(())
                        })
                        .unwrap();
                    assert_eq!(matched, expected, "{expression} {name}");
                    if expected {
                        hits += 1;
                        assert!(patterns.may_match(&name), "{expression} {name}");
                    }
                }
            }
            assert!(hits > 0, "missing positive case for {expression}");
        }
    }
}
