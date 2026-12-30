//! Compile and index regexes against ASCII DNS presentation text.
use std::cmp::Reverse;
use std::sync::Mutex;

use regex_automata::{
    Input,
    meta::{Cache, Regex},
    nfa::thompson::WhichCaptures,
};
use regex_syntax::ast::{Ast, Flag, Flags, RepetitionKind, RepetitionRange};
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use regex_syntax::hir::{
    Class, ClassBytes, ClassBytesRange, Hir, HirKind, translate::TranslatorBuilder,
};

const INVALID: &str = "invalid or unsupported regex";
const CACHE_BYTES: usize = 16 * 1024;

pub(super) struct Compiled {
    regex: Regex,
    cache: Mutex<Cache>,
    pub keys: Vec<Vec<u8>>,
    pub estimated_bytes: usize,
}

impl Compiled {
    // Limit each matcher to one cache regardless of the number of DNS
    // workers. Only the matching expression is locked, never the list.
    pub fn is_match(&self, name: &str) -> crate::Result<bool> {
        let mut cache = self.cache.lock().map_err(|_| crate::Error::Poisoned)?;
        Ok(self.regex.is_match_with(&mut cache, &Input::new(name)))
    }
}

pub(super) fn compile(expression: &str) -> Result<(Compiled, bool), &'static str> {
    let (source, numeric_escape) = prepare_regex(expression)?;
    let ast = regex_syntax::ast::parse::ParserBuilder::new()
        .nest_limit(64)
        .build()
        .parse(&source)
        .map_err(|_| INVALID)?;
    if !compatible(&ast, 1000) {
        return Err(INVALID);
    }
    // Both the candidate index and final matcher must use the same language.
    let hir = TranslatorBuilder::new()
        .unicode(false)
        .utf8(false)
        .case_insensitive(true)
        .build()
        .translate(&source, &ast)
        .map_err(|_| INVALID)?;
    let uppercase = ClassBytes::new([ClassBytesRange::new(b'A', b'Z')]);
    let hir = dns_hir(hir, &uppercase);
    let keys = keys(&hir);
    // A short or missing key can nominate the rule on almost every query.
    // Only those rules get a lazy DFA. For selective keys the smaller
    // PikeVM handles the infrequent full matches.
    let hybrid = keys.is_empty() || keys.iter().any(|key| key.len() < 3);
    let config = Regex::config()
        .hybrid(hybrid)
        .utf8_empty(false)
        .which_captures(WhichCaptures::None)
        .nfa_size_limit(Some(128 * 1024))
        .hybrid_cache_capacity(CACHE_BYTES);
    let regex = Regex::builder()
        .configure(config)
        .build_from_hir(&hir)
        .map_err(|_| "invalid or oversized regex")?;
    let cache = regex.create_cache();
    let program = regex.memory_usage();
    // Search state grows lazily with the program. Reserve space for
    // per-rule bookkeeping and the shared index as well as that growth.
    let scratch = if hybrid { CACHE_BYTES } else { 8 * 1024 };
    let index = keys.iter().map(|key| 64 * (key.len() + 1)).sum::<usize>();
    let estimated_bytes = 2048
        + size_of::<Compiled>()
        + program
        + cache.memory_usage()
        + scratch.max(program)
        + index;
    Ok((
        Compiled {
            cache: Mutex::new(cache),
            regex,
            keys,
            estimated_bytes,
        },
        numeric_escape,
    ))
}

// Every lookup key is lowercase. Remove impossible class members after
// flag and negation handling so [Aa] becomes one literal. Otherwise just
// six letters exhaust the extractor's 32 alternatives and a shared suffix
// like .example.test can nominate every regex in a list.
fn dns_hir(hir: Hir, uppercase: &ClassBytes) -> Hir {
    let lower = |h| dns_hir(h, uppercase);
    match hir.into_kind() {
        HirKind::Class(Class::Bytes(mut set)) => {
            set.difference(uppercase);
            Hir::class(Class::Bytes(set))
        }
        HirKind::Repetition(mut r) => {
            *r.sub = lower(*r.sub);
            Hir::repetition(r)
        }
        HirKind::Capture(c) => lower(*c.sub),
        HirKind::Concat(parts) => Hir::concat(parts.into_iter().map(lower).collect()),
        HirKind::Alternation(parts) => Hir::alternation(parts.into_iter().map(lower).collect()),
        HirKind::Empty => Hir::empty(),
        HirKind::Look(look) => Hir::look(look),
        HirKind::Literal(lit) => Hir::literal(lit.0),
        HirKind::Class(class) => Hir::class(class),
    }
}

// Filter keys contain only ASCII, including escaped wire labels. Intersect
// each Unicode property with that alphabet once at load time. This keeps
// both the regex and its candidate keys in byte mode, even for \p{Letter}.
fn property(out: &mut String, mut negative: bool, rest: &str) -> Option<usize> {
    use std::fmt::Write;

    let (name, len) = if let Some(tail) = rest.strip_prefix('{') {
        let (name, _) = tail.split_once('}')?;
        (name, name.len() + 2)
    } else {
        (rest.get(..1)?, 1)
    };
    negative ^= name.starts_with('^');
    let name = name.strip_prefix('^').unwrap_or(name);
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b' '))
    {
        return None;
    }
    let name = name.replace(['_', '-', ' '], "").to_ascii_lowercase();
    // Go accepts full script names and category aliases, but not ISO 15924
    // abbreviations such as Latn. These four-letter names are full names.
    if name.len() == 4
        && !matches!(
            name.as_str(),
            "ahom" | "cham" | "kawi" | "lisu" | "mark" | "miao" | "modi" | "newa" | "thai" | "toto"
        )
    {
        return None;
    }
    // Surrogates are not Unicode scalar values. Like a non-ASCII script
    // they have no members in the filter alphabet.
    if matches!(name.as_str(), "cs" | "surrogate") {
        out.push_str(if negative { r"[^\xff]" } else { r"[\xff]" });
        return Some(len);
    }
    let hir = regex_syntax::Parser::new()
        .parse(&format!(r"\p{{{name}}}"))
        .ok()?;
    out.push_str(if negative { "[^" } else { "[" });
    let start = out.len();
    match hir.kind() {
        HirKind::Class(Class::Unicode(set)) => {
            for range in set.ranges() {
                if !range.start().is_ascii() {
                    break;
                }
                let lo = range.start() as u8;
                let hi = range.end().min('\x7f') as u8;
                write!(out, r"\x{lo:02x}-\x{hi:02x}").unwrap();
            }
        }
        HirKind::Literal(lit) if lit.0.len() == 1 => write!(out, r"\x{:02x}", lit.0[0]).unwrap(),
        HirKind::Literal(_) => (),
        _ => return None,
    }
    if out.len() == start {
        out.push_str(r"\xff"); // empty intersection with all possible keys
    }
    out.push(']');
    Some(len)
}

fn compatible_flags(flags: &Flags) -> bool {
    [Flag::IgnoreWhitespace, Flag::CRLF, Flag::Unicode]
        .into_iter()
        .all(|flag| flags.flag_state(flag).is_none())
}

// Check syntax before the regex compiler simplifies nested repetitions.
fn compatible(ast: &Ast, limit: u32) -> bool {
    match ast {
        Ast::Flags(f) => compatible_flags(&f.flags),
        Ast::Group(g) => g.flags().is_none_or(compatible_flags) && compatible(&g.ast, limit),
        Ast::Alternation(a) => a.asts.iter().all(|ast| compatible(ast, limit)),
        Ast::Concat(c) => c.asts.iter().all(|ast| compatible(ast, limit)),
        Ast::Repetition(r) => {
            use RepetitionRange::{AtLeast, Bounded, Exactly};
            let count = match r.op.kind {
                RepetitionKind::Range(Exactly(n) | AtLeast(n) | Bounded(_, n)) => n,
                _ => 1,
            };
            !matches!(*r.ast, Ast::Repetition(_))
                && count <= limit
                && compatible(&r.ast, limit / count.max(1))
        }
        _ => true,
    }
}

// Go treats malformed counts as literal text. Well-formed counts still
// go through the parser for ordering, overflow and nested limit checks.
fn counted(rest: &str) -> bool {
    fn decimal(s: &str) -> bool {
        !s.is_empty() && (s == "0" || !s.starts_with('0')) && s.bytes().all(|b| b.is_ascii_digit())
    }
    let Some((count, _)) = rest.split_once('}') else {
        return false;
    };
    match count.split_once(',') {
        Some((lo, hi)) => decimal(lo) && (hi.is_empty() || decimal(hi)),
        None => decimal(count),
    }
}

// Translate the Go regexp constructs that have a different meaning in Rust.
// This runs only at list load, under the mask length and compiler limits.
fn prepare_regex(expr: &str) -> Result<(String, bool), &'static str> {
    let mut numeric_escape = false;
    let mut out = String::with_capacity(expr.len());
    let mut rest = expr;
    let mut class = false;
    let mut range_end = false;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        let mut single = true;
        match c {
            '\\' => {
                let escape = rest.chars().next().ok_or(INVALID)?;
                rest = &rest[escape.len_utf8()..];
                match escape {
                    'Q' if !class => {
                        let (literal, tail) = rest.split_once(r"\E").unwrap_or((rest, ""));
                        regex_syntax::escape_into(literal, &mut out);
                        rest = tail;
                    }
                    '0'..='7' => {
                        numeric_escape = true;
                        let mut value = escape.to_digit(8).unwrap();
                        let mut digits = 1;
                        while digits < 3
                            && let Some(n) = rest.chars().next().and_then(|d| d.to_digit(8))
                        {
                            value = value * 8 + n;
                            rest = &rest[1..];
                            digits += 1;
                        }
                        if digits == 1 && escape != '0' {
                            return Err(INVALID);
                        }
                        use std::fmt::Write;
                        write!(out, r"\x{{{value:x}}}").unwrap();
                    }
                    'p' | 'P' => {
                        let len = property(&mut out, escape == 'P', rest).ok_or(INVALID)?;
                        rest = &rest[len..];
                        single = false;
                    }
                    'x' => {
                        let len = if rest.starts_with('{') {
                            rest.find('}').ok_or(INVALID)? + 1
                        } else {
                            numeric_escape = true;
                            2
                        };
                        out.push_str(r"\x");
                        out.push_str(rest.get(..len).ok_or(INVALID)?);
                        rest = &rest[len..];
                    }
                    'u' | 'U' => return Err(INVALID),
                    _ => {
                        single = !matches!(escape, 'd' | 'D' | 's' | 'S' | 'w' | 'W');
                        out.push('\\');
                        out.push(escape);
                    }
                }
            }
            '[' if !class => {
                class = true;
                out.push('[');
                if let Some(tail) = rest.strip_prefix('^') {
                    rest = tail;
                    out.push('^');
                }
                if let Some(tail) = rest.strip_prefix(']') {
                    rest = tail;
                    out.push_str(r"\]");
                } else {
                    single = false;
                }
            }
            '[' if rest.starts_with(':') => {
                let end = rest.find(":]").ok_or(INVALID)? + 2;
                out.push('[');
                out.push_str(&rest[..end]);
                rest = &rest[end..];
                single = false;
            }
            ']' => {
                class = false;
                out.push(']');
            }
            '[' | '&' | '~' | '-' if class => {
                out.push('\\');
                out.push(c);
            }
            '{' if !class && !counted(rest) => out.push_str(r"\{"),
            _ => out.push(c),
        }
        // Only a single character can start or finish a range. Consume
        // its operator here so every remaining hyphen is a literal, even
        // in [--z] or [0-9--] where Rust would parse set subtraction.
        if range_end && !single {
            return Err(INVALID);
        }
        range_end =
            class && single && !range_end && rest.starts_with('-') && !rest.starts_with("-]");
        if range_end {
            rest = &rest[1..];
            out.push('-');
        }
        if out.len() > 8192 {
            return Err("expanded regex too long");
        }
    }
    Ok((out, numeric_escape))
}

// Every match contains a literal from each top-level concatenation and
// one of the extracted prefixes or suffixes. Never use an interior literal
// from an optional group or a single branch of an alternation.
fn keys(hir: &Hir) -> Vec<Vec<u8>> {
    const MAX_KEY: usize = 32;
    let interior = if let HirKind::Concat(parts) = hir.kind() {
        parts
            .iter()
            .filter_map(|part| match part.kind() {
                HirKind::Literal(lit) => Some(&lit.0[..lit.0.len().min(MAX_KEY)]),
                _ => None,
            })
            .max_by_key(|lit| lit.len())
    } else {
        None
    };
    [ExtractKind::Prefix, ExtractKind::Suffix]
        .into_iter()
        .filter_map(|kind| {
            let seq = Extractor::new()
                .kind(kind)
                // Keep a useful literal like .r0123.example.test once,
                // rather than ten copies prefixed by different digits.
                .limit_class(4)
                .limit_total(32)
                .limit_literal_len(MAX_KEY)
                .extract(hir);
            let literals = seq.literals()?;
            if literals.is_empty() || literals.iter().any(|key| key.is_empty()) {
                return None;
            }
            let mut keys: Vec<_> = literals
                .iter()
                .map(|lit| lit.as_bytes().to_ascii_lowercase())
                .collect();
            keys.sort_unstable();
            keys.dedup();
            Some(keys)
        })
        .chain(interior.map(|lit| vec![lit.to_ascii_lowercase()]))
        .max_by_key(|keys| (keys.iter().map(Vec::len).min(), Reverse(keys.len())))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex_automata::util::syntax;

    #[test]
    fn specialization_preserves_matching_on_lowercase_keys() {
        for expression in [
            r"(?-i:AD|ad)\.com",
            r"(?i:[A-Z]+)(?-i:[A-Z0-9]+)",
            r"^([^A-Z]|[Aa]){1,3}\.com$",
            r"^ad(?:[A-Z]|[0-9])?\.com$",
            r"^[^a-f0-9]+$",
            r"(?-i:[A-Z])|[AaBb]",
            r"^([a-z0-9]+\.)?example\.test$",
            r"^.*(?:AD|FOO)\.com$",
            r"^2001:DB8::[A-F0-9]+$",
        ] {
            let plain = Regex::builder()
                .syntax(
                    syntax::Config::new()
                        .utf8(false)
                        .unicode(false)
                        .case_insensitive(true),
                )
                .build(expression)
                .unwrap();
            let (compiled, _) = compile(expression).unwrap();
            for label in [
                "",
                "a",
                "ad",
                "ad0",
                "0",
                "z",
                "z2",
                "foo",
                "ad.example",
                "2001:db8::c",
            ] {
                for suffix in ["", ".com", ".test"] {
                    let name = format!("{label}{suffix}");
                    assert_eq!(
                        plain.is_match(&name),
                        compiled.is_match(&name).unwrap(),
                        "{expression} {name}"
                    );
                }
            }
        }
    }
}
