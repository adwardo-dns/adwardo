//! Locate just the requested list or client in the already validated document.
//! Preserve unmodeled settings in both the edited row and its neighbors.
use std::ops::Range;

use granit_parser::{Event, Parser};
use serde::Serialize;

use super::{Changes, Conflict, Document, EditError, Invalid, persistence};

fn section(key: &str) -> &'static str {
    if key == "persistent" { "clients" } else { "" }
}

#[derive(Default)]
struct Rows {
    flow: bool,
    previous_end: Option<usize>,
    item: Option<Range<usize>>,
    next_start: Option<usize>,
}

// Appending needs only the last row. Removal needs one adjacent separator.
fn locate(raw: &str, key: &str, index: Option<usize>) -> Result<Rows, EditError> {
    let mut count = 0;
    let mut rows = Rows::default();
    let mut depth = 0;
    let mut parent = section(key).is_empty();
    let level = if parent { 1 } else { 2 };
    let mut name = None;
    let mut found = false;
    for event in Parser::new_from_str(raw) {
        let (event, span) = event.map_err(|_| Conflict)?;
        let range = span.byte_range().ok_or(Conflict)?;
        if found && depth > level + 1 && !range.is_empty() {
            rows.item.as_mut().ok_or(Conflict)?.end = range.end;
        }
        match event {
            Event::Scalar { value, .. } if depth <= level => name = Some(value),
            Event::MappingStart { .. } => {
                if depth == 1 && level == 2 {
                    parent = name.as_deref() == Some("clients");
                }
                if found && depth == level + 1 {
                    if index.is_some_and(|i| count > i) {
                        rows.next_start = Some(range.start);
                        break;
                    }
                    rows.previous_end = rows.item.replace(range).map(|row| row.end);
                    count += 1;
                }
                depth += 1;
            }
            Event::SequenceStart { .. } => {
                if depth == level && parent && name.as_deref() == Some(key) {
                    rows.flow = !range.is_empty();
                    found = true;
                }
                depth += 1;
            }
            Event::SequenceEnd { .. } if found && depth == level + 1 => break,
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => depth -= 1,
            _ => {}
        }
    }
    if index.is_some_and(|i| i >= count) {
        return Err(Conflict);
    }
    Ok(rows)
}

fn line_start(raw: &str, at: usize) -> usize {
    raw[..at].rfind('\n').map_or(0, |i| i + 1)
}

fn after_line(raw: &str, at: usize) -> usize {
    if raw[..at].ends_with('\n') {
        at
    } else {
        raw[at..].find('\n').map_or(raw.len(), |i| at + i + 1)
    }
}

impl Document {
    pub(in crate::config) fn add(
        &mut self,
        key: &str,
        value: &impl Serialize,
    ) -> Result<(), EditError> {
        let rows = locate(&self.raw, key, None)?;
        let raw = &mut self.raw;
        let item = serde_json::to_string(value).map_err(|_| Invalid)?;
        self.changed = true;
        let Some(last) = rows.item else {
            return persistence::patch(raw, section(key), [(key, format!("[{item}]"))].into());
        };
        if rows.flow {
            raw.insert_str(last.end, &format!(", {item}"));
        } else {
            let dash = raw[..last.start].rfind('-').ok_or(Conflict)?;
            let indent = &raw[line_start(raw, dash)..dash];
            let newline = if raw.contains("\r\n") { "\r\n" } else { "\n" };
            let at = after_line(raw, last.end);
            let prefix = if raw[..at].ends_with('\n') {
                ""
            } else {
                newline
            };
            raw.insert_str(at, &format!("{prefix}{indent}- {item}{newline}"));
        }
        Ok(())
    }

    pub(in crate::config) fn update(
        &mut self,
        key: &str,
        index: usize,
        fields: Changes,
    ) -> Result<(), EditError> {
        let rows = locate(&self.raw, key, Some(index))?;
        let range = rows.item.ok_or(Conflict)?;
        let raw = &mut self.raw;
        // A block row starts after the dash. Pad it to keep nested indentation.
        let pad = if raw[range.clone()].starts_with('{') {
            0
        } else {
            range.start - line_start(raw, range.start)
        };
        let mut item = " ".repeat(pad);
        item.push_str(&raw[range.clone()]);
        persistence::patch(&mut item, "", fields.0)?;
        raw.replace_range(range, &item[pad..]);
        self.changed = true;
        Ok(())
    }

    pub(in crate::config) fn remove(&mut self, key: &str, index: usize) -> Result<(), EditError> {
        let rows = locate(&self.raw, key, Some(index))?;
        let raw = &mut self.raw;
        let item = rows.item.ok_or(Conflict)?;
        self.changed = true;
        if rows.previous_end.is_none() && rows.next_start.is_none() {
            return persistence::patch(raw, section(key), [(key, "[]".into())].into());
        }
        let range = if !rows.flow {
            let dash = raw[..item.start].rfind('-').ok_or(Conflict)?;
            line_start(raw, dash)..after_line(raw, item.end)
        } else if let Some(next) = rows.next_start {
            item.start..next
        } else {
            rows.previous_end.ok_or(Conflict)?..item.end
        };
        raw.replace_range(range, "");
        Ok(())
    }
}
