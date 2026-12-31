//! Project an AGH export onto Adwardo's schema for import or the GL.iNet runtime.
//! Keep scalar spelling (including numeric-looking rules) and never log values.
use std::collections::BTreeSet;
use std::io::Write;

use granit_parser::{Event, Parser, ScalarStyle, StrInput};
use serde::de::{DeserializeOwned, Deserializer, Error, Visitor};

use super::{Client, Clients, Config, Dns, Filtering, Http, List, MAX_CONFIG, User};
use crate::Result;

type Fields = &'static [&'static str];

// Ask Serde for the accepted keys, including renamed fields. A second list of
// supported settings could silently discard a newly supported option.
#[derive(Default)]
struct Keys(Fields);

impl<'de> Deserializer<'de> for &mut Keys {
    type Error = serde::de::value::Error;

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: Fields,
        _: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0 = fields;
        Err(Self::Error::custom("end of fields"))
    }

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> std::result::Result<V::Value, Self::Error> {
        Err(Self::Error::custom("expected a struct"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier ignored_any
    }
}

fn keys<T: DeserializeOwned>() -> Fields {
    let mut keys = Keys::default();
    let _ = T::deserialize(&mut keys);
    keys.0
}

fn children(key: &str) -> Fields {
    match key {
        "dns" => keys::<Dns>(),
        "filtering" => keys::<Filtering>(),
        "clients" => keys::<Clients>(),
        "persistent" => keys::<Client>(),
        "http" => keys::<Http>(),
        "history" => keys::<crate::history::Settings>(),
        "users" => keys::<User>(),
        "filters" | "whitelist_filters" => keys::<List>(),
        _ => &[],
    }
}

struct Import<'a, W> {
    parser: Parser<'a, StrInput<'a>>,
    report: W,
    output: String,
    path: String,
    skipped: usize,
    glinet: bool,
    projected: bool,
}

const INVALID: &str =
    "partial import requires one YAML document with simple keys and no anchors or tags";

pub(super) fn project(raw: &str, report: impl Write) -> Result<Option<String>> {
    project_for(raw, report, false)
}

pub(super) fn project_for(raw: &str, report: impl Write, glinet: bool) -> Result<Option<String>> {
    let mut import = Import {
        glinet,
        projected: false,
        parser: Parser::new_from_str(raw),
        report,
        output: String::with_capacity(raw.len()),
        path: String::new(),
        skipped: 0,
    };
    if !matches!(import.next()?, Event::StreamStart { .. })
        || !matches!(import.next()?, Event::DocumentStart { .. })
        || !matches!(import.next()?, Event::MappingStart { .. })
    {
        return Err(INVALID.into());
    }
    import.mapping(Some(keys::<Config>()), 0)?;
    if !matches!(import.next()?, Event::DocumentEnd { .. })
        || !matches!(import.next()?, Event::StreamEnd { .. })
    {
        return Err(INVALID.into());
    }
    if !import.projected {
        return Ok(None);
    }
    if import.skipped == 0 {
        return Ok(Some(import.output));
    }
    writeln!(
        import.report,
        "Review skipped settings before starting Adwardo ({} total).",
        import.skipped
    )?;
    import.report.flush()?;
    Ok(Some(import.output))
}

impl<'a, W: Write> Import<'a, W> {
    fn next(&mut self) -> Result<Event<'a>> {
        let (event, _) = self.parser.next().ok_or(INVALID)?.map_err(|_| INVALID)?;
        if event.anchor_id().is_some()
            || event.tag().is_some()
            || matches!(event, Event::Alias { .. })
        {
            return Err(INVALID.into());
        }
        Ok(event)
    }

    fn skip(&mut self) -> Result<()> {
        self.projected = true;
        if self.glinet && super::glinet::consumes(&self.path) {
            return Ok(());
        }
        writeln!(self.report, "skipped {}", self.path)?;
        self.skipped += 1;
        Ok(())
    }

    fn mapping(&mut self, fields: Option<Fields>, depth: usize) -> Result<()> {
        let mut seen = BTreeSet::new();
        let mut empty = true;
        let start = self.path.len();
        loop {
            let key = match self.next()? {
                Event::MappingEnd { .. } => break,
                Event::Scalar { value, .. } => value,
                _ => return Err(INVALID.into()),
            };
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            {
                return Err(INVALID.into());
            }
            if start != 0 {
                self.path.push('.');
            }
            self.path.push_str(&key);
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate setting {}", self.path).into());
            }
            if self.glinet && self.path == "history" {
                return Err("use adwardo.history for GL.iNet history settings".into());
            }
            let keep = fields.is_some_and(|f| f.contains(&key.as_ref()));
            if keep {
                self.line(depth);
                self.output.push_str(&key);
                self.output.push(':');
                empty = false;
            }
            let event = self.next()?;
            self.value(event, keep.then(|| children(&key)), depth + 1)?;
            self.path.truncate(start);
        }
        if fields.is_some() && empty {
            self.output.push_str(" {}");
        } else if fields.is_none() && seen.is_empty() {
            self.skip()?;
        }
        Ok(())
    }

    fn line(&mut self, depth: usize) {
        if !self.output.is_empty() {
            self.output.push('\n');
        }
        self.output.extend(std::iter::repeat_n(' ', depth * 2));
    }

    fn value(&mut self, event: Event<'a>, fields: Option<Fields>, depth: usize) -> Result<()> {
        if depth > 48 || self.path.len() > 1024 {
            return Err("partial import setting nested too deeply or too long".into());
        }
        match event {
            Event::MappingStart { .. } => {
                if fields == Some(&[]) {
                    return Err(format!("unexpected mapping for {}", self.path).into());
                }
                self.mapping(fields, depth)?;
            }
            Event::SequenceStart { .. } => {
                let start = self.path.len();
                for index in 0.. {
                    let event = self.next()?;
                    if matches!(event, Event::SequenceEnd { .. }) {
                        if index == 0 {
                            if fields.is_some() {
                                self.output.push_str(" []");
                            } else {
                                self.skip()?;
                            }
                        }
                        break;
                    }
                    self.path.push_str(&format!("[{index}]"));
                    if fields.is_some() {
                        self.line(depth);
                        self.output.push('-');
                    }
                    self.value(event, fields, depth + 1)?;
                    self.path.truncate(start);
                }
            }
            Event::Scalar { value, style, .. } => {
                if self.glinet
                    && self.path == "http.address"
                    && (style.is_single_quoted() || style.is_double_quoted())
                {
                    writeln!(
                        self.report,
                        "warning: GL.iNet Local Access may miss the web port when http.address is quoted. Use an unquoted address in the router YAML."
                    )?;
                }
                if fields.is_some() {
                    self.output.push(' ');
                    match style {
                        ScalarStyle::Plain { implicit: true, .. } => self.output.push_str("null"),
                        ScalarStyle::Plain { .. }
                            if value
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"._+-~".contains(&c)) =>
                        {
                            self.output.push_str(&value)
                        }
                        _ => self.output.push_str(&serde_json::to_string(&value)?),
                    }
                } else {
                    self.skip()?;
                }
            }
            _ => return Err(INVALID.into()),
        }
        if self.output.len() as u64 > MAX_CONFIG {
            return Err("partial configuration exceeds 2 MiB".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;

    const BASE: &str = "dns: {upstream_dns: ['127.0.0.1:5353']}\n";

    #[test]
    fn keeps_supported_fields_and_reports_only_skipped_paths() {
        let input = r#"
schema_version: 35
dns:
  upstream_dns: ["127.0.0.1:5353"]
  enable_dnssec: true
  pending_requests: {enabled: true}
http: {address: "127.0.0.1:3000", doh: {routes: [secret-route, another]}}
users: [{name: admin, password: hash, extra: secret-token}]
filters: [{id: 2, name: "Deny", url: list, enabled: true, extra: 3}]
whitelist_filters: [{id: 3, url: allow, enabled: false, extra: 4}]
filtering: {safe_search: {enabled: true}, blocking_mode: nxdomain}
clients:
  runtime_sources: {}
  persistent:
    - name: A
      ids: [192.0.2.1]
      uid: unique
      skip: []
    - {name: B, ids: ["::1"], use_global_blocked_services: true, skip: null}
tls: {certificate_chain: "secret-key"}
user_rules:
  - 000123
  - 'false'
  - |-
    ||пример.test^
    @@||ok.test^
  - "a: b # literal"
"#;
        let mut report = Vec::new();
        let output = project(input, &mut report).unwrap().unwrap();
        let actual = parse(&output).unwrap();
        let expected = parse(
            r#"
schema_version: 35
dns: {upstream_dns: ["127.0.0.1:5353"], enable_dnssec: true}
http: {address: "127.0.0.1:3000"}
users: [{name: admin, password: hash}]
filters: [{id: 2, name: "Deny", url: list, enabled: true}]
whitelist_filters: [{id: 3, url: allow, enabled: false}]
filtering: {blocking_mode: nxdomain}
clients:
  persistent:
    - {name: A, ids: [192.0.2.1], uid: unique}
    - {name: B, ids: ["::1"], use_global_blocked_services: true}
user_rules: ["000123", "false", "||пример.test^\n@@||ok.test^", "a: b # literal"]
"#,
        )
        .unwrap();
        assert!(actual == expected);
        assert!(!output.contains("secret"));
        assert_eq!(
            String::from_utf8(report).unwrap(),
            "\
skipped dns.pending_requests.enabled
skipped http.doh.routes[0]
skipped http.doh.routes[1]
skipped users[0].extra
skipped filters[0].extra
skipped whitelist_filters[0].extra
skipped filtering.safe_search.enabled
skipped clients.runtime_sources
skipped clients.persistent[0].skip
skipped clients.persistent[1].skip
skipped tls.certificate_chain
Review skipped settings before starting Adwardo (11 total).\n"
        );
    }

    #[test]
    fn supported_input_stays_byte_exact_and_failing_reports_stop_import() {
        let mut report = Vec::new();
        assert!(
            project(&format!("# header\n{BASE}"), &mut report)
                .unwrap()
                .is_none()
        );
        assert!(report.is_empty());
        let raw = format!("{BASE}tls: {{enabled: false}}\n");
        assert!(project(&raw, &mut [0u8; 2][..]).is_err());
    }

    #[test]
    fn rejects_ambiguous_documents_and_invalid_supported_data() {
        for extra in [
            "dns: {port: 53}",
            "x: {bad: 1, bad: 2}",
            "filters: [",
            "x: &anchor [secret]\ny: *anchor",
            "x: !bad secret",
            "---\nx: 1",
            r#""key\ninjection": secret"#,
            "user_rules: [{hidden: value}]",
        ] {
            assert!(
                project(&format!("{BASE}{extra}"), std::io::sink()).is_err(),
                "{extra}"
            );
        }
        let nested = format!("{BASE}x: {}0{}", "[".repeat(60), "]".repeat(60));
        assert!(project(&nested, std::io::sink()).is_err());
        let raw = r#"{"x":0,"dns":{"upstream_dns":["127.0.0.1:5353"],"port":"bad"}}"#;
        let output = project(raw, std::io::sink()).unwrap().unwrap();
        assert!(parse(&output).is_err());
    }
}
