//! Adapter for the optional Home Assistant control requests. Only translate
//! to native edits here. The normal single writer validates and publishes them.
use std::collections::BTreeMap;

use super::{EditError, List, persistence, token, visible_name};
use crate::config::Prepared;
use crate::history::Settings;
use EditError::{Conflict, Invalid};
use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const ALIAS: &str = "https://filters.invalid/";

fn alias(url: &str) -> String {
    format!("{ALIAS}{}", token(persistence::revision(url)))
}

#[derive(Default)]
pub(crate) struct Catalog {
    hours: u32,
    history: Settings,
    lists: Vec<Entry>,
}

// One entry per source, only when compatibility is on. Never cache or
// serialize subscription credentials, local paths or custom rules here.
#[derive(Serialize)]
struct Entry {
    id: u64,
    url: String,
    name: String,
    enabled: bool,
    #[serde(skip)]
    allow: bool,
}

impl Catalog {
    pub(in crate::config) fn new(
        hours: u32,
        history: Settings,
        blocks: &[List],
        allows: &[List],
    ) -> Self {
        let lists = blocks
            .iter()
            .chain(allows)
            .enumerate()
            .map(|(i, list)| Entry {
                id: list.id,
                url: alias(&list.url),
                name: visible_name(list).into(),
                enabled: list.enabled,
                allow: i >= blocks.len(),
            })
            .collect();
        Self {
            hours,
            history,
            lists,
        }
    }

    pub(crate) fn query_log(&self) -> Value {
        json!({
            "enabled": self.history.queries != 0,
            "interval": self.history.max_age_seconds * 1000,
            "anonymize_client_ip": false, "ignored": []
        })
    }

    pub(crate) fn status(&self, live: &Prepared) -> Result<Bytes, EditError> {
        #[derive(Serialize)]
        struct ListStatus<'a> {
            #[serde(flatten)]
            source: &'a Entry,
            rules_count: u64,
        }
        #[derive(Serialize)]
        struct Status<'a> {
            enabled: bool,
            interval: u32,
            filters: Vec<ListStatus<'a>>,
            whitelist_filters: Vec<ListStatus<'a>>,
        }

        // Avoid allocating a JSON object and duplicating both strings per source.
        let counts: BTreeMap<_, _> = live
            .engine
            .stats()
            .map_err(|_| EditError::Storage)?
            .into_iter()
            .map(|s| (s.id, s.counts.accepted))
            .collect();
        let mut status = Status {
            enabled: live.policy.filtering,
            interval: self.hours,
            filters: Vec::new(),
            whitelist_filters: Vec::new(),
        };
        for source in &self.lists {
            let rules_count = if source.enabled {
                counts.get(&source.id).copied().unwrap_or(0)
            } else {
                0
            };
            let dst = if source.allow {
                &mut status.whitelist_filters
            } else {
                &mut status.filters
            };
            dst.push(ListStatus {
                source,
                rules_count,
            });
        }
        serde_json::to_vec(&status)
            .map(Bytes::from)
            .map_err(|_| EditError::Storage)
    }

    fn index(&self, url: &str, allow: bool) -> Result<usize, EditError> {
        let key = if url.starts_with(ALIAS) {
            url.to_owned()
        } else {
            alias(url)
        };
        let mut matches = self
            .lists
            .iter()
            .enumerate()
            .filter(|(_, l)| l.allow == allow && l.url == key);
        let (index, _) = matches.next().ok_or(Invalid)?;
        if matches.next().is_some() {
            return Err(Conflict);
        }
        Ok(index)
    }

    pub(crate) fn patch(
        &self,
        action: Action,
        body: &[u8],
        revision: String,
    ) -> Result<Bytes, EditError> {
        let mut patch = match action {
            Action::Protection => {
                let Protection { enabled, duration } = parse(body)?;
                // Never turn a requested timed pause into an indefinite one.
                if duration != 0 {
                    return Err(Invalid);
                }
                json!({"protection_enabled": enabled})
            }
            Action::Filtering => {
                let Filtering { enabled, interval } = parse(body)?;
                if interval != self.hours {
                    return Err(Invalid);
                }
                json!({"filtering_enabled": enabled})
            }
            Action::QueryLog => {
                let log: QueryLog = parse(body)?;
                if log.interval != self.history.max_age_seconds * 1000
                    || log.anonymize_client_ip
                    || !log.ignored.is_empty()
                    || log.ignored_enabled
                {
                    return Err(Invalid);
                }
                let queries = match (log.enabled, self.history.queries) {
                    (false, _) => 0,
                    (true, 0) => 1024,
                    (true, n) => n,
                };
                json!({"history": {"queries": queries}})
            }
            Action::Add => {
                let Add {
                    name,
                    url,
                    whitelist,
                } = parse(body)?;
                if url.starts_with(ALIAS) {
                    return Err(Invalid);
                }
                json!({"source":{"action":"add","name":name,"url":url,"allowlist":whitelist}})
            }
            Action::Remove => {
                let Remove { url, whitelist } = parse(body)?;
                json!({"source":{"action":"remove","index":self.index(&url, whitelist)?}})
            }
            Action::Update => {
                let Update {
                    url,
                    whitelist,
                    data,
                } = parse(body)?;
                let index = self.index(&url, whitelist)?;
                if data.url != url {
                    return Err(Invalid);
                }
                let mut source = json!({"action":"update", "index":index, "enabled":data.enabled});
                if data.name != self.lists[index].name {
                    source["name"] = data.name.into();
                }
                json!({"source": source})
            }
            Action::Status => return Err(Invalid),
        };
        patch["revision"] = revision.into();
        Ok(patch.to_string().into())
    }
}

pub(crate) enum Action {
    Status,
    Protection,
    Filtering,
    QueryLog,
    Add,
    Update,
    Remove,
}

pub(crate) fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, EditError> {
    if body.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Invalid);
    }
    serde_json::from_slice(body).map_err(|_| Invalid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Protection {
    enabled: bool,
    #[serde(default)]
    duration: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filtering {
    enabled: bool,
    interval: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryLog {
    enabled: bool,
    interval: u32,
    anonymize_client_ip: bool,
    ignored: Vec<String>,
    #[serde(default)]
    ignored_enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Add {
    name: String,
    url: String,
    whitelist: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Remove {
    url: String,
    whitelist: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    url: String,
    whitelist: bool,
    data: Source,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    name: String,
    url: String,
    enabled: bool,
}
