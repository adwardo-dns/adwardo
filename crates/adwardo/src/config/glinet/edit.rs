//! Only edit fields the dashboard owns. The runtime view drops unknown fields
//! and localizes wildcard listeners, so it must never be serialized as the file.
mod rows;
#[cfg(test)]
mod tests;

use hyper::body::Bytes;
use ring::digest::Digest;

use super::{Subscription, decode, project};
use crate::config::{
    Client, Config, EditError, List, MAX_CONFIG, Paths, Platform, editor, persistence, read,
};
use EditError::{Conflict, Invalid, Storage};
use editor::Changes;

pub fn settings(paths: &Paths, expected: Digest, clients: bool) -> Result<Bytes, EditError> {
    let raw = read(&paths.config).map_err(|_| Storage)?;
    if persistence::revision(&raw).as_ref() != expected.as_ref() {
        return Err(Conflict);
    }
    let config = project(&raw, false, false).map_err(|_| Conflict)?;
    if clients {
        editor::client_output(config, expected)
    } else {
        editor::output(config, expected)
    }
}

struct Document {
    raw: String,
    subscriptions: Vec<Subscription>,
    changed: bool,
}

impl Document {
    fn patch(&mut self, section: &str, changes: Changes) -> Result<(), EditError> {
        self.changed |= !changes.0.is_empty();
        persistence::patch(&mut self.raw, section, changes.0)
    }

    fn update_client(&mut self, index: usize, old: &Client, new: &Client) -> Result<(), EditError> {
        let mut fields = Changes::default();
        macro_rules! compare {
            ($($field:ident),+) => {
                $(if old.$field != new.$field {
                    fields.record(stringify!($field), &new.$field)?;
                })+
            };
        }
        compare!(
            name,
            ids,
            tags,
            upstreams,
            upstreams_cache_enabled,
            upstreams_cache_size,
            use_global_settings,
            filtering_enabled
        );
        self.update("persistent", index, fields)
    }
}

impl editor::Rows for Document {
    fn source(
        &mut self,
        key: &'static str,
        lists: &[List],
        change: editor::SourceChange,
    ) -> Result<(), EditError> {
        use editor::SourceChange::*;
        match change {
            Added => {
                // Keep the AGH list record in its native format.
                #[derive(serde::Serialize)]
                struct Entry<'a> {
                    id: u64,
                    url: &'a str,
                    enabled: bool,
                    name: Option<&'a str>,
                }
                let list = lists.last().ok_or(Invalid)?;
                self.add(
                    key,
                    &Entry {
                        id: list.id,
                        url: &list.url,
                        enabled: list.enabled,
                        name: list.name.as_deref(),
                    },
                )?;
                self.subscriptions.push(Subscription {
                    id: list.id,
                    sha256: list.sha256.clone(),
                });
                Ok(())
            }
            Updated(index, fields) => self.update(key, index, fields),
            Removed(index, id) => {
                self.subscriptions.retain(|entry| entry.id != id);
                self.remove(key, index)
            }
        }
    }

    fn client(
        &mut self,
        clients: &[Client],
        change: editor::ClientChange<'_>,
    ) -> Result<(), EditError> {
        use editor::ClientChange::*;
        match change {
            Added => self.add("persistent", clients.last().ok_or(Invalid)?),
            Updated(index, old) => self.update_client(index, old, &clients[index]),
            Removed(index) => self.remove("persistent", index),
        }
    }
}

pub(in crate::config) fn patch(
    paths: &Paths,
    expected: Digest,
    body: &[u8],
) -> Result<Option<(Config, String)>, EditError> {
    let raw = persistence::current_file(Platform::GlInet, &paths.config, expected)?;
    let (mut config, extra) = decode(&raw, false, false).map_err(|_| Conflict)?;
    let mut doc = Document {
        raw,
        subscriptions: extra.subscriptions,
        changed: false,
    };
    let count = doc.subscriptions.len();
    let changes = editor::apply(&mut config, expected, body, &mut doc)?;
    let mut adwardo = Changes::default();
    for (name, mut fields) in changes {
        if name == "filtering"
            && let Some(value) = fields.0.remove("refresh_on_startup")
        {
            adwardo.0.insert("refresh_on_startup", value);
        }
        match name {
            "history" if !fields.0.is_empty() => adwardo.record("history", &config.history)?,
            "filtering" if config._schema == Some(14) => doc.patch("dns", fields)?,
            _ => doc.patch(name, fields)?,
        }
    }
    if doc.subscriptions.len() != count {
        adwardo.record("subscriptions", &doc.subscriptions)?;
    }
    doc.patch("adwardo", adwardo)?;
    if !doc.changed {
        return Ok(None);
    }
    let raw = doc.raw;
    if raw.len() as u64 > MAX_CONFIG {
        return Err(Invalid);
    }
    if project(&raw, false, false).map_err(|_| Conflict)? != config {
        return Err(Conflict);
    }
    Ok(Some((config, raw)))
}
