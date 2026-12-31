//! Only edit fields the dashboard owns. The runtime view drops unknown fields
//! and localizes wildcard listeners, so it must never be serialized as the file.
mod rows;
#[cfg(test)]
mod tests;

use hyper::body::Bytes;
use ring::digest::Digest;

use super::{Subscription, decode, project};
use crate::config::{
    Client, EditError, List, MAX_CONFIG, Mode, Paths, Prepared, editor, load, persistence, read,
};
use EditError::{Conflict, Invalid, ReadOnly, Storage};
use editor::Changes;

fn current(paths: &Paths, expected: Digest) -> Result<String, EditError> {
    let path = &paths.config;
    if !paths.glinet || path.file_name().is_none_or(|name| name != "config.yaml") {
        return Err(ReadOnly);
    }
    persistence::current_file(path, expected, true)
}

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

pub(in crate::config) struct Document {
    raw: String,
    subscriptions: Vec<Subscription>,
    changed: bool,
}

impl Document {
    fn patch(&mut self, section: &str, changes: Changes) -> Result<(), EditError> {
        self.changed |= !changes.0.is_empty();
        persistence::patch(&mut self.raw, section, changes.0)
    }

    pub(in crate::config) fn add_source(
        &mut self,
        key: &str,
        list: &List,
        sha256: Option<&str>,
    ) -> Result<(), EditError> {
        // Keep the AGH list record in its native format.
        self.add(key, list)?;
        self.subscriptions.push(Subscription {
            id: list.id,
            sha256: sha256.map(str::to_owned),
        });
        Ok(())
    }

    pub(in crate::config) fn remove_source(
        &mut self,
        key: &str,
        index: usize,
        id: u64,
    ) -> Result<(), EditError> {
        self.subscriptions.retain(|entry| entry.id != id);
        self.remove(key, index)
    }

    pub(in crate::config) fn update_client(
        &mut self,
        index: usize,
        old: &Client,
        new: &Client,
    ) -> Result<(), EditError> {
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

pub fn edit(
    paths: &Paths,
    live: &Prepared,
    body: &[u8],
    access: bool,
) -> Result<Option<(Prepared, String)>, EditError> {
    let expected = live.revision.ok_or(ReadOnly)?;
    let raw = current(paths, expected)?;
    let (mut config, extra) = decode(&raw, false, false).map_err(|_| Conflict)?;
    let mut doc = Document {
        raw,
        subscriptions: extra.subscriptions,
        changed: false,
    };
    if access {
        doc.patch(
            "dns",
            Changes(persistence::apply_access(&mut config.dns, body)?),
        )?;
    } else {
        let count = doc.subscriptions.len();
        let changes = editor::apply(&mut config, expected, body, Some(&mut doc))?;
        let mut adwardo = Changes::default();
        for (name, fields) in changes {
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
    }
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
    let next = load(
        paths,
        config,
        Some(persistence::revision(&raw)),
        Some(live),
        None,
        Mode::Edit,
    )
    .map_err(|_| Invalid)?;
    Ok(Some((next, raw)))
}

pub fn publish(paths: &Paths, expected: Digest, raw: &str) -> Result<(), EditError> {
    persistence::publish_checked(&paths.config, raw, || {
        current(paths, expected)?;
        Ok(true)
    })
}
