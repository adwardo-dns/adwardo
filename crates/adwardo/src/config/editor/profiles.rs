//! Profile names and networks are returned only on the authenticated clients
//! page. Hidden upstreams and imported metadata never need a browser round trip.
use std::path::Path;

use hyper::body::Bytes;
use ring::digest::Digest;
use serde::{Deserialize, Serialize};

use super::{Changes, EditError, Field, Invalid, current, lines, token, visible};
use crate::config::{Client, Clients, glinet};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Filtering {
    Inherit,
    On,
    Off,
}

#[derive(Serialize)]
struct Profiles<'a> {
    revision: String,
    available_tags: &'static [&'static str],
    clients: Vec<Profile<'a>>,
}

#[derive(Serialize)]
struct Profile<'a> {
    name: &'a str,
    ids: &'a [String],
    tags: &'a [String],
    filtering: Filtering,
    upstreams: Option<&'a [String]>,
    upstreams_cache_enabled: bool,
    upstreams_cache_size: usize,
}

pub fn read(path: &Path, revision: Digest) -> Result<Bytes, EditError> {
    output(current(path, revision)?.1, revision)
}

pub(in crate::config) fn output(
    config: crate::config::Config,
    revision: Digest,
) -> Result<Bytes, EditError> {
    let clients = config
        .clients
        .persistent
        .iter()
        .map(|client| Profile {
            name: &client.name,
            ids: &client.ids,
            tags: &client.tags,
            filtering: if client.use_global_settings {
                Filtering::Inherit
            } else if client.filtering_enabled {
                Filtering::On
            } else {
                Filtering::Off
            },
            upstreams: visible(&client.upstreams),
            upstreams_cache_enabled: client.upstreams_cache_enabled,
            upstreams_cache_size: client.upstreams_cache_size,
        })
        .collect();
    serde_json::to_vec(&Profiles {
        revision: token(revision),
        available_tags: Clients::TAGS,
        clients,
    })
    .map(Bytes::from)
    .map_err(|_| EditError::Storage)
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Edit {
    Save {
        #[serde(default)]
        index: Field<usize>,
        name: String,
        ids: Vec<String>,
        tags: Vec<String>,
        filtering: Filtering,
        #[serde(default)]
        upstreams: Field<Vec<String>>,
        #[serde(default)]
        upstreams_cache_enabled: Field<bool>,
        #[serde(default)]
        upstreams_cache_size: Field<usize>,
    },
    Remove {
        index: usize,
    },
}

impl Edit {
    pub(super) fn apply(
        self,
        clients: &mut Vec<Client>,
        changes: &mut Changes,
        mut router: Option<&mut glinet::Document>,
    ) -> Result<(), EditError> {
        match self {
            Self::Remove { index } => {
                if index >= clients.len() {
                    return Err(Invalid);
                }
                clients.remove(index);
                if let Some(doc) = &mut router {
                    doc.remove("persistent", index)?;
                }
            }
            Self::Save {
                index,
                name,
                ids,
                tags,
                filtering,
                upstreams,
                upstreams_cache_enabled,
                upstreams_cache_size,
            } => {
                if name.trim().is_empty()
                    || name.chars().any(char::is_control)
                    || lines(&ids).is_none()
                {
                    return Err(Invalid);
                }
                let mut next = match index.0 {
                    Some(i) => clients.get(i).ok_or(Invalid)?.clone(),
                    None => Client::default(),
                };
                next.name = name;
                next.ids = ids;
                next.tags = tags;
                next.use_global_settings = matches!(filtering, Filtering::Inherit);
                if !next.use_global_settings {
                    next.filtering_enabled = matches!(filtering, Filtering::On);
                }
                if let Some(servers) = upstreams.0 {
                    if visible(&next.upstreams).is_none() || visible(&servers).is_none() {
                        return Err(Invalid);
                    }
                    next.upstreams = servers;
                }
                if let Some(enabled) = upstreams_cache_enabled.0 {
                    next.upstreams_cache_enabled = enabled;
                }
                if let Some(bytes) = upstreams_cache_size.0 {
                    next.upstreams_cache_size = bytes;
                }
                // The normal client builder checks network overlap, tags and
                // the resolver budget for the complete candidate before save.
                if let Some(i) = index.0 {
                    if clients[i] == next {
                        return Ok(());
                    }
                    if let Some(doc) = &mut router {
                        doc.update_client(i, &clients[i], &next)?;
                    }
                    clients[i] = next;
                } else {
                    if let Some(doc) = &mut router {
                        doc.add("persistent", &next)?;
                    }
                    clients.push(next);
                }
            }
        }
        if router.is_none() {
            changes.record("persistent", clients)?;
        }
        Ok(())
    }
}
