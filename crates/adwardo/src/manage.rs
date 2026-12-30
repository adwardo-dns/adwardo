//! Control requests join the same single writer as SIGHUP and timed updates.
use std::net::IpAddr;
use std::sync::{Arc, Weak};

use hyper::body::Bytes;
use rustdns::{Active, Resolver};
use rustfilter::{DnsDecision, ListKind, RecordType};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::task::spawn_blocking;

use crate::config::editor::agh::{self, Action};
use crate::config::{self, EditError, Paths, Prepared};
use crate::control::{Control, Operation};

type Result<T> = std::result::Result<T, EditError>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleTest {
    name: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    client: Option<IpAddr>,
}

fn test_rule(live: &Prepared, body: &[u8]) -> Result<Bytes> {
    let test: RuleTest = serde_json::from_slice(body).map_err(|_| EditError::Invalid)?;
    let kind: RecordType = test
        .kind
        .as_deref()
        .unwrap_or("A")
        .parse()
        .map_err(|_| EditError::Invalid)?;
    let ip = test
        .client
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let decision = live
        .settings
        .clients
        .check_filter(&live.engine, ip, &test.name, kind)
        .map_err(|_| EditError::Invalid)?;
    let result = match decision {
        DnsDecision::None => "none",
        DnsDecision::Allow => "allow",
        DnsDecision::Block(_) => "block",
        DnsDecision::Rewrite(_) => "rewrite",
    };
    Ok(
        json!({"decision":result, "protection_enabled":live.policy.protection})
            .to_string()
            .into(),
    )
}

#[derive(Serialize)]
struct ActiveList {
    #[serde(flatten)]
    key: config::editor::ListKey,
    kind: &'static str,
    bytes: u32,
    generation: u64,
    accepted: u64,
    invalid: u64,
    unsupported: u64,
}

#[derive(Serialize)]
struct Filters {
    lists: Vec<ActiveList>,
}

fn filters(live: &Prepared) -> Result<Bytes> {
    let lists = live
        .engine
        .stats()
        .map_err(|_| EditError::Storage)?
        .into_iter()
        .map(|list| ActiveList {
            key: list.id.into(),
            kind: match list.kind {
                ListKind::Block => "block",
                ListKind::Allow => "allow",
                ListKind::Custom => "custom",
            },
            bytes: list.bytes,
            generation: list.generation,
            accepted: list.counts.accepted,
            invalid: list.counts.invalid,
            unsupported: list.counts.unsupported,
        })
        .collect();
    serde_json::to_vec(&Filters { lists })
        .map(Bytes::from)
        .map_err(|_| EditError::Storage)
}

pub async fn execute(
    operation: Operation,
    body: Bytes,
    paths: &Paths,
    current: &mut Arc<Prepared>,
    active: &Active,
    control: &Control,
    retired: &mut Weak<Resolver>,
) -> Result<Bytes> {
    if let Operation::Access {
        via_agh,
        ref revision,
    } = operation
    {
        // The API can be disabled while the request body is still in flight.
        if via_agh && current.policy.agh.is_none() {
            return Err(EditError::Conflict);
        }
        if let Some(expected) = revision {
            let actual = config::editor::token(current.revision.ok_or(EditError::ReadOnly)?);
            if *expected != format!("\"{actual}\"") {
                return Err(EditError::Conflict);
            }
        }
        if !paths.glinet {
            crate::apply_access(
                paths.config.clone(),
                body,
                current,
                active,
                control,
                retired,
            )
            .await?;
            return Ok(Bytes::new());
        }
        if revision.is_none() {
            return Err(EditError::Conflict);
        }
    }
    let live = current.clone();
    let expected = live.revision.ok_or(EditError::ReadOnly)?;
    let destination = paths;
    let paths = paths.clone();
    let catalog = || live.policy.agh.as_deref().ok_or(EditError::Conflict);
    let mut reply = Bytes::new();
    let (mut next, raw) = match operation {
        Operation::Version => {
            catalog()?;
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Version {
                #[serde(default, rename = "recheck_now")]
                _recheck: bool,
            }
            agh::parse::<Version>(&body)?;
            // AGH's binary updater cannot install Adwardo releases.
            return Ok(Bytes::from_static(br#"{"disabled":true}"#));
        }
        Operation::Agh(Action::Status) => return catalog()?.status(&live),
        Operation::UpdateSettings | Operation::Access { .. } if paths.glinet => {
            let access = matches!(operation, Operation::Access { .. });
            let Some(edit) =
                spawn_blocking(move || config::overrides::edit(&paths, &live, &body, access))
                    .await
                    .map_err(|_| EditError::Storage)??
            else {
                return Ok(Bytes::new());
            };
            (edit.0, Some(edit.1))
        }
        Operation::UpdateSettings | Operation::Agh(_) => {
            let body = if let Operation::Agh(action) = operation {
                catalog()?.patch(action, &body, config::editor::token(expected))?
            } else {
                body
            };
            let Some((next, raw)) =
                spawn_blocking(move || config::stage_edit(&paths, &live, &body))
                    .await
                    .map_err(|_| EditError::Storage)??
            else {
                return Ok(Bytes::new());
            };
            (next, Some(raw))
        }
        Operation::Refresh { via_agh } => {
            let kind = if via_agh {
                catalog()?;
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Refresh {
                    whitelist: bool,
                }
                Some(if agh::parse::<Refresh>(&body)?.whitelist {
                    ListKind::Allow
                } else {
                    ListKind::Block
                })
            } else {
                if !serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&body)
                    .is_ok_and(|object| object.is_empty())
                {
                    return Err(EditError::Invalid);
                }
                None
            };
            let next = spawn_blocking(move || {
                if paths.glinet {
                    config::overrides::refresh(&paths, &live)
                } else {
                    config::refresh_lists(&paths, &live, kind)
                }
            })
            .await
            .map_err(|_| EditError::Storage)??;
            if let Some(kind) = kind {
                let old: std::collections::BTreeMap<_, _> = current
                    .engine
                    .stats()
                    .map_err(|_| EditError::Storage)?
                    .into_iter()
                    .map(|s| (s.id, s.generation))
                    .collect();
                let changed = next
                    .engine
                    .stats()
                    .map_err(|_| EditError::Storage)?
                    .iter()
                    .filter(|s| s.kind == kind && old.get(&s.id) != Some(&s.generation))
                    .count();
                reply = json!({"updated":changed}).to_string().into();
            }
            (next, None)
        }
        Operation::ReadSettings | Operation::Clients if paths.glinet => {
            let clients = matches!(operation, Operation::Clients);
            return spawn_blocking(move || config::overrides::settings(&paths, expected, clients))
                .await
                .map_err(|_| EditError::Storage)?;
        }
        Operation::ReadSettings => {
            return spawn_blocking(move || config::editor::read(&paths.config, expected))
                .await
                .map_err(|_| EditError::Storage)?;
        }
        Operation::Clients => {
            return spawn_blocking(move || config::editor::read_clients(&paths.config, expected))
                .await
                .map_err(|_| EditError::Storage)?;
        }
        Operation::Filters => return filters(&live),
        Operation::TestRule => {
            return spawn_blocking(move || test_rule(&live, &body))
                .await
                .map_err(|_| EditError::Storage)?;
        }
        Operation::Access { .. } => unreachable!(),
    };
    let resolver = crate::build_resolver(&next, &control.stats)
        .await
        .map_err(|_| EditError::Invalid)?;
    next.commit().await.map_err(|_| EditError::Storage)?;
    if let Some(raw) = raw {
        let destination = destination.clone();
        spawn_blocking(move || {
            if destination.glinet {
                config::overrides::publish(&destination, expected, &raw)
            } else {
                config::publish_edit(&destination.config, expected, &raw)
            }
        })
        .await
        .map_err(|_| EditError::Storage)??;
    }
    crate::publish(active, control, retired, resolver, &next);
    *current = Arc::new(next);
    Ok(reply)
}
