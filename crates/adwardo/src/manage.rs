//! Control requests join the same single writer as SIGHUP and timed updates.
use std::sync::{Arc, Weak};

use adwardo_dns::{Active, Resolver};
use hyper::body::Bytes;
use tokio::task::spawn_blocking;

use crate::api::{self, Command, Operation};
use crate::config::{self, EditError, Paths, Prepared};
use crate::control::Control;

pub async fn execute(
    operation: Operation,
    body: Bytes,
    paths: &Paths,
    current: &mut Arc<Prepared>,
    active: &Active,
    control: &Control,
    retired: &mut Weak<Resolver>,
) -> Result<Bytes, EditError> {
    let (mut next, raw, reply) = match operation.prepare(body, paths, current).await? {
        Command::Reply(bytes) => return Ok(bytes),
        Command::Access { revision, body } => {
            if let Some(expected) = revision {
                let actual = config::editor::token(current.revision.ok_or(EditError::ReadOnly)?);
                if expected != format!("\"{actual}\"") {
                    return Err(EditError::Conflict);
                }
            } else if paths.platform.require_access_revision() {
                return Err(EditError::Conflict);
            }
            crate::apply_access(paths.clone(), body, current, active, control, retired).await?;
            return Ok(Bytes::new());
        }
        Command::Settings(body) => {
            let paths = paths.clone();
            let live = current.clone();
            let expected = live.revision.ok_or(EditError::ReadOnly)?;
            let Some((next, raw)) =
                spawn_blocking(move || config::stage_edit(&paths, &live, &body))
                    .await
                    .map_err(|_| EditError::Storage)??
            else {
                return Ok(Bytes::new());
            };
            (next, Some((expected, raw)), Bytes::new())
        }
        Command::Refresh(kind) => {
            let paths = paths.clone();
            let live = current.clone();
            let (next, reply) = spawn_blocking(move || api::refresh(&paths, &live, kind))
                .await
                .map_err(|_| EditError::Storage)??;
            (next, None, reply)
        }
    };
    let resolver = crate::build_resolver(&next, &control.stats)
        .await
        .map_err(|_| EditError::Invalid)?;
    next.commit().await.map_err(|_| EditError::Storage)?;
    if let Some((expected, raw)) = raw {
        let destination = paths.clone();
        spawn_blocking(move || config::publish_edit(&destination, expected, &raw))
            .await
            .map_err(|_| EditError::Storage)??;
    }
    crate::publish(active, control, retired, resolver, &next);
    *current = Arc::new(next);
    Ok(reply)
}

#[cfg(test)]
mod tests;
