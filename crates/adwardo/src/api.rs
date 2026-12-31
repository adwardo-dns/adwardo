//! HTTP adapters share the live policy snapshot and a single configuration writer.
pub mod adguard;
pub mod native;

use std::sync::Arc;

use adwardo_dns::Stats;
use adwardo_filter::ListKind;
use hyper::{Request, StatusCode, body::Bytes, header::HeaderValue};
use serde_json::Value;
use tokio::task::spawn_blocking;

use crate::config::{self, Bind, EditError, MAX_CONFIG, Paths, Policy, Prepared};

type Result<T> = std::result::Result<T, EditError>;

pub struct Context<'a> {
    pub bind: &'a Bind,
    pub stats: &'a Stats,
    pub start_time: u64,
    pub policy: &'a Policy,
}

pub enum Route {
    Status(StatusCode),
    Allow(&'static str),
    Data(Bytes),
    Command(Operation),
}

impl Route {
    fn json(value: Value) -> Self {
        Self::Data(value.to_string().into())
    }
}

impl Context<'_> {
    pub fn route<B>(&self, req: &Request<B>, path: &str) -> Route {
        if path.starts_with("/control/") {
            match self.policy.agh.as_deref() {
                Some(catalog) => adguard::route(self, catalog, req, path),
                None => Route::Status(StatusCode::NOT_FOUND),
            }
        } else {
            native::route(self, req, path)
        }
    }
}

/// Reserve queue space before reading the body. Translate against the latest
/// configuration once the writer has finished any earlier edits or reloads.
pub enum Operation {
    Access { revision: Option<HeaderValue> },
    ReadSettings,
    Clients,
    UpdateSettings,
    Filters,
    Refresh,
    TestRule,
    Adguard(adguard::Action),
}

impl Operation {
    pub fn body_limit(&self) -> usize {
        match self {
            Self::ReadSettings | Self::Clients | Self::Filters => 0,
            Self::TestRule | Self::Refresh => 1024,
            Self::Adguard(action) => action.body_limit(),
            Self::Access { .. } | Self::UpdateSettings => MAX_CONFIG as usize,
        }
    }

    pub async fn prepare(
        self,
        body: Bytes,
        paths: &Paths,
        live: &Arc<Prepared>,
    ) -> Result<Command> {
        let expected = live.revision.ok_or(EditError::ReadOnly)?;
        match self {
            Self::Access { revision } => Ok(Command::Access { revision, body }),
            Self::Adguard(action) => action.prepare(body, live),
            Self::UpdateSettings => Ok(Command::Settings(body)),
            Self::Refresh => {
                if !serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&body)
                    .is_ok_and(|object| object.is_empty())
                {
                    return Err(EditError::Invalid);
                }
                Ok(Command::Refresh(None))
            }
            Self::ReadSettings | Self::Clients => {
                let clients = matches!(self, Self::Clients);
                let paths = paths.clone();
                spawn_blocking(move || config::settings(&paths, expected, clients))
                    .await
                    .map_err(|_| EditError::Storage)?
                    .map(Command::Reply)
            }
            Self::Filters => native::filters(live).map(Command::Reply),
            Self::TestRule => {
                let live = live.clone();
                spawn_blocking(move || native::test_rule(&live, &body))
                    .await
                    .map_err(|_| EditError::Storage)?
                    .map(Command::Reply)
            }
        }
    }
}

/// Only native changes reach the configuration writer.
pub enum Command {
    Reply(Bytes),
    Access {
        revision: Option<HeaderValue>,
        body: Bytes,
    },
    Settings(Bytes),
    Refresh(Option<ListKind>),
}

pub fn refresh(
    paths: &Paths,
    live: &Prepared,
    kind: Option<ListKind>,
) -> Result<(Prepared, Bytes)> {
    let next = config::refresh_lists(paths, live, kind)?;
    let reply = match kind {
        None => Bytes::new(),
        Some(kind) => adguard::refresh_reply(live, &next, kind)?,
    };
    Ok((next, reply))
}
