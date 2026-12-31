//! Optional AdGuard Home HTTP compatibility for automation clients.
mod catalog;

use std::sync::atomic::Ordering::Relaxed;

use adwardo_filter::ListKind;
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    header::{HeaderValue, IF_MATCH},
};
use serde::Deserialize;
use serde_json::json;

use super::{Command, Context, Operation, Result, Route};
use crate::config::{EditError, MAX_CONFIG, Prepared, editor::token};
pub(crate) use catalog::Catalog;
use catalog::{Patch, parse};

pub enum Action {
    Access(Option<HeaderValue>),
    Status,
    Patch(Patch),
    Refresh,
    Version,
}

pub(super) fn route<B>(ctx: &Context, catalog: &Catalog, req: &Request<B>, path: &str) -> Route {
    let action = match (req.method(), path) {
        (&Method::POST, "/control/access/set") => {
            Action::Access(req.headers().get(IF_MATCH).cloned())
        }
        (&Method::POST, "/control/filtering/refresh") => Action::Refresh,
        (&Method::GET, "/control/filtering/status") => Action::Status,
        (&Method::POST, "/control/protection") => Action::Patch(Patch::Protection),
        (&Method::POST, "/control/filtering/config") => Action::Patch(Patch::Filtering),
        (&Method::PUT, "/control/querylog/config/update") => Action::Patch(Patch::QueryLog),
        (&Method::POST, "/control/filtering/add_url") => Action::Patch(Patch::Add),
        (&Method::POST, "/control/filtering/set_url") => Action::Patch(Patch::Update),
        (&Method::POST, "/control/filtering/remove_url") => Action::Patch(Patch::Remove),
        (&Method::POST, "/control/version.json") => Action::Version,
        (&Method::GET, "/control/access/list") => {
            return Route::Data(ctx.policy.access_list.clone());
        }
        (&Method::GET, "/control/status") => {
            return Route::json(json!({
                "dns_addresses": ctx.bind.dns.iter().map(|addr| addr.ip()).collect::<Vec<_>>(),
                "dns_port": ctx.bind.dns[0].port(),
                "http_port": ctx.bind.http.map(|addr| addr.port()),
                "protection_enabled": ctx.policy.protection,
                "protection_disabled_duration": 0, "dhcp_available": false,
                "running": true, "version": concat!("v",env!("CARGO_PKG_VERSION")),
                "language": "en", "start_time": ctx.start_time
            }));
        }
        (&Method::GET, "/control/stats") => return stats(ctx.stats),
        (&Method::GET, "/control/querylog/config") => return Route::json(catalog.query_log()),
        (
            &Method::GET,
            "/control/parental/status"
            | "/control/safebrowsing/status"
            | "/control/safesearch/status",
        ) => return Route::json(json!({"enabled":false})),
        _ => {
            return Route::Allow(match path {
                "/control/access/set"
                | "/control/protection"
                | "/control/version.json"
                | "/control/filtering/config"
                | "/control/filtering/refresh"
                | "/control/filtering/add_url"
                | "/control/filtering/set_url"
                | "/control/filtering/remove_url" => "POST",
                "/control/querylog/config/update" => "PUT",
                "/control/filtering/status"
                | "/control/querylog/config"
                | "/control/parental/status"
                | "/control/safebrowsing/status"
                | "/control/safesearch/status"
                | "/control/status"
                | "/control/stats"
                | "/control/access/list" => "GET",
                _ => return Route::Status(StatusCode::NOT_FOUND),
            });
        }
    };
    Route::Command(Operation::Adguard(action))
}

fn stats(stats: &adwardo_dns::Stats) -> Route {
    let total = stats.queries.load(Relaxed);
    let avg = stats.elapsed_us.load(Relaxed) as f64 / total.max(1) as f64 / 1e6;
    Route::json(json!({
        "time_units": "hours",
        "num_dns_queries": total, "num_blocked_filtering": stats.blocked.load(Relaxed),
        "num_replaced_safebrowsing": 0, "num_replaced_safesearch": 0,
        "num_replaced_parental": 0, "avg_processing_time": avg,
        "top_queried_domains": [], "top_clients": [], "top_blocked_domains": [],
        "top_upstreams_responses": [], "top_upstreams_avg_time": [],
        "dns_queries": [], "blocked_filtering": [],
        "replaced_safebrowsing": [], "replaced_parental": [],
        "num_cached": stats.cached.load(Relaxed), "num_rewritten": stats.rewritten.load(Relaxed),
        "num_failed": stats.failed.load(Relaxed)
    }))
}

impl Action {
    pub(super) fn body_limit(&self) -> usize {
        match self {
            Self::Access(_) => MAX_CONFIG as usize,
            Self::Refresh | Self::Version => 1024,
            Self::Status => 0,
            Self::Patch(_) => 8192,
        }
    }

    pub(super) fn prepare(self, body: Bytes, live: &Prepared) -> Result<Command> {
        // The API can be disabled while the request body is still in flight.
        let catalog = live.policy.agh.as_deref().ok_or(EditError::Conflict)?;
        match self {
            Self::Access(revision) => Ok(Command::Access { revision, body }),
            Self::Status => catalog.status(live).map(Command::Reply),
            Self::Patch(action) => {
                let revision = token(live.revision.ok_or(EditError::ReadOnly)?);
                catalog
                    .patch(action, &body, revision)
                    .map(Command::Settings)
            }
            Self::Refresh => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Refresh {
                    whitelist: bool,
                }
                Ok(Command::Refresh(Some(
                    if parse::<Refresh>(&body)?.whitelist {
                        ListKind::Allow
                    } else {
                        ListKind::Block
                    },
                )))
            }
            Self::Version => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Version {
                    #[serde(default, rename = "recheck_now")]
                    _recheck: bool,
                }
                parse::<Version>(&body)?;
                // AGH's binary updater cannot install Adwardo releases.
                Ok(Command::Reply(Bytes::from_static(br#"{"disabled":true}"#)))
            }
        }
    }
}

pub(crate) fn refresh_reply(current: &Prepared, next: &Prepared, kind: ListKind) -> Result<Bytes> {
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
    Ok(json!({"updated":changed}).to_string().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config, vendors::Platform};

    #[tokio::test]
    async fn reload_can_disable_a_queued_compatibility_write() {
        let temp = tempfile::tempdir().unwrap();
        let (paths, _scratch) = Platform::Native
            .paths(temp.path().into(), None, None)
            .unwrap();
        let password = bcrypt::hash("fixture", 4).unwrap();
        let yaml = format!(
            "http: {{address: '127.0.0.1:3000', agh_api: true}}\nusers: [{{name: admin, password: '{password}'}}]\ndns: {{upstream_dns: ['127.0.0.1:5353']}}\n"
        );
        std::fs::write(&paths.config, &yaml).unwrap();
        let live = config::prepare(&paths, None).unwrap();
        let context = Context {
            bind: &live.bind,
            policy: &live.policy,
            stats: &adwardo_dns::Stats::default(),
            start_time: 0,
        };
        let path = "/control/access/set";
        let req = Request::post(path).body(()).unwrap();
        let Route::Command(queued) = context.route(&req, path) else {
            panic!("expected access edit")
        };
        std::fs::write(
            &paths.config,
            yaml.replace("agh_api: true", "agh_api: false"),
        )
        .unwrap();
        let next = std::sync::Arc::new(config::prepare(&paths, Some(&live)).unwrap());
        assert!(matches!(
            queued
                .prepare(Bytes::from_static(b"{}"), &paths, &next)
                .await,
            Err(EditError::Conflict)
        ));
    }
}
