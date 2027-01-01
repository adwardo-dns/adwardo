//! Native dashboard endpoints, also used through the protected router proxy.
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;

use adwardo_filter::{DnsDecision, ListKind, RecordType};
use hyper::{Method, Request, StatusCode, body::Bytes, header::IF_MATCH};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Context, Operation, Result, Route};
use crate::config::{self, EditError, Prepared};

/// Explicit allowlist for the shared dashboard. Additional native routes
/// should only be exposed through a router after reviewing their access rules.
pub fn dashboard_methods(path: &str) -> Option<&'static str> {
    Some(match path {
        "/api/v1/access" => "GET, PUT",
        "/api/v1/settings" => "GET, PATCH",
        "/api/v1/filters" | "/api/v1/clients" | "/api/v1/status" | "/api/v1/stats" => "GET",
        "/api/v1/filters/refresh" | "/api/v1/filters/test" => "POST",
        "/api/v1/queries" | "/api/v1/stats/history" => "GET, DELETE",
        _ => return None,
    })
}

pub(super) fn route<B>(ctx: &Context, req: &Request<B>, path: &str) -> Route {
    let policy = ctx.policy;
    match (req.method(), path) {
        (&Method::PUT, "/api/v1/access") => Route::Command(Operation::Access {
            revision: req.headers().get(IF_MATCH).cloned(),
        }),
        (&Method::GET, "/api/v1/settings") => Route::Command(Operation::ReadSettings),
        (&Method::GET, "/api/v1/clients") => Route::Command(Operation::Clients),
        (&Method::PATCH, "/api/v1/settings") => Route::Command(Operation::UpdateSettings),
        (&Method::GET, "/api/v1/filters") => Route::Command(Operation::Filters),
        (&Method::POST, "/api/v1/filters/refresh") => Route::Command(Operation::Refresh),
        (&Method::POST, "/api/v1/filters/test") => Route::Command(Operation::TestRule),
        (&Method::GET, "/api/v1/status") => Route::json(json!({
            "version": env!("CARGO_PKG_VERSION"), "start_time_ms": ctx.start_time,
            "dns_listeners": ctx.bind.dns, "protection_enabled": policy.protection,
            "filtering_enabled": policy.filtering, "agh_api": policy.agh.is_some(),
        })),
        (&Method::GET, "/api/v1/stats") => {
            let stats = ctx.stats;
            Route::json(json!({
                "queries": stats.queries.load(Relaxed), "blocked": stats.blocked.load(Relaxed),
                "cached": stats.cached.load(Relaxed), "rewritten": stats.rewritten.load(Relaxed),
                "failed": stats.failed.load(Relaxed), "elapsed_us": stats.elapsed_us.load(Relaxed)
            }))
        }
        (&Method::GET, "/api/v1/queries") => {
            let Some(page) = crate::history::Page::parse(req.uri().query()) else {
                return Route::Status(StatusCode::BAD_REQUEST);
            };
            Route::json(
                policy
                    .history
                    .as_ref()
                    .and_then(|h| h.queries(page))
                    .unwrap_or_else(|| json!({"enabled":false,"queries":[]})),
            )
        }
        (&Method::GET, "/api/v1/stats/history") => Route::json(
            policy
                .history
                .as_ref()
                .and_then(|h| h.stats())
                .unwrap_or_else(|| json!({"enabled":false,"hours":[]})),
        ),
        (&Method::DELETE, "/api/v1/queries" | "/api/v1/stats/history") => {
            if req.uri().query().is_some() {
                return Route::Status(StatusCode::BAD_REQUEST);
            }
            if let Some(history) = &policy.history {
                if path == "/api/v1/queries" {
                    history.clear_queries();
                } else {
                    history.clear_stats();
                }
            }
            Route::Status(StatusCode::NO_CONTENT)
        }
        (&Method::GET, "/api/v1/access") => Route::Data(policy.access_list.clone()),
        _ => dashboard_methods(path).map_or(Route::Status(StatusCode::NOT_FOUND), Route::Allow),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleTest {
    name: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    client: Option<IpAddr>,
}

pub(super) fn test_rule(live: &Prepared, body: &[u8]) -> Result<Bytes> {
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
    #[serde(flatten)]
    times: Option<config::ListTimes>,
}

#[derive(Serialize)]
struct Filters {
    lists: Vec<ActiveList>,
}

pub(super) fn filters(live: &Prepared) -> Result<Bytes> {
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
            times: live.list_times.get(&list.id).copied(),
        })
        .collect();
    serde_json::to_vec(&Filters { lists })
        .map(Bytes::from)
        .map_err(|_| EditError::Storage)
}
