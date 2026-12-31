//! The firmware proxy exposes protected dashboard assets and a pair of panel counters.
mod stats;
pub(super) use stats::Window;

use super::Target;
use crate::control::assets;
use adwardo_dns::Stats;
use http_body_util::Full;
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::json;

fn path(path: &str) -> &str {
    for prefix in ["/control/adwardo", "/adguardhome"] {
        if let Some(relative) = path.strip_prefix(prefix)
            && relative.starts_with('/')
        {
            return relative;
        }
    }
    path
}

// Only authenticated dashboard requests reach the shared API.
// Firmware statistics and static assets never enter the editor.
pub(super) async fn respond<'a, B>(
    req: &'a Request<B>,
    panel: &Window,
    stats: &Stats,
    authenticated: impl Future<Output = Result<(), StatusCode>>,
) -> Result<Target<'a>, hyper::http::Error> {
    let response = Response::builder().header(CACHE_CONTROL, "no-store");
    let path = path(req.uri().path());
    let asset = assets::panel(path);
    let dashboard = crate::api::native::dashboard_methods(path).is_some();
    if !dashboard && asset.is_none() && !matches!(path, "/control/stats" | "/control/stats_info") {
        return response
            .status(StatusCode::NOT_FOUND)
            .body(Full::default())
            .map(Target::Reply);
    }
    if !dashboard && req.method() != Method::GET {
        return response
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(ALLOW, "GET")
            .body(Full::default())
            .map(Target::Reply);
    }
    if let Err(status) = authenticated.await {
        return response
            .status(status)
            .body(Full::default())
            .map(Target::Reply);
    }
    if let Some(asset) = asset {
        return assets::serve(response, req.headers(), asset).map(Target::Reply);
    }
    if dashboard {
        // Browsers attach the router cookie automatically. Never accept simple
        // form submissions or cross-origin writes, even from a sibling port.
        if req.method() != Method::GET
            && (!req
                .headers()
                .get("sec-fetch-site")
                .is_some_and(|v| v == "same-origin")
                || !req.headers().get("x-adwardo").is_some_and(|v| v == "panel"))
        {
            return response
                .status(StatusCode::FORBIDDEN)
                .body(Full::default())
                .map(Target::Reply);
        }
        return Ok(Target::Api(path));
    }
    let value = if path == "/control/stats_info" {
        json!({"interval": panel.days})
    } else {
        panel.sample(stats, true).unwrap()
    };
    response
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(value.to_string().into()))
        .map(Target::Reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::glinet::{
        authenticate,
        tests::{COOKIE_PAIR, NOW, check_record, fixture},
    };
    use crate::control::Reply;
    use http_body_util::BodyExt;
    use hyper::header::{AUTHORIZATION, COOKIE, WWW_AUTHENTICATE};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::Ordering::Relaxed;

    fn reply(target: Target<'_>) -> Option<Reply> {
        match target {
            Target::Reply(response) => Some(response),
            Target::Api(path) => {
                assert!(path.starts_with("/api/v1/"));
                None
            }
        }
    }

    #[tokio::test]
    async fn dashboard_checks_session_assets_and_same_origin_writes() {
        let panel = Window::new(1);
        let stats = Stats::default();
        let call = async |req: Request<()>| {
            respond(
                &req,
                &panel,
                &stats,
                authenticate(req.headers(), |value| value == "F1_x-y"),
            )
            .await
            .map(reply)
            .unwrap()
        };
        for path in [
            "/",
            "/ui.css",
            "/ui.js",
            "/adguardhome/",
            "/control/adwardo/",
            "/api/v1/settings",
        ] {
            let reply = call(Request::get(path).body(()).unwrap()).await.unwrap();
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
            let reply = call(
                Request::get(path)
                    .header(COOKIE, COOKIE_PAIR)
                    .body(())
                    .unwrap(),
            )
            .await;
            if path == "/api/v1/settings" {
                assert!(reply.is_none());
                continue;
            }
            let reply = reply.unwrap();
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
            assert!(
                reply.headers()["content-security-policy"]
                    .to_str()
                    .unwrap()
                    .contains("frame-ancestors 'none'")
            );
            if path.ends_with('/') {
                let bytes = reply.into_body().collect().await.unwrap().to_bytes();
                let page = std::str::from_utf8(&bytes).unwrap();
                for marker in ["data-glinet", "./ui.js", "./ui.css", "Router settings"] {
                    assert!(page.contains(marker), "missing {marker}");
                }
            }
        }
        for (method, path) in [
            ("PATCH", "/api/v1/settings"),
            ("PUT", "/api/v1/access"),
            ("DELETE", "/api/v1/queries"),
            ("POST", "/adguardhome/api/v1/filters/refresh"),
        ] {
            let request = || Request::builder().method(method).uri(path);
            let signed = || request().header(COOKIE, COOKIE_PAIR);
            let origin = "sec-fetch-site";
            let marker = "x-adwardo";
            for req in [
                signed(),
                signed().header(origin, "same-origin"),
                signed().header(marker, "panel"),
                signed().header(marker, "panel").header(origin, "same-site"),
                signed()
                    .header(marker, "panel")
                    .header(origin, "cross-site"),
            ] {
                assert_eq!(
                    call(req.body(()).unwrap()).await.unwrap().status(),
                    StatusCode::FORBIDDEN
                );
            }
            let same = || {
                request()
                    .header(origin, "same-origin")
                    .header(marker, "panel")
            };
            assert_eq!(
                call(same().body(()).unwrap()).await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
            assert!(
                call(same().header(COOKIE, COOKIE_PAIR).body(()).unwrap())
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn panel_stats_require_a_current_session_on_every_request() {
        let (tmp, dir, uid) = fixture();
        let path = tmp.path().join("gl_token_F1_x-y");
        let bytes = [NOW.to_ne_bytes(), [9; 4]].concat();
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let panel = Window::new(1);
        let stats = Stats::default();
        stats.queries.store(2, Relaxed);
        stats.blocked.store(1, Relaxed);
        let call = |req: Request<()>| {
            let dir = dir.try_clone().unwrap();
            let panel = &panel;
            let stats = &stats;
            async move {
                let check =
                    authenticate(req.headers(), move |value| check_record(&dir, uid, value));
                respond(&req, panel, stats, check)
                    .await
                    .map(|target| reply(target).unwrap())
            }
        };
        let get = |path: &str| {
            Request::get(path)
                .header(COOKIE, COOKIE_PAIR)
                .body(())
                .unwrap()
        };
        for req in [
            Request::get("/control/stats").body(()).unwrap(),
            Request::get("/control/stats")
                .header(AUTHORIZATION, "Basic Zm9vOmJhcg==")
                .body(())
                .unwrap(),
            Request::get("/control/stats")
                .header(COOKIE, "Admin-Token=missing")
                .body(())
                .unwrap(),
        ] {
            let reply = call(req).await.unwrap();
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
        }
        for path in [
            "/panel.html",
            "/api/v1/accounts",
            "/control/access/list",
            "/control/stats/",
        ] {
            assert_eq!(
                call(get(path)).await.unwrap().status(),
                StatusCode::NOT_FOUND
            );
        }
        for path in ["/control/stats", "/control/stats_info"] {
            let mut req = get(path);
            *req.method_mut() = Method::POST;
            let reply = call(req).await.unwrap();
            assert_eq!(reply.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(reply.headers()[ALLOW], "GET");
        }
        async fn data(reply: Reply) -> serde_json::Value {
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&bytes).unwrap()
        }
        let info = data(call(get("/control/stats_info?_=1")).await.unwrap()).await;
        assert_eq!(info, json!({"interval": 1}));
        let stats = data(call(get("/control/stats?_=2")).await.unwrap()).await;
        assert_eq!(stats["time_units"], "hours");
        for (field, total) in [("dns_queries", 2), ("blocked_filtering", 1)] {
            let series = stats[field].as_array().unwrap();
            assert_eq!(series.len(), 24);
            assert_eq!(
                series.iter().map(|n| n.as_u64().unwrap()).sum::<u64>(),
                total
            );
            assert_eq!(stats[format!("num_{field}")], total);
        }
        assert_eq!(stats["top_clients"], json!([]));
        assert_eq!(stats["top_queried_domains"], json!([]));
        assert_eq!(fs::read(&path).unwrap(), bytes);

        // A previous success must not outlive a change in the record's permissions.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
        for route in ["/control/stats", "/control/stats_info"] {
            let reply = call(get(route)).await.unwrap();
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
            assert!(
                reply
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        for (stamp, expected) in [
            (NOW, StatusCode::OK),
            (NOW - 3600, StatusCode::UNAUTHORIZED),
            (NOW, StatusCode::OK),
        ] {
            fs::write(&path, stamp.to_ne_bytes()).unwrap();
            for route in ["/control/stats", "/control/stats_info"] {
                assert_eq!(call(get(route)).await.unwrap().status(), expected);
            }
        }
        fs::remove_file(path).unwrap();
        for route in ["/control/stats", "/control/stats_info"] {
            assert_eq!(
                call(get(route)).await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
        }
    }
}
