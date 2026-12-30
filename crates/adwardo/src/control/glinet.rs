//! The firmware proxy also forwards anonymous requests. Verify each request
//! against the router's own record so logout takes effect immediately.
#[cfg(any(test, target_os = "linux"))]
use std::{fs::File, io, os::unix::fs::MetadataExt, time::SystemTime};

use http_body_util::Full;
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderMap};
use hyper::{Method, Request, Response, StatusCode};
use rustdns::Stats;
#[cfg(any(test, target_os = "linux"))]
use rustix::fs::{Mode, OFlags};
use serde_json::json;

use super::Reply;
use crate::panel::Window;

fn token(headers: &HeaderMap) -> Option<&str> {
    let mut found = None;
    for cookies in headers.get_all(COOKIE) {
        for pair in cookies.to_str().ok()?.split(';') {
            let (name, value) = pair.trim_start().split_once('=')?;
            if name.is_empty() || name.contains([' ', '\t', ',']) || value.contains(',') {
                return None;
            }
            if name == "Admin-Token" {
                if found.is_some()
                    || !(1..=128).contains(&value.len())
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

#[cfg(not(target_os = "linux"))]
pub(super) fn verify(_: &str) -> bool {
    false
}

#[cfg(target_os = "linux")]
pub(super) fn verify(token: &str) -> bool {
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let Ok(dir) = rustix::fs::open("/tmp", flags, Mode::empty()) else {
        return false;
    };
    let tmpfs = rustix::fs::fstatfs(&dir).is_ok_and(|s| s.f_type == 0x0102_1994);
    if !tmpfs {
        return false;
    }
    fresh(&File::from(dir), 0, token, SystemTime::now()).unwrap_or(false)
}

#[cfg(any(test, target_os = "linux"))]
fn fresh(dir: &File, owner: u32, token: &str, now: SystemTime) -> io::Result<bool> {
    use std::io::Read;

    let parent = dir.metadata()?;
    if !parent.is_dir()
        || parent.uid() != owner
        || (parent.mode() & 0o022 != 0 && parent.mode() & 0o1000 == 0)
    {
        return Ok(false);
    }

    // O_PATH lets us reject devices and pipes without opening them for I/O.
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    let access = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY;
    let record = File::from(rustix::fs::openat(
        dir,
        format!("gl_token_{token}"),
        access | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let info = record.metadata()?;
    if !info.is_file()
        || info.dev() != parent.dev()
        || info.uid() != owner
        || info.nlink() != 1
        // Spitz Plus 4.10.0 uses 0644. Only the owner may write the record.
        || !matches!(info.mode() & 0o7777, 0o400 | 0o600 | 0o644)
    {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    let record = {
        // Reopen the pinned inode, never a second lookup in the shared directory.
        use std::os::fd::AsRawFd;
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOATIME;
        File::from(rustix::fs::open(
            format!("/proc/self/fd/{}", record.as_raw_fd()),
            flags,
            Mode::empty(),
        )?)
    };
    let mut bytes = [0; 4];
    (&record).read_exact(&mut bytes)?;
    let stamp = u32::from_ne_bytes(bytes);
    Ok(stamp != 0
        && now
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|time| time.as_secs().checked_sub(u64::from(stamp)))
            .is_some_and(|age| age < 3600))
}

pub(super) fn path(path: &str) -> &str {
    for prefix in ["/control/adwardo", "/control/rustguard", "/adguardhome"] {
        if let Some(relative) = path.strip_prefix(prefix)
            && relative.starts_with('/')
        {
            return relative;
        }
    }
    path
}

// None delegates an authenticated dashboard request to the shared handler.
// Firmware statistics and static assets never enter the editor.
pub(super) async fn respond<B>(
    req: &Request<B>,
    panel: &Window,
    days: u8,
    stats: &Stats,
    verify: impl FnOnce(&str) -> bool + Send + 'static,
) -> Result<Option<Reply>, hyper::http::Error> {
    let response = Response::builder().header(CACHE_CONTROL, "no-store");
    let path = path(req.uri().path());
    let asset = super::assets::panel(path);
    let dashboard = matches!(
        path,
        "/api/v1/status"
            | "/api/v1/stats"
            | "/api/v1/stats/history"
            | "/api/v1/queries"
            | "/api/v1/settings"
            | "/api/v1/access"
            | "/api/v1/clients"
            | "/api/v1/filters"
            | "/api/v1/filters/test"
            | "/api/v1/filters/refresh"
    );
    if !dashboard && asset.is_none() && !matches!(path, "/control/stats" | "/control/stats_info") {
        return response
            .status(StatusCode::NOT_FOUND)
            .body(Full::default())
            .map(Some);
    }
    if !dashboard && req.method() != Method::GET {
        return response
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(ALLOW, "GET")
            .body(Full::default())
            .map(Some);
    }
    let valid = match token(req.headers()).map(str::to_owned) {
        Some(token) => tokio::task::spawn_blocking(move || verify(&token))
            .await
            .unwrap_or(false),
        None => false,
    };
    if !valid {
        return response
            .status(StatusCode::UNAUTHORIZED)
            .body(Full::default())
            .map(Some);
    }
    if let Some(asset) = asset {
        return super::assets::serve(response, req.headers(), asset).map(Some);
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
                .map(Some);
        }
        return Ok(None);
    }
    let value = if path == "/control/stats_info" {
        json!({"interval": days})
    } else {
        panel.sample(stats, true).unwrap()
    };
    response
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(value.to_string().into()))
        .map(Some)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::Ordering::Relaxed;
    use std::time::{Duration, UNIX_EPOCH};

    use http_body_util::BodyExt;
    use hyper::header::{AUTHORIZATION, HeaderValue, WWW_AUTHENTICATE};

    use super::*;

    const NOW: u32 = 1_800_000_000;
    const COOKIE_PAIR: &str = "Admin-Token=F1_x-y";

    fn fixture() -> (tempfile::TempDir, File, u32) {
        let tmp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let dir = File::open(tmp.path()).unwrap();
        let uid = dir.metadata().unwrap().uid();
        (tmp, dir, uid)
    }

    #[test]
    fn exactly_one_safe_admin_cookie() {
        let mut headers = HeaderMap::new();
        for invalid in [
            "admin-token=abc",
            "Admin-Token",
            "Admin-Token=",
            "Admin-Token =abc",
            "Admin-Token=abc; Admin-Token=abc",
            "Admin-Token=abc, Admin-Token=b",
            "Admin-Token=../../foo",
            "Admin-Token=a%2fb",
            "Admin-Token=a b",
            "Admin-Token=\"abc\"",
            &format!("Admin-Token={}", "a".repeat(129)),
        ] {
            headers.insert(COOKIE, invalid.parse().unwrap());
            assert_eq!(token(&headers), None);
        }
        headers.insert(
            COOKIE,
            HeaderValue::from_static("lang=en; Admin-Token=F1_x-y; page=one"),
        );
        assert_eq!(token(&headers), Some("F1_x-y"));
        headers.append(COOKIE, HeaderValue::from_static(COOKIE_PAIR));
        assert_eq!(token(&headers), None);
        headers.insert(
            COOKIE,
            HeaderValue::from_bytes(b"Admin-Token=a\xff").unwrap(),
        );
        assert_eq!(token(&headers), None);
    }

    #[test]
    fn record_requires_a_trusted_file_and_fresh_timestamp() {
        let (tmp, dir, uid) = fixture();
        let path = tmp.path().join("gl_token_test");
        let now = UNIX_EPOCH + Duration::from_secs(u64::from(NOW));
        let valid = || fresh(&dir, uid, "test", now).unwrap_or(false);
        assert!(!valid());
        fs::write(&path, [1, 2, 3]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!valid());
        for (stamp, expected) in [
            (0, false),
            (NOW + 1, false),
            (NOW - 3600, false),
            (NOW - 3599, true),
            (NOW, true),
        ] {
            fs::write(&path, stamp.to_ne_bytes()).unwrap();
            assert_eq!(valid(), expected);
        }
        assert!(!fresh(&dir, uid ^ 1, "test", now).unwrap());
        assert!(!fresh(&dir, uid, "test", UNIX_EPOCH - Duration::from_secs(1)).unwrap());
        for mode in [0o400, 0o600, 0o644] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(valid(), "rejected {mode:04o}");
        }
        for mode in [
            0o640, 0o604, 0o620, 0o602, 0o664, 0o646, 0o666, 0o700, 0o1644,
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(!valid(), "accepted {mode:04o}");
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o770)).unwrap();
        assert!(!valid());
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o1770)).unwrap();
        assert!(valid());
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let other = tmp.path().join("other");
        fs::hard_link(&path, &other).unwrap();
        assert!(!valid());
        fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
        assert!(!valid());
        fs::remove_file(&path).unwrap();
        rustix::fs::mkfifoat(&dir, "gl_token_test", Mode::RUSR | Mode::WUSR).unwrap();
        assert!(!valid());
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!valid());
    }

    #[tokio::test]
    async fn dashboard_checks_session_assets_and_same_origin_writes() {
        let panel = Window::new(1);
        let stats = Stats::default();
        let call = async |req: Request<()>| {
            respond(&req, &panel, 1, &stats, |value| value == "F1_x-y")
                .await
                .unwrap()
        };
        for path in [
            "/",
            "/ui.css",
            "/ui.js",
            "/adguardhome/",
            "/control/adwardo/",
            "/control/rustguard/",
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
        let call = |req| {
            let dir = dir.try_clone().unwrap();
            let panel = &panel;
            let stats = &stats;
            async move {
                respond(&req, panel, 1, stats, move |value| {
                    let now = UNIX_EPOCH + Duration::from_secs(u64::from(NOW));
                    fresh(&dir, uid, value, now).unwrap_or(false)
                })
                .await
                .map(Option::unwrap)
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
