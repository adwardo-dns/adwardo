//! Deployment choices are made once, before loading a configuration.
mod glinet;

use std::path::{Path, PathBuf};

use adwardo_dns::Stats;
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode,
    header::{ALLOW, CACHE_CONTROL, SET_COOKIE, WWW_AUTHENTICATE},
};

use crate::auth::{Provider, local::User, session};
use crate::config::{self, Paths};
use crate::control::{Reply, assets};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Native,
    GlInet,
}

impl Platform {
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Native => config::FILE_NAME,
            Self::GlInet => "config.yaml",
        }
    }

    pub fn paths(
        self,
        work: PathBuf,
        config: Option<PathBuf>,
        scratch: Option<PathBuf>,
    ) -> crate::Result<(Paths, Option<tempfile::TempDir>)> {
        // The firmware work directory may be on flash. Keep the private snapshot
        // under /tmp on OpenWrt and retain it until every worker has stopped.
        let temporary = if self == Self::GlInet && scratch.is_none() {
            Some(tempfile::Builder::new().prefix("adwardo-gl-").tempdir()?)
        } else {
            None
        };
        let paths = Paths {
            platform: self,
            config: config.unwrap_or_else(|| work.join(self.file_name())),
            scratch: scratch
                .or_else(|| temporary.as_ref().map(|dir| dir.path().to_owned()))
                .unwrap_or_else(|| work.join(".adwardo")),
            work,
        };
        Ok((paths, temporary))
    }

    pub fn require_access_revision(self) -> bool {
        self == Self::GlInet
    }

    pub fn supports_agh_api(self) -> bool {
        self == Self::Native
    }

    pub fn subscribe_if_missing(self, cache: &Path) -> bool {
        // Only a missing firmware cache permits an implicit download.
        // Unreadable files and broken symlinks still fail validation.
        self == Self::GlInet && config::missing(cache)
    }
}

/// Credentials and dashboard behavior are fixed for the life of a listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Web {
    #[default]
    Standalone,
    GlInet {
        days: u8,
    },
}

impl Web {
    pub fn requires_local_login(self) -> bool {
        self == Self::Standalone
    }

    pub fn start(self) -> Site {
        match self {
            Self::Standalone => Site {
                provider: Provider::local(),
                dashboard: Dashboard::Standalone,
            },
            Self::GlInet { days } => Site {
                provider: Provider::GlInet,
                dashboard: Dashboard::GlInet(glinet::Window::new(days)),
            },
        }
    }
}

pub struct Site {
    provider: Provider,
    dashboard: Dashboard,
}

enum Dashboard {
    Standalone,
    GlInet(glinet::Window),
}

pub enum Target<'a> {
    Api(&'a str),
    Reply(Reply),
}

impl Site {
    pub fn samples_stats(&self) -> bool {
        matches!(self.dashboard, Dashboard::GlInet(_))
    }

    pub fn sample(&self, stats: &Stats) {
        if let Dashboard::GlInet(window) = &self.dashboard {
            window.sample(stats, false);
        }
    }

    /// The caller can only dispatch an API path after the selected provider accepts it.
    pub async fn route<'a, B>(
        &self,
        req: &'a Request<B>,
        users: &[User],
        stats: &Stats,
    ) -> Result<Target<'a>, hyper::http::Error> {
        let authenticated = self.provider.check(req.headers(), users);
        if let Dashboard::GlInet(panel) = &self.dashboard {
            return glinet::respond(req, panel, stats, authenticated).await;
        }
        let path = req.uri().path();
        let response = Response::builder().header(CACHE_CONTROL, "no-store");
        if req.method() == Method::GET
            && let Some(asset) = assets::lookup(path)
        {
            return assets::serve(response, req.headers(), asset).map(Target::Reply);
        }
        // Session cookies never authorize compatibility calls. Scripts keep
        // their Basic challenge, while the dashboard handles its own login.
        if path == session::PATH
            || (req.headers().contains_key("x-adwardo")
                && crate::api::native::dashboard_methods(path).is_some())
        {
            let response = match self.provider.dashboard(req, users).await {
                Ok(session::Access::Api) => return Ok(Target::Api(path)),
                Ok(session::Access::SetCookie(value)) => response
                    .status(StatusCode::NO_CONTENT)
                    .header(SET_COOKIE, value),
                Err(StatusCode::METHOD_NOT_ALLOWED) => response
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .header(ALLOW, "POST, DELETE"),
                Err(status) => response.status(status),
            };
            return response.body(Full::default()).map(Target::Reply);
        }
        if let Err(status) = authenticated.await {
            return response
                .status(status)
                .header(WWW_AUTHENTICATE, "Basic realm=\"Adwardo\"")
                .body(Full::default())
                .map(Target::Reply);
        }
        Ok(Target::Api(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;
    use hyper::header::{AUTHORIZATION, COOKIE, HOST, ORIGIN};

    #[tokio::test]
    async fn native_login_and_cookie_scope() {
        let site = Web::Standalone.start();
        let stats = Stats::default();
        let users = [User {
            name: "test".into(),
            password: bcrypt::hash("sample", 4).unwrap(),
        }];
        let call = async |req: Request<()>| match site.route(&req, &users, &stats).await.unwrap() {
            Target::Reply(response) => response,
            Target::Api(path) => {
                assert!(crate::api::native::dashboard_methods(path).is_some());
                Response::new(Full::default())
            }
        };
        let auth = format!("Basic {}", BASE64_STANDARD.encode("test:sample"));
        let session = session::PATH;
        let status = "/api/v1/status";
        for (scheme, name, attributes) in [
            ("http", "adwardo-http", "Path=/api/v1/"),
            ("https", "__Host-adwardo", "Path=/; Secure"),
        ] {
            let origin = format!("{scheme}://example.test:3000");
            let request = |path: &str| {
                Request::builder()
                    .uri(path)
                    .header(HOST, "example.test:3000")
                    .header("x-adwardo", &origin)
            };
            let login = || {
                request(session)
                    .method(Method::POST)
                    .header(ORIGIN, &origin)
            };
            let anonymous = call(request(status).body(()).unwrap()).await;
            assert_eq!(anonymous.status(), 401);
            assert!(!anonymous.headers().contains_key(WWW_AUTHENTICATE));
            let bad = call(
                login()
                    .header(AUTHORIZATION, "Basic invalid")
                    .body(())
                    .unwrap(),
            )
            .await;
            assert_eq!(bad.status(), 401);
            assert!(!bad.headers().contains_key(SET_COOKIE));
            let response = call(
                login()
                    .header(AUTHORIZATION, &auth)
                    .header(
                        "x-forwarded-proto",
                        if scheme == "http" { "https" } else { "http" },
                    )
                    .body(())
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), 204);
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            let (pair, flags) = response.headers()[SET_COOKIE]
                .to_str()
                .unwrap()
                .split_once("; ")
                .unwrap();
            assert!(pair.starts_with(&format!("{name}=")));
            assert_eq!(flags, format!("{attributes}; HttpOnly; SameSite=Strict"));
            let signed = |path: &str| request(path).header(COOKIE, pair);
            assert_eq!(call(signed(status).body(()).unwrap()).await.status(), 200);
            assert_eq!(
                call(signed("/control/status").body(()).unwrap())
                    .await
                    .status(),
                401
            );
            let basic = call(Request::get(status).header(COOKIE, pair).body(()).unwrap()).await;
            assert_eq!(basic.status(), 401);
            assert!(basic.headers().contains_key(WWW_AUTHENTICATE));
            assert_eq!(
                call(signed(status).header(COOKIE, pair).body(()).unwrap())
                    .await
                    .status(),
                401
            );
            let other = Request::get(status)
                .header(HOST, "example.test:3001")
                .header("x-adwardo", format!("{scheme}://example.test:3001"))
                .header(COOKIE, pair);
            assert_eq!(call(other.body(()).unwrap()).await.status(), 401);
            let save = || signed("/api/v1/settings").method(Method::PATCH);
            for denied in [
                save(),
                save().header(ORIGIN, "null"),
                save().header(ORIGIN, "https://other.test"),
                save()
                    .header(ORIGIN, &origin)
                    .header("sec-fetch-site", "same-site"),
                signed(session).method(Method::DELETE),
                login()
                    .header(HOST, "other.test")
                    .header(AUTHORIZATION, &auth),
            ] {
                assert_eq!(call(denied.body(()).unwrap()).await.status(), 403);
            }
            assert_eq!(
                call(save().header(ORIGIN, &origin).body(()).unwrap())
                    .await
                    .status(),
                200
            );
            let deleted = call(
                signed(session)
                    .method(Method::DELETE)
                    .header(ORIGIN, &origin)
                    .body(())
                    .unwrap(),
            )
            .await;
            assert_eq!(deleted.status(), 204);
            assert_eq!(
                deleted.headers()[SET_COOKIE],
                format!("{name}=; {flags}; Max-Age=0")
            );
            assert_eq!(call(signed(status).body(()).unwrap()).await.status(), 401);
        }
    }
}
