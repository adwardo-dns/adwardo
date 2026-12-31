//! Deployment choices are made once, before loading a configuration.
mod glinet;

use std::path::{Path, PathBuf};

use adwardo_dns::Stats;
use http_body_util::Full;
use hyper::{
    Method, Request, Response,
    header::{CACHE_CONTROL, WWW_AUTHENTICATE},
};

use crate::auth::{Provider, local::User};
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
