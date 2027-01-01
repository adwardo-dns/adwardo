//! Authentication consumes credentials, independently of the requested API.
pub(crate) mod glinet;
pub(crate) mod local;
pub(crate) mod session;

use std::sync::Arc;

use hyper::{HeaderMap, StatusCode, header::COOKIE};
use tokio::sync::Semaphore;

pub enum Provider {
    Local {
        slots: Arc<Semaphore>,
        sessions: session::Sessions,
    },
    GlInet,
}

impl Provider {
    pub fn local() -> Self {
        Self::Local {
            slots: Arc::new(Semaphore::new(1)),
            sessions: session::Sessions::default(),
        }
    }

    pub async fn check(
        &self,
        headers: &HeaderMap,
        users: &[local::User],
    ) -> Result<(), StatusCode> {
        match self {
            Self::Local { slots, .. } => local::authenticate(slots, users, headers).await.map(drop),
            Self::GlInet => glinet::authenticate(headers, glinet::verify).await,
        }
    }
}

// Both providers use a single unambiguous base64url cookie value.
fn cookie<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut found = None;
    for cookies in headers.get_all(COOKIE) {
        for pair in cookies.to_str().ok()?.split(';') {
            let (name, value) = pair.trim_start().split_once('=')?;
            if name.is_empty() || name.contains([' ', '\t', ',']) || value.contains(',') {
                return None;
            }
            if name == key {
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
