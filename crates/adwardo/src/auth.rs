//! Authentication consumes credentials, independently of the requested API.
pub(crate) mod glinet;
pub(crate) mod local;

use std::sync::Arc;

use hyper::{HeaderMap, StatusCode};
use tokio::sync::Semaphore;

pub enum Provider {
    Local(Arc<Semaphore>),
    GlInet,
}

impl Provider {
    pub fn local() -> Self {
        Self::Local(Arc::new(Semaphore::new(1)))
    }

    pub async fn check(
        &self,
        headers: &HeaderMap,
        users: &[local::User],
    ) -> Result<(), StatusCode> {
        match self {
            Self::Local(slots) => local::authenticate(slots, users, headers).await,
            Self::GlInet => glinet::authenticate(headers, glinet::verify).await,
        }
    }
}
