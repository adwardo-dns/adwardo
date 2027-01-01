//! Native accounts and concurrency-limited Basic authentication.
use std::collections::BTreeSet;
use std::sync::Arc;

use base64::prelude::*;
use hyper::{HeaderMap, StatusCode, header::AUTHORIZATION};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use tokio::sync::Semaphore;

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub name: String,
    pub password: String,
}

pub(crate) const PASSWORD_BYTES: usize = 18;

pub(crate) fn new_password() -> crate::Result<(String, String)> {
    let mut bytes = [0; PASSWORD_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "cannot generate admin password")?;
    let password = BASE64_URL_SAFE_NO_PAD.encode(bytes);
    let hash = bcrypt::non_truncating_hash(&password, 10)?;
    Ok((password, hash))
}

pub(crate) fn validate(users: &[User]) -> crate::Result<()> {
    let mut names = BTreeSet::new();
    for user in users {
        if user.name.is_empty() || user.name.contains(':') || !names.insert(&user.name) {
            return Err("invalid or duplicate user name".into());
        }
        let hash = user
            .password
            .parse::<bcrypt::HashParts>()
            .map_err(|_| "user password must be a bcrypt hash")?;
        if !(4..=15).contains(&hash.get_cost()) {
            return Err("bcrypt cost must be between 4 and 15".into());
        }
    }
    Ok(())
}

pub(super) async fn authenticate(
    slots: &Arc<Semaphore>,
    users: &[User],
    headers: &HeaderMap,
) -> Result<usize, StatusCode> {
    let denied = StatusCode::UNAUTHORIZED;
    let header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(denied)?;
    let (scheme, encoded) = header.split_once(' ').ok_or(denied)?;
    if !scheme.eq_ignore_ascii_case("Basic") || encoded.len() > 1024 {
        return Err(denied);
    }
    let credentials = BASE64_STANDARD.decode(encoded).map_err(|_| denied)?;
    let split = credentials.iter().position(|&b| b == b':').ok_or(denied)?;
    let user = users
        .iter()
        .position(|u| u.name.as_bytes() == &credentials[..split])
        .ok_or(denied)?;
    let hash = users[user].password.clone();
    let slot = slots
        .clone()
        // A Home Assistant poll sends multiple requests at once. The
        // eight connection slots bound waiters, and one hash runs at a time.
        .acquire_owned()
        .await
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let verified = tokio::task::spawn_blocking(move || {
        // Keep the permit until verification ends even if the client disconnects.
        let _slot = slot;
        bcrypt::non_truncating_verify(&credentials[split + 1..], &hash).unwrap_or(false)
    })
    .await
    .unwrap_or(false);
    verified.then_some(user).ok_or(denied)
}
