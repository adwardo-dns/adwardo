//! Native dashboard sessions live only as long as their control listener.
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::prelude::*;
use hyper::header::{HOST, ORIGIN};
use hyper::{HeaderMap, Method, Request, StatusCode};
use ring::digest::{Context, SHA256};
use ring::rand::{SecureRandom, SystemRandom};

use super::{Provider, cookie, local};

pub(crate) const PATH: &str = "/api/v1/session";
const CAPACITY: usize = 16;
const IDLE: Duration = Duration::from_secs(30 * 60);
const LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);

struct Session {
    digest: [u8; 32],
    // The listener's account list is immutable until restart.
    user: usize,
    created: Instant,
    used: Instant,
}

#[derive(Default)]
pub(crate) struct Sessions(Mutex<Vec<Session>>);

struct Browser<'a> {
    origin: &'a str,
    name: &'static str,
    attributes: &'static str,
}

impl<'a> Browser<'a> {
    fn from_request<B>(req: &'a Request<B>) -> Option<Self> {
        let headers = req.headers();
        // Direct LAN HTTP can lack Fetch Metadata. Require the custom header
        // on every call, plus the browser's own Origin on all mutations.
        let origin = headers.get("x-adwardo")?.to_str().ok()?;
        let (scheme, host) = origin.split_once("://")?;
        if host.is_empty()
            || host.contains(['/', '@', '?', '#', '\\', ',', ' '])
            || !headers.get(HOST)?.to_str().ok()?.eq_ignore_ascii_case(host)
            || req.uri().authority().is_some_and(|a| a.as_str() != host)
            || headers.get_all("x-adwardo").iter().count() != 1
            || headers.get_all(HOST).iter().count() != 1
            || headers.get_all(ORIGIN).iter().count() > 1
            || headers.get_all(ORIGIN).iter().any(|v| v != origin)
            || (req.method() != Method::GET && !headers.contains_key(ORIGIN))
            || headers
                .get_all("sec-fetch-site")
                .iter()
                .any(|v| v != "same-origin")
        {
            return None;
        }
        // TLS may terminate at a reverse proxy. Never infer the public
        // scheme from the listener socket or client-supplied forwarding headers.
        let (name, attributes) = match scheme {
            "https" => ("__Host-adwardo", "Path=/; Secure"),
            "http" => ("adwardo-http", "Path=/api/v1/"),
            _ => return None,
        };
        Some(Self {
            origin,
            name,
            attributes,
        })
    }

    fn digest(&self, token: &str) -> [u8; 32] {
        let mut hash = Context::new(&SHA256);
        hash.update(self.origin.as_bytes());
        hash.update(&[0]);
        hash.update(token.as_bytes());
        hash.finish().as_ref().try_into().unwrap()
    }

    fn current(&self, headers: &HeaderMap) -> Option<[u8; 32]> {
        cookie(headers, self.name).map(|id| self.digest(id))
    }

    fn set_cookie(&self, value: &str) -> String {
        let expiry = if value.is_empty() { "; Max-Age=0" } else { "" };
        format!(
            "{}={value}; {}; HttpOnly; SameSite=Strict{expiry}",
            self.name, self.attributes
        )
    }
}

impl Sessions {
    // At most 16 entries. No timer, async work or password hashing under the lock.
    fn active(&self, now: Instant) -> std::sync::MutexGuard<'_, Vec<Session>> {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|s| {
            now.duration_since(s.used) < IDLE && now.duration_since(s.created) < LIFETIME
        });
        entries
    }

    fn issue(&self, now: Instant, previous: Option<[u8; 32]>, digest: [u8; 32], user: usize) {
        let mut entries = self.active(now);
        entries.retain(|s| Some(s.digest) != previous);
        if entries.len() == CAPACITY {
            let oldest = entries
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.used)
                .unwrap()
                .0;
            entries.swap_remove(oldest);
        }
        entries.push(Session {
            digest,
            user,
            created: now,
            used: now,
        });
    }

    fn lookup(&self, now: Instant, digest: [u8; 32]) -> Option<usize> {
        let mut entries = self.active(now);
        let entry = entries.iter_mut().find(|s| s.digest == digest)?;
        entry.used = now;
        Some(entry.user)
    }
}

pub(crate) enum Access {
    Api,
    SetCookie(String),
}

impl Provider {
    pub(crate) async fn dashboard<B>(
        &self,
        req: &Request<B>,
        users: &[local::User],
    ) -> Result<Access, StatusCode> {
        let Self::Local { slots, sessions } = self else {
            return Err(StatusCode::FORBIDDEN);
        };
        let browser = Browser::from_request(req).ok_or(StatusCode::FORBIDDEN)?;
        let current = browser.current(req.headers());
        if req.uri().path() == PATH {
            match *req.method() {
                Method::POST => {
                    let user = local::authenticate(slots, users, req.headers()).await?;
                    let mut random = [0; 32];
                    SystemRandom::new()
                        .fill(&mut random)
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                    let token = BASE64_URL_SAFE_NO_PAD.encode(random);
                    sessions.issue(Instant::now(), current, browser.digest(&token), user);
                    Ok(Access::SetCookie(browser.set_cookie(&token)))
                }
                Method::DELETE => {
                    sessions
                        .active(Instant::now())
                        .retain(|s| Some(s.digest) != current);
                    Ok(Access::SetCookie(browser.set_cookie("")))
                }
                _ => Err(StatusCode::METHOD_NOT_ALLOWED),
            }
        } else {
            current
                .and_then(|id| sessions.lookup(Instant::now(), id))
                .and_then(|index| users.get(index))
                .map(|_| Access::Api)
                .ok_or(StatusCode::UNAUTHORIZED)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_and_absolute_expiry_rotation_and_capacity() {
        let sessions = Sessions::default();
        let start = Instant::now();
        let a = [99; 32];
        let b = [100; 32];
        sessions.issue(start, None, a, 1);
        assert_eq!(sessions.lookup(start + IDLE, a), None);

        sessions.issue(start, None, a, 1);
        sessions.issue(start, Some(a), b, 2);
        assert_eq!(sessions.lookup(start, a), None);
        let mut now = start;
        while now < start + LIFETIME {
            assert_eq!(sessions.lookup(now, b), Some(2));
            now += IDLE / 2;
        }
        assert_eq!(sessions.lookup(start + LIFETIME, b), None);

        for i in 0..CAPACITY {
            sessions.issue(now, None, [i as u8; 32], i);
            now += Duration::from_secs(1);
        }
        assert_eq!(sessions.lookup(now, [0; 32]), Some(0));
        sessions.issue(now, None, b, 2);
        assert_eq!(sessions.active(now).len(), CAPACITY);
        assert_eq!(sessions.lookup(now, [1; 32]), None);
        assert_eq!(sessions.lookup(now, [0; 32]), Some(0));
        assert_eq!(Sessions::default().lookup(now, b), None);
    }
}
