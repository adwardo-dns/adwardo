use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use base64::prelude::*;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustdns::Stats;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::config::{Bind, EditError, MAX_CONFIG, Policy};

use crate::config::editor::agh::Action;

mod assets;
mod glinet;

pub enum Operation {
    Access {
        via_agh: bool,
        revision: Option<hyper::header::HeaderValue>,
    },
    ReadSettings,
    Clients,
    UpdateSettings,
    Filters,
    Refresh {
        via_agh: bool,
    },
    Agh(Action),
    Version,
    TestRule,
}

pub struct Edit {
    pub operation: Operation,
    pub body: Bytes,
    pub result: oneshot::Sender<Result<Bytes, EditError>>,
}

pub struct Control {
    pub bind: Arc<Bind>,
    policy: RwLock<Policy>,
    pub stats: Arc<Stats>,
    panel: Option<crate::panel::Window>,
    start_time: u64,
    auth_slots: Arc<Semaphore>,
    edits: mpsc::Sender<Edit>,
}

type Reply = Response<Full<Bytes>>;

impl Control {
    pub fn new(
        bind: Arc<Bind>,
        policy: Policy,
        stats: Arc<Stats>,
        edits: mpsc::Sender<Edit>,
    ) -> Self {
        Self {
            panel: bind.panel.map(|p| crate::panel::Window::new(p.days)),
            bind,
            edits,
            policy: RwLock::new(policy),
            stats,
            start_time: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            auth_slots: Arc::new(Semaphore::new(1)),
        }
    }

    pub fn publish(&self, policy: Policy) {
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
    }

    async fn authenticate(&self, header: &str) -> Result<(), StatusCode> {
        let denied = StatusCode::UNAUTHORIZED;
        let (scheme, encoded) = header.split_once(' ').ok_or(denied)?;
        if !scheme.eq_ignore_ascii_case("Basic") || encoded.len() > 1024 {
            return Err(denied);
        }
        let credentials = BASE64_STANDARD.decode(encoded).map_err(|_| denied)?;
        let split = credentials.iter().position(|&b| b == b':').ok_or(denied)?;
        let user = self
            .bind
            .users
            .iter()
            .find(|u| u.name.as_bytes() == &credentials[..split])
            .ok_or(denied)?;
        let hash = user.password.clone();
        let slot = self
            .auth_slots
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
        verified.then_some(()).ok_or(denied)
    }

    fn stats_json(&self, agh: bool) -> serde_json::Value {
        let counters = &self.stats;
        let total = counters.queries.load(Ordering::Relaxed);
        let blocked = counters.blocked.load(Ordering::Relaxed);
        let cached = counters.cached.load(Ordering::Relaxed);
        let rewritten = counters.rewritten.load(Ordering::Relaxed);
        let failed = counters.failed.load(Ordering::Relaxed);
        let elapsed_us = counters.elapsed_us.load(Ordering::Relaxed);
        if !agh {
            return json!({
                "queries": total, "blocked": blocked, "cached": cached,
                "rewritten": rewritten, "failed": failed, "elapsed_us": elapsed_us
            });
        }
        let avg = elapsed_us as f64 / total.max(1) as f64 / 1e6;
        json!({
            "time_units": "hours",
            "num_dns_queries": total, "num_blocked_filtering": blocked,
            "num_replaced_safebrowsing": 0, "num_replaced_safesearch": 0,
            "num_replaced_parental": 0, "avg_processing_time": avg,
            "top_queried_domains": [], "top_clients": [], "top_blocked_domains": [],
            "top_upstreams_responses": [], "top_upstreams_avg_time": [],
            "dns_queries": [], "blocked_filtering": [],
            "replaced_safebrowsing": [], "replaced_parental": [],
            "num_cached": cached, "num_rewritten": rewritten, "num_failed": failed
        })
    }

    async fn command(
        &self,
        req: Request<Incoming>,
        operation: Operation,
        submitted: &Notify,
    ) -> Result<Bytes, (StatusCode, &'static str)> {
        let json = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if req.method() != Method::GET && !json {
            return Err((
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected application/json",
            ));
        }
        // Reserve before collecting so slow clients cannot queue large bodies.
        let Ok(slot) = self.edits.try_reserve() else {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "configuration busy"));
        };
        let limit = match operation {
            Operation::ReadSettings | Operation::Clients | Operation::Filters => 0,
            Operation::TestRule | Operation::Refresh { .. } | Operation::Version => 1024,
            Operation::Agh(Action::Status) => 0,
            Operation::Agh(_) => 8192,
            _ => MAX_CONFIG as usize,
        };
        let body = match Limited::new(req.into_body(), limit).collect().await {
            Ok(body) => body.to_bytes(),
            Err(e) if e.is::<http_body_util::LengthLimitError>() => {
                return Err((StatusCode::PAYLOAD_TOO_LARGE, "request too large"));
            }
            Err(_) => return Err((StatusCode::BAD_REQUEST, "invalid request body")),
        };
        let (result, done) = oneshot::channel();
        slot.send(Edit {
            body,
            result,
            operation,
        });
        submitted.notify_one();
        match done.await {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(EditError::Invalid)) => {
                Err((StatusCode::BAD_REQUEST, "invalid request or settings"))
            }
            Ok(Err(EditError::ReadOnly)) => Err((
                StatusCode::FORBIDDEN,
                "edits require a writable Adwardo.yaml",
            )),
            Ok(Err(EditError::Conflict)) => Err((
                StatusCode::CONFLICT,
                "configuration changed or cannot be edited safely",
            )),
            _ => Err((StatusCode::INTERNAL_SERVER_ERROR, "operation failed")),
        }
    }

    async fn handle(
        &self,
        req: Request<Incoming>,
        submitted: &Notify,
    ) -> Result<Reply, hyper::http::Error> {
        let response = Response::builder().header(CACHE_CONTROL, "no-store");
        let path = req.uri().path();
        let path = if let (Some(panel), Some(config)) = (&self.panel, self.bind.panel) {
            if let Some(reply) =
                glinet::respond(&req, panel, config.days, &self.stats, glinet::verify).await?
            {
                return Ok(reply);
            }
            glinet::path(path)
        } else {
            if req.method() == Method::GET
                && let Some(asset) = assets::lookup(path)
            {
                return assets::serve(response, req.headers(), asset);
            }
            let auth = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if let Err(status) = self.authenticate(auth).await {
                return response
                    .status(status)
                    .header(WWW_AUTHENTICATE, "Basic realm=\"Adwardo\"")
                    .body(Full::default());
            }
            path
        };
        let policy = self
            .policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let via_agh = path.starts_with("/control/");
        if via_agh && policy.agh.is_none() {
            return response.status(StatusCode::NOT_FOUND).body(Full::default());
        }
        let operation = match (req.method(), path) {
            (&Method::PUT, "/api/v1/access") | (&Method::POST, "/control/access/set") => {
                Some(Operation::Access {
                    via_agh,
                    revision: req.headers().get(hyper::header::IF_MATCH).cloned(),
                })
            }
            (&Method::GET, "/api/v1/settings") => Some(Operation::ReadSettings),
            (&Method::GET, "/api/v1/clients") => Some(Operation::Clients),
            (&Method::PATCH, "/api/v1/settings") => Some(Operation::UpdateSettings),
            (&Method::GET, "/api/v1/filters") => Some(Operation::Filters),
            (&Method::POST, "/api/v1/filters/refresh" | "/control/filtering/refresh") => {
                Some(Operation::Refresh { via_agh })
            }
            (&Method::GET, "/control/filtering/status") => Some(Operation::Agh(Action::Status)),
            (&Method::POST, "/control/protection") => Some(Operation::Agh(Action::Protection)),
            (&Method::POST, "/control/filtering/config") => Some(Operation::Agh(Action::Filtering)),
            (&Method::PUT, "/control/querylog/config/update") => {
                Some(Operation::Agh(Action::QueryLog))
            }
            (&Method::POST, "/control/filtering/add_url") => Some(Operation::Agh(Action::Add)),
            (&Method::POST, "/control/filtering/set_url") => Some(Operation::Agh(Action::Update)),
            (&Method::POST, "/control/filtering/remove_url") => {
                Some(Operation::Agh(Action::Remove))
            }
            (&Method::POST, "/control/version.json") => Some(Operation::Version),
            (&Method::POST, "/api/v1/filters/test") => Some(Operation::TestRule),
            _ => None,
        };
        if let Some(operation) = operation {
            return match self.command(req, operation, submitted).await {
                Ok(data) => response
                    .header(
                        CONTENT_TYPE,
                        if data.is_empty() {
                            "text/plain; charset=utf-8"
                        } else {
                            "application/json"
                        },
                    )
                    .body(Full::new(data)),
                Err((status, message)) => response
                    .status(status)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(Full::new(Bytes::from_static(message.as_bytes()))),
            };
        }
        let value = match (req.method(), path) {
            (&Method::GET, "/api/v1/status") => json!({
                "version": env!("CARGO_PKG_VERSION"), "start_time_ms": self.start_time,
                "dns_listeners": self.bind.dns, "protection_enabled": policy.protection,
                "filtering_enabled": policy.filtering,
                "agh_api": policy.agh.is_some(),
            }),
            (&Method::GET, "/api/v1/stats") => self.stats_json(false),
            (&Method::GET, "/api/v1/queries") => {
                let Some(page) = crate::history::Page::parse(req.uri().query()) else {
                    return response
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::default());
                };
                policy
                    .history
                    .as_ref()
                    .and_then(|h| h.queries(page))
                    .unwrap_or_else(|| json!({"enabled":false,"queries":[]}))
            }
            (&Method::GET, "/api/v1/stats/history") => policy
                .history
                .as_ref()
                .and_then(|h| h.stats())
                .unwrap_or_else(|| json!({"enabled":false,"hours":[]})),
            (&Method::DELETE, "/api/v1/queries" | "/api/v1/stats/history") => {
                if req.uri().query().is_some() {
                    return response
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::default());
                }
                if let Some(history) = &policy.history {
                    if path == "/api/v1/queries" {
                        history.clear_queries();
                    } else {
                        history.clear_stats();
                    }
                }
                return response
                    .status(StatusCode::NO_CONTENT)
                    .body(Full::default());
            }
            (&Method::GET, "/api/v1/access" | "/control/access/list") => {
                return response
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(policy.access_list));
            }
            (&Method::GET, "/control/status") => json!({
                "dns_addresses": self.bind.dns.iter().map(|addr| addr.ip()).collect::<Vec<_>>(),
                "dns_port": self.bind.dns[0].port(),
                "http_port": self.bind.http.map(|addr| addr.port()),
                "protection_enabled": policy.protection,
                "protection_disabled_duration": 0, "dhcp_available": false,
                "running": true, "version": concat!("v",env!("CARGO_PKG_VERSION")),
                "language": "en", "start_time": self.start_time
            }),
            (&Method::GET, "/control/stats") => self.stats_json(true),
            (&Method::GET, "/control/querylog/config") => policy.agh.as_ref().unwrap().query_log(),
            (
                &Method::GET,
                "/control/parental/status"
                | "/control/safebrowsing/status"
                | "/control/safesearch/status",
            ) => json!({"enabled":false}),
            _ => {
                let allow = match path {
                    "/api/v1/access" => "GET, PUT",
                    "/api/v1/settings" => "GET, PATCH",
                    "/api/v1/filters" | "/api/v1/clients" => "GET",
                    "/api/v1/filters/refresh" | "/api/v1/filters/test" => "POST",
                    "/api/v1/queries" | "/api/v1/stats/history" => "GET, DELETE",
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
                    | "/control/safesearch/status" => "GET",
                    "/api/v1/status"
                    | "/api/v1/stats"
                    | "/control/status"
                    | "/control/stats"
                    | "/control/access/list" => "GET",
                    _ => return response.status(StatusCode::NOT_FOUND).body(Full::default()),
                };
                return response
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .header("allow", allow)
                    .body(Full::default());
            }
        };
        response
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(value.to_string().into()))
    }

    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let mut clients = JoinSet::new();
        let mut sample = tokio::time::interval(Duration::from_secs(60));
        sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = sample.tick(), if self.panel.is_some() => {
                    if let Some(window) = &self.panel {
                        window.sample(&self.stats,false);
                    }
                }
                Some(_) = clients.join_next(), if !clients.is_empty() => {},
                result = listener.accept(), if clients.len() < 8 => {
                    let (socket, _) = result?;
                    let control = self.clone();
                    clients.spawn(async move {
                        let submitted = Notify::new();
                        let service = service_fn(|request| control.handle(request, &submitted));
                        let connection = http1::Builder::new().keep_alive(false)
                            .max_buf_size(16384).serve_connection(TokioIo::new(socket), service);
                        // Keep the short input deadline. A completed, authenticated
                        // request may wait for a large filter download or rebuild.
                        tokio::pin!(connection);
                        tokio::select! {
                            _ = &mut connection => {},
                            _ = tokio::time::sleep(Duration::from_secs(8)) => {},
                            _ = submitted.notified() => {
                                let _ = tokio::time::timeout(Duration::from_secs(300), connection).await;
                            }
                        }
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::User;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn get(addr: std::net::SocketAddr, path: &str, auth: &str) -> (String, String) {
        let mut client = TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut text = String::new();
        client.read_to_string(&mut text).await.unwrap();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        (headers.into(), body.into())
    }

    #[tokio::test]
    async fn loopback_api_requires_valid_bcrypt_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bind = Bind {
            panel: None,
            dns: vec!["127.0.0.1:1053".parse().unwrap()],
            http: Some(addr),
            users: vec![User {
                name: "test".into(),
                password: bcrypt::hash("sample", 4).unwrap(),
            }],
        };
        let stats = Arc::new(Stats::default());
        stats.queries.store(10, Ordering::Relaxed);
        stats.elapsed_us.store(1000, Ordering::Relaxed);
        let policy = Policy {
            history: None,
            protection: true,
            filtering: true,
            agh: Some(Arc::default()),
            access_list: Bytes::from_static(
                br#"{"allowed_clients":[],"disallowed_clients":[],"blocked_hosts":["one.test"]}"#,
            ),
        };
        let (tx, _rx) = mpsc::channel(1);
        let api = Arc::new(Control::new(Arc::new(bind), policy, stats, tx));
        let (stop, rx) = watch::channel(false);
        let serving = tokio::spawn(api.clone().serve(listener, rx));
        let auth = |s| format!("Authorization: Basic {}\r\n", BASE64_STANDARD.encode(s));
        for h in [
            "",
            "Authorization: Basic invalid!\r\n",
            "Cookie: Admin-Token=fixture\r\n",
            &auth("test:wrong"),
        ] {
            let (response, body) = get(addr, "/control/status", h).await;
            assert!(response.starts_with("HTTP/1.1 401"));
            assert!(response.contains("www-authenticate: Basic"));
            assert!(body.is_empty());
        }
        let good = auth("test:sample");
        let (status, body) = get(addr, "/control/status", &good).await;
        assert!(status.starts_with("HTTP/1.1 200"));
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["dns_port"], 1053);
        assert_eq!(value["http_port"], addr.port());
        assert_eq!(value["dhcp_available"], false);
        let path = "/control/access/list";
        let (headers, body) = get(addr, path, "").await;
        assert!(headers.starts_with("HTTP/1.1 401") && body.is_empty());
        for expected in ["one.test", "two.test"] {
            if expected == "two.test" {
                api.publish(Policy {
                    history: None,
                    protection: false,
                    filtering: true,
                    agh: Some(Arc::default()),
                    access_list: Bytes::from_static(br#"{"allowed_clients":[],"disallowed_clients":[],"blocked_hosts":["two.test"]}"#),
                });
            }
            let (headers, body) = get(addr, path, &good).await;
            assert!(headers.starts_with("HTTP/1.1 200"));
            assert!(headers.contains("cache-control: no-store"));
            assert!(headers.contains("content-type: application/json"));
            let value: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(value["blocked_hosts"], json!([expected]));
        }
        let (_, body) = get(addr, "/control/stats", &good).await;
        let stats: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(stats["num_dns_queries"], 10);
        assert_eq!(stats["avg_processing_time"], 0.0001);
        let (_, body) = get(addr, "/api/v1/stats", &good).await;
        let native: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(native["queries"], stats["num_dns_queries"]);
        assert_eq!(native["elapsed_us"], 1000);
        assert!(native.get("num_replaced_parental").is_none());
        assert!(
            get(addr, "/other", &good)
                .await
                .0
                .starts_with("HTTP/1.1 404")
        );
        stop.send_replace(true);
        serving.await.unwrap().unwrap();
    }
}
