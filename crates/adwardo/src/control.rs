use std::io;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use adwardo_dns::Stats;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::api::{Context, Operation, Route};
use crate::config::{Bind, EditError, Policy};
use crate::vendors::Target;

pub(crate) mod assets;

pub struct Edit {
    pub operation: Operation,
    pub body: Bytes,
    pub result: oneshot::Sender<Result<Bytes, EditError>>,
}

pub struct Control {
    pub bind: Arc<Bind>,
    policy: RwLock<Policy>,
    pub stats: Arc<Stats>,
    site: crate::vendors::Site,
    start_time: u64,
    edits: mpsc::Sender<Edit>,
}

pub(crate) type Reply = Response<Full<Bytes>>;

impl Control {
    pub fn new(
        bind: Arc<Bind>,
        policy: Policy,
        stats: Arc<Stats>,
        edits: mpsc::Sender<Edit>,
    ) -> Self {
        Self {
            site: bind.web.start(),
            bind,
            edits,
            policy: RwLock::new(policy),
            stats,
            start_time: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        }
    }

    pub fn publish(&self, policy: Policy) {
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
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
        let limit = operation.body_limit();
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
            Ok(Err(EditError::Invalid | EditError::Rejected(_))) => {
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
        let path = match self.site.route(&req, &self.bind.users, &self.stats).await? {
            Target::Api(path) => path,
            Target::Reply(response) => return Ok(response),
        };
        let route = {
            let policy = self
                .policy
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            Context {
                bind: &self.bind,
                stats: &self.stats,
                start_time: self.start_time,
                policy: &policy,
            }
            .route(&req, path)
        };
        let data = match route {
            Route::Status(status) => return response.status(status).body(Full::default()),
            Route::Allow(methods) => {
                return response
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .header(hyper::header::ALLOW, methods)
                    .body(Full::default());
            }
            Route::Data(data) => data,
            Route::Command(operation) => match self.command(req, operation, submitted).await {
                Ok(data) => data,
                Err((status, message)) => {
                    return response
                        .status(status)
                        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                        .body(Full::new(Bytes::from_static(message.as_bytes())));
                }
            },
        };
        let content_type = if data.is_empty() {
            "text/plain; charset=utf-8"
        } else {
            "application/json"
        };
        response
            .header(CONTENT_TYPE, content_type)
            .body(Full::new(data))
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
                _ = sample.tick(), if self.site.samples_stats() => self.site.sample(&self.stats),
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
    use crate::auth::local::User;
    use base64::prelude::*;
    use serde_json::json;
    use std::sync::atomic::Ordering;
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
            web: crate::vendors::Web::Standalone,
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
