use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};

use super::*;
use crate::tests::{answer, ask, fixture, next_request, query, settings};
use crate::{Resolver, decode, response, validate};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

async fn listener(protocol: &[u8], name: &str) -> (TcpListener, TlsAcceptor, RootCertStore) {
    // Certificates and keys live in this test only. No global trust override.
    let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut server = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
    server.alpn_protocols.push(protocol.to_vec());
    let tcp = TcpListener::bind((LOCAL, 0)).await.unwrap();
    (tcp, TlsAcceptor::from(Arc::new(server)), roots)
}

fn trust(resolver: &Resolver, roots: RootCertStore) {
    let client = Client::with_roots(roots);
    assert!(resolver.upstreams.encrypted.set(Box::new(client)).is_ok());
}

#[test]
fn encrypted_endpoints_are_checked_offline() {
    let mut s = settings();
    for host in [
        "tls://127.0.0.1",
        "tls://[::1]:853",
        "https://[::1]/dns-query",
        "[/lab.test/]https://127.0.0.1:8443/path?q=1",
    ] {
        s.upstream_dns = vec![host.into()];
        validate(&s, &[]).unwrap();
    }
    for (url, port) in [("tls://127.0.0.1", 853), ("https://127.0.0.1", 443)] {
        s.upstream_dns = vec![url.into()];
        assert!(validate(&s, &[SocketAddr::new(LOCAL, port)]).is_err());
    }
    s.bootstrap_dns.push("127.0.0.1:53".parse().unwrap());
    for url in [
        "tls://a.test/",
        "tls://a.test:0",
        "https://a.test:99999/query",
        "https://user@a.test/query",
        "https:///missing",
        "https://a.test/q#frag",
        "https://a.test/bad path",
        "https://a.test/\r\nbad",
        "http://a.test/dns-query",
        "tls://[::1%1]",
        "tls://bad..test",
        "tls://",
        "quic://a.test",
    ] {
        s.upstream_dns = vec![url.into()];
        assert!(validate(&s, &[]).is_err(), "{url:?}");
    }
}

#[tokio::test]
async fn dot_bootstrap_scoped_client_reuse_and_closed_socket_recovery() {
    let (tcp, acceptor, roots) = listener(b"dot", "resolver.test").await;
    let addr = tcp.local_addr().unwrap();
    let bootstrap = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let mut config = settings();
    config.bootstrap_dns.push(bootstrap.local_addr().unwrap());
    config.enable_dnssec = true;
    Arc::get_mut(&mut config.clients)
        .unwrap()
        .add_with_upstreams(
            "desk".into(),
            &["127.0.0.1".into()],
            Box::default(),
            true,
            vec![format!("[/lab.test/]tls://resolver.test:{}", addr.port())],
            4096,
        )
        .unwrap();
    let mock = tokio::spawn(async move {
        for _ in 0..2 {
            let (peer, q) = next_request(&bootstrap).await;
            assert_eq!(q.queries[0].name.to_ascii(), "resolver.test.");
            let reply = if q.queries[0].query_type == RecordType::A {
                answer(&q, [127, 0, 0, 1])
            } else {
                response(&q, ResponseCode::NoError)
            };
            bootstrap
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
        // Two queries on the first connection. Close it before the third.
        for names in [&["a.lab.test.", "b.lab.test."][..], &["c.lab.test."]] {
            let mut conn = acceptor
                .accept(tcp.accept().await.unwrap().0)
                .await
                .unwrap();
            assert_eq!(conn.get_ref().1.server_name(), Some("resolver.test"));
            for &name in names {
                let q = decode(&read_frame(&mut conn).await.unwrap()).unwrap();
                assert_eq!(q.queries[0].name.to_ascii(), name);
                assert!(q.edns.as_ref().unwrap().flags().dnssec_ok);
                let bytes = answer(&q, [192, 0, 2, 10]).to_vec().unwrap();
                write_frame(&mut conn, &bytes).await.unwrap();
                conn.flush().await.unwrap();
            }
            conn.shutdown().await.unwrap();
        }
    });
    let resolver = fixture(config, "").await;
    trust(&resolver, roots);
    assert!(resolver.forwards_to(addr));
    for name in ["a.lab.test.", "a.lab.test.", "b.lab.test.", "c.lab.test."] {
        let reply = ask(&resolver, &query(name, RecordType::A), LOCAL).await;
        assert_eq!(reply.answers.len(), 1);
        assert!(reply.edns.is_none());
    }
    mock.await.unwrap();
}

#[tokio::test]
async fn rejects_untrusted_or_wrong_identity_and_uses_only_configured_fallback() {
    for trusted in [false, true] {
        let name = if trusted { "other.test" } else { "127.0.0.1" };
        let (tcp, acceptor, roots) = listener(b"dot", name).await;
        let fallback = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let mut config = settings();
        config.upstream_dns = vec![format!("tls://{}", tcp.local_addr().unwrap())];
        if trusted {
            config
                .fallback_dns
                .push(fallback.local_addr().unwrap().to_string());
        }
        let resolver = fixture(config, "").await;
        if trusted {
            trust(&resolver, roots);
        }
        let mock = tokio::spawn(async move {
            assert!(
                acceptor
                    .accept(tcp.accept().await.unwrap().0)
                    .await
                    .is_err()
            );
            if trusted {
                let (peer, q) = next_request(&fallback).await;
                fallback
                    .send_to(&answer(&q, [192, 0, 2, 11]).to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let reply = ask(&resolver, &query("failure.test.", RecordType::A), LOCAL).await;
        if trusted {
            assert_eq!(reply.answers.len(), 1);
        } else {
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        }
        mock.await.unwrap();
    }
}

async fn http_reply(
    request: Request<Incoming>,
    addr: SocketAddr,
    h2: bool,
    seen: Arc<AtomicUsize>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    assert_eq!(request.method(), "POST");
    assert_eq!(
        request.version(),
        if h2 {
            hyper::Version::HTTP_2
        } else {
            hyper::Version::HTTP_11
        }
    );
    let authority = if h2 {
        request.uri().authority().unwrap().as_str()
    } else {
        request.headers()["host"].to_str().unwrap()
    };
    assert_eq!(authority, addr.to_string());
    assert_eq!(
        request.uri().path_and_query().unwrap(),
        "/custom/dns?profile=home"
    );
    for key in ["content-type", "accept"] {
        assert_eq!(request.headers()[key], "application/dns-message");
    }
    let bytes = request.into_body().collect().await.unwrap().to_bytes();
    let q = decode(&bytes).unwrap();
    assert_eq!(q.metadata.id, 0);
    seen.fetch_add(1, Ordering::Relaxed);
    let mut reply = answer(&q, [192, 0, 2, 12]);
    let mut builder = Response::builder();
    let mut media = "Application/DNS-Message";
    let mut age = "8";
    let mut huge = false;
    match q.queries[0].name.to_ascii().as_str() {
        "mismatch.test." => reply.metadata.id = 1,
        "error.test." => builder = builder.status(503),
        "redirect.test." => builder = builder.status(307).header("location", "/elsewhere"),
        "type.test." => media = "text/html",
        "age.test." => age = "invalid",
        "old.test." => age = "100",
        "large.test." => huge = true,
        "ok.test." | "also.test." => (),
        _ => panic!("unexpected query"),
    }
    let data = if huge {
        vec![0; 65536]
    } else {
        reply.to_vec().unwrap()
    };
    Ok(builder
        .header("content-type", media)
        .header("age", age)
        .body(Full::new(Bytes::from(data)))
        .unwrap())
}

#[tokio::test]
async fn doh_post_over_http1_and_http2_checks_age_body_and_session_reuse() {
    for h2 in [false, true] {
        let (tcp, acceptor, roots) =
            listener(if h2 { b"h2" } else { b"http/1.1" }, "127.0.0.1").await;
        let addr = tcp.local_addr().unwrap();
        let mut config = settings();
        config.upstream_dns = vec![format!("https://{addr}/custom/dns?profile=home")];
        let resolver = fixture(config, "").await;
        trust(&resolver, roots);
        let seen = Arc::new(AtomicUsize::new(0));
        let requests = seen.clone();
        let sockets = Arc::new(AtomicUsize::new(0));
        let accepted = sockets.clone();
        let mock = tokio::spawn(async move {
            loop {
                let (stream, _) = tcp.accept().await.unwrap();
                let stream = acceptor.accept(stream).await.unwrap();
                accepted.fetch_add(1, Ordering::Relaxed);
                let seen = requests.clone();
                tokio::spawn(async move {
                    let service =
                        service_fn(move |request| http_reply(request, addr, h2, seen.clone()));
                    let io = TokioIo::new(stream);
                    if h2 {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, service)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    }
                });
            }
        });
        for (domain, ttl) in [
            ("ok.test", 34),
            ("also.test", 34),
            ("ok.test", 34),
            ("old.test", 0),
        ] {
            let reply = ask(
                &resolver,
                &query(&format!("{domain}."), RecordType::A),
                LOCAL,
            )
            .await;
            assert_eq!(reply.answers.len(), 1, "{domain} h2={h2}");
            assert_eq!(reply.answers[0].ttl, ttl);
        }
        assert_eq!(seen.load(Ordering::Relaxed), 3);
        assert_eq!(sockets.load(Ordering::Relaxed), 1);
        for domain in [
            "mismatch.test",
            "redirect.test",
            "error.test",
            "age.test",
            "type.test",
            "large.test",
        ] {
            let reply = ask(
                &resolver,
                &query(&format!("{domain}."), RecordType::A),
                LOCAL,
            )
            .await;
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "{domain}"
            );
        }
        assert_eq!(seen.load(Ordering::Relaxed), 9);
        mock.abort();
    }
}

#[tokio::test]
async fn encrypted_pool_admission_obeys_attempt_deadline() {
    let (listener, _, roots) = listener(b"dot", "127.0.0.1").await;
    let addr = listener.local_addr().unwrap();
    let client = Client::with_roots(roots);
    let dest = Arc::new(Destination::new("127.0.0.1".into(), addr.port(), None).unwrap());
    let q = query("wait.test", RecordType::A);
    let wire = q.to_vec().unwrap();
    let held = client.active.acquire_many(LIMIT as u32).await.unwrap();
    let exchange = client.exchange(addr, &dest, q.metadata.id, &q.queries[0], &wire);
    assert!(timeout(Duration::from_millis(20), exchange).await.is_err());
    drop(held);
    assert_eq!(client.active.available_permits(), LIMIT);
    assert!(client.idle.lock().unwrap().is_empty());
}
