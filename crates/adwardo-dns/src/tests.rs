use std::net::Ipv4Addr;

use adwardo_filter::ListKind;
use hickory_proto::op::{MessageType, Query as Question};
use hickory_proto::rr::rdata::SOA;
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use super::*;
use crate::cache::Cache;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

pub(super) fn settings() -> Settings {
    Settings {
        access: Arc::new(Access::new(&[], &[], &[], 0, (24, 56), &[]).unwrap()),
        clients: Arc::new(Clients::new(true)),
        protection_enabled: true,
        aaaa_disabled: false,
        enable_dnssec: false,
        refuse_any: true,
        upstream_dns: vec!["127.0.0.1:1".into()],
        fallback_dns: vec![],
        bootstrap_dns: vec![],
        timeout: Duration::from_secs(1),
        cache_size: 4096,
        blocking_mode: "default".into(),
        blocked_response_ttl: 17,
    }
}

pub(super) async fn fixture(settings: Settings, rules: &str) -> Resolver {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(dir.path()).unwrap();
    if !rules.is_empty() {
        engine
            .replace(1, ListKind::Block, rules.as_bytes())
            .unwrap();
    }
    Resolver::new(settings, Arc::new(engine), Arc::new(Stats::default()))
        .await
        .unwrap()
}

pub(super) fn query(domain: &str, kind: RecordType) -> Message {
    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    request.add_query(Question::query(Name::from_ascii(domain).unwrap(), kind));
    request
}

pub(super) async fn ask(resolver: &Resolver, q: &Message, client: IpAddr) -> Message {
    let wire = resolver
        .resolve(q.to_vec().unwrap(), client, true)
        .await
        .unwrap();
    let reply = decode(&wire).unwrap();
    assert_eq!(reply.metadata.id, q.metadata.id);
    assert_eq!(reply.metadata.message_type, MessageType::Response);
    assert_eq!(
        reply.metadata.recursion_desired,
        q.metadata.recursion_desired
    );
    assert_eq!(reply.queries, q.queries);
    reply
}

#[tokio::test]
async fn access_precedes_rewrites_and_stats_even_without_protection() {
    for active in [true, false] {
        let mut config = settings();
        config.access =
            Arc::new(Access::new(&[], &[], &["||local.test^".into()], 0, (24, 56), &[]).unwrap());
        config.protection_enabled = active;
        let server = fixture(config, "||local.test^$dnsrewrite=192.0.2.1").await;
        let q = query("LOCAL.test.", RecordType::A);
        let raw = q.to_vec().unwrap();
        assert!(server.resolve(raw.clone(), CLIENT, true).await.is_none());
        let reply = decode(&server.resolve(raw, CLIENT, false).await.unwrap()).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        assert_eq!(reply.metadata.id, q.metadata.id);
        assert_eq!(reply.queries, q.queries);
        assert!(reply.answers.is_empty());
        for counter in [
            &server.stats.queries,
            &server.stats.failed,
            &server.stats.elapsed_us,
            &server.stats.rewritten,
            &server.stats.blocked,
            &server.stats.cached,
        ] {
            assert_eq!(counter.load(Relaxed), 0);
        }
    }
}

pub(super) async fn next_request(socket: &UdpSocket) -> (SocketAddr, Message) {
    let mut buf = [0; 1024];
    let (size, peer) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    (peer, decode(&buf[..size]).unwrap())
}

pub(super) fn answer(request: &Message, address: [u8; 4]) -> Message {
    let mut reply = response(request, ResponseCode::NoError);
    reply.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        42,
        RData::from(Ipv4Addr::from(address)),
    ));
    reply
}

#[test]
fn validation_is_offline_and_rejects_bad_endpoints() {
    let mut s = settings();
    for host in [
        "1.1.1.1",
        "udp://[::1]:53",
        "tcp://::1",
        "[/example.org/domain.org/]tcp://127.0.0.1:5353",
    ] {
        s.upstream_dns = vec![host.into()];
        validate(&s, &[]).unwrap();
    }
    for host in [
        "",
        "127.0.0.1:0",
        "999.1.1.1",
        "https://example.org",
        "[//]1.1.1.1",
        "dns.example",
    ] {
        s.upstream_dns = vec![host.into()];
        assert!(validate(&s, &[]).is_err(), "{host}");
    }
    s.bootstrap_dns.push("127.0.0.1:53".parse().unwrap());
    validate(&s, &[]).unwrap();
    s.timeout = Duration::ZERO;
    assert!(validate(&s, &[]).is_err());
}

#[test]
fn client_upstream_limits_include_shared_fallbacks_and_all_caches() {
    let mut s = settings();
    let mut clients = Clients::new(true);
    clients
        .add_with_upstreams(
            "Desk".into(),
            &["127.0.0.1".into()],
            Box::default(),
            true,
            vec!["127.0.0.1:2".into(); 64],
            32 * 1024 * 1024,
        )
        .unwrap();
    s.clients = Arc::new(clients);
    validate(&s, &[]).unwrap();
    s.fallback_dns.push("127.0.0.1:3".into());
    assert!(validate(&s, &[]).is_err());
    s.fallback_dns.clear();
    Arc::get_mut(&mut s.clients)
        .unwrap()
        .add_with_upstreams(
            "Other".into(),
            &["192.0.2.1".into()],
            Box::default(),
            true,
            vec!["127.0.0.1:2".into()],
            32 * 1024 * 1024,
        )
        .unwrap();
    assert!(validate(&s, &[]).is_err());
    s.cache_size = 0;
    validate(&s, &[]).unwrap();
}

#[tokio::test]
async fn wire_type_selectors_distinguish_legacy_types_from_any() {
    let resolver = fixture(
        settings(),
        "||types.test^$dnstype=NSAP-PTR|NXNAME|RESINFO,dnsrewrite=REFUSED\n\
         ||types.test^$dnstype=ANY,dnsrewrite=SERVFAIL\n\
         ||types.test^$dnstype=~ANY|~NSAP-PTR|~NXNAME|~RESINFO,dnsrewrite=NXDOMAIN\n",
    )
    .await;
    for (code, expected) in [
        (23, ResponseCode::Refused),
        (128, ResponseCode::Refused),
        (261, ResponseCode::Refused),
        (65400, ResponseCode::NXDomain),
    ] {
        let q = query("types.test.", RecordType::from(code));
        let reply = ask(&resolver, &q, CLIENT).await;
        assert_eq!(reply.metadata.response_code, expected, "type {code}");
    }
}

#[tokio::test]
async fn block_modes_record_types_and_rewrite_answers() {
    for mode in ["default", "null_ip", "nxdomain", "refused"] {
        let mut s = settings();
        s.blocking_mode = mode.into();
        let resolver = fixture(s, "||ads.test^").await;
        for kind in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
            let msg = ask(&resolver, &query("Ads.Test.", kind), CLIENT).await;
            assert!(msg.metadata.recursion_available);
            match mode {
                _ if kind == RecordType::TXT => {
                    assert!(msg.answers.is_empty());
                    assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
                }
                "nxdomain" => assert_eq!(msg.metadata.response_code, ResponseCode::NXDomain),
                "refused" => assert_eq!(msg.metadata.response_code, ResponseCode::Refused),
                _ => {
                    let rr = &msg.answers[0];
                    assert_eq!(rr.record_type(), kind);
                    assert_eq!(rr.ttl, 17);
                    assert!(rr.data.ip_addr().unwrap().is_unspecified());
                }
            }
        }
        assert_eq!(resolver.stats.blocked.load(Relaxed), 3);
    }
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut s = settings();
    s.upstream_dns
        .push(format!("[/target.test/]{}", socket.local_addr().unwrap()));
    let resolver = fixture(s, "||host.test^$dnsrewrite=192.0.2.9\n||host.test^$dnsrewrite=2001:db8::8\n||alias.test^$dnsrewrite=target.test\n||target.test^$dnsrewrite=alias.test\n||nx.test^$dnsrewrite=NXDOMAIN").await;
    let upstream = tokio::spawn(async move {
        let (peer, request) = next_request(&socket).await;
        assert_eq!(
            request.queries[0].name,
            Name::from_ascii("target.test.").unwrap()
        );
        socket
            .send_to(&answer(&request, [192, 0, 2, 44]).to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    for (kind, expected) in [
        (RecordType::A, "192.0.2.9"),
        (RecordType::AAAA, "2001:db8::8"),
    ] {
        let msg = ask(&resolver, &query("host.test.", kind), CLIENT).await;
        assert_eq!(msg.answers[0].data.ip_addr().unwrap().to_string(), expected);
    }
    let msg = ask(&resolver, &query("alias.test.", RecordType::A), CLIENT).await;
    assert_eq!(
        msg.answers[0].data,
        RData::CNAME(CNAME(Name::from_ascii("target.test.").unwrap()))
    );
    upstream.await.unwrap();
    assert_eq!(
        msg.answers[1].name,
        Name::from_ascii("target.test.").unwrap()
    );
    assert_eq!(
        msg.answers[1].data.ip_addr().unwrap().to_string(),
        "192.0.2.44"
    );
    let msg = ask(&resolver, &query("nx.test.", RecordType::A), CLIENT).await;
    assert_eq!(msg.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(resolver.stats.rewritten.load(Relaxed), 4);
}

#[tokio::test]
async fn malformed_queries_responses_and_transfers_never_go_upstream() {
    let resolver = fixture(settings(), "").await;
    let q = query("demo.test.", RecordType::A);
    let response_packet = answer(&q, [192, 0, 2, 1]).to_vec().unwrap();
    assert!(
        resolver
            .resolve(response_packet, CLIENT, true)
            .await
            .is_none()
    );
    assert!(resolver.resolve(vec![0; 11], CLIENT, true).await.is_none());
    let mut trailing = q.to_vec().unwrap();
    trailing.push(1);
    let mut multiple = q.clone();
    multiple.add_query(q.queries[0].clone());
    for bytes in [trailing, multiple.to_vec().unwrap(), vec![0; 12]] {
        let wire = resolver.resolve(bytes, CLIENT, true).await.unwrap();
        assert_eq!(
            decode(&wire).unwrap().metadata.response_code,
            ResponseCode::FormErr
        );
    }
    let msg = ask(&resolver, &query("demo.test.", RecordType::AXFR), CLIENT).await;
    assert_eq!(msg.metadata.response_code, ResponseCode::Refused);
}

#[tokio::test]
async fn client_cache_isolated_by_ip_even_for_ids_sharing_one_upstream() {
    let custom = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let default = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut s = settings();
    s.upstream_dns = vec![default.local_addr().unwrap().to_string()];
    let addr = custom.local_addr().unwrap();
    Arc::get_mut(&mut s.clients)
        .unwrap()
        .add_with_upstreams(
            "Room".into(),
            &["192.0.2.0/24".into(), "2001:db8::1".into()],
            Box::default(),
            false,
            vec![addr.to_string()],
            4096,
        )
        .unwrap();
    let resolver = fixture(s, "").await;
    assert!(resolver.forwards_to(addr));
    let q = query("shared.test.", RecordType::A);
    let send = async |socket: &UdpSocket, last| {
        let (peer, req) = next_request(socket).await;
        socket
            .send_to(&answer(&req, [192, 0, 2, last]).to_vec().unwrap(), peer)
            .await
            .unwrap();
    };
    let replies = async {
        send(&custom, 1).await;
        send(&default, 2).await;
        send(&custom, 3).await;
        send(&custom, 4).await;
    };
    let queries = async {
        for _ in 0..2 {
            for (ip, last) in [
                ("192.0.2.3", 1),
                ("198.51.100.1", 2),
                ("192.0.2.4", 3),
                ("2001:db8::1", 4),
            ] {
                let msg = ask(&resolver, &q, ip.parse().unwrap()).await;
                assert_eq!(
                    msg.answers[0].data.ip_addr(),
                    Some(Ipv4Addr::new(192, 0, 2, last).into())
                );
            }
        }
    };
    tokio::join!(queries, replies);
    assert_eq!(resolver.stats.cached.load(Relaxed), 4);
}

#[tokio::test]
async fn cached_rewrite_targets_cannot_bypass_question_or_response_rules() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut s = settings();
    Arc::get_mut(&mut s.clients)
        .unwrap()
        .add_with_upstreams(
            "Desk".into(),
            &["127.0.0.1".into()],
            Box::default(),
            true,
            vec![format!("[/target.test/]{}", socket.local_addr().unwrap())],
            4096,
        )
        .unwrap();
    s.cache_size = 0;
    s.blocking_mode = "nxdomain".into();
    let resolver = fixture(
        s,
        "||one.test^$dnsrewrite=deny.target.test\n\
        ||two.test^$dnsrewrite=other.target.test\n\
        ||deny.target.test^\n||192.0.2.9^\n",
    )
    .await;
    let responses = async {
        for expected in ["deny.target.test.", "other.target.test."] {
            let (peer, req) = next_request(&socket).await;
            assert_eq!(req.queries[0].name.to_ascii(), expected);
            socket
                .send_to(&answer(&req, [192, 0, 2, 9]).to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    };
    let queries = async {
        for (alias, target) in [
            ("one.test.", "deny.target.test."),
            ("two.test.", "other.target.test."),
        ] {
            for _ in 0..2 {
                let msg = ask(&resolver, &query(alias, RecordType::A), CLIENT).await;
                assert_eq!(msg.answers.len(), 2);
                assert_eq!(msg.answers[1].name.to_ascii(), target);
            }
            let msg = ask(&resolver, &query(target, RecordType::A), CLIENT).await;
            assert_eq!(msg.metadata.response_code, ResponseCode::NXDomain);
        }
    };
    tokio::join!(queries, responses);
    assert_eq!(resolver.stats.cached.load(Relaxed), 3);
}

#[tokio::test]
async fn longest_zone_checks_reply_id_and_question_before_caching_by_client() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut s = settings();
    s.upstream_dns.extend([
        "[/test/]127.0.0.1:2".into(),
        format!("[/example.test/]udp://{}", socket.local_addr().unwrap()),
    ]);
    let resolver = fixture(s, "||example.test^$client=192.0.2.1").await;
    let upstream = tokio::spawn(async move {
        let (peer, request) = next_request(&socket).await;
        let mut fake = answer(&request, [192, 0, 2, 99]);
        fake.metadata.id ^= 15;
        socket.send_to(&fake.to_vec().unwrap(), peer).await.unwrap();
        fake.metadata.id = request.metadata.id;
        fake.queries[0].query_type = RecordType::AAAA;
        socket.send_to(&fake.to_vec().unwrap(), peer).await.unwrap();
        let reply = answer(&request, [192, 0, 2, 9]);
        socket
            .send_to(&reply.to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    let mut q = query("www.Example.test.", RecordType::A);
    for id in [42, 91] {
        q.metadata.id = id;
        let msg = ask(&resolver, &q, CLIENT).await;
        assert_eq!(
            msg.answers[0].data.ip_addr().unwrap().to_string(),
            "192.0.2.9"
        );
    }
    let msg = ask(&resolver, &q, "192.0.2.1".parse().unwrap()).await;
    assert!(msg.answers[0].data.ip_addr().unwrap().is_unspecified());
    assert_eq!(resolver.stats.cached.load(Relaxed), 1);
    assert_eq!(resolver.stats.blocked.load(Relaxed), 1);
    upstream.await.unwrap();
}

#[tokio::test]
async fn raw_utf8_question_still_checks_upstream_addresses() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut s = settings();
    s.upstream_dns = vec![socket.local_addr().unwrap().to_string()];
    let resolver = fixture(s, "||xn--bcher-kva.test^\n192.0.2.77").await;
    let mut q = query("test.", RecordType::A);
    q.queries[0].name = Name::from_labels(["bücher".as_bytes(), b"test"]).unwrap();
    let upstream = async {
        let (peer, request) = next_request(&socket).await;
        assert_eq!(request.queries, q.queries);
        let reply = answer(&request, [192, 0, 2, 77]);
        socket
            .send_to(&reply.to_vec().unwrap(), peer)
            .await
            .unwrap();
    };
    let (msg, ()) = tokio::join!(ask(&resolver, &q, CLIENT), upstream);
    assert!(msg.answers[0].data.ip_addr().unwrap().is_unspecified());
}

#[tokio::test]
async fn cname_targets_are_filtered_unless_original_question_allowed() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut s = settings();
    s.upstream_dns = vec![socket.local_addr().unwrap().to_string()];
    let resolver = fixture(s, "||tracker.test^\n@@||allowed.test^").await;
    let upstream = tokio::spawn(async move {
        for _ in 0..2 {
            let (peer, request) = next_request(&socket).await;
            let mut reply = response(&request, ResponseCode::NoError);
            reply.add_answer(Record::from_rdata(
                request.queries[0].name.clone(),
                10,
                RData::CNAME(CNAME(Name::from_ascii("tracker.test.").unwrap())),
            ));
            socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let msg = ask(&resolver, &query("www.test.", RecordType::A), CLIENT).await;
    assert!(msg.answers[0].data.ip_addr().unwrap().is_unspecified());
    let msg = ask(&resolver, &query("allowed.test.", RecordType::A), CLIENT).await;
    assert_eq!(msg.answers[0].record_type(), RecordType::CNAME);
    upstream.await.unwrap();
}

#[tokio::test]
async fn upstream_truncation_retries_tcp_and_downstream_limit_depends_on_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let socket = UdpSocket::bind(addr).await.unwrap();
    let mut s = settings();
    s.upstream_dns = vec![addr.to_string()];
    let resolver = fixture(s, "").await;
    let upstream = tokio::spawn(async move {
        let (peer, request) = next_request(&socket).await;
        let mut short = answer(&request, [192, 0, 2, 1]);
        short.metadata.truncation = true;
        let mut wire = short.to_vec().unwrap();
        wire.pop();
        socket.send_to(&wire, peer).await.unwrap();
        let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            server::read_frame(&mut stream).await.unwrap(),
            request.to_vec().unwrap()
        );
        let mut reply = response(&request, ResponseCode::NoError);
        for id in 1..=35 {
            reply.add_answer(Record::from_rdata(
                request.queries[0].name.clone(),
                42,
                RData::from(Ipv4Addr::new(192, 0, 2, id)),
            ));
        }
        server::write_frame(&mut stream, &reply.to_vec().unwrap())
            .await
            .unwrap();
    });
    let q = query("large.test.", RecordType::A);
    let msg = ask(&resolver, &q, CLIENT).await;
    assert!(msg.metadata.truncation);
    assert!(msg.answers.is_empty());
    let wire = resolver
        .resolve(q.to_vec().unwrap(), CLIENT, false)
        .await
        .unwrap();
    let msg = decode(&wire).unwrap();
    assert_eq!(msg.answers.len(), 35);
    assert!(!msg.metadata.truncation);
    upstream.await.unwrap();
}

#[tokio::test]
async fn fallback_after_timeout_uses_explicit_tcp_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut s = settings();
    s.timeout = Duration::from_millis(150);
    s.upstream_dns = vec![silent.local_addr().unwrap().to_string()];
    s.fallback_dns = vec![format!("tcp://{}", listener.local_addr().unwrap())];
    let resolver = fixture(s, "").await;
    let upstream = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let request = decode(&server::read_frame(&mut stream).await.unwrap()).unwrap();
        let reply = answer(&request, [192, 0, 2, 10]);
        server::write_frame(&mut stream, &reply.to_vec().unwrap())
            .await
            .unwrap();
    });
    let msg = ask(&resolver, &query("fallback.test.", RecordType::A), CLIENT).await;
    assert_eq!(
        msg.answers[0].data.ip_addr().unwrap().to_string(),
        "192.0.2.10"
    );
    upstream.await.unwrap();
    assert_eq!(resolver.stats.failed.load(Relaxed), 0);
    assert_eq!(
        resolver.stats.take_upstream_report(),
        UpstreamReport {
            failed_attempts: 1,
            timeouts: 1,
            fallback_successes: 1,
            ..Default::default()
        }
    );
    // Neither the fallback nor an idle window proves the primary recovered.
    assert_eq!(
        resolver.stats.take_upstream_report(),
        UpstreamReport::default()
    );
    next_request(&silent).await; // discard the original timed-out request
    for (code, recoveries) in [(ResponseCode::ServFail, 1), (ResponseCode::NXDomain, 0)] {
        let q = query("primary.test.", RecordType::A);
        let (reply, ()) = tokio::join!(ask(&resolver, &q, CLIENT), async {
            let (peer, request) = next_request(&silent).await;
            let bytes = response(&request, code).to_vec().unwrap();
            silent.send_to(&bytes, peer).await.unwrap();
        });
        assert_eq!(reply.metadata.response_code, code);
        assert_eq!(
            resolver.stats.take_upstream_report(),
            UpstreamReport {
                recoveries,
                ..Default::default()
            }
        );
    }
    assert_eq!(resolver.stats.failed.load(Relaxed), 1);
}

#[tokio::test]
async fn retries_and_exhaustion_count_failed_exchanges_separately() {
    let broken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut s = settings();
    s.timeout = Duration::from_millis(150);
    s.upstream_dns = vec![
        format!("tcp://{}", broken.local_addr().unwrap()),
        second.local_addr().unwrap().to_string(),
    ];
    let resolver = fixture(s, "||blocked.test^").await;
    let q = query("retry.test.", RecordType::A);
    for succeeds in [false, true] {
        let (reply, ()) = tokio::join!(ask(&resolver, &q, CLIENT), async {
            drop(broken.accept().await.unwrap());
            let (peer, request) = next_request(&second).await;
            if succeeds {
                let bytes = answer(&request, [192, 0, 2, 1]).to_vec().unwrap();
                second.send_to(&bytes, peer).await.unwrap();
            }
        });
        let (code, expected) = if succeeds {
            (
                ResponseCode::NoError,
                UpstreamReport {
                    failed_attempts: 1,
                    retry_successes: 1,
                    recoveries: 1,
                    ..Default::default()
                },
            )
        } else {
            (
                ResponseCode::ServFail,
                UpstreamReport {
                    failed_attempts: 2,
                    timeouts: 1,
                    exhausted: 1,
                    ..Default::default()
                },
            )
        };
        assert_eq!(reply.metadata.response_code, code);
        assert_eq!(resolver.stats.take_upstream_report(), expected);
    }
    ask(&resolver, &q, CLIENT).await;
    ask(&resolver, &query("blocked.test.", RecordType::A), CLIENT).await;
    assert_eq!(resolver.stats.cached.load(Relaxed), 1);
    assert_eq!(resolver.stats.failed.load(Relaxed), 1);
    assert_eq!(
        resolver.stats.take_upstream_report(),
        UpstreamReport::default()
    );
}

#[tokio::test]
async fn hostname_bootstrap_uses_configured_server_and_ignores_unrelated_answers() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = upstream.local_addr().unwrap();
    let mut s = settings();
    s.upstream_dns = vec![format!(
        "dns.test:{}",
        upstream.local_addr().unwrap().port()
    )];
    // The global configuration and both clients must use just one A/AAAA pair.
    for ip in ["127.0.0.1", "192.0.2.1"] {
        Arc::get_mut(&mut s.clients)
            .unwrap()
            .add_with_upstreams(
                ip.into(),
                &[ip.into()],
                Box::default(),
                true,
                s.upstream_dns.clone(),
                4096,
            )
            .unwrap();
    }
    s.bootstrap_dns = vec![bootstrap.local_addr().unwrap()];
    let mock = tokio::spawn(async move {
        let mut families = vec![RecordType::A, RecordType::AAAA];
        for _ in 0..2 {
            let (peer, request) = next_request(&bootstrap).await;
            let kind = request.queries[0].query_type;
            assert!(families.contains(&kind));
            families.retain(|&other| other != kind);
            assert_eq!(request.queries, query("dns.test.", kind).queries);
            let mut reply = response(&request, ResponseCode::NoError);
            if kind == RecordType::A {
                reply.add_answer(Record::from_rdata(
                    Name::from_ascii("other.test.").unwrap(),
                    10,
                    RData::from(Ipv4Addr::new(127, 0, 0, 2)),
                ));
                reply.add_answer(Record::from_rdata(
                    request.queries[0].name.clone(),
                    10,
                    RData::from(Ipv4Addr::LOCALHOST),
                ));
            }
            bootstrap
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
        let (peer, request) = next_request(&upstream).await;
        let reply = answer(&request, [192, 0, 2, 123]);
        upstream
            .send_to(&reply.to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    let resolver = fixture(s, "").await;
    assert!(resolver.forwards_to(endpoint));
    assert!(!resolver.forwards_to(SocketAddr::new(
        "127.0.0.2".parse().unwrap(),
        endpoint.port()
    )));
    let msg = ask(&resolver, &query("test.", RecordType::A), CLIENT).await;
    assert_eq!(
        msg.answers[0].data.ip_addr().unwrap().to_string(),
        "192.0.2.123"
    );
    mock.await.unwrap();
}

#[test]
fn cache_budget_zero_ttl_negative_soa_and_unsafe_variants() {
    let mut q = query("example.test.", RecordType::A);
    let cache = Cache::new(550);
    let key = cache.key(&q, CLIENT, &q.to_vec().unwrap()).unwrap();
    let mut msg = answer(&q, [192, 0, 2, 1]);
    msg.answers[0].ttl = 0;
    cache.insert(key.clone(), &mut msg);
    assert!(cache.get(&key, 7).is_none());
    let mut msg = response(&q, ResponseCode::NXDomain);
    cache.insert(key.clone(), &mut msg);
    assert!(cache.get(&key, 7).is_none());
    let soa = SOA::new(Name::root(), Name::root(), 1, 2, 3, 4, 5);
    msg.add_authority(Record::from_rdata(Name::root(), 42, RData::SOA(soa)));
    cache.insert(key.clone(), &mut msg);
    let reply = cache.get(&key, 7).unwrap().reply;
    assert_eq!(reply.metadata.id, 7);
    assert_eq!(reply.authorities[0].ttl, 5);
    cache.insert(vec![11; 35], &mut msg);
    assert!(cache.get(&key, 7).is_none());
    assert!(cache.get(&[11; 35], 7).is_some());
    q.metadata.checking_disabled = true;
    assert!(cache.key(&q, CLIENT, &q.to_vec().unwrap()).is_none());
    q.metadata.checking_disabled = false;
    q.edns = Some(Edns::new());
    q.edns.as_mut().unwrap().set_dnssec_ok(true);
    assert!(cache.key(&q, CLIENT, &q.to_vec().unwrap()).is_none());
}

#[tokio::test]
async fn hosts_follow_blocking_mode_but_explicit_rewrites_override_it() {
    for mode in ["default", "null_ip", "nxdomain", "refused"] {
        let mut s = settings();
        s.blocking_mode = mode.into();
        let resolver = fixture(s, "192.0.2.77 host.test\n127.0.0.1 loop.test\n::1 loop.test v6.test\n||forced.test^$dnsrewrite=192.0.2.77\n||block.test^").await;
        for (domain, kind, expected) in [
            ("host.test.", RecordType::A, "192.0.2.77"),
            ("host.test.", RecordType::AAAA, "::"),
            ("loop.test.", RecordType::A, "127.0.0.1"),
            ("v6.test.", RecordType::AAAA, "::1"),
            ("loop.test.", RecordType::AAAA, "::1"),
            ("block.test.", RecordType::HTTPS, ""),
        ] {
            let reply = ask(&resolver, &query(domain, kind), CLIENT).await;
            match mode {
                "nxdomain" => assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain),
                "refused" => assert_eq!(reply.metadata.response_code, ResponseCode::Refused),
                _ if kind == RecordType::HTTPS => assert!(reply.answers.is_empty()),
                "null_ip" => assert!(reply.answers[0].data.ip_addr().unwrap().is_unspecified()),
                _ => assert_eq!(
                    reply.answers[0].data.ip_addr().unwrap().to_string(),
                    expected
                ),
            }
        }
        let forced = ask(&resolver, &query("forced.test.", RecordType::A), CLIENT).await;
        assert_eq!(
            forced.answers[0].data.ip_addr().unwrap().to_string(),
            "192.0.2.77"
        );
        for kind in [
            RecordType::CNAME,
            RecordType::MX,
            RecordType::SVCB,
            RecordType::DNSKEY,
        ] {
            let msg = ask(&resolver, &query("block.test.", kind), CLIENT).await;
            assert!(msg.answers.is_empty());
            assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        }
        let msg = ask(&resolver, &query("block.test.", RecordType::ANY), CLIENT).await;
        assert_eq!(msg.metadata.response_code, ResponseCode::NotImp);
    }
}

#[tokio::test]
async fn scoped_addresses_keep_distinct_zones_until_aaaa_encoding() {
    let resolver = fixture(
        settings(),
        "fe80::7%lan host.test alias.test\n\
         fe80::7%lan host.test\n\
         fe80::7%wan host.test\n\
         ||forced.test^$dnsrewrite=fe80::7%lan\n\
         @@||forced.test^$dnsrewrite=fe80::7%wan\n",
    )
    .await;
    for (name, count) in [("host.test.", 2), ("alias.test.", 1), ("forced.test.", 1)] {
        let reply = ask(&resolver, &query(name, RecordType::AAAA), CLIENT).await;
        assert_eq!(reply.answers.len(), count, "{name}");
        for record in reply.answers {
            assert_eq!(record.data.ip_addr().unwrap().to_string(), "fe80::7");
        }
    }
}

#[tokio::test]
async fn wildcard_listener_only_conflicts_with_local_targets_of_the_same_family_and_port() {
    let v4 = "0.0.0.0:53".parse().unwrap();
    let v6 = "[::]:53".parse().unwrap();
    let mut s = settings();
    s.upstream_dns = vec!["1.1.1.1".into(), "2606:4700:4700::1111".into()];
    s.bootstrap_dns = vec!["192.0.2.53:53".parse().unwrap()];
    s.fallback_dns = vec!["tcp://127.0.0.1:5353".into()];
    validate(&s, &[v4, v6]).unwrap();
    let resolver = fixture(s.clone(), "").await;
    assert!(!resolver.forwards_to(v4));
    assert!(!resolver.forwards_to(v6));

    s.bootstrap_dns = vec!["[::1]:53".parse().unwrap()];
    validate(&s, &[v4]).unwrap();
    assert!(validate(&s, &[v6]).is_err());
    s.bootstrap_dns.clear();
    s.fallback_dns = vec!["tcp://[::ffff:127.0.0.1]:53".into()];
    validate(&s, &[v6]).unwrap();
    assert!(validate(&s, &[v4]).is_err());
    let resolver = fixture(s.clone(), "").await;
    assert!(resolver.forwards_to(v4));
    assert!(!resolver.forwards_to(v6));

    s.fallback_dns.clear();
    for interface in if_addrs::get_if_addrs().unwrap() {
        let ip = interface.ip().to_canonical();
        s.upstream_dns = vec![SocketAddr::new(ip, 53).to_string()];
        assert!(validate(&s, &[v4, v6]).is_err());
        validate(&s, &[if ip.is_ipv4() { v6 } else { v4 }]).unwrap();
    }
}

#[tokio::test]
async fn forwarding_check_covers_all_routes_and_ports() {
    let mut s = settings();
    s.upstream_dns
        .push("[/private.test/]udp://[::1]:5353".into());
    s.fallback_dns.push("tcp://127.0.0.2:53".into());
    let resolver = fixture(s, "").await;
    for addr in [
        "127.0.0.1:1",
        "[::1]:5353",
        "127.0.0.2:53",
        "[::ffff:127.0.0.2]:53",
    ] {
        assert!(resolver.forwards_to(addr.parse().unwrap()), "{addr}");
    }
    assert!(!resolver.forwards_to("[::1]:53".parse().unwrap()));
}

#[tokio::test]
async fn wire_labels_and_address_multiplicity() {
    let rules = "-ad.test\n0.0.0.0 mix.test\n192.0.2.44 mix.test\n192.0.2.44 mix.test\n\
                 ||two.test^$dnsrewrite=192.0.2.88\n||two.test^$dnsrewrite=192.0.2.88";
    let resolver = fixture(settings(), rules).await;
    let mut q = query("a.test.", RecordType::A);
    q.queries[0].name = Name::from_labels([b"-ad".as_slice(), b"test"]).unwrap();
    let leading = ask(&resolver, &q, CLIENT).await;
    assert!(leading.answers[0].data.ip_addr().unwrap().is_unspecified());
    for (domain, expected) in [
        ("mix.test.", ["0.0.0.0", "192.0.2.44"]),
        ("two.test.", ["192.0.2.88", "192.0.2.88"]),
    ] {
        let msg = ask(&resolver, &query(domain, RecordType::A), CLIENT).await;
        let ips: Vec<_> = msg
            .answers
            .iter()
            .map(|rr| rr.data.ip_addr().unwrap().to_string())
            .collect();
        assert_eq!(ips, expected);
    }
}

#[tokio::test]
async fn structured_rewrites_return_only_the_requested_rrset() {
    use hickory_proto::rr::rdata::svcb::{Alpn, SvcParamKey, SvcParamValue};
    use hickory_proto::rr::rdata::{HTTPS, MX, PTR, SRV, SVCB, TXT};

    let resolver = fixture(
        settings(),
        r"||records.test^$dnsrewrite=NOERROR;PTR;target.test.
||records.test^$dnsrewrite=NOERROR;MX;10 target.test
||records.test^$dnsrewrite=NOERROR;TXT;Token\, Upper; Unicode ☀
||records.test^$dnsrewrite=NOERROR;SRV;10 20 443 .
||records.test^$dnsrewrite=NOERROR;HTTPS;1 . port=8443 alpn=h3
||records.test^$dnsrewrite=NOERROR;SVCB;0 target.test",
    )
    .await;
    let target = Name::from_ascii("target.test.").unwrap();
    for expected in [
        RData::PTR(PTR(target.clone())),
        RData::MX(MX::new(10, target.clone())),
        RData::TXT(TXT::try_new(std::iter::once("Token, Upper; Unicode ☀".as_bytes())).unwrap()),
        RData::SRV(SRV::new(10, 20, 443, Name::root())),
        RData::HTTPS(HTTPS(SVCB::new(
            1,
            Name::root(),
            vec![
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".into()])),
                ),
                (SvcParamKey::Port, SvcParamValue::Port(8443)),
            ],
        ))),
        RData::SVCB(SVCB::new(0, target, vec![])),
    ] {
        let q = query("records.test.", expected.record_type());
        let msg = ask(&resolver, &q, CLIENT).await;
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            msg.answers,
            [Record::from_rdata(q.queries[0].name.clone(), 17, expected)]
        );
    }
    let empty = ask(&resolver, &query("records.test.", RecordType::AAAA), CLIENT).await;
    assert_eq!(empty.metadata.response_code, ResponseCode::NoError);
    assert!(empty.answers.is_empty());
    assert_eq!(resolver.stats.rewritten.load(Relaxed), 7);
}

#[tokio::test]
async fn service_rewrites_keep_valid_params_when_an_id_or_hint_is_unusable() {
    use hickory_proto::rr::rdata::svcb::SvcParamKey;

    // The pinned server times out on these malformed values. Always answer.
    for bad in [
        "alpn=".into(),
        format!("alpn={}", "x".repeat(256)),
        "ipv6hint=192.0.2.2".into(),
    ] {
        for kind in [RecordType::HTTPS, RecordType::SVCB] {
            let rule = format!("||svc.test^$dnsrewrite=NOERROR;{kind};1 . {bad} port=8443");
            let resolver = fixture(settings(), &rule).await;
            let q = query("svc.test.", kind);
            for udp in [true, false] {
                let wire = resolver
                    .resolve(q.to_vec().unwrap(), CLIENT, udp)
                    .await
                    .unwrap();
                let msg = decode(&wire).unwrap();
                assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
                assert_eq!(msg.answers.len(), 1);
                let params = match &msg.answers[0].data {
                    RData::HTTPS(https) => &https.0.svc_params,
                    RData::SVCB(svc) => &svc.svc_params,
                    _ => panic!("missing service record"),
                };
                assert_eq!(
                    params.as_slice(),
                    &[(SvcParamKey::Port, SvcParamValue::Port(8443))]
                );
            }
        }
    }
}

#[tokio::test]
async fn large_txt_rrset_truncates_over_udp_and_survives_tcp_retry() {
    let rule = format!("||long.test^$dnsrewrite=NOERROR;TXT;{}\n", "x".repeat(255));
    let resolver = fixture(settings(), &rule.repeat(2)).await;
    let q = query("long.test.", RecordType::TXT);
    let short = ask(&resolver, &q, CLIENT).await;
    assert!(short.metadata.truncation);
    assert!(short.to_vec().unwrap().len() <= 512);
    let packet = resolver
        .resolve(q.to_vec().unwrap(), CLIENT, false)
        .await
        .unwrap();
    let full = decode(&packet).unwrap();
    assert!(!full.metadata.truncation);
    assert_eq!(full.answers.len(), 2);
    assert_eq!(full.answers[0], full.answers[1]);
}

#[tokio::test]
async fn response_filters_use_the_client_and_record_type_before_caching() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut settings = settings();
    settings.upstream_dns = vec![socket.local_addr().unwrap().to_string()];
    let mut clients = Clients::new(true);
    clients
        .add(
            "Desk".into(),
            &["192.0.2.0/24".into()],
            Box::new(["device_pc"]),
            true,
        )
        .unwrap();
    settings.clients = Arc::new(clients);
    let resolver = fixture(
        settings,
        "\
        ||alias.test^$dnstype=A\n\
        ||192.0.2.9^$dnstype=A,ctag=device_pc,client=Desk\n\
        @@||except.test^\n",
    )
    .await;
    let upstream = tokio::spawn(async move {
        for _ in 0..3 {
            let (peer, request) = next_request(&socket).await;
            let name = Name::from_ascii("alias.test.").unwrap();
            let mut reply = response(&request, ResponseCode::NoError);
            reply.add_answer(Record::from_rdata(
                request.queries[0].name.clone(),
                42,
                RData::CNAME(CNAME(name.clone())),
            ));
            for last in [8, 9] {
                reply.add_answer(Record::from_rdata(
                    name.clone(),
                    42,
                    RData::from(Ipv4Addr::new(192, 0, 2, last)),
                ));
            }
            socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let desk = "192.0.2.21".parse().unwrap();
    let q = query("request.test.", RecordType::A);
    assert_eq!(ask(&resolver, &q, CLIENT).await.answers.len(), 3);
    let denied = ask(&resolver, &q, desk).await;
    assert_eq!(denied.answers.len(), 1);
    assert!(denied.answers[0].data.ip_addr().unwrap().is_unspecified());
    assert_eq!(ask(&resolver, &q, CLIENT).await.answers.len(), 3);
    let except = query("except.test.", RecordType::A);
    assert_eq!(ask(&resolver, &except, desk).await.answers.len(), 3);
    assert_eq!(resolver.stats.cached.load(Relaxed), 1);
    assert_eq!(resolver.stats.blocked.load(Relaxed), 1);
    upstream.await.unwrap();
}

#[tokio::test]
async fn https_checks_all_address_hints_using_the_https_type() {
    let resolver = fixture(
        settings(),
        "||2001:db8::2^$dnstype=HTTPS\n||192.0.2.1^$dnstype=A",
    )
    .await;
    let engine = resolver.engine.as_ref().unwrap();
    let profile = resolver.clients.get(CLIENT);
    use hickory_proto::rr::rdata::{
        A, AAAA, HTTPS, SVCB,
        svcb::{IpHint, SvcParamKey},
    };
    let v4 = (
        SvcParamKey::Ipv4Hint,
        SvcParamValue::Ipv4Hint(IpHint(vec![A::new(192, 0, 2, 1)])),
    );
    let v6 = (
        SvcParamKey::Ipv6Hint,
        SvcParamValue::Ipv6Hint(IpHint(vec![
            AAAA("2001:db8::1".parse().unwrap()),
            AAAA("2001:db8::2".parse().unwrap()),
        ])),
    );
    for (params, expected) in [(vec![v4.clone()], None), (vec![v4, v6], Some(vec![]))] {
        let data = HTTPS(SVCB::new(1, Name::root(), params));
        let record = Record::from_rdata(
            Name::from_ascii("hints.test.").unwrap(),
            60,
            RData::HTTPS(data),
        );
        assert_eq!(
            filter_answers(engine, &[record], true, CLIENT, profile).unwrap(),
            expected
        );
    }
}

#[test]
fn negative_wire_matches_record_encoding_for_every_header_profile() {
    // Exercise both the shortest name and a 255-byte name, with 127 labels.
    for name in [".", "MiXeD.invalid.", &"a.".repeat(127)] {
        for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
            for flags in 0..16 {
                let mut request = query(name, RecordType::AAAA);
                request.metadata.id = 0xff00 + flags;
                request.metadata.recursion_desired = flags & 1 != 0;
                request.metadata.checking_disabled = flags & 2 != 0;
                request.metadata.authentic_data = true;
                if flags & 4 != 0 {
                    let mut edns = Edns::new();
                    edns.set_dnssec_ok(flags & 8 != 0).set_max_payload(4096);
                    request.set_edns(edns);
                }
                let mut expected = response(&request, code);
                expected.add_authority(Record::from_rdata(
                    request.queries[0].name.clone(),
                    721,
                    RData::SOA(SOA::new(
                        Name::from_ascii("ns.invalid.").unwrap(),
                        Name::from_ascii("hostmaster.invalid.").unwrap(),
                        1,
                        1800,
                        900,
                        604_800,
                        86_400,
                    )),
                ));
                let packet = negative::answer(&request, code, 721).unwrap();
                assert!(packet.len() <= 512);
                let actual = decode(&packet).unwrap();
                assert_eq!(actual, decode(&expected.to_vec().unwrap()).unwrap());
                assert_eq!(actual.queries[0].name.to_ascii(), name);
            }
        }
    }
}

#[tokio::test]
async fn aaaa_suppression_precedes_rewrites_and_preserves_query_validation() {
    for ttl in [0, 29] {
        let mut settings = settings();
        settings.aaaa_disabled = true;
        settings.protection_enabled = false;
        settings.blocked_response_ttl = ttl;
        let resolver = fixture(settings, "||local.test^$dnsrewrite=2001:db8::33\n").await;
        let mut q = query("local.test.", RecordType::AAAA);
        q.set_edns(Edns::new());
        let reply = ask(&resolver, &q, CLIENT).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(reply.answers.is_empty());
        assert_eq!(reply.authorities.len(), 1);
        let soa = &reply.authorities[0];
        assert_eq!(soa.name, q.queries[0].name);
        assert_eq!(soa.record_type(), RecordType::SOA);
        assert_eq!(soa.ttl, if ttl == 0 { 3600 } else { ttl });
        assert_eq!(resolver.stats.rewritten.load(Relaxed), 0);
        assert_eq!(resolver.stats.cached.load(Relaxed), 0);

        q.edns.as_mut().unwrap().set_version(1);
        let invalid = ask(&resolver, &q, CLIENT).await;
        // BADVERS and BADSIG share wire code 16. Hickory decodes it as BADSIG.
        assert_eq!(u16::from(invalid.metadata.response_code), 16);
        assert_eq!(invalid.edns.as_ref().unwrap().version(), 0);
        assert!(invalid.authorities.is_empty());
    }
}

#[tokio::test]
async fn any_can_use_policy_without_enabling_the_cache_or_zone_transfers() {
    let mut settings = settings();
    settings.refuse_any = false;
    let resolver = fixture(settings, "||local.test^$dnstype=ANY,dnsrewrite=SERVFAIL\n").await;
    let q = query("local.test.", RecordType::ANY);
    let response = ask(&resolver, &q, CLIENT).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(resolver.stats.rewritten.load(Relaxed), 1);
    assert!(
        Cache::new(4096)
            .key(&q, CLIENT, &q.to_vec().unwrap())
            .is_none()
    );
    for kind in [RecordType::AXFR, RecordType::IXFR] {
        let denied = ask(&resolver, &query("local.test.", kind), CLIENT).await;
        assert_eq!(denied.metadata.response_code, ResponseCode::Refused);
    }
}

#[test]
fn explicit_dnssec_answers_survive_while_unrequested_proofs_do_not() {
    use hickory_proto::rr::rdata::NULL;
    let q = query("key.test.", RecordType::DNSKEY);
    let rr = |code| {
        Record::from_rdata(
            q.queries[0].name.clone(),
            42,
            RData::Unknown {
                code,
                rdata: NULL::with(vec![0, 1, 2, 3]),
            },
        )
    };
    let mut reply = response(&q, ResponseCode::NoError);
    reply.add_answer(rr(RecordType::DNSKEY));
    reply.add_answer(rr(RecordType::RRSIG));
    reply.add_authority(rr(RecordType::NSEC));
    reply.add_authority(rr(RecordType::NSEC3));
    reply.add_additional(rr(RecordType::DS));
    reply.set_edns(Edns::new());
    records::strip_dnssec(&mut reply, &q);
    assert_eq!(reply.answers, [rr(RecordType::DNSKEY)]);
    assert!(reply.authorities.is_empty() && reply.additionals.is_empty());
    assert!(reply.edns.is_none());
    reply.metadata.response_code = ResponseCode::BADVERS;
    records::strip_dnssec(&mut reply, &q);
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
}

#[tokio::test]
async fn forced_do_preserves_client_options_and_filters_before_both_caches() {
    use hickory_proto::rr::rdata::{NULL, opt::EdnsOption};
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = settings();
    config.enable_dnssec = true;
    config.upstream_dns = vec![socket.local_addr().unwrap().to_string()];
    let resolver = fixture(config, "||alias.test^$dnsrewrite=target.test\n").await;
    let mut original = Edns::new();
    original.set_max_payload(1400);
    original
        .options_mut()
        .insert(EdnsOption::Unknown(65001, vec![17, 18]));
    let upstream = async {
        for name in [
            "target.test.",
            "plain.test.",
            "options.test.",
            "explicit.test.",
        ] {
            let (peer, req) = next_request(&socket).await;
            assert_eq!(req.queries[0].name.to_ascii(), name);
            let opt = req.edns.as_ref().unwrap();
            assert!(opt.flags().dnssec_ok);
            if name == "options.test." {
                assert_eq!(opt.options(), original.options());
                assert_eq!(opt.max_payload(), 1400);
            }
            let mut reply = answer(&req, [192, 0, 2, 5]);
            reply.metadata.authentic_data = true;
            reply.add_answer(Record::from_rdata(
                req.queries[0].name.clone(),
                42,
                RData::Unknown {
                    code: RecordType::RRSIG,
                    rdata: NULL::with(vec![0, 1, 2, 3]),
                },
            ));
            socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    };
    let client = async {
        for _ in 0..2 {
            for (name, count) in [("alias.test.", 2), ("target.test.", 1), ("plain.test.", 1)] {
                let reply = ask(&resolver, &query(name, RecordType::A), CLIENT).await;
                assert_eq!(reply.answers.len(), count);
                assert!(reply.edns.is_none() && !reply.metadata.authentic_data);
                assert_eq!(reply.answers.last().unwrap().record_type(), RecordType::A);
            }
        }
        let mut req = query("options.test.", RecordType::A);
        req.set_edns(original.clone());
        let reply = ask(&resolver, &req, CLIENT).await;
        assert_eq!(reply.answers.len(), 1);
        assert!(!reply.edns.unwrap().flags().dnssec_ok);

        let mut req = query("explicit.test.", RecordType::A);
        req.set_edns(Edns::new());
        req.edns.as_mut().unwrap().set_dnssec_ok(true);
        let reply = ask(&resolver, &req, CLIENT).await;
        assert!(reply.metadata.authentic_data && reply.edns.unwrap().flags().dnssec_ok);
        assert_eq!(reply.answers[1].record_type(), RecordType::RRSIG);
        assert_eq!(resolver.stats.cached.load(Relaxed), 4);
    };
    tokio::join!(upstream, client);
}

#[test]
fn https_changes_preserve_other_answers_and_clear_stale_authentication() {
    use hickory_proto::rr::rdata::{
        AAAA, HTTPS, NULL, SVCB,
        svcb::{IpHint, Mandatory, SvcParamKey as Key},
    };
    let q = query("service.test.", RecordType::HTTPS);
    let rr = |data| Record::from_rdata(q.queries[0].name.clone(), 42, data);
    let hint = (
        Key::Ipv6Hint,
        SvcParamValue::Ipv6Hint(IpHint(vec![AAAA("2001:db8::1".parse().unwrap())])),
    );
    let required = |key| {
        (
            Key::Mandatory,
            SvcParamValue::Mandatory(Mandatory(vec![key])),
        )
    };
    let port = (Key::Port, SvcParamValue::Port(8443));
    let service = |priority, params| {
        rr(RData::HTTPS(HTTPS(SVCB::new(
            priority,
            Name::root(),
            params,
        ))))
    };
    let sig = |kind: RecordType| {
        rr(RData::Unknown {
            code: RecordType::RRSIG,
            rdata: NULL::with(u16::from(kind).to_be_bytes().to_vec()),
        })
    };
    let mut msg = response(&q, ResponseCode::NoError);
    msg.metadata.authentic_data = true;
    msg.answers = vec![
        sig(RecordType::HTTPS),
        service(1, vec![required(Key::Ipv6Hint), hint.clone()]),
        service(2, vec![required(Key::Port), port.clone(), hint]),
        sig(RecordType::CNAME),
    ];
    records::remove_ipv6_hints(&mut msg);
    assert!(!msg.metadata.authentic_data);
    assert_eq!(
        msg.answers,
        [
            service(2, vec![required(Key::Port), port]),
            sig(RecordType::CNAME)
        ]
    );
    msg.metadata.authentic_data = true;
    records::remove_ipv6_hints(&mut msg);
    assert!(msg.metadata.authentic_data);
}
