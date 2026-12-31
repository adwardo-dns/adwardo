use super::*;
use std::sync::RwLock;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};

#[tokio::test]
async fn access_edits_keep_cached_answers_across_config_layouts() {
    let password = bcrypt::hash("fixture", 4).unwrap();
    let native = format!(
        "http: {{address: '127.0.0.1:3000'}}\nusers: [{{name: admin, password: '{password}'}}]"
    );
    let legacy = "schema_version: 14\nbind_host: 0.0.0.0\nbind_port: 3000";
    let modern = "schema_version: 35\nhttp: {address: '0.0.0.0:3000'}";
    for header in [&*native, legacy, modern] {
        let glinet = header != native;
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths {
            platform: if glinet {
                crate::Platform::GlInet
            } else {
                crate::Platform::Native
            },
            config: temp.path().join(if glinet {
                "config.yaml"
            } else {
                config::FILE_NAME
            }),
            work: temp.path().into(),
            scratch: temp.path().join("scratch"),
        };
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let stats_interval = if header == legacy {
            "  statistics_interval: 1\n"
        } else {
            ""
        };
        std::fs::write(
            &paths.config,
            format!(
                "{header}\ndns:\n{stats_interval}  port: {}\n  upstream_dns: ['{}']\n",
                addr.port(),
                upstream.local_addr().unwrap()
            ),
        )
        .unwrap();
        let mut live = Arc::new(config::prepare(&paths, None).unwrap());
        let stats = Arc::new(adwardo_dns::Stats::default());
        let active = Arc::new(RwLock::new(
            crate::build_resolver(&live, &stats).await.unwrap(),
        ));
        let server = adwardo_dns::Server::bind(&live.bind.dns, 8).await.unwrap();
        let (stop, shutdown) = watch::channel(false);
        let serving = tokio::spawn(server.serve(active.clone(), shutdown));
        let control = Control::new(
            live.bind.clone(),
            live.policy.clone(),
            stats.clone(),
            mpsc::channel(1).0,
        );
        // Return a cacheable A record for cache.test. Count hits on the resolver.
        const QUERY: &[u8] = b"\x22\x31\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05cache\x04test\x00\x00\x01\x00\x01";
        let answering = tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (_, peer) = upstream.recv_from(&mut buf).await.unwrap();
                let mut reply = buf[..QUERY.len()].to_vec();
                reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 42]);
                upstream.send_to(&reply, peer).await.unwrap();
            }
        });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let query = async || {
            client.send_to(QUERY, addr).await.unwrap();
            let mut answer = [0; 512];
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut answer))
                    .await
                    .unwrap()
                    .unwrap();
            assert!(answer[..n].windows(4).any(|s| s == [192, 0, 2, 42]));
            stats.cached.load(Relaxed)
        };
        assert_eq!(query().await, 0);
        assert_eq!(query().await, 1);
        let before = live.revision.unwrap();
        // Both layouts require a revision even on a write that changes nothing.
        if glinet {
            let unchecked = Operation::Access { revision: None };
            assert!(matches!(
                execute(
                    unchecked,
                    Bytes::from_static(b"{}"),
                    &paths,
                    &mut live,
                    &active,
                    &control,
                    &mut Weak::new()
                )
                .await,
                Err(EditError::Conflict)
            ));
        }
        let token = config::editor::token(before);
        let op = Operation::Access {
            revision: Some(format!("\"{token}\"").parse().unwrap()),
        };
        execute(
            op,
            Bytes::from_static(br#"{"disallowed_clients":["192.0.2.9"]}"#),
            &paths,
            &mut live,
            &active,
            &control,
            &mut Weak::new(),
        )
        .await
        .unwrap();
        assert_ne!(before.as_ref(), live.revision.unwrap().as_ref());
        assert_eq!(
            query().await,
            2,
            "cache lost after access edit for {}",
            paths.config.display()
        );
        stop.send_replace(true);
        serving.await.unwrap().unwrap();
        answering.abort();
    }
}
