use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::{Active, Resolver, invalid};

const TCP_IDLE: Duration = Duration::from_secs(10);
const DRAIN: Duration = Duration::from_secs(3);

/// All sockets are bound before serving. A single admission limit bounds work
/// across protocols and addresses, including idle TCP connections.
pub struct Server {
    listeners: Vec<(TcpListener, Arc<UdpSocket>)>,
    slots: Arc<Semaphore>,
}

impl Server {
    pub async fn bind(addresses: &[SocketAddr], max_inflight: usize) -> io::Result<Self> {
        if addresses.is_empty() || !(1..=Semaphore::MAX_PERMITS).contains(&max_inflight) {
            return Err(invalid(
                "DNS requires a listener and a positive concurrency limit",
            ));
        }
        let mut listeners = Vec::with_capacity(addresses.len());
        for &addr in addresses {
            let tcp = bind(addr, Type::STREAM)?;
            tcp.listen(128)?;
            let tcp = TcpListener::from_std(tcp.into())?;
            // For an ephemeral bind use the same assigned port for both transports.
            let udp = bind(tcp.local_addr()?, Type::DGRAM)?;
            listeners.push((tcp, Arc::new(UdpSocket::from_std(udp.into())?)));
        }
        Ok(Self {
            listeners,
            slots: Arc::new(Semaphore::new(max_inflight)),
        })
    }

    pub async fn serve(self, active: Active, shutdown: watch::Receiver<bool>) -> io::Result<()> {
        let mut listeners = JoinSet::new();
        for (tcp, udp) in self.listeners {
            listeners.spawn(listen(
                tcp,
                udp,
                self.slots.clone(),
                active.clone(),
                shutdown.clone(),
            ));
        }
        while let Some(done) = listeners.join_next().await {
            done??;
        }
        Ok(())
    }
}

fn bind(addr: SocketAddr, kind: Type) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, None)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

fn snapshot(active: &Active) -> Arc<Resolver> {
    active.read().unwrap_or_else(|e| e.into_inner()).clone()
}

fn transient(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        error.kind(),
        ConnectionReset | ConnectionRefused | ConnectionAborted | Interrupted
    )
}

async fn listen(
    tcp: TcpListener,
    udp: Arc<UdpSocket>,
    slots: Arc<Semaphore>,
    active: Active,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut buffer = vec![0; u16::MAX as usize];
    let mut tasks = JoinSet::new();
    loop {
        // Completed tasks no longer hold permits. Reap them before admitting
        // more clients so the join queue cannot grow with sustained traffic.
        while let Some(done) = tasks.try_join_next() {
            done?;
        }
        tokio::select! {
            _ = async { let _ = shutdown.wait_for(|&stop| stop).await; } => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => result?,
            packet = udp.recv_from(&mut buffer) => {
                let (n, peer) = match packet {
                    Err(e) if transient(&e) => continue,
                    result => result?,
                };
                let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                let socket = udp.clone();
                let resolver = snapshot(&active);
                if let Some(access) = &resolver.access
                    && !access.admit_udp(peer.ip().to_canonical())
                {
                    continue;
                }
                let bytes = buffer[..n].to_vec();
                tasks.spawn(async move {
                    let _slot = slot;
                    if let Some(reply) = resolver.resolve(bytes, peer.ip(), true).await {
                        let _ = socket.send_to(&reply, peer).await;
                    }
                });
            }
            accepted = tcp.accept() => {
                let (stream, peer) = match accepted {
                    Err(e) if transient(&e) => continue,
                    result => result?,
                };
                let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                let active = active.clone();
                let shutdown = shutdown.clone();
                tasks.spawn(async move {
                    let _slot = slot;
                    let _ = connection(stream, peer, active, shutdown).await;
                });
            }
        }
    }

    // Stop taking new work, finish in-progress requests, then drop stragglers.
    let _ = timeout(DRAIN, async { while tasks.join_next().await.is_some() {} }).await;
    Ok(())
}

async fn connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    active: Active,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    loop {
        let packet = tokio::select! {
            _ = shutdown.wait_for(|&stop| stop) => return Ok(()),
            frame = timeout(TCP_IDLE, read_frame(&mut stream)) => frame??,
        };
        // A persistent client picks up a reload on its next question.
        let resolver = snapshot(&active);
        let Some(reply) = resolver.resolve(packet, peer.ip(), false).await else {
            return Ok(());
        };
        timeout(TCP_IDLE, write_frame(&mut stream, &reply)).await??;
    }
}

pub(crate) async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let size = stream.read_u16().await?;
    if size < 12 {
        return Err(invalid("short DNS frame"));
    }
    let mut frame = vec![0; usize::from(size)];
    stream.read_exact(&mut frame).await?;
    Ok(frame)
}

pub(crate) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    frame: &[u8],
) -> io::Result<()> {
    let size = u16::try_from(frame.len()).map_err(|_| invalid("oversized DNS frame"))?;
    stream.write_u16(size).await?;
    stream.write_all(frame).await
}

#[cfg(test)]
mod tests {
    use std::sync::RwLock;

    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::RecordType;

    use super::*;
    use crate::{
        decode,
        tests::{fixture, query, settings},
    };

    #[tokio::test]
    async fn both_transports_reload_and_drain_idle_clients() {
        timeout(Duration::from_secs(3), async {
            let initial = fixture(settings(), "||local.test^").await;
            let active = Arc::new(RwLock::new(Arc::new(initial)));
            let server = Server::bind(&["127.0.0.1:0".parse().unwrap()], 4)
                .await
                .unwrap();
            let addr = server.listeners[0].0.local_addr().unwrap();
            let (shutdown, rx) = watch::channel(false);
            let task = tokio::spawn(server.serve(active.clone(), rx));
            let wire = query("local.test.", RecordType::A).to_vec().unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            udp.send_to(&wire, addr).await.unwrap();
            let mut buf = [0; 512];
            let (size, peer) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(peer, addr);
            assert!(
                decode(&buf[..size]).unwrap().answers[0]
                    .data
                    .ip_addr()
                    .unwrap()
                    .is_unspecified()
            );

            let mut client = TcpStream::connect(addr).await.unwrap();
            write_frame(&mut client, &wire).await.unwrap();
            let reply = read_frame(&mut client).await.unwrap();
            assert_eq!(reply, &buf[..size]);

            let mut new = settings();
            new.blocking_mode = "refused".into();
            let next = fixture(new, "||local.test^").await;
            *active.write().unwrap() = Arc::new(next);
            write_frame(&mut client, &wire).await.unwrap();
            let reply = decode(&read_frame(&mut client).await.unwrap()).unwrap();
            assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
            shutdown.send(true).unwrap();
            task.await.unwrap().unwrap();
            assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ipv6_loopback_when_available() {
        let addr = "[::1]:0".parse::<SocketAddr>().unwrap();
        let Ok(client) = UdpSocket::bind(addr).await else {
            return;
        };
        let server = Server::bind(&[addr], 2).await.unwrap();
        let destination = server.listeners[0].0.local_addr().unwrap();
        let resolver = fixture(settings(), "||v6.test^$client=::1").await;
        let active = Arc::new(RwLock::new(Arc::new(resolver)));
        let (shutdown, rx) = watch::channel(false);
        let task = tokio::spawn(server.serve(active, rx));
        let wire = query("v6.test.", RecordType::AAAA).to_vec().unwrap();
        timeout(Duration::from_secs(2), async {
            client.send_to(&wire, destination).await.unwrap();
            let mut buf = [0; 512];
            let size = client.recv(&mut buf).await.unwrap();
            let mut stream = TcpStream::connect(destination).await.unwrap();
            write_frame(&mut stream, &wire).await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap(), &buf[..size]);
            let ip = decode(&buf[..size]).unwrap().answers[0]
                .data
                .ip_addr()
                .unwrap();
            assert!(ip.is_ipv6() && ip.is_unspecified());
        })
        .await
        .unwrap();
        shutdown.send(true).unwrap();
        task.await.unwrap().unwrap();
    }
}
