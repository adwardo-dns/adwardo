//! Authenticated upstreams. The caller provides the resolved address and a
//! deadline covering admission, handshake, exchange and any stale-socket retry.
mod doh;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Message, Query};
use hyper::Uri;
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::{
    ClientConfig, RootCertStore, client::Resumption, pki_types::ServerName,
};

use crate::invalid;
use crate::server::{read_frame, write_frame};
use crate::upstream::checked_reply;

const LIMIT: usize = 8;
const IDLE: Duration = Duration::from_secs(30);

// Use the same provider as the subscription downloader on musl.
fn provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    #[expect(
        deprecated,
        reason = "ring supports conventional TLS 1.2/1.3 without hybrid key exchange"
    )]
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

pub(super) struct Destination {
    name: ServerName<'static>,
    uri: Option<Uri>,
}

impl Destination {
    pub(super) fn new(host: String, port: u16, path: Option<&str>) -> io::Result<Self> {
        let uri = if let Some(path) = path {
            if path.len() > 2048 || path.contains('#') || !path.is_ascii() {
                return Err(invalid("invalid DNS-over-HTTPS path"));
            }
            let mut authority = if matches!(host.parse(), Ok(IpAddr::V6(_))) {
                format!("[{host}]")
            } else {
                host.clone()
            };
            if port != 443 {
                authority.push_str(&format!(":{port}"));
            }
            Some(
                Uri::builder()
                    .scheme("https")
                    .authority(authority)
                    .path_and_query(path)
                    .build()
                    .map_err(|_| invalid("invalid DNS-over-HTTPS address"))?,
            )
        } else {
            None
        };
        let name = ServerName::try_from(host).map_err(|_| invalid("invalid TLS server name"))?;
        Ok(Self { name, uri })
    }

    pub(super) fn https(&self) -> bool {
        self.uri.is_some()
    }
}

// One request owns its connection through validation. Cancellation or an
// invalid response drops it, including any unread frames. No lock spans I/O.
enum Stream {
    Tls(Box<BufWriter<TlsStream<TcpStream>>>),
    Https(doh::Connection),
}

impl Stream {
    async fn request(&mut self, id: u16, question: &Query, wire: &[u8]) -> io::Result<Message> {
        match self {
            Self::Tls(stream) => {
                write_frame(stream, wire).await?;
                stream.flush().await?;
                checked_reply(&read_frame(stream).await?, id, question)
            }
            Self::Https(http) => http.request(question, wire).await,
        }
    }
}

struct Idle {
    dest: Arc<Destination>,
    addr: SocketAddr,
    used: Instant,
    stream: Stream,
}

pub(super) struct Client {
    dot: TlsConnector,
    doh: TlsConnector,
    active: Semaphore,
    idle: Arc<Mutex<Vec<Idle>>>,
    reaper: tokio::task::JoinHandle<()>,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.reaper.abort();
    }
}

impl Client {
    pub(super) fn new() -> Self {
        Self::with_roots(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
    }

    fn with_roots(roots: RootCertStore) -> Self {
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("ring supports the default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut connector = |protocols: &[&[u8]]| {
            config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
            config.resumption = Resumption::in_memory_sessions(LIMIT);
            TlsConnector::from(Arc::new(config.clone()))
        };
        let idle = Arc::new(Mutex::new(Vec::<Idle>::new()));
        // A single timer per live resolver, only after its first TLS query.
        let pool = idle.clone();
        let reaper = tokio::spawn(async move {
            loop {
                tokio::time::sleep(IDLE).await;
                pool.lock()
                    .unwrap()
                    .retain(|item| item.used.elapsed() < IDLE);
            }
        });
        Self {
            dot: connector(&[b"dot"]),
            doh: connector(&[b"h2", b"http/1.1"]),
            active: Semaphore::new(LIMIT),
            idle,
            reaper,
        }
    }

    async fn open(&self, addr: SocketAddr, dest: &Destination) -> io::Result<Stream> {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let connector = if dest.https() { &self.doh } else { &self.dot };
        let stream = connector.connect(dest.name.clone(), tcp).await?;
        if let Some(uri) = &dest.uri {
            return Ok(Stream::Https(
                doh::Connection::open(uri.clone(), stream).await?,
            ));
        }
        // Coalesce a typical question with the two-byte DNS length prefix.
        Ok(Stream::Tls(Box::new(BufWriter::with_capacity(512, stream))))
    }

    fn take(&self, addr: SocketAddr, dest: &Arc<Destination>) -> Option<Stream> {
        let mut idle = self.idle.lock().unwrap();
        idle.retain(|item| item.used.elapsed() < IDLE);
        // Identity includes protocol, authenticated name and the full DoH
        // path, even when two configured upstreams resolve to the same IP.
        if let Some(i) = idle
            .iter()
            .rposition(|item| item.addr == addr && Arc::ptr_eq(&item.dest, dest))
        {
            return Some(idle.remove(i).stream);
        }
        if idle.len() > self.active.available_permits() {
            idle.remove(0);
        }
        None
    }

    pub(super) async fn exchange(
        &self,
        addr: SocketAddr,
        dest: &Arc<Destination>,
        id: u16,
        question: &Query,
        wire: &[u8],
    ) -> io::Result<Message> {
        let _slot = self.active.acquire().await.unwrap();
        let cached = self.take(addr, dest);
        let reused = cached.is_some();
        let mut stream = match cached {
            Some(stream) => stream,
            None => self.open(addr, dest).await?,
        };
        let reply = match stream.request(id, question, wire).await {
            Err(e)
                if reused
                    && matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::NotConnected
                    ) =>
            {
                // A server can close a persistent connection between queries.
                drop(stream);
                stream = self.open(addr, dest).await?;
                stream.request(id, question, wire).await?
            }
            result => result?,
        };
        self.idle.lock().unwrap().push(Idle {
            dest: dest.clone(),
            addr,
            used: Instant::now(),
            stream,
        });
        Ok(reply)
    }
}

#[cfg(test)]
mod tests;
