use std::cell::LazyCell;
use std::collections::{HashMap, hash_map::Entry};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::cache::Cache;
use crate::encrypted::{Client, Destination};
use crate::server::{read_frame, write_frame};
use crate::{Settings, Stats, decode, invalid};

#[derive(Clone)]
enum Transport {
    Udp,
    Tcp,
    Encrypted(Arc<Destination>),
}

struct Endpoint {
    addr: SocketAddr,
    failed: AtomicBool,
    transport: Transport,
}

struct Route {
    zones: Vec<Name>,
    servers: Vec<Endpoint>,
}

pub(crate) struct Pool {
    routes: Arc<[Route]>,
    pub cache: Cache,
}

pub(crate) struct Upstreams {
    pub(super) aaaa_disabled: bool,
    enable_dnssec: bool,
    pools: Vec<Pool>,
    fallback: Vec<Endpoint>,
    pub(super) encrypted: OnceLock<Box<Client>>,
    timeout: Duration,
}

enum Host {
    Default,
    Address(IpAddr),
    Name(Name),
}

struct Target {
    zones: Vec<Name>,
    transport: Transport,
    host: Host,
    port: u16,
}

fn domain(input: &str) -> io::Result<Name> {
    let labels = input.strip_suffix('.').unwrap_or(input);
    if labels.split('.').any(|label| {
        label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        return Err(invalid("invalid upstream DNS name"));
    }
    let mut name = Name::from_ascii(input).map_err(|_| invalid("invalid upstream DNS name"))?;
    name.set_fqdn(true);
    Ok(name)
}

impl Target {
    fn parse(input: &str, allow_zones: bool, bootstrap: bool) -> io::Result<Self> {
        let (zones, input) = if let Some(rest) = input.strip_prefix("[/") {
            if !allow_zones {
                return Err(invalid("fallback DNS must have no domain selector"));
            }
            let (zones, server) = rest
                .split_once("/]")
                .ok_or_else(|| invalid("invalid DNS domain selector"))?;
            (
                zones.split('/').map(domain).collect::<io::Result<_>>()?,
                server,
            )
        } else {
            (vec![Name::root()], input)
        };
        // A scoped # bypasses less-specific selectors in this pool.
        if input == "#" && !zones[0].is_root() {
            return Ok(Self {
                zones,
                transport: Transport::Udp,
                host: Host::Default,
                port: 0,
            });
        }
        let (scheme, address) = input.split_once("://").unwrap_or(("udp", input));
        let (input, path, default_port) = match scheme {
            "udp" | "tcp" => (address, None, 53),
            "tls" => (address, None, 853),
            "https" => {
                let split = address.find('/').unwrap_or(address.len());
                let (authority, path) = address.split_at(split);
                (
                    authority,
                    Some(if path.is_empty() { "/dns-query" } else { path }),
                    443,
                )
            }
            _ => return Err(invalid("unsupported DNS server protocol")),
        };
        if input.is_empty() || input.contains(['@', '%', '/', '?', '#']) {
            return Err(invalid("invalid DNS server address"));
        }
        let (host, port) = if let Ok(addr) = input.parse::<SocketAddr>() {
            (Host::Address(addr.ip()), addr.port())
        } else if let Ok(ip) = input.parse::<IpAddr>() {
            (Host::Address(ip), default_port)
        } else if let Some(ip) = input.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
            (
                Host::Address(IpAddr::V6(
                    ip.parse().map_err(|_| invalid("invalid IPv6 DNS server"))?,
                )),
                default_port,
            )
        } else {
            let (host, port) = match input.rsplit_once(':') {
                Some((host, port)) => (
                    host,
                    port.parse()
                        .map_err(|_| invalid("invalid DNS server port"))?,
                ),
                None => (input, default_port),
            };
            let name = domain(host)?;
            if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                return Err(invalid("invalid DNS server address"));
            }
            if !bootstrap {
                return Err(invalid("a hostname upstream requires bootstrap_dns"));
            }
            (Host::Name(name), port)
        };
        if port == 0 {
            return Err(invalid("DNS server port must be nonzero"));
        }
        let transport = match scheme {
            "udp" => Transport::Udp,
            "tcp" => Transport::Tcp,
            _ => {
                let name = match &host {
                    Host::Name(name) => name.to_ascii().trim_end_matches('.').to_owned(),
                    Host::Address(ip) => ip.to_string(),
                    Host::Default => unreachable!(),
                };
                Transport::Encrypted(Arc::new(Destination::new(name, port, path)?))
            }
        };
        Ok(Self {
            zones,
            transport,
            host,
            port,
        })
    }

    async fn resolve(self, settings: &Settings) -> io::Result<Route> {
        let ips = match self.host {
            Host::Default => Vec::new(),
            Host::Address(ip) => vec![ip],
            Host::Name(name) => bootstrap(&name, settings).await?,
        };
        let servers = ips
            .into_iter()
            .map(|ip| Endpoint {
                addr: SocketAddr::new(ip, self.port),
                failed: AtomicBool::new(false),
                transport: self.transport.clone(),
            })
            .collect();
        Ok(Route {
            zones: self.zones,
            servers,
        })
    }
}

// Pool 0 is the global policy. Client IDs retain the order in Clients.
fn pools(settings: &Settings) -> impl Iterator<Item = (&[String], usize)> {
    std::iter::once((settings.upstream_dns.as_slice(), settings.cache_size)).chain(
        settings
            .clients
            .upstreams
            .iter()
            .map(|pool| (pool.servers.as_slice(), pool.cache_size)),
    )
}

/// Check the configuration without binding sockets or sending bootstrap queries.
pub fn validate(settings: &Settings, listeners: &[SocketAddr]) -> io::Result<()> {
    if !matches!(
        settings.blocking_mode.as_str(),
        "default" | "null_ip" | "nxdomain" | "refused"
    ) {
        return Err(invalid("invalid DNS blocking_mode"));
    }
    if settings.timeout.is_zero() {
        return Err(invalid("DNS timeout must be positive"));
    }
    if settings.upstream_dns.is_empty() {
        return Err(invalid("at least one upstream DNS server is required"));
    }
    if settings.bootstrap_dns.len() > 8 {
        return Err(invalid("at most 8 bootstrap resolvers are supported"));
    }
    if settings.bootstrap_dns.iter().any(|addr| addr.port() == 0) {
        return Err(invalid("invalid bootstrap DNS port"));
    }
    let conflicts = listener_check();
    let reject_loop = |addr: SocketAddr| {
        if listeners.iter().any(|listener| conflicts(*listener, addr)) {
            return Err(invalid(
                "an upstream or bootstrap resolver points to this DNS listener",
            ));
        }
        Ok(())
    };
    for &addr in &settings.bootstrap_dns {
        reject_loop(addr)?;
    }
    let mut budget = 64 * 1024 * 1024usize;
    for (servers, cache_size) in pools(settings) {
        budget = budget
            .checked_sub(cache_size)
            .ok_or_else(|| invalid("combined DNS cache sizes exceed the 64 MiB limit"))?;
        if servers.len() + settings.fallback_dns.len() > 64 {
            return Err(invalid(
                "at most 64 upstreams including fallbacks per DNS configuration",
            ));
        }
    }
    let primary = pools(settings).map(|(servers, _)| (servers, true));
    for (servers, allow_zones) in primary.chain([(settings.fallback_dns.as_slice(), false)]) {
        for value in servers {
            let target = Target::parse(
                value.trim(),
                allow_zones,
                !settings.bootstrap_dns.is_empty(),
            )?;
            if let Host::Address(ip) = target.host {
                reject_loop(SocketAddr::new(ip, target.port))?;
            }
        }
    }
    Ok(())
}

fn listener_check() -> impl Fn(SocketAddr, SocketAddr) -> bool {
    // Only a same-port wildcard needs interface addresses. Refresh them on each reload.
    let interfaces = LazyCell::new(|| {
        if_addrs::get_if_addrs().unwrap_or_else(|err| {
            if tracing::dispatcher::has_been_set() {
                tracing::warn!(target: "adwardo", event = "interface_check_failed",
                    "Cannot check local interface addresses for upstream loops");
            } else {
                eprintln!(
                    "warning: cannot check local interface addresses for upstream loops ({err})"
                );
            }
            Vec::new()
        })
    });
    move |listener, target| {
        if listener.port() != target.port() {
            return false;
        }
        let bind = listener.ip().to_canonical();
        let ip = target.ip().to_canonical();
        bind == ip
            || (bind.is_unspecified()
                && bind.is_ipv4() == ip.is_ipv4()
                && (ip.is_loopback() || interfaces.iter().any(|i| i.ip().to_canonical() == ip)))
    }
}

impl Route {
    fn specificity(&self, name: &Name) -> Option<u8> {
        self.zones
            .iter()
            .filter(|zone| zone.zone_of(name))
            .map(Name::num_labels)
            .max()
    }
}

impl Pool {
    fn best(&self, name: &Name) -> Option<u8> {
        let (labels, excluded) = self
            .routes
            .iter()
            .filter_map(|route| Some((route.specificity(name)?, route.servers.is_empty())))
            .max()?;
        if excluded {
            // A # selector chooses this pool's defaults. Without defaults a
            // client falls through to the global routes for the original name.
            self.routes
                .iter()
                .any(|route| route.zones[0].is_root())
                .then_some(0)
        } else {
            Some(labels)
        }
    }
}

impl Upstreams {
    pub(crate) async fn new(settings: &Settings) -> io::Result<Self> {
        validate(settings, &[])?;
        // Share immutable routes, including bootstrap results, across identical
        // ordered lists. Each client owns a separate cache. Drop the map after setup.
        let mut resolved = HashMap::new();
        let mut configured = Vec::with_capacity(settings.clients.upstreams.len() + 1);
        for (values, cache_size) in pools(settings) {
            let routes = match resolved.entry(values) {
                Entry::Occupied(entry) => Arc::clone(entry.get()),
                Entry::Vacant(entry) => {
                    let mut routes = Vec::with_capacity(values.len());
                    for value in values {
                        routes.push(
                            Target::parse(value.trim(), true, true)?
                                .resolve(settings)
                                .await?,
                        );
                    }
                    Arc::clone(entry.insert(Arc::from(routes)))
                }
            };
            configured.push(Pool {
                routes,
                cache: Cache::new(cache_size),
            });
        }
        let mut fallback = Vec::new();
        for value in &settings.fallback_dns {
            fallback.extend(
                Target::parse(value.trim(), false, true)?
                    .resolve(settings)
                    .await?
                    .servers,
            );
        }
        Ok(Self {
            pools: configured,
            aaaa_disabled: settings.aaaa_disabled,
            enable_dnssec: settings.enable_dnssec,
            fallback,
            encrypted: OnceLock::new(),
            timeout: settings.timeout,
        })
    }

    pub(crate) fn pool(&self, client: Option<usize>) -> &Pool {
        &self.pools[client.map_or(0, |i| i + 1)]
    }

    pub(crate) fn forwards_to(&self, addr: SocketAddr) -> bool {
        let conflicts = listener_check();
        self.pools
            .iter()
            .flat_map(|pool| pool.routes.iter())
            .flat_map(|route| &route.servers)
            .chain(&self.fallback)
            .any(|server| conflicts(addr, server.addr))
    }

    pub(crate) async fn query(
        &self,
        pool: &Pool,
        request: &Message,
        mut wire: Vec<u8>,
        stats: &Stats,
    ) -> io::Result<Message> {
        let question = &request.queries[0];
        let name = &question.name;
        // The cache key describes the original client packet. Add DO only
        // to the upstream copy, once for all attempts including TCP fallback.
        let client_do = request
            .edns
            .as_ref()
            .is_some_and(|opt| opt.flags().dnssec_ok);
        let added_do = self.enable_dnssec && !request.metadata.checking_disabled && !client_do;
        if added_do {
            add_do(request, &mut wire)?;
        }
        // Only a missing selector inherits global routes. Failure of an
        // explicitly selected server may use the configured fallbacks only.
        let (pool, best) = match pool.best(name) {
            Some(labels) => (pool, Some(labels)),
            None => (&self.pools[0], self.pools[0].best(name)),
        };
        let servers = pool
            .routes
            .iter()
            .filter(|route| best.is_some() && route.specificity(name) == best)
            .flat_map(|route| &route.servers)
            .map(|server| (server, false))
            .chain(self.fallback.iter().map(|server| (server, true)));
        let mut failed = 0;
        let mut timeouts = 0;
        for (server, fallback) in servers {
            let id = match &server.transport {
                Transport::Encrypted(dest) if dest.https() => 0,
                _ => Message::query().metadata.id,
            };
            wire[..2].copy_from_slice(&id.to_be_bytes());
            // A UDP truncation retry over TCP is part of the same exchange.
            let mut reply = match timeout(
                self.timeout,
                server.exchange(&self.encrypted, id, question, &wire),
            )
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            {
                Ok(reply) => reply,
                Err(error) => {
                    failed += 1;
                    timeouts += u64::from(error.kind() == io::ErrorKind::TimedOut);
                    server.failed.store(true, Relaxed);
                    continue;
                }
            };
            // Only a reply from this endpoint clears its outage. Healthy lookups
            // never lock. Publish all counts for a lookup in the same window.
            let recovered = server.failed.load(Relaxed) && server.failed.swap(false, Relaxed);
            if failed != 0 || recovered {
                let mut report = stats.upstream.lock().unwrap();
                report.failed_attempts += failed;
                report.timeouts += timeouts;
                report.recoveries += u64::from(recovered);
                report.retry_successes += u64::from(failed != 0 && !fallback);
                report.fallback_successes += u64::from(failed != 0 && fallback);
            }
            reply.metadata.id = request.metadata.id;
            reply.metadata.recursion_desired = request.metadata.recursion_desired;
            reply.metadata.checking_disabled = request.metadata.checking_disabled;
            // RFC 6840 §5.8. Forward upstream AD only to clients that requested it.
            reply.metadata.authentic_data &= client_do || request.metadata.authentic_data;
            reply.queries.clone_from(&request.queries);
            if added_do {
                crate::records::strip_dnssec(&mut reply, request);
            }
            if self.aaaa_disabled && question.query_type == RecordType::HTTPS {
                crate::records::remove_ipv6_hints(&mut reply);
            }
            // Even REFUSED and SERVFAIL are completed DNS exchanges.
            // Retry another server only when the exchange itself fails.
            return Ok(reply);
        }
        if failed != 0 {
            let mut report = stats.upstream.lock().unwrap();
            report.failed_attempts += failed;
            report.timeouts += timeouts;
            report.exhausted += 1;
        }
        Err(io::Error::other("no upstream DNS answer"))
    }
}

fn add_do(request: &Message, wire: &mut Vec<u8>) -> io::Result<()> {
    use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
    if request.edns.is_none() {
        // The validated request has one question and no additional records.
        // Set ARCOUNT to one and append an empty OPT to the original packet.
        wire[11] = 1;
        let mut opt = Edns::new();
        opt.set_max_payload(crate::MAX_PAYLOAD).set_dnssec_ok(true);
        let offset = wire.len() as u32;
        return opt
            .emit(&mut BinEncoder::with_offset(wire, offset))
            .map_err(io::Error::other);
    }
    let mut query = request.clone();
    query.edns.as_mut().unwrap().set_dnssec_ok(true);
    wire.clear();
    query
        .emit(&mut BinEncoder::new(wire))
        .map_err(io::Error::other)
}

// Bootstrap only through explicitly supplied IP endpoints. Restrict addresses
// to the requested owner or an alias in its answer chain.
async fn bootstrap(name: &Name, settings: &Settings) -> io::Result<Vec<IpAddr>> {
    // Limit the whole bootstrap of a single hostname to one timeout.
    // Ask both families concurrently and keep either successful answer.
    let count = u32::try_from(settings.bootstrap_dns.len())
        .unwrap_or(u32::MAX)
        .max(1);
    let share = settings.timeout / count;
    for &addr in &settings.bootstrap_dns {
        let server = Endpoint {
            addr,
            failed: AtomicBool::new(false),
            transport: Transport::Udp,
        };
        let (mut addresses, v6) = tokio::join!(
            bootstrap_family(&server, name, RecordType::A, share),
            bootstrap_family(&server, name, RecordType::AAAA, share)
        );
        addresses.extend(v6);
        if !addresses.is_empty() {
            return Ok(addresses);
        }
    }
    Err(io::Error::other(format!(
        "bootstrap DNS could not resolve {name}"
    )))
}

async fn bootstrap_family(
    server: &Endpoint,
    name: &Name,
    kind: RecordType,
    share: Duration,
) -> Vec<IpAddr> {
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(name.clone(), kind));
    let mut addresses = Vec::new();
    let Ok(wire) = query.to_vec() else {
        return addresses;
    };
    let Ok(Ok(reply)) = timeout(
        share,
        server.plain_exchange(query.metadata.id, &query.queries[0], &wire),
    )
    .await
    else {
        return addresses;
    };
    if reply.metadata.response_code != ResponseCode::NoError {
        return addresses;
    }
    let mut owner = name;
    for _ in 0..16 {
        let mut alias = None;
        for record in &reply.answers {
            if record.dns_class != DNSClass::IN || &record.name != owner {
                continue;
            }
            if let RData::CNAME(target) = &record.data {
                alias = Some(&target.0);
            } else if record.record_type() == kind
                && let Some(ip) = record.data.ip_addr()
            {
                addresses.push(ip);
            }
        }
        if !addresses.is_empty() {
            break;
        }
        let Some(next) = alias else { break };
        owner = next;
    }
    addresses
}

impl Endpoint {
    async fn exchange(
        &self,
        client: &OnceLock<Box<Client>>,
        id: u16,
        question: &Query,
        wire: &[u8],
    ) -> io::Result<Message> {
        if let Transport::Encrypted(dest) = &self.transport {
            let client = client.get_or_init(|| Box::new(Client::new()));
            // Keep handshake and HTTP state out of the plain DNS task.
            return Box::pin(client.exchange(self.addr, dest, id, question, wire)).await;
        }
        self.plain_exchange(id, question, wire).await
    }

    async fn plain_exchange(&self, id: u16, question: &Query, wire: &[u8]) -> io::Result<Message> {
        if matches!(self.transport, Transport::Udp) && wire.len() <= 4096 {
            let local = if self.addr.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            let socket = UdpSocket::bind(SocketAddr::new(local, 0)).await?;
            // The kernel checks the source address and port for this transaction.
            socket.connect(self.addr).await?;
            socket.send(wire).await?;
            let mut buf = vec![0; 4097];
            loop {
                let size = socket.recv(&mut buf).await?;
                let packet = &buf[..size];
                let mut d = BinDecoder::new(packet);
                let Ok(header) = Header::read(&mut d) else {
                    continue;
                };
                if header.metadata.id != id
                    || header.metadata.message_type != MessageType::Response
                    || header.metadata.op_code != OpCode::Query
                    || header.counts.queries != 1
                    || Query::read(&mut d).ok().as_ref() != Some(question)
                {
                    continue;
                }
                // A TC packet may end halfway through an answer.
                if header.metadata.truncation || size == buf.len() {
                    break;
                }
                if let Some(reply) = decode(packet) {
                    return Ok(reply);
                }
            }
        }
        let mut stream = TcpStream::connect(self.addr).await?;
        stream.set_nodelay(true)?;
        write_frame(&mut stream, wire).await?;
        let packet = read_frame(&mut stream).await?;
        checked_reply(&packet, id, question)
    }
}

pub(super) fn checked_reply(packet: &[u8], id: u16, question: &Query) -> io::Result<Message> {
    let reply = decode(packet).ok_or_else(|| invalid("malformed upstream DNS reply"))?;
    if reply.metadata.id != id
        || reply.metadata.message_type != MessageType::Response
        || reply.metadata.op_code != OpCode::Query
        || reply.metadata.truncation
        || reply.queries.as_slice() != std::slice::from_ref(question)
    {
        return Err(invalid("mismatched upstream DNS reply"));
    }
    Ok(reply)
}
