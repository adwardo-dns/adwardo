#![forbid(unsafe_code)]
//! DNS forwarding and filtering. Publish a new immutable resolver to reload
//! policy and discard the entire previous cache generation.

mod access;
mod cache;
mod clients;
mod encrypted;
mod negative;
mod records;
mod server;
mod upstream;

use std::fmt::Write;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use adwardo_filter::{Answer, DnsDecision as Decision, Engine, RecordType as FilterType};
use hickory_proto::op::{Edns, Message, Metadata, OpCode, ResponseCode};
use hickory_proto::rr::rdata::svcb::SvcParamValue;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, rdata::CNAME};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

pub use access::Access;
use clients::Client;
pub use clients::Clients;
pub use server::Server;
pub use upstream::validate;
use upstream::{Pool, Upstreams};

#[derive(Clone, Debug)]
pub struct Settings {
    pub access: Arc<Access>,
    pub clients: Arc<Clients>,
    pub protection_enabled: bool,
    pub aaaa_disabled: bool,
    /// Request DNSSEC records from the upstream. No local validation.
    pub enable_dnssec: bool,
    pub refuse_any: bool,
    pub upstream_dns: Vec<String>,
    pub fallback_dns: Vec<String>,
    pub bootstrap_dns: Vec<SocketAddr>,
    pub timeout: Duration,
    /// Byte budget, including an allowance for index and entry overhead.
    pub cache_size: usize,
    pub blocking_mode: String,
    pub blocked_response_ttl: u32,
}

#[derive(Default)]
pub struct Stats {
    pub queries: AtomicU64,
    pub blocked: AtomicU64,
    pub cached: AtomicU64,
    pub failed: AtomicU64,
    pub rewritten: AtomicU64,
    pub elapsed_us: AtomicU64,
    upstream: Mutex<UpstreamReport>,
}

/// Completed forwarded lookups since the last sample. A timeout is one failed
/// attempt. A valid DNS error response still completes an exchange.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UpstreamReport {
    pub failed_attempts: u64,
    pub timeouts: u64,
    pub retry_successes: u64,
    pub fallback_successes: u64,
    pub exhausted: u64,
    pub recoveries: u64,
}

impl Stats {
    pub fn take_upstream_report(&self) -> UpstreamReport {
        std::mem::take(&mut *self.upstream.lock().unwrap())
    }
}

pub type Active = Arc<RwLock<Arc<Resolver>>>;

/// One completed, decoded DNS question. The name borrows the request and is
/// never formatted on the default path. A rewritten CNAME can also hit cache.
pub struct QueryEvent<'a> {
    pub name: &'a Name,
    pub query_type: RecordType,
    pub client: IpAddr,
    pub udp: bool,
    pub code: ResponseCode,
    pub elapsed_us: u64,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Default)]
pub struct Outcome {
    pub cached: bool,
    pub blocked: bool,
    pub rewritten: bool,
}

pub trait QueryObserver: Send + Sync {
    /// Called on DNS workers. Implementations must not wait for storage or readers.
    fn record(&self, event: QueryEvent<'_>);
}

#[derive(Clone)]
pub struct Resolver {
    access: Option<Arc<Access>>,
    clients: Arc<Clients>,
    protection_enabled: bool,
    refuse_any: bool,
    check_addresses: bool,
    engine: Option<Arc<Engine>>,
    stats: Arc<Stats>,
    observer: Option<Arc<dyn QueryObserver>>,
    upstreams: Arc<Upstreams>,
    blocking_mode: String,
    ttl: u32,
}

enum Reply {
    Message(Message),
    Negative(ResponseCode),
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn decode(bytes: &[u8]) -> Option<Message> {
    let mut decoder = BinDecoder::new(bytes);
    let msg = Message::read(&mut decoder).ok()?;
    decoder.is_empty().then_some(msg)
}

const MAX_PAYLOAD: u16 = 1232;

fn response(request: &Message, code: ResponseCode) -> Message {
    let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
    reply.metadata = Metadata::response_from_request(&request.metadata);
    reply.metadata.recursion_available = true;
    reply.metadata.response_code = code;
    reply.queries.clone_from(&request.queries);
    reply.edns = reply_edns(request);
    if reply.edns.is_none() && code.high() != 0 {
        reply.metadata.response_code = ResponseCode::ServFail;
    }
    reply
}

fn reply_edns(request: &Message) -> Option<Edns> {
    let edns = request.edns.as_ref()?;
    let mut opt = Edns::new();
    opt.set_max_payload(MAX_PAYLOAD)
        .set_dnssec_ok(edns.flags().dnssec_ok);
    Some(opt)
}

fn query_type(request: &Message) -> Result<RecordType, ResponseCode> {
    if request.metadata.op_code != OpCode::Query {
        return Err(ResponseCode::NotImp);
    }
    if request.queries.len() != 1
        || request.metadata.truncation
        || request.metadata.response_code != ResponseCode::NoError
        || !request.answers.is_empty()
        || !request.authorities.is_empty()
        || !request.additionals.is_empty()
        || request.signature.is_some()
    {
        return Err(ResponseCode::FormErr);
    }
    if request.edns.as_ref().is_some_and(|opt| opt.version() != 0) {
        return Err(ResponseCode::BADVERS);
    }
    let question = &request.queries[0];
    if question.query_class != DNSClass::IN
        || matches!(
            question.query_type,
            RecordType::AXFR | RecordType::IXFR | RecordType::OPT | RecordType::TSIG
        )
        || question.query_type.is_zero()
    {
        return Err(ResponseCode::Refused);
    }
    Ok(question.query_type)
}

impl Resolver {
    /// Keep the associated engine immutable. Reload by replacing the Arc in
    /// `Active` after constructing a fresh resolver and engine.
    pub async fn new(
        settings: Settings,
        engine: Arc<Engine>,
        stats: Arc<Stats>,
    ) -> io::Result<Self> {
        let upstreams = Upstreams::new(&settings).await?;
        // Engines are immutable for this resolver's lifetime. An empty engine
        // never needs a blocking task on a cache miss.
        let enabled = !engine.stats().map_err(io::Error::other)?.is_empty();
        Ok(Self {
            access: settings.access.enabled().then_some(settings.access),
            clients: settings.clients,
            protection_enabled: settings.protection_enabled,
            refuse_any: settings.refuse_any,
            check_addresses: engine.may_match_addresses().map_err(io::Error::other)?,
            engine: enabled.then_some(engine),
            stats,
            observer: None,
            upstreams: Arc::new(upstreams),
            blocking_mode: settings.blocking_mode,
            ttl: settings.blocked_response_ttl,
        })
    }

    pub fn with_observer(mut self, observer: Arc<dyn QueryObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Access precedes cache lookup. A policy-only edit can share the entire
    /// upstream pool, cache and filter generation with in-flight requests.
    pub fn with_access(&self, access: Arc<Access>) -> Self {
        Self {
            access: access.enabled().then_some(access),
            ..self.clone()
        }
    }

    /// Whether a primary, scoped or fallback server resolves to a socket
    /// covered by this listener, including addresses learned during bootstrap.
    pub fn forwards_to(&self, addr: SocketAddr) -> bool {
        self.upstreams.forwards_to(addr)
    }

    async fn resolve(&self, bytes: Vec<u8>, client: IpAddr, udp: bool) -> Option<Vec<u8>> {
        // Never answer a response, even if its payload is malformed.
        if bytes.len() < 12 || bytes[2] & 0x80 != 0 {
            return None;
        }
        let start = Instant::now();
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let mut limit = if udp { 512 } else { usize::MAX };
        // Reject impossible section counts before allocating vectors or
        // expanding compressed names in untrusted packets.
        let standard_counts =
            bytes[4..10] == [0, 1, 0, 0, 0, 0] && u16::from_be_bytes([bytes[10], bytes[11]]) <= 1;
        // UDP peer admission happens before copying the datagram.
        // Recheck the TCP peer on every question, including after reload.
        let denied = !udp
            && self
                .access
                .as_ref()
                .is_some_and(|a| !a.accepts(client.to_canonical()));
        let packet = match standard_counts.then(|| decode(&bytes)).flatten() {
            None if denied => return None,
            None => {
                self.stats.queries.fetch_add(1, Relaxed);
                self.encode(
                    Message::error_msg(id, OpCode::Query, ResponseCode::FormErr),
                    limit,
                )?
            }
            Some(request) => {
                if denied
                    || self.access.as_ref().is_some_and(|access| {
                        request.queries.first().is_some_and(|q| access.blocks(q))
                    })
                {
                    if udp {
                        return None;
                    }
                    return response(&request, ResponseCode::Refused).to_vec().ok();
                }
                self.stats.queries.fetch_add(1, Relaxed);
                if udp && let Some(opt) = &request.edns {
                    limit = usize::from(opt.max_payload().clamp(512, MAX_PAYLOAD));
                }
                let mut outcome = Outcome::default();
                let reply = match query_type(&request) {
                    Err(code) => Reply::Message(response(&request, code)),
                    Ok(RecordType::ANY) if self.refuse_any => {
                        Reply::Message(response(&request, ResponseCode::NotImp))
                    }
                    Ok(RecordType::AAAA) if self.upstreams.aaaa_disabled => {
                        Reply::Negative(ResponseCode::NoError)
                    }
                    Ok(_) => self
                        .answer(&request, bytes, client.to_canonical(), &mut outcome)
                        .await
                        .unwrap_or_else(|_| {
                            Reply::Message(response(&request, ResponseCode::ServFail))
                        }),
                };
                let (packet, code) = match reply {
                    Reply::Message(msg) => {
                        let code = msg.metadata.response_code;
                        (self.encode(msg, limit)?, code)
                    }
                    Reply::Negative(code) => {
                        (negative::answer(&request, code, self.ttl).ok()?, code)
                    }
                };
                if let Some(observer) = &self.observer
                    && let Some(q) = request.queries.first()
                {
                    observer.record(QueryEvent {
                        name: &q.name,
                        query_type: q.query_type,
                        client: client.to_canonical(),
                        udp,
                        code,
                        elapsed_us: start.elapsed().as_micros() as u64,
                        outcome,
                    });
                }
                packet
            }
        };
        self.stats
            .elapsed_us
            .fetch_add(start.elapsed().as_micros() as u64, Relaxed);
        Some(packet)
    }

    fn encode(&self, reply: Message, limit: usize) -> Option<Vec<u8>> {
        if matches!(
            reply.metadata.response_code,
            ResponseCode::ServFail | ResponseCode::FormErr
        ) {
            self.stats.failed.fetch_add(1, Relaxed);
        }
        let mut packet = reply.to_vec().ok()?;
        if packet.len() > limit {
            let mut short = reply.truncate();
            // Arbitrarily large EDNS options could otherwise exceed the limit.
            if let Some(edns) = &mut short.edns {
                *edns.options_mut() = Default::default();
            }
            packet = short.to_vec().ok()?;
        }
        Some(packet)
    }

    async fn answer(
        &self,
        request: &Message,
        wire: Vec<u8>,
        client: IpAddr,
        outcome: &mut Outcome,
    ) -> io::Result<Reply> {
        // A cache hit needs no prefix lookups if all clients use global DNS.
        let routed = (!self.clients.upstreams.is_empty()).then(|| self.clients.get(client));
        let pool = self
            .upstreams
            .pool(routed.and_then(|profile| profile.upstream));
        let cache = &pool.cache;
        let mut key = cache.key(request, client, &wire);
        let hit = key.as_ref().and_then(|k| cache.get(k, request.metadata.id));
        let target = match hit {
            Some(hit) if !hit.target_only => {
                outcome.cached = true;
                self.stats.cached.fetch_add(1, Relaxed);
                return Ok(Reply::Message(hit.reply));
            }
            Some(hit) => Some(hit.reply),
            None => None,
        };

        let question = &request.queries[0];
        let profile = routed.unwrap_or_else(|| self.clients.get(client));
        let engine = self.engine.as_ref().filter(|_| profile.filtering);
        let decision = if let Some(engine) = engine {
            filter_question(engine, &question.name, question.query_type, client, profile).await?
        } else {
            Decision::None
        };
        let allowed = matches!(decision, Decision::Allow);
        match decision {
            Decision::Block(ips) if self.protection_enabled => {
                return Ok(self.block(request, ips, outcome));
            }
            Decision::Rewrite(answer) => {
                outcome.rewritten = true;
                return self
                    .rewrite(request, answer, pool, client, outcome)
                    .await
                    .map(Reply::Message);
            }
            _ => {}
        }

        let mut reply = if let Some(reply) = target {
            // Reuse a cached CNAME target only after checking the question.
            // Check its records below and preserve the original expiry time.
            key = None;
            outcome.cached = true;
            self.stats.cached.fetch_add(1, Relaxed);
            reply
        } else {
            self.upstreams
                .query(pool, request, wire, &self.stats)
                .await?
        };
        if let Some(engine) = engine
            && self.protection_enabled
            && !allowed
        {
            let addresses = self.check_addresses;
            if needs_response_check(engine, &reply.answers, addresses)? {
                // Move the existing records into one worker. Even a long chain
                // or an HTTPS answer with many hints needs no second collection.
                let answers = std::mem::take(&mut reply.answers);
                let profile = profile.clone();
                let engine = engine.clone();
                let (answers, blocked) = tokio::task::spawn_blocking(move || {
                    let blocked = filter_answers(&engine, &answers, addresses, client, &profile);
                    (answers, blocked)
                })
                .await?;
                if let Some(ips) = blocked? {
                    return Ok(self.block(request, ips, outcome));
                }
                reply.answers = answers;
            }
        }
        if let Some(key) = key {
            cache.insert(key, &mut reply);
        }
        Ok(Reply::Message(reply))
    }

    fn block(&self, request: &Message, mut ips: Vec<IpAddr>, outcome: &mut Outcome) -> Reply {
        outcome.blocked = true;
        self.stats.blocked.fetch_add(1, Relaxed);
        let question = &request.queries[0];
        let kind = question.query_type;
        if !matches!(kind, RecordType::A | RecordType::AAAA | RecordType::HTTPS) {
            return if self.blocking_mode == "null_ip" {
                Reply::Message(response(request, ResponseCode::NoError))
            } else {
                Reply::Negative(ResponseCode::NoError)
            };
        }
        match self.blocking_mode.as_str() {
            "refused" => return Reply::Message(response(request, ResponseCode::Refused)),
            "nxdomain" => return Reply::Negative(ResponseCode::NXDomain),
            "null_ip" => ips.clear(),
            _ => {}
        }
        let mut reply = response(request, ResponseCode::NoError);
        if kind == RecordType::HTTPS {
            return Reply::Message(reply);
        }
        let v4 = kind == RecordType::A;
        if ips.is_empty() {
            ips.push(if v4 {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            });
        }
        // A response rule may match a different address family than the question.
        for ip in ips.into_iter().filter(|ip| ip.is_ipv4() == v4) {
            reply.add_answer(Record::from_rdata(
                question.name.clone(),
                self.ttl,
                RData::from(ip),
            ));
        }
        Reply::Message(reply)
    }

    async fn rewrite(
        &self,
        request: &Message,
        answer: Answer,
        pool: &Pool,
        client: IpAddr,
        outcome: &mut Outcome,
    ) -> io::Result<Message> {
        self.stats.rewritten.fetch_add(1, Relaxed);
        let name = &request.queries[0].name;
        let mut reply = response(request, ResponseCode::NoError);
        match answer {
            Answer::Rcode(code) => return Ok(response(request, rcode(code))),
            Answer::Addresses(ips) => {
                for addr in ips {
                    reply.add_answer(Record::from_rdata(
                        name.clone(),
                        self.ttl,
                        RData::from(addr.ip()),
                    ));
                }
            }
            Answer::Records(records) => {
                for rr in records {
                    reply.add_answer(Record::from_rdata(
                        name.clone(),
                        self.ttl,
                        records::rdata(&rr)?,
                    ));
                }
            }
            Answer::Cname(target) => {
                // Resolve the target directly. Applying local rules recursively
                // would change the target's answer or create a rewrite cycle.
                // CNAMEs require a resolvable ASCII target, including IDNA A-labels.
                let mut target = Name::from_ascii(&*target).map_err(io::Error::other)?;
                target.set_fqdn(true);
                let mut lookup = request.clone();
                lookup.queries[0].name = target.clone();
                let wire = lookup.to_vec().map_err(io::Error::other)?;
                let key = pool.cache.key(&lookup, client, &wire);
                let upstream = if let Some(cached) = key
                    .as_ref()
                    .and_then(|k| pool.cache.get(k, lookup.metadata.id))
                {
                    outcome.cached = true;
                    self.stats.cached.fetch_add(1, Relaxed);
                    cached.reply
                } else {
                    let mut answer = self
                        .upstreams
                        .query(pool, &lookup, wire, &self.stats)
                        .await?;
                    if let Some(k) = key {
                        pool.cache.insert_target(k, &mut answer);
                    }
                    answer
                };
                reply.metadata.response_code = upstream.metadata.response_code;
                reply.add_answer(Record::from_rdata(
                    name.clone(),
                    self.ttl,
                    RData::CNAME(CNAME(target)),
                ));
                reply.answers.extend(upstream.answers);
                reply.authorities = upstream.authorities;
                reply.additionals = upstream.additionals;
            }
        }
        Ok(reply)
    }
}

fn write_name(name: &Name, mut output: impl io::Write) -> io::Result<()> {
    // Presentation formatting escapes leading hyphens. Preserve
    // the actual label bytes and never split an embedded dot.
    for label in name.iter() {
        if label.contains(&b'.') {
            return Err(invalid("literal dot in DNS label"));
        }
        output.write_all(label)?;
        output.write_all(b".")?;
    }
    Ok(())
}

fn filter_name(name: &Name) -> io::Result<String> {
    let mut text = Vec::with_capacity(name.len());
    write_name(name, &mut text)?;
    String::from_utf8(text).map_err(io::Error::other)
}

async fn filter_question(
    engine: &Arc<Engine>,
    name: &Name,
    kind: RecordType,
    ip: IpAddr,
    profile: &Arc<Client>,
) -> io::Result<Decision> {
    if name.is_root() {
        return Ok(Decision::None);
    }
    let ascii = filter_name(name)?;
    // The inline negative probe slowed concurrent misses on macOS.
    if cfg!(target_os = "linux") && !engine.may_match(&ascii).map_err(io::Error::other)? {
        return Ok(Decision::None);
    }
    let engine = engine.clone();
    let profile = profile.clone();
    let kind = FilterType::from_code(kind.into());
    tokio::task::spawn_blocking(move || profile.lookup(&engine, ip, &ascii, kind)).await?
}

fn needs_response_check(engine: &Engine, answers: &[Record], addresses: bool) -> io::Result<bool> {
    if let [answer] = answers {
        let key = match &answer.data {
            RData::CNAME(target) if !target.is_root() => filter_name(target)?,
            RData::A(ip) if addresses => ip.0.to_string(),
            RData::AAAA(ip) if addresses => IpAddr::V6(ip.0).to_canonical().to_string(),
            RData::HTTPS(_) => return Ok(addresses),
            _ => return Ok(false),
        };
        return engine.may_match(&key).map_err(io::Error::other);
    }
    Ok(answers.iter().any(|rr| {
        matches!(rr.data, RData::CNAME(_))
            || (addresses && matches!(rr.data, RData::A(_) | RData::AAAA(_) | RData::HTTPS(_)))
    }))
}

// Match the returned value and its own RR type. Only a block replaces the
// answer. An exception or a rewrite on one target leaves later records eligible.
fn filter_answers(
    engine: &Engine,
    answers: &[Record],
    addresses: bool,
    ip: IpAddr,
    profile: &Client,
) -> io::Result<Option<Vec<IpAddr>>> {
    let check = |value: &str, kind| -> io::Result<_> {
        Ok(match profile.lookup(engine, ip, value, kind)? {
            Decision::Block(ips) => Some(ips),
            _ => None,
        })
    };
    let mut text = String::new();
    let mut check_ip = |addr: IpAddr, kind| {
        text.clear();
        write!(text, "{}", addr.to_canonical()).unwrap();
        check(&text, kind)
    };
    for record in answers {
        let blocked = match &record.data {
            RData::CNAME(target) if !target.is_root() => {
                check(&filter_name(target)?, FilterType::CNAME)?
            }
            RData::A(a) if addresses => check_ip(a.0.into(), FilterType::A)?,
            RData::AAAA(a) if addresses => check_ip(a.0.into(), FilterType::AAAA)?,
            RData::HTTPS(svc) if addresses => {
                for (_, value) in &svc.0.svc_params {
                    match value {
                        SvcParamValue::Ipv4Hint(hints) => {
                            for a in &hints.0 {
                                if let Some(ips) = check_ip(a.0.into(), FilterType::HTTPS)? {
                                    return Ok(Some(ips));
                                }
                            }
                        }
                        SvcParamValue::Ipv6Hint(hints) => {
                            for a in &hints.0 {
                                if let Some(ips) = check_ip(a.0.into(), FilterType::HTTPS)? {
                                    return Ok(Some(ips));
                                }
                            }
                        }
                        _ => (),
                    }
                }
                None
            }
            _ => None,
        };
        if blocked.is_some() {
            return Ok(blocked);
        }
    }
    Ok(None)
}

fn rcode(code: &str) -> ResponseCode {
    use ResponseCode::*;
    match code {
        "NOERROR" => NoError,
        "FORMERR" => FormErr,
        "NXDOMAIN" => NXDomain,
        "NOTIMP" => NotImp,
        "REFUSED" => Refused,
        "YXDOMAIN" => YXDomain,
        "YXRRSET" => YXRRSet,
        "NXRRSET" => NXRRSet,
        "NOTAUTH" => NotAuth,
        "NOTZONE" => NotZone,
        "BADVERS" => BADVERS,
        "BADSIG" => BADSIG,
        "BADKEY" => BADKEY,
        "BADTIME" => BADTIME,
        "BADMODE" => BADMODE,
        "BADNAME" => BADNAME,
        "BADALG" => BADALG,
        "BADTRUNC" => BADTRUNC,
        "BADCOOKIE" => BADCOOKIE,
        _ => ServFail,
    }
}

#[cfg(test)]
mod tests;
