use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{RData, RecordType};

use crate::decode;

// Store compact DNS packets. A fixed allowance charges each entry for its
// handles, timestamps, allocation headers and spare collection capacity.
const OVERHEAD: usize = 256;

struct Entry {
    // A CNAME rewrite skips filtering its target. Never return that unchecked
    // packet directly when the target itself is queried.
    target_only: bool,
    inserted: Instant,
    ttl: u32,
    bytes: Arc<[u8]>,
}

#[derive(Default)]
struct State {
    entries: HashMap<Arc<[u8]>, Entry>,
    fifo: VecDeque<Arc<[u8]>>,
    used: usize,
}

pub(crate) struct Hit {
    pub reply: Message,
    pub target_only: bool,
}

pub(crate) struct Cache {
    limit: usize,
    // A configured client may never send a cacheable question.
    state: OnceLock<Box<Mutex<State>>>,
}

fn ordinary(msg: &Message) -> bool {
    msg.signature.is_none()
        && !msg.metadata.checking_disabled
        && !msg.metadata.truncation
        && msg.edns.as_ref().is_none_or(|edns| {
            edns.version() == 0 && !edns.flags().dnssec_ok && edns.options().as_ref().is_empty()
        })
        && !msg
            .additionals
            .iter()
            .any(|rr| matches!(rr.record_type(), RecordType::SIG | RecordType::TSIG))
}

pub(super) fn age_records(msg: &mut Message, age: u32) {
    for record in msg
        .answers
        .iter_mut()
        .chain(&mut msg.authorities)
        .chain(&mut msg.additionals)
    {
        record.ttl = record.ttl.saturating_sub(age);
    }
}

fn lifetime(reply: &mut Message) -> Option<u32> {
    if !ordinary(reply)
        || !matches!(
            reply.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        )
    {
        return None;
    }
    let kind = reply.queries.first()?.query_type;
    if reply.metadata.response_code == ResponseCode::NXDomain
        || !reply.answers.iter().any(|rr| rr.record_type() == kind)
    {
        // RFC 2308 negative caching requires an SOA. A bare referral or empty
        // reply has no trustworthy negative lifetime.
        let soa = reply
            .authorities
            .iter_mut()
            .find(|rr| rr.record_type() == RecordType::SOA)?;
        let RData::SOA(data) = &soa.data else {
            return None;
        };
        soa.ttl = soa.ttl.min(data.minimum);
    }
    reply
        .answers
        .iter()
        .chain(&reply.authorities)
        .chain(&reply.additionals)
        .map(|record| record.ttl)
        .min()
        .filter(|ttl| (1..=i32::MAX as u32).contains(ttl))
}

impl Cache {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            state: OnceLock::new(),
        }
    }

    /// The entire question, flags, and EDNS profile are exact, except for ID.
    /// Decisions for one client or resolver generation must never serve another.
    pub(crate) fn key(&self, request: &Message, client: IpAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        if self.limit <= OVERHEAD
            || !ordinary(request)
            || request.queries[0].query_type == RecordType::ANY
        {
            return None;
        }
        let mut key = Vec::with_capacity(bytes.len() + 14);
        let ip = match client {
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            IpAddr::V6(v6) => v6,
        };
        key.extend_from_slice(&ip.octets());
        key.extend_from_slice(&bytes[2..]);
        Some(key)
    }

    pub(crate) fn get(&self, key: &[u8], id: u16) -> Option<Hit> {
        self.get_at(key, id, Instant::now())
    }

    fn get_at(&self, key: &[u8], id: u16, now: Instant) -> Option<Hit> {
        let (bytes, age, target_only) = {
            let state = self.state.get()?.lock().ok()?;
            let entry = state.entries.get(key)?;
            let seconds = now.duration_since(entry.inserted).as_secs();
            if seconds >= u64::from(entry.ttl) {
                return None;
            }
            (entry.bytes.clone(), seconds as u32, entry.target_only)
        };
        let mut msg = decode(&bytes)?;
        msg.metadata.id = id;
        age_records(&mut msg, age);
        Some(Hit {
            reply: msg,
            target_only,
        })
    }

    pub(crate) fn insert(&self, key: Vec<u8>, reply: &mut Message) {
        self.store(key, reply, false);
    }

    pub(crate) fn insert_target(&self, key: Vec<u8>, reply: &mut Message) {
        self.store(key, reply, true);
    }

    fn store(&self, key: Vec<u8>, reply: &mut Message, target_only: bool) {
        let Some(ttl) = lifetime(reply) else { return };
        let Ok(bytes) = reply.to_vec() else { return };
        let charge = OVERHEAD + key.len() + bytes.len();
        if charge > self.limit {
            return;
        }
        let Ok(mut state) = self.state.get_or_init(Box::default).lock() else {
            return;
        };
        let entry = Entry {
            target_only,
            inserted: Instant::now(),
            ttl,
            bytes: bytes.into(),
        };
        let key: Arc<[u8]> = key.into();
        if let Some(old) = state.entries.insert(key.clone(), entry) {
            state.used -= OVERHEAD + key.len() + old.bytes.len();
        } else {
            state.fifo.push_back(key);
        }
        state.used += charge;
        while state.used > self.limit {
            let oldest = state.fifo.pop_front().expect("nonempty cache");
            let removed = state.entries.remove(&oldest).expect("cache key in map");
            state.used -= OVERHEAD + oldest.len() + removed.bytes.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use hickory_proto::rr::Record;

    use super::*;
    use crate::{response, tests::query};

    #[test]
    fn disabled_unused_and_oversized_entries_do_not_allocate_cache_storage() {
        let q = query("cache.test.", RecordType::A);
        for size in [0, OVERHEAD + 1, 4096] {
            let cache = Cache::new(size);
            assert!(cache.get(&[1], 0).is_none());
            let mut reply = response(&q, ResponseCode::NoError);
            reply.add_answer(Record::from_rdata(
                q.queries[0].name.clone(),
                60,
                RData::from(Ipv4Addr::LOCALHOST),
            ));
            assert!(cache.state.get().is_none());
            cache.insert(vec![1], &mut reply);
            assert_eq!(cache.state.get().is_some(), size == 4096);
        }
    }

    #[test]
    fn every_section_ages_and_lowest_ttl_expires_the_packet() {
        let cache = Cache::new(2048);
        let q = query("cache.test.", RecordType::A);
        let mut reply = response(&q, ResponseCode::NoError);
        let rr = |ttl| {
            Record::from_rdata(
                q.queries[0].name.clone(),
                ttl,
                RData::from(Ipv4Addr::LOCALHOST),
            )
        };
        reply
            .add_answer(rr(10))
            .add_authority(rr(8))
            .add_additional(rr(5));
        cache.insert(vec![1], &mut reply);
        let start = cache
            .state
            .get()
            .unwrap()
            .lock()
            .unwrap()
            .entries
            .values()
            .next()
            .unwrap()
            .inserted;
        let msg = cache
            .get_at(&[1], 42, start + Duration::from_secs(3))
            .unwrap()
            .reply;
        assert_eq!(msg.answers[0].ttl, 7);
        assert_eq!(msg.authorities[0].ttl, 5);
        assert_eq!(msg.additionals[0].ttl, 2);
        assert!(
            cache
                .get_at(&[1], 1, start + Duration::from_secs(5))
                .is_none()
        );
    }
}
