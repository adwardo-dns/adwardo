//! Native RAM-only history. Each resolver generation keeps the observers it
//! started with, so old in-flight queries cannot repopulate disabled history.
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{SystemTime, UNIX_EPOCH};

use adwardo_dns::{Outcome, QueryEvent, QueryObserver};
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_QUERIES: usize = 4096;
const MAX_NAME_BYTES: usize = 1024 * 1024;
const HOUR: u64 = 3_600_000;
const HOURS: usize = 24;
const CANDIDATES: usize = 64;

#[derive(Clone, Copy, Deserialize, serde::Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub queries: usize,
    pub max_age_seconds: u32,
    pub statistics: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            queries: 0,
            max_age_seconds: 3600,
            statistics: false,
        }
    }
}

impl Settings {
    pub fn validate(self) -> crate::Result<()> {
        if self.queries > MAX_QUERIES || !(1..=86400).contains(&self.max_age_seconds) {
            return Err(
                "history requires queries in 0..=4096 and max_age_seconds in 1..=86400".into(),
            );
        }
        Ok(())
    }

    pub fn prepare(self, previous: Option<&History>) -> Option<Arc<History>> {
        if self.queries == 0 && !self.statistics {
            return None;
        }
        let queries = (self.queries != 0).then(|| {
            previous
                .filter(|h| {
                    h.settings.queries == self.queries
                        && h.settings.max_age_seconds == self.max_age_seconds
                })
                .and_then(|h| h.queries.clone())
                .unwrap_or_else(|| Arc::new(Store::new(Log::new(self))))
        });
        let stats = self.statistics.then(|| {
            previous
                .and_then(|h| h.stats.clone())
                .unwrap_or_else(|| Arc::new(Store::new(Window::default())))
        });
        Some(Arc::new(History {
            settings: self,
            queries,
            stats,
        }))
    }
}

pub struct History {
    pub settings: Settings,
    queries: Option<Arc<Store<Log>>>,
    stats: Option<Arc<Store<Window>>>,
}

// Absorb bursts during API reads without waiting on the reader. The next
// writer, reader or expiry tick drains at most one queue's worth of work.
const PENDING: usize = 128;

trait Collect {
    fn add(&mut self, row: Entry);
}

struct Store<T> {
    pending: mpsc::SyncSender<Entry>,
    data: Mutex<(T, mpsc::Receiver<Entry>)>,
    dropped: AtomicU64,
}

impl<T: Collect> Store<T> {
    fn new(data: T) -> Self {
        let (pending, receiver) = mpsc::sync_channel(PENDING);
        Self {
            pending,
            data: Mutex::new((data, receiver)),
            dropped: AtomicU64::default(),
        }
    }

    fn drain((data, rx): &mut (T, mpsc::Receiver<Entry>)) {
        for row in rx.try_iter().take(PENDING) {
            data.add(row);
        }
    }

    fn record(&self, row: Entry) {
        if self.pending.try_send(row).is_err() {
            self.dropped.fetch_add(1, Relaxed);
        }
        if let Ok(mut state) = self.data.try_lock() {
            Self::drain(&mut state);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (T, mpsc::Receiver<Entry>)> {
        let mut state = self.data.lock().unwrap_or_else(|e| e.into_inner());
        Self::drain(&mut state);
        state
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone)]
struct Entry {
    id: u64,
    time_ms: u64,
    name: Arc<str>,
    client: IpAddr,
    query_type: u16,
    code: u16,
    udp: bool,
    elapsed_us: u64,
    outcome: Outcome,
}

impl QueryObserver for History {
    fn record(&self, event: QueryEvent<'_>) {
        // Escape embedded dots and binary labels in DNS presentation format.
        let mut name = event.name.to_ascii();
        name.make_ascii_lowercase();
        if name.len() > 1 && name.ends_with('.') {
            name.pop();
        }
        let row = Entry {
            id: 0,
            time_ms: now_ms(),
            name: name.into(),
            client: event.client,
            query_type: event.query_type.into(),
            code: event.code.into(),
            udp: event.udp,
            elapsed_us: event.elapsed_us,
            outcome: event.outcome,
        };
        if let Some(stats) = &self.stats {
            stats.record(row.clone());
        }
        if let Some(log) = &self.queries {
            log.record(row);
        }
    }
}

struct Log {
    settings: Settings,
    rows: VecDeque<Entry>,
    bytes: usize,
    next_id: u64,
    evicted: u64,
}

impl Log {
    fn new(settings: Settings) -> Self {
        Self {
            settings,
            rows: VecDeque::with_capacity(settings.queries),
            bytes: 0,
            next_id: 1,
            evicted: 0,
        }
    }

    fn remove_first(&mut self) {
        if let Some(row) = self.rows.pop_front() {
            self.bytes -= row.name.len();
        }
    }

    fn expire(&mut self, now: u64) {
        let age = u64::from(self.settings.max_age_seconds) * 1000;
        if self.rows.back().is_some_and(|row| row.time_ms > now) {
            self.rows.clear();
            self.bytes = 0;
        }
        while self
            .rows
            .front()
            .is_some_and(|row| now.saturating_sub(row.time_ms) >= age)
        {
            self.remove_first();
        }
    }
}
impl Collect for Log {
    fn add(&mut self, mut row: Entry) {
        // Multiple DNS workers can finish in the same millisecond.
        if let Some(last) = self.rows.back() {
            row.time_ms = row.time_ms.max(last.time_ms);
        }
        self.expire(row.time_ms);
        if row.name.len() > MAX_NAME_BYTES {
            self.evicted += 1;
            return;
        }
        while self.rows.len() >= self.settings.queries
            || self.bytes + row.name.len() > MAX_NAME_BYTES
        {
            self.remove_first();
            self.evicted += 1;
        }
        row.id = self.next_id;
        self.next_id += 1;
        self.bytes += row.name.len();
        self.rows.push_back(row);
    }
}

// Misra-Gries keeps frequent keys without retaining every unique name or
// address. The number of decrements bounds the undercount of any one key.
struct Ranking<K> {
    counts: HashMap<K, u64>,
    error: u64,
}

impl<K> Default for Ranking<K> {
    fn default() -> Self {
        Self {
            counts: HashMap::new(),
            error: 0,
        }
    }
}

impl<K: Eq + Hash> Ranking<K> {
    fn add(&mut self, key: K) {
        if let Some(v) = self.counts.get_mut(&key) {
            *v += 1;
        } else if self.counts.len() < CANDIDATES {
            self.counts.insert(key, 1);
        } else {
            self.error += 1;
            self.counts.retain(|_, v| {
                *v -= 1;
                *v != 0
            });
        }
    }
}

#[derive(Default)]
struct Bucket {
    queries: u64,
    blocked: u64,
    cached: u64,
    failed: u64,
    rewritten: u64,
    elapsed_us: u64,
    domains: Ranking<Arc<str>>,
    blocked_domains: Ranking<Arc<str>>,
    clients: Ranking<IpAddr>,
}

#[derive(Default)]
struct Window {
    hour: u64,
    buckets: VecDeque<Bucket>,
}

impl Window {
    fn advance(&mut self, hour: u64) {
        if self.buckets.is_empty() || hour < self.hour || hour - self.hour >= HOURS as u64 {
            self.buckets = (0..HOURS).map(|_| Bucket::default()).collect();
        } else {
            for _ in self.hour..hour {
                self.buckets.pop_front();
                self.buckets.push_back(Bucket::default());
            }
        }
        self.hour = hour;
    }
}
impl Collect for Window {
    fn add(&mut self, row: Entry) {
        let hour = row.time_ms / HOUR;
        if self.buckets.is_empty() || hour > self.hour {
            self.advance(hour);
        }
        // A delayed observation from the previous hour must not reset newer counts.
        let age = (self.hour - hour).min(HOURS as u64) as usize;
        let Some(b) = self.buckets.iter_mut().rev().nth(age) else {
            return;
        };
        b.queries += 1;
        b.elapsed_us += row.elapsed_us;
        b.cached += u64::from(row.outcome.cached);
        b.failed += u64::from(matches!(row.code, 1 | 2));
        b.rewritten += u64::from(row.outcome.rewritten);
        b.clients.add(row.client);
        b.domains.add(row.name.clone());
        if row.outcome.blocked {
            b.blocked += 1;
            b.blocked_domains.add(row.name.clone());
        }
    }
}
impl Window {
    fn top<K: Eq + Hash + Ord + ToString>(&self, get: impl Fn(&Bucket) -> &Ranking<K>) -> Value {
        let mut totals = HashMap::new();
        let mut error = 0;
        for rank in self.buckets.iter().map(get) {
            error += rank.error;
            for (key, &value) in &rank.counts {
                *totals.entry(key).or_insert(0_u64) += value;
            }
        }
        let mut entries: Vec<_> = totals.into_iter().collect();
        entries.sort_unstable_by_key(|&(key, n)| (std::cmp::Reverse(n), key));
        let items: Vec<_> = entries
            .iter()
            .take(10)
            .map(|(key, n)| json!({"name":key.to_string(), "count":n}))
            .collect();
        json!({"max_undercount":error, "items":items})
    }

    fn report(&self, dropped: u64) -> Value {
        let hours: Vec<_> = self
            .buckets
            .iter()
            .enumerate()
            .map(|(i, b)| {
                json!({
                    "start_ms":self.hour.saturating_sub((HOURS-1-i) as u64)*HOUR,
                    "queries":b.queries, "blocked":b.blocked, "failed":b.failed, "cached":b.cached,
                    "rewritten":b.rewritten, "elapsed_us":b.elapsed_us
                })
            })
            .collect();
        json!({"enabled":true, "dropped":dropped, "hours":hours,
            "top_domains":self.top(|b| &b.domains), "top_clients":self.top(|b| &b.clients),
            "top_blocked_domains":self.top(|b| &b.blocked_domains)})
    }
}

#[derive(Default)]
pub struct Page {
    before: Option<u64>,
    limit: Option<usize>,
}

impl Page {
    pub fn parse(query: Option<&str>) -> Option<Self> {
        let mut page = Self::default();
        for pair in query
            .unwrap_or_default()
            .split('&')
            .filter(|s| !s.is_empty())
        {
            let (key, value) = pair.split_once('=')?;
            if !value.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            match key {
                "limit" if page.limit.is_none() => {
                    page.limit = Some(value.parse().ok().filter(|v| (1..=100).contains(v))?)
                }
                "before" if page.before.is_none() => page.before = Some(value.parse().ok()?),
                _ => return None,
            }
        }
        Some(page)
    }
}

impl History {
    pub fn expire(&self) {
        if let Some(log) = &self.queries {
            log.lock().0.expire(now_ms());
        }
        if let Some(stats) = &self.stats {
            stats.lock().0.advance(now_ms() / HOUR);
        }
    }

    pub fn queries(&self, page: Page) -> Option<Value> {
        let store = self.queries.as_ref()?;
        let mut guard = store.lock();
        let log = &mut guard.0;
        log.expire(now_ms());
        let rows: Vec<_> = log
            .rows
            .iter()
            .rev()
            .filter(|row| page.before.is_none_or(|id| row.id < id))
            .take(page.limit.unwrap_or(50))
            .cloned()
            .collect();
        let count = log.rows.len();
        let evicted = log.evicted;
        drop(guard);
        let rows: Vec<_> = rows.iter().map(|r| json!({
            "id":r.id, "time_ms":r.time_ms, "name":&*r.name, "client":r.client,
            "type":r.query_type, "rcode":r.code, "elapsed_us":r.elapsed_us,
            "transport":if r.udp { "udp" } else { "tcp" },
            "blocked":r.outcome.blocked, "cached":r.outcome.cached, "rewritten":r.outcome.rewritten
        })).collect();
        Some(
            json!({"enabled":true,"capacity":self.settings.queries, "count":count,
            "max_age_seconds":self.settings.max_age_seconds, "evicted":evicted,
            "dropped":store.dropped.load(Relaxed), "queries":rows}),
        )
    }

    pub fn stats(&self) -> Option<Value> {
        let store = self.stats.as_ref()?;
        let mut guard = store.lock();
        let window = &mut guard.0;
        window.advance(now_ms() / HOUR);
        Some(window.report(store.dropped.load(Relaxed)))
    }

    pub fn clear_queries(&self) {
        if let Some(store) = &self.queries {
            let mut guard = store.lock();
            let log = &mut guard.0;
            log.rows.clear();
            log.bytes = 0;
            log.evicted = 0;
            store.dropped.store(0, Relaxed);
        }
    }

    pub fn clear_stats(&self) {
        if let Some(store) = &self.stats {
            let mut guard = store.lock();
            guard.0 = Window::default();
            store.dropped.store(0, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            queries: 3,
            max_age_seconds: 10,
            statistics: true,
        }
    }

    fn row(time_ms: u64) -> Entry {
        Entry {
            id: 0,
            time_ms,
            name: "test".into(),
            client: "192.0.2.1".parse().unwrap(),
            query_type: 1,
            code: 3,
            udp: true,
            elapsed_us: 4,
            outcome: Outcome {
                blocked: true,
                ..Outcome::default()
            },
        }
    }

    #[test]
    fn bounded_fifo_lives_for_at_most_the_configured_age() {
        let mut log = Log::new(settings());
        for i in 1..=4 {
            log.add(row(i));
        }
        assert_eq!((log.evicted, log.bytes, log.rows[0].id), (1, 12, 2));
        log.expire(10002);
        assert_eq!((log.rows.len(), log.bytes), (2, 8));
        log.expire(2);
        assert!(log.rows.is_empty());
        assert_eq!(log.bytes, 0);
        let mut log = Log::new(Settings {
            queries: MAX_QUERIES,
            ..settings()
        });
        let name: Arc<str> = "x".repeat(512).into();
        for _ in 0..MAX_QUERIES {
            log.add(Entry {
                name: name.clone(),
                ..row(1)
            });
        }
        assert_eq!(log.bytes, MAX_NAME_BYTES);
        assert_eq!(log.rows.len(), MAX_NAME_BYTES / name.len());
    }

    #[test]
    fn hours_rotate_on_rollover_and_clock_changes() {
        let mut window = Window::default();
        window.add(row(100 * HOUR));
        window.add(row(101 * HOUR));
        window.add(row(101 * HOUR - 1));
        assert_eq!(window.buckets[22].blocked, 2);
        assert_eq!(window.buckets[23].elapsed_us, 4);
        window.advance(124);
        assert_eq!(window.buckets[0].queries, 1);
        let snapshot = window.report(0);
        assert_eq!(snapshot["top_blocked_domains"]["items"][0]["count"], 1);
        assert_eq!(snapshot["top_clients"]["items"][0]["name"], "192.0.2.1");
        assert_eq!(snapshot["hours"].as_array().unwrap().len(), HOURS);
        window.advance(70);
        assert!(window.buckets.iter().all(|b| b.queries == 0));
        window.add(row(70 * HOUR));
        window.advance(95);
        assert!(window.buckets.iter().all(|b| b.queries == 0));
    }

    #[test]
    fn rankings_bound_cardinality_and_report_count_error() {
        let mut r = Ranking::default();
        for _ in 0..100 {
            r.add(0);
        }
        for i in 1..=CANDIDATES * 10 {
            r.add(i);
            assert!(r.counts.len() <= CANDIDATES);
        }
        assert_eq!(r.error, 10);
        assert_eq!(r.counts[&0], 100 - r.error);
    }

    #[test]
    fn bounded_pending_queue_counts_overflow_without_waiting_for_a_reader() {
        let store = Store::new(Window::default());
        let reader = store.lock();
        for _ in 0..PENDING + 2 {
            store.record(row(1));
        }
        assert_eq!(store.dropped.load(Relaxed), 2);
        drop(reader);
        assert_eq!(
            store.lock().0.buckets.back().unwrap().queries,
            PENDING as u64
        );
    }

    #[test]
    fn independent_reconfiguration_and_cursor_paging() {
        assert!(Settings::default().prepare(None).is_none());
        let first = settings().prepare(None).unwrap();
        for _ in 0..4 {
            let item = row(now_ms());
            first.queries.as_ref().unwrap().record(item.clone());
            first.stats.as_ref().unwrap().record(item);
        }
        let page = first
            .queries(Page::parse(Some("limit=1&before=4")).unwrap())
            .unwrap();
        assert_eq!(page["queries"][0]["id"], 3);
        assert_eq!(page["count"], 3);
        for bad in [
            "limit=0",
            "limit=101",
            "limit=1&limit=2",
            "before=-1",
            "limit=x",
            "x=0",
        ] {
            assert!(Page::parse(Some(bad)).is_none());
        }
        let stats_only = Settings {
            queries: 0,
            ..settings()
        }
        .prepare(Some(&first))
        .unwrap();
        assert!(stats_only.queries(Page::default()).is_none());
        let next = settings().prepare(Some(&stats_only)).unwrap();
        assert_eq!(next.queries(Page::default()).unwrap()["count"], 0);
        assert_eq!(next.stats().unwrap()["top_domains"]["items"][0]["count"], 4);
        next.clear_stats();
        assert!(
            next.stats().unwrap()["top_domains"]["items"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
}
