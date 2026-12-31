//! Fixed-size in-memory totals for the GL.iNet panel. Snapshot the existing
//! atomic counters outside the DNS path. Never keep per-client or name data.
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{SystemTime, UNIX_EPOCH};

use adwardo_dns::Stats;
use serde_json::{Value, json};

#[derive(Clone, Copy, Default)]
struct Counts {
    queries: u64,
    blocked: u64,
    elapsed: u64,
}

impl Counts {
    fn read(stats: &Stats) -> Self {
        Self {
            queries: stats.queries.load(Relaxed),
            blocked: stats.blocked.load(Relaxed),
            elapsed: stats.elapsed_us.load(Relaxed),
        }
    }

    fn since(self, before: Self) -> Self {
        Self {
            queries: self.queries.saturating_sub(before.queries),
            blocked: self.blocked.saturating_sub(before.blocked),
            elapsed: self.elapsed.saturating_sub(before.elapsed),
        }
    }
}

struct History {
    period: u64,
    // Snapshot at the beginning of each bucket, oldest first.
    starts: Box<[Counts]>,
}

pub struct Window {
    pub(super) days: u8,
    history: Mutex<History>,
}

impl Window {
    pub fn new(days: u8) -> Self {
        let count = if days == 1 { 24 } else { usize::from(days) };
        let history = History {
            period: Self::period(days),
            starts: vec![Counts::default(); count].into_boxed_slice(),
        };
        Self {
            days,
            history: Mutex::new(history),
        }
    }

    fn period(days: u8) -> u64 {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        seconds / if days == 1 { 3600 } else { 86400 }
    }

    pub fn sample(&self, stats: &Stats, report: bool) -> Option<Value> {
        let mut history = self.history.lock().unwrap_or_else(|e| e.into_inner());
        let current = Counts::read(stats);
        history.update(Self::period(self.days), current);
        report.then(|| history.report(current, self.days))
    }
}

impl History {
    fn update(&mut self, now: u64, current: Counts) {
        if self.period == now {
            return;
        }
        let count = self.starts.len();
        // On clock corrections discard ambiguous history. The queue stays
        // bounded even if the router clock jumps from boot time to NTP.
        let steps = now
            .checked_sub(self.period)
            .unwrap_or(u64::MAX)
            .min(count as u64) as usize;
        self.starts.rotate_left(steps);
        self.starts[count - steps..].fill(current);
        self.period = now;
    }

    fn report(&self, current: Counts, days: u8) -> Value {
        let mut queries = Vec::with_capacity(self.starts.len());
        let mut blocked = Vec::with_capacity(self.starts.len());
        let mut end = current;
        for &start in self.starts.iter().rev() {
            let counts = end.since(start);
            queries.push(counts.queries);
            blocked.push(counts.blocked);
            end = start;
        }
        queries.reverse();
        blocked.reverse();
        let totals = current.since(end);
        let empty = vec![0u8; self.starts.len()];
        json!({
            "time_units": if days==1 {"hours"} else {"days"},
            "num_dns_queries":totals.queries, "num_blocked_filtering":totals.blocked,
            "num_replaced_safebrowsing":0, "num_replaced_safesearch":0, "num_replaced_parental":0,
            "avg_processing_time": totals.elapsed as f64 / totals.queries.max(1) as f64 / 1e6,
            "top_queried_domains":[], "top_clients":[], "top_blocked_domains":[],
            "top_upstreams_responses":[], "top_upstreams_avg_time":[],
            "dns_queries":queries, "blocked_filtering":blocked,
            "replaced_safebrowsing":empty, "replaced_parental":empty
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_expires_after_one_day_and_handles_clock_changes() {
        let mut h = History {
            period: 10,
            starts: vec![Counts::default(); 24].into_boxed_slice(),
        };
        let first = Counts {
            queries: 5,
            blocked: 1,
            elapsed: 250,
        };
        let second = Counts {
            queries: 12,
            blocked: 3,
            elapsed: 950,
        };
        h.update(11, first);
        let data = h.report(second, 1);
        assert_eq!(data["dns_queries"][22], 5);
        assert_eq!(data["blocked_filtering"][23], 2);
        h.update(34, second);
        assert_eq!(h.report(second, 1)["num_dns_queries"], 7);
        h.update(35, second);
        assert_eq!(h.report(second, 1)["num_dns_queries"], 0);
        h.update(1, second);
        assert_eq!(h.report(second, 1)["num_blocked_filtering"], 0);
        h.update(u64::MAX, second);
        assert_eq!(h.starts.len(), 24);
        assert_eq!(
            History {
                period: 1,
                starts: Box::new([])
            }
            .report(first, 0)["num_dns_queries"],
            0
        );
    }
}
