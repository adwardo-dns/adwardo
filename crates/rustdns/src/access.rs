use std::collections::{HashMap, HashSet, VecDeque, hash_map::Entry};
use std::io;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hickory_proto::op::Query;
use ipnet::IpNet;
use rustfilter::{BlockedHosts, RecordType};

use crate::clients::{Networks, network};
use crate::{invalid, write_name};

/// Per-resolver DNS access policy, independent of protection and filter lists.
pub struct Access {
    networks: Networks<()>,
    allowlist: bool,
    hosts: BlockedHosts,
    limiter: Option<Limiter>,
}

impl std::fmt::Debug for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Access")
            .field("allowlist", &self.allowlist)
            .field("rate_limited", &self.limiter.is_some())
            .finish_non_exhaustive()
    }
}

impl Access {
    pub fn new(
        allowed: &[String],
        disallowed: &[String],
        blocked_hosts: &[String],
        rate: u32,
        prefixes: (u8, u8),
        exempt: &[IpAddr],
    ) -> io::Result<Self> {
        if prefixes.0 > 32 || prefixes.1 > 128 {
            return Err(invalid("invalid ratelimit subnet length"));
        }
        let allowlist = !allowed.is_empty();
        let mut networks = Networks::new();
        // Validate both lists even when the allowlist takes precedence.
        for (list, active) in [(allowed, allowlist), (disallowed, !allowlist)] {
            for id in list {
                let net = network(id)?;
                if active {
                    networks.insert(net, ());
                }
            }
        }
        Ok(Self {
            networks,
            allowlist,
            hosts: BlockedHosts::parse(blocked_hosts).map_err(io::Error::other)?,
            limiter: (rate != 0).then(|| Limiter {
                rate,
                prefixes,
                exempt: exempt.iter().map(IpAddr::to_canonical).collect(),
                windows: Mutex::default(),
            }),
        })
    }

    pub(crate) fn enabled(&self) -> bool {
        self.limiter.is_some() || !self.networks.is_empty() || !self.hosts.is_empty()
    }

    /// Require an explicit allowlist with no catch-all prefix for private listeners.
    pub fn restricted(&self) -> bool {
        self.allowlist && !self.networks.has_default_route()
    }

    pub(crate) fn accepts(&self, ip: IpAddr) -> bool {
        self.networks.get(ip).is_some() == self.allowlist
    }

    pub(crate) fn admit_udp(&self, ip: IpAddr) -> bool {
        self.accepts(ip) && self.limiter.as_ref().is_none_or(|limit| limit.admit(ip))
    }

    pub(crate) fn blocks(&self, q: &Query) -> bool {
        if self.hosts.is_empty() || q.name.is_root() {
            return false;
        }
        let kind = RecordType::from_code(q.query_type.into());
        // A cached question should never need a heap allocation for a host check.
        // Unrepresentable names must not reach the upstream.
        let mut buffer = [0; 255];
        let mut output = &mut buffer[..];
        if write_name(&q.name, &mut output).is_err() {
            return true;
        }
        let len = 255 - output.len();
        let Ok(name) = str::from_utf8(&buffer[..len]) else {
            return true;
        };
        self.hosts.blocks(name, kind).unwrap_or(true)
    }
}

struct Limiter {
    rate: u32,
    prefixes: (u8, u8),
    exempt: HashSet<IpAddr>,
    windows: Mutex<Windows>,
}

impl Limiter {
    fn admit(&self, ip: IpAddr) -> bool {
        if self.exempt.contains(&ip) {
            return true;
        }
        let prefix = if ip.is_ipv4() {
            self.prefixes.0
        } else {
            self.prefixes.1
        };
        let net = IpNet::new(ip, prefix)
            .expect("validated subnet length")
            .trunc();
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        windows.admit(net, self.rate, Instant::now())
    }
}

// One expiry per active subnet. Never evict a live budget to admit a new
// subnet. Both collections start empty, even when limiting is enabled.
const MAX_SUBNETS: usize = 4096;

#[derive(Default)]
struct Windows {
    counts: HashMap<IpNet, u32>,
    opened: VecDeque<(Instant, IpNet)>,
}

impl Windows {
    fn admit(&mut self, net: IpNet, rate: u32, now: Instant) -> bool {
        while let Some(&(start, old)) = self.opened.front()
            && now.duration_since(start) >= Duration::from_secs(1)
        {
            self.opened.pop_front();
            self.counts.remove(&old);
        }
        match self.counts.entry(net) {
            Entry::Occupied(mut count) if *count.get() < rate => *count.get_mut() += 1,
            Entry::Vacant(slot) if self.opened.len() < MAX_SUBNETS => {
                slot.insert(1);
                self.opened.push_back((now, net));
            }
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn address_precedence_and_mapped_networks() {
        let yes = ["::ffff:192.0.2.9/120", "2001:db8::/32"].map(String::from);
        let no = ["192.0.2.1".into()];
        let allow = Access::new(&yes, &no, &[], 0, (24, 56), &[]).unwrap();
        let deny = Access::new(&[], &no, &[], 0, (24, 56), &[]).unwrap();
        for (ip, allowed, denied) in [
            ("192.0.2.1", true, true),
            ("192.0.2.2", true, false),
            ("192.0.3.2", false, false),
            ("2001:db8::1", true, false),
            ("::1", false, false),
        ] {
            let addr = ip.parse().unwrap();
            assert_eq!(allow.admit_udp(addr), allowed);
            assert_eq!(deny.admit_udp(addr), !denied);
        }
    }

    #[test]
    fn subnets_share_a_budget_and_exemptions_are_exact() {
        let allow = Access::new(
            &[],
            &[],
            &[],
            1,
            (24, 56),
            &["::ffff:192.0.2.1".parse().unwrap()],
        )
        .unwrap();
        for ip in [
            "192.0.2.1",
            "192.0.2.1",
            "192.0.2.2",
            "192.0.3.1",
            "2001:db8::1",
            "2001:db8:0:100::",
        ] {
            assert!(allow.admit_udp(ip.parse().unwrap()));
        }
        for ip in ["192.0.2.3", "2001:db8:0:ff::1"] {
            assert!(!allow.admit_udp(ip.parse().unwrap()));
        }
    }

    #[test]
    fn zero_prefix_groups_each_family_and_disabled_policy_is_empty() {
        let unlimited = Access::new(&[], &[], &[], 0, (0, 0), &[]).unwrap();
        assert!(!unlimited.enabled());
        let limit = Access::new(&[], &[], &[], 1, (0, 0), &[]).unwrap();
        assert!(limit.enabled());
        assert!(limit.admit_udp("192.0.2.1".parse().unwrap()));
        assert!(!limit.admit_udp("198.51.100.1".parse().unwrap()));
        assert!(limit.admit_udp("2001:db8::1".parse().unwrap()));
        assert!(!limit.admit_udp("::1".parse().unwrap()));
    }

    #[test]
    fn host_checks_preserve_wire_boundaries_and_accept_the_longest_name() {
        use hickory_proto::rr::{Name, RecordType::A};

        let access = Access::new(&[], &[], &["||deny.test^".into()], 0, (24, 56), &[]).unwrap();
        let blocked = |name| access.blocks(&Query::query(name, A));
        let long = [b'a'; 63];
        let last = [b'b'; 61];
        assert!(!blocked(
            Name::from_labels([long.as_slice(), &long, &long, &last]).unwrap()
        ));
        assert!(!blocked(Name::root()));
        assert!(!blocked(
            Name::from_labels(["bücher".as_bytes(), b"test"]).unwrap()
        ));
        assert!(blocked(Name::from_ascii("sub.deny.test.").unwrap()));
        assert!(blocked(
            Name::from_labels([b"bad.label".as_slice(), b"test"]).unwrap()
        ));
        assert!(blocked(
            Name::from_labels([b"\xff".as_slice(), b"test"]).unwrap()
        ));
    }

    #[test]
    fn saturation_and_expiry_do_not_reset_other_windows() {
        let mut windows = Windows::default();
        let now = Instant::now();
        let net = |n: usize| IpNet::from(IpAddr::V4(Ipv4Addr::from(n as u32)));
        assert!(windows.admit(net(0), 2, now));
        let later = now + Duration::from_millis(999);
        for n in 1..MAX_SUBNETS {
            assert!(windows.admit(net(n), 2, later));
        }
        assert!(!windows.admit(net(MAX_SUBNETS), 2, later));
        assert!(windows.admit(net(0), 2, later));
        assert!(!windows.admit(net(0), 2, later));
        let next = now + Duration::from_secs(1);
        assert!(windows.admit(net(MAX_SUBNETS), 2, next));
        assert!(!windows.admit(net(0), 2, next));
        assert!(windows.admit(net(1), 2, next));
        assert!(!windows.admit(net(1), 2, next));
        assert!(windows.admit(net(0), 2, next + Duration::from_secs(1)));
        assert_eq!(windows.counts.len(), 1);
        assert_eq!(windows.opened.len(), 1);
    }
}
