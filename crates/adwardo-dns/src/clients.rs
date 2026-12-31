use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use adwardo_filter::{DnsDecision, Engine, Query, RecordType};
use ipnet::IpNet;

use crate::invalid;

#[derive(Debug)]
pub(crate) struct Client {
    name: Option<String>,
    tags: Box<[&'static str]>,
    pub filtering: bool,
    pub upstream: Option<usize>,
}

#[derive(Debug)]
pub(crate) struct ClientUpstreams {
    pub servers: Vec<String>,
    pub cache_size: usize,
}

impl Client {
    pub fn lookup(
        &self,
        engine: &Engine,
        ip: IpAddr,
        name: &str,
        kind: RecordType,
    ) -> io::Result<DnsDecision> {
        let query = Query {
            name,
            record_type: kind,
            client_ip: Some(ip),
            client_name: self.name.as_deref(),
            tags: &self.tags,
        };
        engine.lookup_dns(&query).map_err(io::Error::other)
    }
}

pub(crate) fn network(id: &str) -> io::Result<IpNet> {
    let net = id
        .parse::<IpAddr>()
        .map(IpNet::from)
        .or_else(|_| id.parse::<IpNet>())
        .map_err(|_| invalid("client IDs must be IP addresses or CIDR networks"))?;
    let addr = net.addr().to_canonical();
    let prefix = if addr.is_ipv4() && net.addr().is_ipv6() {
        net.prefix_len()
            .checked_sub(96)
            .ok_or_else(|| invalid("invalid mapped IPv4 prefix"))?
    } else {
        net.prefix_len()
    };
    Ok(IpNet::new(addr, prefix)
        .map_err(|_| invalid("invalid client prefix"))?
        .trunc())
}

#[derive(Debug)]
pub(crate) struct Networks<T> {
    entries: HashMap<IpNet, T>,
    prefixes: Vec<u8>,
}

impl<T> Networks<T> {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            prefixes: Vec::new(),
        }
    }

    pub fn insert(&mut self, net: IpNet, value: T) {
        let prefix = net.prefix_len();
        if let Err(i) = self.prefixes.binary_search_by(|probe| prefix.cmp(probe)) {
            self.prefixes.insert(i, prefix);
        }
        self.entries.insert(net, value);
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn has_default_route(&self) -> bool {
        self.prefixes.last() == Some(&0)
    }

    pub fn get(&self, ip: IpAddr) -> Option<&T> {
        for &prefix in &self.prefixes {
            if let Ok(net) = IpNet::new(ip, prefix)
                && let Some(client) = self.entries.get(&net.trunc())
            {
                return Some(client);
            }
        }
        None
    }
}

/// Each ID maps to one shared client. Lookups visit only configured prefix
/// lengths, most specific first, regardless of the number of devices.
#[derive(Debug)]
pub struct Clients {
    global: Arc<Client>,
    networks: Networks<Arc<Client>>,
    pub(crate) upstreams: Vec<ClientUpstreams>,
}

impl Clients {
    pub fn new(filtering: bool) -> Self {
        Self {
            global: Arc::new(Client {
                name: None,
                tags: Box::default(),
                filtering,
                upstream: None,
            }),
            networks: Networks::new(),
            upstreams: Vec::new(),
        }
    }

    pub fn add(
        &mut self,
        name: String,
        ids: &[String],
        tags: Box<[&'static str]>,
        filtering: bool,
    ) -> io::Result<()> {
        self.add_with_upstreams(name, ids, tags, filtering, Vec::new(), 0)
    }

    /// All IDs of a client share one upstream configuration and cache budget.
    /// Empty server lists inherit the global servers and cache settings.
    pub fn add_with_upstreams(
        &mut self,
        name: String,
        ids: &[String],
        tags: Box<[&'static str]>,
        filtering: bool,
        mut servers: Vec<String>,
        cache_size: usize,
    ) -> io::Result<()> {
        if name.trim().is_empty() || ids.is_empty() {
            return Err(invalid(
                "persistent clients need a name and at least one ID",
            ));
        }
        let mut nets = ids
            .iter()
            .map(|id| network(id))
            .collect::<io::Result<Vec<_>>>()?;
        nets.sort_unstable();
        if nets.windows(2).any(|p| p[0] == p[1])
            || nets
                .iter()
                .any(|net| self.networks.entries.contains_key(net))
        {
            return Err(invalid("duplicate client IP address or network"));
        }
        servers.retain(|s| !s.trim().is_empty() && !s.trim_start().starts_with('#'));
        let upstream = (!servers.is_empty()).then(|| {
            let index = self.upstreams.len();
            self.upstreams.push(ClientUpstreams {
                servers,
                cache_size,
            });
            index
        });
        let client = Arc::new(Client {
            upstream,
            name: Some(name),
            tags,
            filtering,
        });
        for net in nets {
            self.networks.insert(net, client.clone());
        }
        Ok(())
    }

    pub fn any_enabled(&self) -> bool {
        self.global.filtering || self.networks.entries.values().any(|c| c.filtering)
    }

    /// Evaluate only the question against the active client's DNS filter rules.
    /// Never resolve a name, consult the cache or consume rate-limit tokens.
    pub fn check_filter(
        &self,
        engine: &Engine,
        ip: IpAddr,
        name: &str,
        kind: RecordType,
    ) -> io::Result<DnsDecision> {
        let ip = ip.to_canonical();
        let profile = self.get(ip);
        if !profile.filtering {
            return Ok(DnsDecision::None);
        }
        profile.lookup(engine, ip, name, kind)
    }

    pub(crate) fn get(&self, ip: IpAddr) -> &Arc<Client> {
        self.networks.get(ip).unwrap_or(&self.global)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_longest_prefix_clients_win_in_both_address_families() {
        let mut clients = Clients::new(false);
        for (name, ids) in [
            ("range", ["192.0.2.19/24", "2001:db8::/32"]),
            ("device", ["::ffff:192.0.2.33", "2001:db8:1::9"]),
            ("room", ["192.0.2.32/27", "2001:db8:1::/48"]),
        ] {
            clients
                .add(name.into(), &ids.map(String::from), Box::default(), true)
                .unwrap();
        }
        for (ip, name) in [
            ("192.0.2.31", Some("range")),
            ("192.0.2.32", Some("room")),
            ("192.0.2.33", Some("device")),
            ("2001:db8:2::9", Some("range")),
            ("2001:db8:1::8", Some("room")),
            ("2001:db8:1::9", Some("device")),
            ("198.51.100.33", None),
            ("::1", None),
        ] {
            let client = clients.get(ip.parse().unwrap());
            assert_eq!(client.name.as_deref(), name);
            assert_eq!(client.filtering, name.is_some());
        }
    }
}
