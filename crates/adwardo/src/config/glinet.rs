//! GL.iNet passes AGH's existing YAML at every startup. Keep its original
//! layout on disk and apply listener restrictions only in memory.
mod edit;
pub(super) use edit::{patch, settings};

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::Deserialize;

use super::{Config, partial};
use crate::Result;
use crate::vendors::{Platform, Web};

#[derive(Default, Deserialize)]
#[serde(default)]
struct Extra {
    adwardo: Adwardo,
    bind_host: Option<IpAddr>,
    bind_port: Option<u16>,
    dns: Legacy,
    statistics: Option<Statistics>,
    filtering: Option<Filtering>,
    tls: Toggle,
    dhcp: Toggle,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Adwardo {
    history: crate::history::Settings,
    #[serde(deserialize_with = "super::subscriptions::parse_flag")]
    refresh_on_startup: Option<bool>,
    subscriptions: Vec<Subscription>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Subscription {
    id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

impl Adwardo {
    fn apply(&self, config: &mut Config) -> Result<()> {
        config.history = self.history;
        config.filtering.refresh_on_startup = self.refresh_on_startup;
        if self.subscriptions.is_empty() {
            return Ok(());
        }
        let mut sources = BTreeMap::new();
        for entry in &self.subscriptions {
            if entry.id == 0 || sources.insert(entry.id, Some(entry)).is_some() {
                return Err("invalid or duplicate adwardo subscription ID".into());
            }
        }
        for list in config
            .filters
            .iter_mut()
            .chain(&mut config.whitelist_filters)
        {
            if let Some(entry) = sources.get_mut(&list.id) {
                let entry = entry.take().ok_or("ambiguous adwardo subscription ID")?;
                if list.subscribe.is_some() || list.sha256.is_some() {
                    return Err("conflicting adwardo subscription settings".into());
                }
                list.subscribe = Some(true);
                list.sha256.clone_from(&entry.sha256);
            }
        }
        if sources.values().any(Option::is_some) {
            return Err("unknown adwardo subscription ID".into());
        }
        Ok(())
    }
}

// The factory preset predates the separate filtering and statistics sections.
// Only deserialize the fields that moved. Normal DNS parsing still validates
// upstreams, access rules, cache limits and listening addresses.
#[derive(Default, Deserialize, PartialEq)]
#[serde(default)]
struct Legacy {
    statistics_interval: Option<u8>,
    protection_enabled: Option<bool>,
    filtering_enabled: Option<bool>,
    filters_update_interval: Option<u32>,
    blocking_mode: Option<String>,
    blocked_response_ttl: Option<u32>,
    parental_enabled: bool,
    safesearch_enabled: bool,
    safebrowsing_enabled: bool,
    blocked_services: Vec<String>,
    rewrites: Vec<Rewrite>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Statistics {
    enabled: Option<bool>,
    interval: Option<String>,
    ignored_enabled: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Filtering {
    rewrites: Vec<Rewrite>,
    safebrowsing_enabled: bool,
    parental_enabled: bool,
    safe_search: Toggle,
    blocked_services: Services,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Toggle {
    enabled: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Services {
    ids: Vec<String>,
}

#[derive(Deserialize, PartialEq)]
struct Rewrite {
    domain: String,
    answer: String,
    enabled: Option<bool>,
}

fn literal(value: &str) -> Result<&str> {
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return Err("unsupported GL.iNet rewrite name".into());
    }
    Ok(name)
}

impl Rewrite {
    fn rule(self) -> Result<String> {
        let (prefix, domain) = if let Some(name) = self.domain.strip_prefix("*.") {
            ("*.", literal(name)?)
        } else {
            ("", literal(&self.domain)?)
        };
        let answer = match self.answer.parse::<IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => format!("NOERROR;CNAME;{}", literal(&self.answer)?),
        };
        Ok(format!("|{prefix}{domain}|$dnsrewrite={answer}"))
    }
}

fn localize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        _ => ip,
    }
}

pub(super) fn check_key(path: &str) -> Result<()> {
    if path == "history" {
        return Err("use adwardo.history for GL.iNet history settings".into());
    }
    if path == "filtering.refresh_on_startup" {
        return Err("use adwardo.refresh_on_startup for GL.iNet".into());
    }
    Ok(())
}

pub(super) fn quoted_warning(path: &str) -> Option<&'static str> {
    (path == "http.address").then_some(
        "warning: GL.iNet Local Access may miss the web port when http.address is quoted. Use an unquoted address in the router YAML."
    )
}

pub(super) fn consumes(path: &str) -> bool {
    if path == "adwardo" || path.starts_with("adwardo.") {
        return true;
    }
    matches!(
        path,
        "bind_host"
            | "bind_port"
            | "tls.enabled"
            | "dhcp.enabled"
            | "dns.statistics_interval"
            | "dns.protection_enabled"
            | "dns.filtering_enabled"
            | "dns.filters_update_interval"
            | "dns.blocking_mode"
            | "dns.blocked_response_ttl"
            | "dns.parental_enabled"
            | "dns.safesearch_enabled"
            | "dns.safebrowsing_enabled"
            | "dns.blocked_services"
            | "dns.rewrites"
            | "statistics.enabled"
            | "statistics.interval"
            | "statistics.ignored_enabled"
            | "filtering.parental_enabled"
            | "filtering.safebrowsing_enabled"
            | "filtering.safe_search.enabled"
            | "filtering.blocked_services.ids"
            | "filtering.rewrites"
    ) || ((path.starts_with("filtering.rewrites[") || path.starts_with("dns.rewrites["))
        && path
            .rsplit_once('.')
            .is_some_and(|(_, key)| matches!(key, "domain" | "answer" | "enabled")))
}

fn current(extra: Extra) -> Result<(u8, Vec<Rewrite>)> {
    if extra.bind_host.is_some() || extra.bind_port.is_some() || extra.dns != Legacy::default() {
        return Err("unexpected legacy settings in GL.iNet schema 35".into());
    }
    let filtering = extra.filtering.unwrap_or_default();
    if filtering.safebrowsing_enabled
        || filtering.parental_enabled
        || filtering.safe_search.enabled
        || !filtering.blocked_services.ids.is_empty()
    {
        return Err("unsupported active AGH protection in GL.iNet configuration".into());
    }
    let stats = extra.statistics.unwrap_or_default();
    let days = if stats.enabled == Some(false) {
        0
    } else {
        if stats.ignored_enabled {
            return Err("unsupported GL.iNet statistics exclusions".into());
        }
        match stats.interval.as_deref().unwrap_or("1d") {
            "1d" | "24h" | "24h0m0s" => 1,
            "7d" => 7,
            "30d" => 30,
            "90d" => 90,
            _ => return Err("unsupported GL.iNet statistics interval".into()),
        }
    };
    Ok((days, filtering.rewrites))
}

fn factory(config: &mut Config, extra: Extra) -> Result<(u8, Vec<Rewrite>)> {
    if config.http.is_some() || extra.statistics.is_some() || extra.filtering.is_some() {
        return Err("unexpected modern settings in GL.iNet schema 14".into());
    }
    let old = extra.dns;
    if old.parental_enabled
        || old.safesearch_enabled
        || old.safebrowsing_enabled
        || !old.blocked_services.is_empty()
    {
        return Err("unsupported active AGH protection in GL.iNet configuration".into());
    }
    let (Some(ip), Some(port)) = (extra.bind_host, extra.bind_port) else {
        return Err("GL.iNet schema 14 requires bind_host and bind_port".into());
    };
    config.http = Some(super::Http {
        address: SocketAddr::new(ip, port),
        agh_api: false,
    });
    config.filtering = super::Filtering {
        protection_enabled: old.protection_enabled,
        filtering_enabled: old.filtering_enabled,
        filters_update_interval: old.filters_update_interval,
        refresh_on_startup: None,
        blocking_mode: old.blocking_mode,
        blocked_response_ttl: old.blocked_response_ttl,
    };
    let days = match old.statistics_interval {
        Some(days @ (0 | 1 | 7 | 30 | 90)) => days,
        _ => return Err("unsupported GL.iNet statistics interval".into()),
    };
    Ok((days, old.rewrites))
}

#[cfg(test)]
fn parse(raw: &str, check: bool) -> Result<Config> {
    project(raw, check, false)
}

pub(super) fn project(raw: &str, check: bool, warn: bool) -> Result<Config> {
    Ok(decode(raw, check, warn)?.0)
}

fn decode(raw: &str, check: bool, warn: bool) -> Result<(Config, Adwardo)> {
    let mut extra: Extra = serde_saphyr::from_str(raw)
        .map_err(|_| "invalid GL.iNet filtering, statistics or adwardo settings")?;
    if extra.tls.enabled || extra.dhcp.enabled {
        return Err("GL.iNet mode cannot replace active AGH TLS listeners or DHCP".into());
    }
    let projected = if check {
        partial::project_for(raw, std::io::stderr().lock(), Platform::GlInet)?
    } else {
        partial::project_for(raw, std::io::sink(), Platform::GlInet)?
    };
    let mut config = super::parse(projected.as_deref().unwrap_or(raw))?;
    let adwardo = std::mem::take(&mut extra.adwardo);
    let (days, rewrites) = match config._schema {
        Some(35) => current(extra)?,
        Some(14) => factory(&mut config, extra)?,
        _ => return Err("--glinet requires schema 14 or 35".into()),
    };
    adwardo.apply(&mut config)?;
    if projected.is_some() && warn {
        tracing::warn!(target: "adwardo", event = "glinet_projection",
            "GL.iNet compatibility reads a subset of AGH settings. Use --check-config for details.");
    }
    for rewrite in rewrites {
        if rewrite.enabled != Some(false) {
            config.firmware_rules.push(rewrite.rule()?);
        }
    }
    // A stock wildcard is unnecessary for the local dnsmasq and web proxies.
    // Explicit addresses and client rules still come from the firmware configuration.
    if let Some(ips) = &mut config.dns.bind_hosts {
        for ip in ips {
            *ip = localize(*ip);
        }
    }
    if let Some(http) = &mut config.http {
        http.address.set_ip(localize(http.address.ip()));
        config.web = Web::GlInet { days };
    }
    Ok((config, adwardo))
}

#[cfg(test)]
mod tests {
    use super::*;
    const FACTORY: &str = include_str!("../../../../validation/cases/glinet14.yaml");
    const BASE: &str = "schema_version: 35\ndns:\n  bind_hosts: ['0.0.0.0', '::']\n  upstream_dns: ['127.0.0.1:53']\nhttp: {address: '0.0.0.0:3000'}\nusers: []\n";

    #[test]
    fn factory_projection_keeps_the_legacy_dns_and_panel_settings() {
        let cfg = parse(FACTORY, false).unwrap();
        assert_eq!(cfg.http.unwrap().address, "127.0.0.1:3000".parse().unwrap());
        assert_eq!(cfg.web, Web::GlInet { days: 1 });
        assert_eq!(
            cfg.dns.bind_hosts.unwrap(),
            [IpAddr::from(Ipv4Addr::LOCALHOST)]
        );
        assert_eq!(cfg.dns.port, Some(3053));
        assert_eq!(cfg.dns.ratelimit, Some(20));
        assert_eq!(cfg.dns.cache_size, Some(4194304));
        assert_eq!(cfg.filtering.filters_update_interval, Some(24));
        assert_eq!(cfg.filtering.blocked_response_ttl, Some(10));
        assert_eq!(cfg.filtering.blocking_mode.as_deref(), Some("default"));
        assert!(cfg.filters[0].enabled && !cfg.filters[1].enabled);
        let changed = FACTORY
            .replace("protection_enabled: true", "protection_enabled: false")
            .replace("filtering_enabled: true", "filtering_enabled: false")
            .replace("statistics_interval: 1", "statistics_interval: 0")
            .replace(
                "rewrites: []",
                "rewrites: [{domain: local.test, answer: 192.0.2.1}]",
            );
        let cfg = parse(&changed, false).unwrap();
        assert_eq!(cfg.filtering.protection_enabled, Some(false));
        assert_eq!(cfg.filtering.filtering_enabled, Some(false));
        assert_eq!(cfg.web, Web::GlInet { days: 0 });
        assert_eq!(cfg.firmware_rules, ["|local.test|$dnsrewrite=192.0.2.1"]);
        let mut report = Vec::new();
        partial::project_for(&changed, &mut report, Platform::GlInet).unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(report.contains("skipped dns.querylog_enabled"));
        assert!(!report.contains("rewrites") && !report.contains("statistics_interval"));
        assert!(!report.contains("bind_host") && !report.contains("blocking_mode"));
        assert!(super::super::parse(FACTORY).is_err());
    }

    #[test]
    fn factory_projection_rejects_mixed_layouts_and_unavailable_protections() {
        for (setting, invalid) in [
            ("bind_port: 3000", ""),
            ("statistics_interval: 1", "statistics_interval: 2"),
            ("parental_enabled: false", "parental_enabled: true"),
            ("safesearch_enabled: false", "safesearch_enabled: true"),
            ("safebrowsing_enabled: false", "safebrowsing_enabled: true"),
            ("blocked_services: []", "blocked_services: [example]"),
            ("schema_version: 14", "schema_version: 35"),
            ("schema_version: 14", "schema_version: 15"),
        ] {
            assert!(
                parse(&FACTORY.replace(setting, invalid), false).is_err(),
                "{setting}"
            );
        }
        for section in [
            "statistics: {}",
            "http: {address: '127.0.0.1:3000'}",
            "filtering: {}",
        ] {
            assert!(parse(&format!("{FACTORY}\n{section}"), false).is_err());
        }
        for section in ["tls", "dhcp"] {
            let enabled = FACTORY.replace(
                &format!("{section}:\n  enabled: false"),
                &format!("{section}:\n  enabled: true"),
            );
            assert!(parse(&enabled, false).is_err());
            assert!(parse(&format!("{BASE}{section}: {{enabled: true}}"), false).is_err());
        }
    }

    #[test]
    fn firmware_projection_reads_rewrites_and_keeps_wildcards_local() {
        let raw = format!(
            "{BASE}statistics: {{interval: 1d}}\nfiltering:\n  rewrites:\n    - {{domain: 'desk.test', answer: 192.0.2.1, enabled: true}}\n    - {{domain: '*.room.test', answer: target.test}}\n    - {{domain: disabled.test, answer: '::1', enabled: false}}\nquerylog: {{enabled: true}}\n"
        );
        let cfg = parse(&raw, false).unwrap();
        assert_eq!(
            cfg.firmware_rules,
            [
                "|desk.test|$dnsrewrite=192.0.2.1",
                "|*.room.test|$dnsrewrite=NOERROR;CNAME;target.test"
            ]
        );
        assert!(cfg.dns.bind_hosts.unwrap().iter().all(IpAddr::is_loopback));
        assert_eq!(cfg.http.unwrap().address, "127.0.0.1:3000".parse().unwrap());
        assert_eq!(cfg.web, Web::GlInet { days: 1 });
        let mut report = Vec::new();
        partial::project_for(&raw, &mut report, Platform::GlInet).unwrap();
        let log = String::from_utf8(report).unwrap();
        assert!(log.contains("skipped querylog.enabled"));
        assert!(!log.contains("rewrites") && !log.contains("statistics"));
        assert!(super::super::parse(&raw).is_err());
    }

    #[test]
    fn unsupported_active_protections_and_other_schemas_are_refused() {
        for setting in [
            "parental_enabled: true",
            "safebrowsing_enabled: true",
            "safe_search: {enabled: true}",
            "blocked_services: {ids: [example]}",
        ] {
            assert!(parse(&format!("{BASE}filtering:\n  {setting}\n"), false).is_err());
        }
        assert!(parse(&BASE.replace("version: 35", "version: 14"), false).is_err());
        assert!(
            parse(
                &format!("{BASE}statistics: {{ignored_enabled: true}}\n"),
                false
            )
            .is_err()
        );
        for (interval, days) in [("24h", 1), ("7d", 7), ("30d", 30), ("90d", 90)] {
            let config = parse(
                &format!("{BASE}statistics: {{interval: {interval}}}\n"),
                false,
            )
            .unwrap();
            assert_eq!(config.web, Web::GlInet { days });
        }
        let no_stats = parse(&format!("{BASE}statistics: {{enabled: false}}\n"), false).unwrap();
        assert_eq!(no_stats.web, Web::GlInet { days: 0 });
    }
}
