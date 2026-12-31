//! Parsed once per rewrite. No DNS transport dependency or per-query text parsing.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};

use crate::{RecordType, wire_domain};

#[derive(Debug, Eq, PartialEq)]
pub enum RewriteRecord {
    Ptr(Box<str>),
    Mx {
        preference: u16,
        exchange: Box<str>,
    },
    Txt(Txt),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Box<str>,
    },
    Https(ServiceBinding),
    Svcb(ServiceBinding),
}

#[derive(Debug, Eq, PartialEq)]
pub struct ServiceBinding {
    pub priority: u16,
    pub target: Box<str>,
    /// Unique parameters sorted by their DNS key number.
    pub params: Box<[ServiceParam]>,
}

/// AGH accepts one value per service parameter. Keep variants in DNS key order.
#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ServiceParam {
    Mandatory(u16),
    Alpn(Box<str>),
    NoDefaultAlpn,
    Port(u16),
    Ipv4Hint(Ipv4Addr),
    Ech(Box<[u8]>),
    Ipv6Hint(Ipv6Addr),
    DohPath(Box<str>),
}

fn number(s: &str) -> Option<u16> {
    if s.starts_with('+') {
        return None;
    }
    s.parse().ok()
}

pub(crate) fn hostname(s: &str) -> Option<&str> {
    let name = wire_domain(s)?;
    if s.ends_with('.')
        || name.contains('_')
        || name.rsplit('.').next()?.bytes().all(|b| b.is_ascii_digit())
        || name
            .split('.')
            .any(|part| part.starts_with('-') || part.ends_with('-'))
    {
        return None;
    }
    Some(name)
}

// Only modifier separators lose their escapes here. DNS TXT has a second
// escape layer, while ALPN and DoH paths preserve all other backslashes.
fn unescape(value: &str) -> Box<str> {
    if !value.contains('\\') {
        return value.into();
    }
    let mut chars = value.chars().peekable();
    let mut out = String::with_capacity(value.len());
    while let Some(c) = chars.next() {
        if c != '\\' || !matches!(chars.peek(), Some(',' | '$')) {
            out.push(c);
        }
    }
    out.into()
}

/// A single TXT string. Exceptions compare the original spelling, even
/// when two different escapes produce the same bytes on the wire.
#[derive(Debug, Eq, PartialEq)]
pub struct Txt {
    text: Box<str>,
    decoded: Option<Box<[u8]>>,
}

impl Txt {
    pub fn as_bytes(&self) -> &[u8] {
        self.decoded.as_deref().unwrap_or(self.text.as_bytes())
    }

    fn parse(data: &str) -> Option<Self> {
        // A decimal escape takes at most four bytes. A trailing backslash
        // encodes nothing. Bound the text before allocating any scratch space.
        if data.len() > 4 * 255 + 1 {
            return None;
        }
        let text = unescape(data);
        let decoded = if text.contains('\\') {
            Some(decode_txt(text.as_bytes())?)
        } else if text.len() <= 255 {
            None
        } else {
            return None;
        };
        Some(Self { text, decoded })
    }
}

fn decode_txt(mut bytes: &[u8]) -> Option<Box<[u8]>> {
    let mut out = Vec::with_capacity(bytes.len().min(255));
    while let Some((&byte, rest)) = bytes.split_first() {
        bytes = rest;
        if byte != b'\\' {
            out.push(byte);
        } else if let Some(digits) = bytes.get(..3).filter(|s| s.iter().all(u8::is_ascii_digit)) {
            let value = digits
                .iter()
                .fold(0u16, |n, &d| n * 10 + u16::from(d - b'0'));
            out.push(value as u8);
            bytes = &bytes[3..];
        } else if let Some((&escaped, rest)) = bytes.split_first() {
            out.push(escaped);
            bytes = rest;
        }
        if out.len() > 255 {
            return None;
        }
    }
    Some(out.into_boxed_slice())
}

fn target(s: &str) -> Option<Box<str>> {
    if s == "." {
        Some(s.into())
    } else {
        hostname(s).map(Into::into)
    }
}

impl RewriteRecord {
    pub fn record_type(&self) -> RecordType {
        match self {
            Self::Ptr(_) => RecordType::PTR,
            Self::Mx { .. } => RecordType::MX,
            Self::Txt(_) => RecordType::TXT,
            Self::Srv { .. } => RecordType::SRV,
            Self::Https(_) => RecordType::HTTPS,
            Self::Svcb(_) => RecordType::SVCB,
        }
    }

    pub(crate) fn parse(kind: &str, data: &str) -> Option<Self> {
        let mut fields = data.split(' ');
        match kind {
            "PTR" => Some(Self::Ptr(
                hostname(data.strip_suffix('.').unwrap_or(data))?.into(),
            )),
            "TXT" => Txt::parse(data).map(Self::Txt),
            "MX" => {
                let (preference, exchange) = data.split_once(' ')?;
                Some(Self::Mx {
                    preference: number(preference)?,
                    exchange: hostname(exchange)?.into(),
                })
            }
            // The pinned server ignores fields after the SRV target.
            "SRV" => Some(Self::Srv {
                priority: number(fields.next()?)?,
                weight: number(fields.next()?)?,
                port: number(fields.next()?)?,
                target: target(fields.next()?)?,
            }),
            "HTTPS" | "SVCB" => {
                let binding = ServiceBinding {
                    priority: number(fields.next()?)?,
                    target: target(fields.next()?)?,
                    params: parameters(fields)?,
                };
                Some(if kind == "HTTPS" {
                    Self::Https(binding)
                } else {
                    Self::Svcb(binding)
                })
            }
            _ => None,
        }
    }
}

fn parameters<'a>(fields: impl Iterator<Item = &'a str>) -> Option<Box<[ServiceParam]>> {
    const KEYS: [&str; 8] = [
        "mandatory",
        "alpn",
        "no-default-alpn",
        "port",
        "ipv4hint",
        "ech",
        "ipv6hint",
        "dohpath",
    ];
    const ECH: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        NO_PAD.with_decode_allow_trailing_bits(true),
    );

    // A repeated key replaces its previous value even if decoding fails.
    // Keep borrowed fields in wire order and decode each final value once.
    let mut values = [None; KEYS.len()];
    for field in fields {
        let (key, value) = field.split_once('=')?;
        if value.contains('=') {
            return None;
        }
        if let Some(i) = KEYS.iter().position(|&s| s == key) {
            values[i] = Some(value);
        }
    }

    let mut params = Vec::with_capacity(values.iter().flatten().count());
    for (key, value) in KEYS.into_iter().zip(values) {
        let Some(value) = value else { continue };
        let param = match key {
            // The pin accepts dohpath itself but omits it from mandatory.
            "mandatory" => KEYS
                .iter()
                .position(|&s| s != "dohpath" && s == value)
                .map(|id| ServiceParam::Mandatory(id as u16)),
            "alpn" => {
                let id = unescape(value);
                (1..=255)
                    .contains(&id.len())
                    .then_some(ServiceParam::Alpn(id))
            }
            "no-default-alpn" => Some(ServiceParam::NoDefaultAlpn),
            "port" => number(value).map(ServiceParam::Port),
            "ipv4hint" => match value.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()) {
                Some(IpAddr::V4(ip)) => Some(ServiceParam::Ipv4Hint(ip)),
                _ => None,
            },
            "ech" => ECH
                .decode(value)
                .ok()
                .map(|data| ServiceParam::Ech(data.into())),
            "ipv6hint" => value.parse().ok().map(ServiceParam::Ipv6Hint),
            "dohpath" => Some(ServiceParam::DohPath(unescape(value))),
            _ => unreachable!(),
        };
        if let Some(param) = param {
            params.push(param);
        }
    }
    Some(params.into())
}
