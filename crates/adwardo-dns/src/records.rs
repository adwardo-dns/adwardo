use std::io;

use adwardo_filter::{RewriteRecord, ServiceBinding, ServiceParam};
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::svcb::{
    Alpn, EchConfigList, IpHint, Mandatory, SvcParamKey, SvcParamValue, Unknown,
};
use hickory_proto::rr::rdata::{A, AAAA, HTTPS, MX, PTR, SRV, SVCB, TXT};
use hickory_proto::rr::{Name, RData, RecordType};

// RFC 4035 §3.2.1. DO was added only on the upstream leg. Keep explicitly
// requested DNSSEC answers, but remove proofs before filtering or caching.
pub(super) fn strip_dnssec(reply: &mut Message, request: &Message) {
    let kind = request.queries[0].query_type;
    reply.answers.retain(|rr| {
        let ty = rr.record_type();
        ty == kind || !ty.is_dnssec()
    });
    reply.authorities.retain(|rr| !rr.record_type().is_dnssec());
    reply.additionals.retain(|rr| !rr.record_type().is_dnssec());
    if request.edns.is_none() {
        reply.edns = None;
        if reply.metadata.response_code.high() != 0 {
            reply.metadata.response_code = hickory_proto::op::ResponseCode::ServFail;
        }
    } else if let Some(opt) = reply.edns.as_mut() {
        opt.set_dnssec_ok(false);
    }
}

// Apply this once, before a forwarded reply reaches filtering or either cache.
pub(super) fn remove_ipv6_hints(reply: &mut Message) {
    let mut changed = false;
    reply.answers.retain_mut(|record| {
        let RData::HTTPS(https) = &mut record.data else {
            return true;
        };
        let params = &mut https.0.svc_params;
        // RFC 9460 section 8 requires every mandatory key to remain present.
        if params.iter().any(|(_, value)| {
            matches!(value, SvcParamValue::Mandatory(keys) if keys.0.contains(&SvcParamKey::Ipv6Hint))
        }) {
            changed = true;
            return false;
        }
        let before = params.len();
        params.retain(|(key, _)| *key != SvcParamKey::Ipv6Hint);
        changed |= params.len() != before;
        true
    });
    if changed {
        reply.metadata.authentic_data = false;
        // Without Hickory's DNSSEC feature the first two opaque RRSIG bytes
        // still identify the covered record type. Keep unrelated signatures.
        reply.answers.retain(|record| {
            !matches!(&record.data,
                RData::Unknown { code: RecordType::RRSIG, rdata }
                    if rdata.anything.starts_with(&u16::from(RecordType::HTTPS).to_be_bytes())
            )
        });
    }
}

fn absolute(s: &str) -> io::Result<Name> {
    if !s.is_ascii() {
        // Structured rewrite records preserve the supplied UTF-8 octets.
        return Name::from_labels(s.split('.').map(str::as_bytes)).map_err(io::Error::other);
    }
    let mut name = Name::from_ascii(s).map_err(io::Error::other)?;
    name.set_fqdn(true);
    Ok(name)
}

fn param(value: &ServiceParam) -> (SvcParamKey, SvcParamValue) {
    use SvcParamKey as Key;
    use SvcParamValue as Value;

    match value {
        ServiceParam::Mandatory(key) => (
            Key::Mandatory,
            Value::Mandatory(Mandatory(vec![(*key).into()])),
        ),
        ServiceParam::Alpn(id) => (Key::Alpn, Value::Alpn(Alpn(vec![id.to_string()]))),
        ServiceParam::NoDefaultAlpn => (Key::NoDefaultAlpn, Value::NoDefaultAlpn),
        ServiceParam::Port(port) => (Key::Port, Value::Port(*port)),
        ServiceParam::Ipv4Hint(ip) => (Key::Ipv4Hint, Value::Ipv4Hint(IpHint(vec![A(*ip)]))),
        ServiceParam::Ech(data) => (
            Key::EchConfigList,
            Value::EchConfigList(EchConfigList(data.to_vec())),
        ),
        ServiceParam::Ipv6Hint(ip) => (Key::Ipv6Hint, Value::Ipv6Hint(IpHint(vec![AAAA(*ip)]))),
        ServiceParam::DohPath(path) => (
            Key::Unknown(7),
            Value::Unknown(Unknown(path.as_bytes().to_vec())),
        ),
    }
}

fn binding(data: &ServiceBinding) -> io::Result<SVCB> {
    Ok(SVCB::new(
        data.priority,
        absolute(&data.target)?,
        data.params.iter().map(param).collect(),
    ))
}

pub(super) fn rdata(record: &RewriteRecord) -> io::Result<RData> {
    Ok(match record {
        RewriteRecord::Ptr(name) => RData::PTR(PTR(absolute(name)?)),
        RewriteRecord::Mx {
            preference,
            exchange,
        } => RData::MX(MX::new(*preference, absolute(exchange)?)),
        RewriteRecord::Txt(text) => {
            RData::TXT(TXT::try_new(std::iter::once(text.as_bytes())).map_err(io::Error::other)?)
        }
        RewriteRecord::Srv {
            priority,
            weight,
            port,
            target,
        } => RData::SRV(SRV::new(*priority, *weight, *port, absolute(target)?)),
        RewriteRecord::Https(svc) => RData::HTTPS(HTTPS(binding(svc)?)),
        RewriteRecord::Svcb(svc) => RData::SVCB(binding(svc)?),
    })
}
