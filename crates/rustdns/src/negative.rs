//! Negative answers for filtered names and suppressed AAAA.
use std::sync::LazyLock;

use hickory_proto::ProtoError;
use hickory_proto::op::{Header, HeaderCounts, Message, Metadata, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RecordType, rdata::SOA};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};

// No upstream SOA exists. Encode the reserved names once, without pointers
// into the original packet, so the data works at every question length.
static DATA: LazyLock<Box<[u8]>> = LazyLock::new(|| {
    let soa = SOA::new(
        Name::from_ascii("ns.invalid.").unwrap(),
        Name::from_ascii("hostmaster.invalid.").unwrap(),
        1,
        1800,
        900,
        604_800,
        86_400,
    );
    let mut bytes = Vec::new();
    let mut encoder = BinEncoder::new(&mut bytes);
    encoder.set_name_encoding(NameEncoding::Uncompressed);
    soa.emit(&mut encoder).unwrap();
    bytes.into_boxed_slice()
});

pub(super) fn answer(
    request: &Message,
    code: ResponseCode,
    ttl: u32,
) -> Result<Vec<u8>, ProtoError> {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.recursion_available = true;
    metadata.response_code = code;
    let edns = super::reply_edns(request);
    let counts = HeaderCounts {
        queries: 1,
        authorities: 1,
        additionals: u16::from(edns.is_some()),
        ..Default::default()
    };
    // A validated question, fixed SOA and empty OPT always fit in 512 bytes.
    let mut bytes = Vec::new();
    let mut encoder = BinEncoder::new(&mut bytes);
    Header { metadata, counts }.emit(&mut encoder)?;
    // The only repeated name is the question at byte 12. Avoid constructing
    // a compression table or copying raw client-supplied pointers.
    let question = &request.queries[0];
    for label in question.name.iter() {
        encoder.emit_character_data(label)?;
    }
    encoder.emit_u8(0)?;
    question.query_type.emit(&mut encoder)?;
    question.query_class.emit(&mut encoder)?;

    encoder.emit_u16(0xc00c)?;
    RecordType::SOA.emit(&mut encoder)?;
    DNSClass::IN.emit(&mut encoder)?;
    encoder.emit_u32(if ttl == 0 { 3600 } else { ttl })?;
    encoder.emit_u16(DATA.len() as u16)?;
    encoder.emit_vec(&DATA)?;
    if let Some(opt) = edns {
        opt.emit(&mut encoder)?;
    }
    Ok(bytes)
}
