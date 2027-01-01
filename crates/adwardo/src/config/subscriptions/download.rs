use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ring::digest::{Context, SHA256};
use tempfile::{NamedTempFile, TempPath};
use ureq::Agent;
use ureq::http::{HeaderMap, StatusCode, header};

use super::{Entry, MAX_LIST, Source, hex, temporary};
use crate::{Result, logging::Failure};

pub(super) fn agent() -> Agent {
    // Use the same small, cross-compilable provider for TLS and streaming SHA-256.
    #[expect(
        deprecated,
        reason = "ring supports conventional TLS 1.2/1.3 without hybrid key exchange"
    )]
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    Agent::config_builder()
        .tls_config(tls)
        .proxy(None)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_response_header_size(16384)
        .timeout_global(Some(Duration::from_secs(90)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .build()
        .into()
}

fn validator(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    let s = headers.get(name)?.to_str().ok()?;
    (!s.is_empty() && s.len() <= 512).then(|| s.to_owned())
}

fn length(headers: &HeaderMap, pinned: bool) -> Result<Option<u64>> {
    if headers.contains_key(header::CONTENT_RANGE)
        || headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|e| !e.as_bytes().eq_ignore_ascii_case(b"identity"))
        || headers.get_all(header::CONTENT_TYPE).iter().any(|v| {
            v.to_str().is_ok_and(|s| {
                let mime = s.split(';').next().unwrap_or_default().trim();
                mime.eq_ignore_ascii_case("text/html")
                    || mime.eq_ignore_ascii_case("application/xhtml+xml")
            })
        })
    {
        return Err("unsupported or partial filter response".into());
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let mut encodings = headers.get_all(header::TRANSFER_ENCODING).iter();
    let (len, encoding) = (lengths.next(), encodings.next());
    if lengths.next().is_some() || encodings.next().is_some() {
        return Err("ambiguous response length".into());
    }
    match (len, encoding) {
        (Some(value), None) => {
            let size = value.to_str()?.parse::<u64>()?;
            if !(1..=MAX_LIST).contains(&size) {
                return Err("empty filter or size exceeds 64 MiB".into());
            }
            Ok(Some(size))
        }
        (None, Some(value)) if value.as_bytes().eq_ignore_ascii_case(b"chunked") => Ok(None),
        // EOF alone cannot distinguish a complete list from a dropped connection.
        (None, None) if pinned => Ok(None),
        _ => Err("expected Content-Length, chunked encoding or a pinned SHA-256".into()),
    }
}

pub(super) fn fetch(
    agent: &Agent,
    source: &Source,
    url_hash: String,
    mut cached: Option<(&Entry, File)>,
    dir: &Path,
    limit: u64,
) -> Result<(Entry, File, Option<TempPath>)> {
    let mut request = agent
        .get(&source.url)
        .header(header::ACCEPT_ENCODING, "identity");
    let mut conditional = false;
    if let Some((entry, _)) = &cached {
        if let Some(tag) = &entry.etag {
            request = request.header(header::IF_NONE_MATCH, tag);
            conditional = true;
        }
        if let Some(time) = &entry.modified {
            request = request.header(header::IF_MODIFIED_SINCE, time);
            conditional = true;
        }
    }
    // URLs, including query strings, can carry credentials. Keep client errors private.
    let mut response = request.call().map_err(|e| {
        let reason = match e {
            ureq::Error::Timeout(_) => "timeout",
            ureq::Error::HostNotFound => "host_not_found",
            _ => "request_failed",
        };
        Failure::new("download", reason).diagnostic("list request failed")
    })?;
    match response.status() {
        StatusCode::NOT_MODIFIED if conditional => {
            let (entry, file) = cached.unwrap();
            return Ok((entry.clone(), file, None));
        }
        StatusCode::OK => (),
        status => return Err(Failure::http(status.as_u16())),
    }
    let headers = response.headers();
    let expected = length(headers, source.pin.is_some())
        .map_err(|e| Failure::new("download", "invalid_response").diagnostic(e.to_string()))?;
    let etag = validator(headers, header::ETAG);
    let modified = validator(headers, header::LAST_MODIFIED);
    let (digest, staged) = stream(
        response.body_mut().as_reader(),
        cached.as_mut().map(|(_, file)| file),
        dir,
        limit,
        expected,
    )?;
    if source.pin.as_ref().is_some_and(|pin| pin != &digest) {
        return Err(Failure::new("download", "checksum_mismatch")
            .diagnostic("download failed SHA-256 verification"));
    }
    let Some(staged) = staged else {
        let (entry, file) = cached.ok_or("missing previous filter")?;
        return Ok((entry.clone(), file, None));
    };
    let path = staged.into_temp_path();
    let file = super::open(&path, MAX_LIST)?;
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    Ok((
        Entry {
            file: name,
            url_hash,
            digest,
            etag,
            modified,
        },
        file,
        Some(path),
    ))
}

// Some publishers always return 200. Compare each chunk with the old file
// until the first difference, then copy the common prefix exactly once.
fn stream(
    mut body: impl Read,
    mut old: Option<&mut File>,
    dir: &Path,
    limit: u64,
    expected: Option<u64>,
) -> Result<(String, Option<NamedTempFile>)> {
    let mut hash = Context::new(&SHA256);
    let mut staged: Option<NamedTempFile> = None;
    let mut input = [0; 32768];
    let mut previous = [0; 32768];
    let size = old
        .as_ref()
        .map(|f| f.metadata())
        .transpose()?
        .map_or(0, |s| s.len());
    let mut offset = 0;
    loop {
        let n = body.read(&mut input).map_err(|_| {
            Failure::new("download", "incomplete_download").diagnostic("incomplete filter download")
        })?;
        let end = offset + n as u64;
        if end > MAX_LIST || expected.is_some_and(|len| end > len) {
            return Err(
                Failure::new("download", "size_limit").diagnostic("filter exceeds size limit")
            );
        }
        if n == 0 {
            if end == 0 || expected.is_some_and(|len| end != len) {
                return Err(Failure::new("download", "incomplete_download")
                    .diagnostic("incomplete or empty filter download"));
            }
            if staged.is_some() || end == size {
                break;
            }
        }
        hash.update(&input[..n]);
        if staged.is_none()
            && n != 0
            && end <= size
            && let Some(file) = &mut old
        {
            file.read_exact(&mut previous[..n])?;
            if previous[..n] == input[..n] {
                offset = end;
                continue;
            }
        }
        if expected.unwrap_or(end) > limit {
            return Err(Failure::new("storage_check", "insufficient_space")
                .diagnostic("insufficient scratch space or RAM for download"));
        }
        if staged.is_none() {
            let mut file = temporary(dir, "list-")?;
            if let Some(old) = &mut old {
                old.rewind()?;
                if io::copy(&mut old.take(offset), &mut file)? != offset {
                    return Err("cached list changed during update".into());
                }
            }
            staged = Some(file);
        }
        if n == 0 {
            break;
        }
        staged.as_mut().unwrap().write_all(&input[..n])?;
        offset = end;
    }
    Ok((hex(hash.finish()), staged))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn common_prefix_truncation_and_no_space() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old");
        let mut bytes = vec![b'a'; 65536];
        bytes.extend_from_slice(b"previous");
        fs::write(&path, &bytes).unwrap();
        let run = |input: &[u8], limit| {
            let mut file = File::open(&path).unwrap();
            stream(input, Some(&mut file), dir.path(), limit, None)
        };
        assert!(run(&bytes, 0).unwrap().1.is_none());
        for tail in [b"".as_slice(), b"changed", b"previous and longer"] {
            let mut next = bytes[..65536].to_vec();
            next.extend_from_slice(tail);
            let len = next.len() as u64;
            assert!(run(&next, len - 1).is_err());
            let file = run(&next, len).unwrap().1.unwrap();
            assert_eq!(fs::read(file.path()).unwrap(), next);
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
