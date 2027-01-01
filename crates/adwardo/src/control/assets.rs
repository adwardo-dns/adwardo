//! The native sign-in and the protected router page share compressed JS and CSS.
use std::io::Read;

use flate2::read::GzDecoder;
use http_body_util::Full;
use hyper::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, VARY};
use hyper::{HeaderMap, StatusCode, body::Bytes, http::response::Builder};

use super::Reply;

pub(crate) fn lookup(path: &str) -> Option<(&'static str, &'static [u8])> {
    Some(match path {
        "/" | "/queries" | "/filters" | "/dns" | "/clients" | "/history" => (
            "text/html",
            include_bytes!(concat!(env!("OUT_DIR"), "/ui/index.html.gz")),
        ),
        "/ui.css" => (
            "text/css",
            include_bytes!(concat!(env!("OUT_DIR"), "/ui/ui.css.gz")),
        ),
        "/ui.js" => (
            "text/javascript",
            include_bytes!(concat!(env!("OUT_DIR"), "/ui/ui.js.gz")),
        ),
        _ => return None,
    })
}

pub(crate) fn panel(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/" => Some((
            "text/html",
            include_bytes!(concat!(env!("OUT_DIR"), "/ui/panel.html.gz")),
        )),
        "/ui.css" | "/ui.js" => lookup(path),
        _ => None,
    }
}

#[derive(Debug, PartialEq)]
enum Encoding {
    Gzip,
    Identity,
    Unacceptable,
}

fn select(headers: &HeaderMap) -> Encoding {
    let (mut gzip, mut plain, mut wildcard) = (None, None, None);
    for value in headers.get_all(ACCEPT_ENCODING) {
        for item in value.to_str().unwrap_or_default().split(',') {
            let (name, quality) = match item.split_once(';') {
                None => (item, 1.0),
                Some((name, weight)) => {
                    let quality = weight
                        .split_once('=')
                        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("q"))
                        .and_then(|(_, v)| v.trim().parse::<f32>().ok())
                        .filter(|q| (0.0..=1.0).contains(q))
                        .unwrap_or(0.0);
                    (name, quality)
                }
            };
            let name = name.trim();
            if name.eq_ignore_ascii_case("gzip") {
                gzip = Some(quality);
            } else if name.eq_ignore_ascii_case("identity") {
                plain = Some(quality);
            } else if name == "*" {
                wildcard = Some(quality);
            }
        }
    }
    let q = gzip.or(wildcard).unwrap_or_default();
    if q > 0.0 && q >= plain.unwrap_or_default() {
        Encoding::Gzip
    } else if plain.or(wildcard) != Some(0.0) {
        Encoding::Identity
    } else {
        Encoding::Unacceptable
    }
}

pub(crate) fn serve(
    response: Builder,
    headers: &HeaderMap,
    (kind, data): (&str, &'static [u8]),
) -> Result<Reply, hyper::http::Error> {
    let response = response
        .header(VARY, "Accept-Encoding")
        .header(CONTENT_TYPE, format!("{kind}; charset=utf-8"))
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    match select(headers) {
        Encoding::Gzip => response
            .header(CONTENT_ENCODING, "gzip")
            .body(Full::new(Bytes::from_static(data))),
        Encoding::Identity => {
            // ISIZE comes from our own build and avoids growing a JS-sized
            // buffer by repeated allocation. Don't keep an uncompressed cache.
            let size = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
            let mut plain = Vec::with_capacity(size as usize + 1);
            GzDecoder::new(data)
                .read_to_end(&mut plain)
                .expect("embedded gzip");
            response.body(Full::new(plain.into()))
        }
        Encoding::Unacceptable => response
            .status(StatusCode::NOT_ACCEPTABLE)
            .body(Full::default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Encoding::*;

    #[test]
    fn only_known_native_pages_share_the_sign_in_shell() {
        let shell = lookup("/").unwrap();
        assert_eq!(shell.0, "text/html");
        for path in ["/queries", "/filters", "/dns", "/clients", "/history"] {
            assert_eq!(lookup(path), Some(shell));
            assert!(panel(path).is_none());
        }
        for path in [
            "/missing",
            "/ui.map",
            "/filters/",
            "/api/v1/settings",
            "/control/status",
        ] {
            assert!(lookup(path).is_none());
        }
    }

    #[test]
    fn client_preferences_and_exclusions() {
        let mut headers = HeaderMap::new();
        assert_eq!(select(&headers), Identity);
        for (encodings, choice) in [
            ("gzip, deflate, br", Gzip),
            ("br, GZIP; q=0.5", Gzip),
            ("*;q=1, gzip;q=0", Identity),
            ("br", Identity),
            ("identity;q=1, gzip;q=0.4", Identity),
            ("*;q=0", Unacceptable),
            ("gzip;q=0, identity;q=0", Unacceptable),
            ("xgzip, br", Identity),
        ] {
            headers.insert(ACCEPT_ENCODING, encodings.parse().unwrap());
            assert_eq!(select(&headers), choice, "{encodings}");
        }
        headers.append(ACCEPT_ENCODING, "gzip".parse().unwrap());
        assert_eq!(select(&headers), Gzip);
    }
}
