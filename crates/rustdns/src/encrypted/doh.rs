use std::io;

use hickory_proto::op::{Message, Query};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Bytes, Incoming};
use hyper::client::conn::{http1, http2};
use hyper::header::{ACCEPT, AGE, CONTENT_ENCODING, CONTENT_TYPE, HOST};
use hyper::{Request, Response, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;

use crate::invalid;
use crate::upstream::checked_reply;

const MEDIA: &str = "application/dns-message";
const MAX_DNS: usize = u16::MAX as usize;
const MAX_HEADERS: usize = 16 * 1024;

enum Sender {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(http2::SendRequest<Full<Bytes>>),
}

pub(super) struct Connection {
    uri: Uri,
    sender: Sender,
    driver: JoinHandle<Result<(), hyper::Error>>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

fn transport(err: hyper::Error) -> io::Error {
    if err.is_closed() || err.is_canceled() || err.is_incomplete_message() {
        return io::ErrorKind::BrokenPipe.into();
    }
    invalid("DNS-over-HTTPS exchange failed")
}

impl Connection {
    pub(super) async fn open(uri: Uri, stream: TlsStream<TcpStream>) -> io::Result<Self> {
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let io = TokioIo::new(stream);
        let (sender, driver) = if h2 {
            let (sender, conn) = http2::Builder::new(TokioExecutor::new())
                .max_header_list_size(MAX_HEADERS as u32)
                .max_send_buf_size(MAX_DNS)
                .handshake(io)
                .await
                .map_err(transport)?;
            (Sender::Http2(sender), tokio::spawn(conn))
        } else {
            let (sender, conn) = http1::Builder::new()
                .max_buf_size(MAX_HEADERS)
                .handshake(io)
                .await
                .map_err(transport)?;
            (Sender::Http1(sender), tokio::spawn(conn))
        };
        Ok(Self {
            uri,
            sender,
            driver,
        })
    }

    pub(super) async fn request(&mut self, question: &Query, wire: &[u8]) -> io::Result<Message> {
        // RFC 8484. POST keeps names out of the URI. No redirects, proxies
        // or automatic fallback to the system resolver.
        let request = Request::builder()
            .method("POST")
            .header(ACCEPT, MEDIA)
            .header(CONTENT_TYPE, MEDIA);
        let body = Full::new(Bytes::copy_from_slice(wire));
        let response = match &mut self.sender {
            Sender::Http1(sender) => {
                let req = request
                    .uri(self.uri.path_and_query().unwrap().as_str())
                    .header(HOST, self.uri.authority().unwrap().as_str())
                    .body(body)
                    .map_err(|_| invalid("invalid DNS-over-HTTPS endpoint"))?;
                sender.ready().await.map_err(transport)?;
                sender.send_request(req).await.map_err(transport)?
            }
            Sender::Http2(sender) => {
                let req = request
                    .version(Version::HTTP_2)
                    .uri(self.uri.clone())
                    .body(body)
                    .map_err(|_| invalid("invalid DNS-over-HTTPS endpoint"))?;
                sender.ready().await.map_err(transport)?;
                sender.send_request(req).await.map_err(transport)?
            }
        };
        decode(response, question).await
    }
}

async fn decode(response: Response<Incoming>, question: &Query) -> io::Result<Message> {
    let headers = response.headers();
    let media = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next());
    if !response.status().is_success()
        || !media.is_some_and(|s| s.trim().eq_ignore_ascii_case(MEDIA))
        || headers.contains_key(CONTENT_ENCODING)
        || response.body().size_hint().lower() > MAX_DNS as u64
    {
        return Err(invalid("invalid DNS-over-HTTPS response"));
    }
    // Apply HTTP cache age before returning or caching the DNS reply.
    let age = match headers.get(AGE) {
        None => 0,
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| invalid("invalid DNS-over-HTTPS response age"))?,
    };
    let bytes = Limited::new(response.into_body(), MAX_DNS)
        .collect()
        .await
        .map_err(|_| invalid("invalid DNS-over-HTTPS body"))?
        .to_bytes();
    let mut reply = checked_reply(&bytes, 0, question)?;
    if age > 0 {
        crate::cache::age_records(&mut reply, age);
    }
    Ok(reply)
}
