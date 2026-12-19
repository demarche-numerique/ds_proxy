use actix_web::HttpRequest;
use actix_web::http::header::{HeaderName, HeaderValue};
use actix_web::http::{Method, Uri};
use actix_web::test::TestRequest;
use actix_web::web::Bytes;
use aws_credential_types::Credentials;
use chrono::{DateTime, NaiveDateTime, Utc};
use ds_proxy::http::utils::query::Query;
use ds_proxy::s3_config::S3Config;
use futures::stream::{self, Stream};
use std::convert::Infallible;

pub mod issued;
pub mod upstream;

// The seeds in fuzz/seeds/requests are signed for this instant.
pub fn now() -> DateTime<Utc> {
    let naive = NaiveDateTime::parse_from_str("20251113T155445Z", "%Y%m%dT%H%M%SZ").unwrap();
    DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
}

pub fn s3_config(secret_key: &str) -> S3Config {
    S3Config::new(
        Credentials::new("an_access_key", secret_key, None, None, "fuzz"),
        "eu-west-1".to_string(),
        None,
    )
}

pub struct ParsedRequest {
    pub method: Method,
    pub uri: Uri,
    pub request: TestRequest,
}

// Reads "METHOD target\nname: value\n…" into the request actix would build
// from the wire, without the headers named in `skipped`.
pub fn parse(data: &[u8], skipped: &[&str]) -> Option<ParsedRequest> {
    let mut lines = data.split(|byte| *byte == b'\n');

    let request_line = std::str::from_utf8(lines.next()?).ok()?;
    let (method, target) = request_line.split_once(' ')?;
    let method = Method::from_bytes(method.as_bytes()).ok()?;
    let uri: Uri = target.parse().ok()?;
    if !uri.path().starts_with('/') {
        return None;
    }

    let mut request = TestRequest::default().method(method.clone()).uri(target);

    for line in lines {
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        if !line[..colon].iter().all(|byte| is_token(*byte)) {
            continue;
        }
        let name = HeaderName::from_bytes(&line[..colon]);
        let value = HeaderValue::from_bytes(line[colon + 1..].trim_ascii());
        if let (Ok(name), Ok(value)) = (name, value)
            && !skipped.contains(&name.as_str())
        {
            request = request.append_header((name, value));
        }
    }

    Some(ParsedRequest {
        method,
        uri,
        request,
    })
}

// None for anything that would not be routed under /upstream.
pub fn request(data: &[u8]) -> Option<HttpRequest> {
    let parsed = parse(data, &[])?;
    if !parsed.uri.path().starts_with("/upstream") {
        return None;
    }

    Some(parsed.request.to_http_request())
}

// None for a query the proxy refuses to read.
pub fn query(request: &HttpRequest) -> Option<Query> {
    Query::read(request.uri().query()).ok()
}

// What httparse lets through in a header name: HeaderName alone is laxer
// than the wire.
pub fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

pub fn pieces(
    data: &[u8],
    piece_size: usize,
) -> impl Stream<Item = Result<Bytes, Infallible>> + Unpin + use<> {
    let pieces: Vec<Result<Bytes, Infallible>> = data
        .chunks(piece_size)
        .map(|piece| Ok(Bytes::copy_from_slice(piece)))
        .collect();

    stream::iter(pieces)
}
