// Presigned URLs as the application issues them, and what they stand for.

use actix_web::HttpRequest;
use actix_web::http::Uri;
use aws_sigv4::http_request::{SignableBody, SignableRequest};
use ds_proxy::http::middlewares::normalized_path;
use ds_proxy::http::utils::verify_signature::{Verified, unsigned_amz_headers, verify};
use ds_proxy::upstream_url::UpstreamUrl;
use std::time::Duration;
use url::Url;
use url::form_urlencoded::Serializer;

use crate::{now, query, request, s3_config};

// The presigned PUT of fuzz/seeds/requests/presigned_put.
pub const PATH: &str =
    "/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt";
pub const QUERY: &str = "x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl";
pub const HEADERS: &str = "host: localhost:4444\nx-amz-acl: private";

pub fn fixed() -> HttpRequest {
    request(format!("PUT {}?{}\n{}", PATH, QUERY, HEADERS).as_bytes()).unwrap()
}

// The query the application would add to presign `method path` for a
// minute, over the host header alone.
pub fn presign(method: &str, path: &str) -> Option<String> {
    let signable = SignableRequest::new(
        method,
        format!("http://ds-proxy{}", path),
        std::iter::once(("host", "localhost:4444")),
        SignableBody::UnsignedPayload,
    )
    .ok()?;
    let (instructions, _) = s3_config("a_secret_key")
        .sign(now().into(), signable, Some(Duration::from_secs(60)))
        .ok()?;

    let mut query = Serializer::new(String::new());
    for (name, value) in instructions.params() {
        query.append_pair(name, value);
    }

    Some(query.finish())
}

pub fn accepted(request: &HttpRequest) -> bool {
    query(request).is_some_and(|query| {
        verify(request, &query, &s3_config("a_secret_key"), now()).is_some()
            && unsigned_amz_headers(request, &query).is_empty()
    })
}

// Whatever the proxy accepts on the strength of an issued URL is the
// operation it was issued for: same method, same path, same upstream
// object, same signed headers, same write-once lock.
pub fn assert_same_operation(accepted_request: &HttpRequest, issued: &HttpRequest) {
    assert_eq!(accepted_request.method(), issued.method());
    assert_eq!(accepted_request.uri().path(), issued.uri().path());
    assert_eq!(upstream_target(accepted_request), upstream_target(issued));
    assert_eq!(amz_headers(accepted_request), amz_headers(issued));
    assert_eq!(
        normalized_path(accepted_request.uri()),
        normalized_path(issued.uri())
    );
    assert!(matches!(
        verify(
            accepted_request,
            &query(accepted_request).unwrap(),
            &s3_config("a_secret_key"),
            now()
        ),
        Some(Verified::Presigned { .. })
    ));
}

// The upstream path and the decoded pairs sent with it: a signature holds
// whether or not empty pairs sit around its own.
fn upstream_target(request: &HttpRequest) -> (String, Vec<(String, String)>) {
    let base = Url::parse("https://storage.example/").unwrap();
    let query = query(request).unwrap();
    let upstream: Uri = UpstreamUrl::new(&base, request.uri().path(), &query)
        .without_s3_signature()
        .parse()
        .unwrap();

    let kept = upstream.path_and_query().unwrap().as_str();
    let (path, query) = kept.split_once('?').unwrap_or((kept, ""));
    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    pairs.sort();

    (path.to_string(), pairs)
}

fn amz_headers(request: &HttpRequest) -> Vec<(String, Vec<u8>)> {
    let mut headers: Vec<(String, Vec<u8>)> = request
        .headers()
        .iter()
        .filter(|(name, _)| name.as_str().starts_with("x-amz-"))
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect();
    headers.sort();

    headers
}
