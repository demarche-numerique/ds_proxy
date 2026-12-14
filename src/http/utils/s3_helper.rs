use actix_web::http::Uri;
use awc::ClientRequest;
use aws_sigv4::http_request::{SignableBody, SignableRequest};
use std::time::SystemTime;
use url::form_urlencoded;

use crate::s3_config::S3Config;
use crate::upstream_url::UpstreamUrl;

const S3_SIGNATURE_RELATED_KEYS: [&str; 18] = [
    "awsaccesskeyid",
    "signature",
    "expires",
    "authorization",
    "x-amz-algorithm",
    "x-amz-checksum-crc32",
    "x-amz-checksum-crc32c",
    "x-amz-checksum-crc64nvme",
    "x-amz-checksum-mode",
    "x-amz-checksum-sha1",
    "x-amz-checksum-sha256",
    "x-amz-credential",
    "x-amz-date",
    "x-amz-expires",
    "x-amz-sdk-checksum-algorithm",
    "x-amz-security-token",
    "x-amz-signedheaders",
    "x-amz-signature",
];

/// Signs a request for its upstream with the proxy's credentials. The URL
/// signed is the upstream's, whatever URL the request carried. None when
/// that URL cannot be one: a base and a path too long together.
pub fn sign_request(
    req: ClientRequest,
    upstream: &UpstreamUrl,
    s3_config: &S3Config,
) -> Option<ClientRequest> {
    sign_request_with_time(req, upstream, s3_config, SystemTime::now())
}

fn sign_request_with_time(
    mut req: ClientRequest,
    upstream: &UpstreamUrl,
    s3_config: &S3Config,
    time: SystemTime,
) -> Option<ClientRequest> {
    let url = upstream.without_s3_signature();
    req = req.uri(&url);

    for key in S3_SIGNATURE_RELATED_KEYS.iter() {
        req.headers_mut().remove(*key);
    }

    req = req
        .insert_header(("x-amz-content-sha256", "UNSIGNED-PAYLOAD"))
        .insert_header(("host", upstream.host()));

    // Only `x-amz-` headers are signed: `x-amzn-trace-id` shares the prefix
    // but is deliberately left unsigned by the AWS SDKs.
    let s3_headers = req
        .headers()
        .iter()
        .filter(|(k, _)| k.as_str().to_lowercase().starts_with("x-amz-"))
        .map(|(k, v)| (k.as_str(), v.to_str().unwrap_or("")));

    let signable_request = SignableRequest::new(
        req.get_method().as_str(),
        url,
        s3_headers,
        SignableBody::UnsignedPayload,
    )
    .ok()?;

    let (signing_instructions, _signature) = s3_config.sign(time, signable_request, None).unwrap();

    for (name, value) in signing_instructions.headers() {
        req = req.insert_header((name, value));
    }

    log::debug!("Signed request {:?}", req);

    Some(req)
}

/// The path and query as received, less the pairs of the signature itself.
pub fn path_and_query_without_s3_signature(uri: &Uri) -> String {
    match uri.query().and_then(query_without_s3_signature) {
        Some(kept) => format!("{}?{}", uri.path(), kept),
        None => uri.path().to_string(),
    }
}

/// A query less the pairs of the signature itself, None when no pair is
/// left. It does not go through `url::Url`: the kept pairs keep their
/// bytes, and only the key of each pair is decoded, to be recognised.
pub fn query_without_s3_signature(query: &str) -> Option<String> {
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            form_urlencoded::parse(pair.as_bytes())
                .all(|(k, _)| !S3_SIGNATURE_RELATED_KEYS.contains(&k.to_lowercase().as_str()))
        })
        .collect();

    if kept.is_empty() {
        None
    } else {
        Some(kept.join("&"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_url::tests::upstream_url;
    use actix_web::http::Method;
    use aws_credential_types::Credentials;
    use chrono::{DateTime, NaiveDateTime, Utc};

    const BASE: &str = "https://s3-eu-west-1.amazonaws.com/";

    fn config() -> S3Config {
        S3Config::new(
            Credentials::new("an_access_key", "a_secret_key", None, None, "test"),
            "eu-west-1".to_string(),
            true,
            None,
        )
    }

    // The request a handler builds for `received`, and where it goes.
    fn relayed(method: Method, base: &str, received: &str) -> (ClientRequest, UpstreamUrl) {
        let upstream = upstream_url(base, received);
        let request = awc::Client::new().request(method, upstream.as_received());

        (request, upstream)
    }

    fn at(date: &str) -> SystemTime {
        let naive = NaiveDateTime::parse_from_str(date, "%Y%m%dT%H%M%SZ").unwrap();
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc).into()
    }

    #[test]
    fn test_sign_request_removes_interfering_s3_params() {
        let (request, upstream) = relayed(
            Method::GET,
            BASE,
            "/upstream/plop?q=p&X-Amz-Algorithm=AWS4-HMAC-SHA256&AWSAccessKeyId=an_access_key&Signature=5Vo1RnSRALE3f9K8CJFOIOBAPbQ%3D&x-amz-acl=private&Expires=1764714247",
        );
        let request = request
            .insert_header(("X-Amz-Security-Token", "some_token"))
            .insert_header(("host", "localhost"));

        let signed = sign_request(request, &upstream, &config()).unwrap();

        assert_eq!(
            signed.get_uri().to_string(),
            "https://s3-eu-west-1.amazonaws.com/plop?q=p&x-amz-acl=private"
        );
        assert!(signed.headers().get("x-amz-security-token").is_none());
        assert_eq!(
            signed.headers().get("host"),
            Some(&"s3-eu-west-1.amazonaws.com".parse().unwrap())
        );
    }

    #[test]
    fn test_sign_request_with_port() {
        let (request, upstream) = relayed(
            Method::GET,
            "https://s3-eu-west-1.amazonaws.com:1234/",
            "/upstream/plop?q=p&X-Amz-Algorithm=AWS4-HMAC-SHA256&AWSAccessKeyId=an_access_key&Signature=5Vo1RnSRALE3f9K8CJFOIOBAPbQ%3D&x-amz-acl=private&Expires=1764714247",
        );
        let request = request
            .insert_header(("X-Amz-Security-Token", "some_token"))
            .insert_header(("host", "s3-eu-west-1.amazonaws.com:1234"));

        let signed = sign_request(request, &upstream, &config()).unwrap();

        assert_eq!(
            signed.get_uri().to_string(),
            "https://s3-eu-west-1.amazonaws.com:1234/plop?q=p&x-amz-acl=private"
        );
        assert!(signed.headers().get("x-amz-security-token").is_none());
        assert_eq!(
            signed.headers().get("host"),
            Some(&"s3-eu-west-1.amazonaws.com:1234".parse().unwrap())
        );
    }

    // A key with a dot segment is a distinct object for the storage: S3 and
    // Swift keep `.` and `..` literal, they do not resolve them. The re-signed
    // request must address the path as received, not a url::Url-resolved
    // spelling of it, or the proxy forwards to — and signs for — a different
    // object than the one whose signature it verified and whose write-once lock
    // it took.
    #[test]
    fn test_sign_request_keeps_dot_segments_verbatim() {
        let (request, upstream) = relayed(Method::PUT, BASE, "/upstream/bucket/a/../b");

        let signed = sign_request(request, &upstream, &config()).unwrap();

        assert_eq!(
            signed.get_uri().to_string(),
            "https://s3-eu-west-1.amazonaws.com/bucket/a/../b"
        );
    }

    #[test]
    fn test_sign_request_keeps_the_other_query_params_verbatim() {
        let (request, upstream) = relayed(
            Method::POST,
            BASE,
            "/upstream/bucket/key?uploads&p=a%20b;c&&X-Amz-Signature=abc&q=%7E",
        );

        let signed = sign_request(request, &upstream, &config()).unwrap();

        assert_eq!(
            signed.get_uri().to_string(),
            "https://s3-eu-west-1.amazonaws.com/bucket/key?uploads&p=a%20b;c&&q=%7E"
        );
    }

    // The URL signed is the upstream's: whatever the request carried when it
    // reached the signer is replaced, not read.
    #[test]
    fn test_sign_request_signs_for_the_upstream_whatever_the_request_carries() {
        let (_, upstream) = relayed(Method::GET, BASE, "/upstream/bucket/key?q=p");
        let request = awc::Client::new().get("https://elsewhere.example/other?r=s");

        let signed = sign_request(request, &upstream, &config()).unwrap();

        assert_eq!(
            signed.get_uri().to_string(),
            "https://s3-eu-west-1.amazonaws.com/bucket/key?q=p"
        );
        assert_eq!(
            signed.headers().get("host"),
            Some(&"s3-eu-west-1.amazonaws.com".parse().unwrap())
        );
    }

    #[test]
    fn a_url_too_long_to_be_one_is_not_signed() {
        let received = format!("/upstream/{}", "a".repeat(65_520));
        let (request, upstream) = relayed(Method::GET, BASE, &received);

        assert!(sign_request(request, &upstream, &config()).is_none());
    }

    #[test]
    fn test_sign_request() {
        let (request, upstream) = relayed(
            Method::GET,
            BASE,
            "/upstream/drive-media-storage/item/12c3368f-884b-4bee-9779-10412cf05586/une%20image.png",
        );
        let request = request.insert_header(("header_which", "should_not_be_signed"));

        let signed =
            sign_request_with_time(request, &upstream, &config(), at("20251201T145423Z")).unwrap();

        assert_eq!(
            signed.headers().get("x-amz-content-sha256").unwrap(),
            "UNSIGNED-PAYLOAD"
        );
        assert_eq!(
            signed.headers().get("authorization").unwrap(),
            "AWS4-HMAC-SHA256 Credential=an_access_key/20251201/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=7d6f290a9a6c9f298c13978e0521168756fe07e105de79238f24e40879e704f0"
        );
    }

    // Same request as test_sign_request plus a trace header: it must not enter
    // the signature, so the SignedHeaders and the signature stay identical.
    #[test]
    fn test_sign_request_leaves_x_amzn_trace_id_unsigned() {
        let (request, upstream) = relayed(
            Method::GET,
            BASE,
            "/upstream/drive-media-storage/item/12c3368f-884b-4bee-9779-10412cf05586/une%20image.png",
        );
        let request = request.insert_header((
            "x-amzn-trace-id",
            "Root=1-5759e988-bd862e3fe1be46a994272793",
        ));

        let signed =
            sign_request_with_time(request, &upstream, &config(), at("20251201T145423Z")).unwrap();

        assert_eq!(
            signed.headers().get("authorization").unwrap(),
            "AWS4-HMAC-SHA256 Credential=an_access_key/20251201/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=7d6f290a9a6c9f298c13978e0521168756fe07e105de79238f24e40879e704f0"
        );
    }

    #[test]
    fn test_sign_presigned_url() {
        let (request, upstream) = relayed(
            Method::GET,
            BASE,
            "/upstream/drive-media-storage/plop?AWSAccessKeyId=an_access_key&Signature=5Vo1RnSRALE3f9K8CJFOIOBAPbQ%3D&x-amz-acl=private&Expires=1764714247",
        );
        let request = request
            .insert_header(("host", "s3-eu-west-1.amazonaws.com"))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .insert_header(("user-agent", "curl/8.17.0"))
            .insert_header(("accept", "*/*"));

        let signed =
            sign_request_with_time(request, &upstream, &config(), at("20251201T145423Z")).unwrap();

        assert_eq!(
            signed.headers().get("authorization").unwrap(),
            "AWS4-HMAC-SHA256 Credential=an_access_key/20251201/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=9d0c8b45db94e946687e2ff747c9e352e1468140a5bd6de9ee772f94317c7ec2"
        );
    }
}
