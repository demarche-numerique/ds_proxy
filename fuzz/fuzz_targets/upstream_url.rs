#![no_main]

use actix_web::http::Uri;
use ds_proxy::config::create_upstream_url;
use ds_proxy::http::utils::s3_helper::sign_request;
use ds_proxy_fuzz::{request, s3_config};
use libfuzzer_sys::fuzz_target;
use url::{Url, form_urlencoded};

thread_local! {
    static CLIENT: awc::Client = awc::Client::new();
}

// The pairs of a client's signature: the proxy drops them, and only them,
// before it signs with its own credentials.
const SIGNATURE_KEYS: [&str; 18] = [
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

fn is_signature_pair(pair: &str) -> bool {
    form_urlencoded::parse(pair.as_bytes())
        .any(|(key, _)| SIGNATURE_KEYS.contains(&key.to_lowercase().as_str()))
}

fn pairs(query: Option<&str>) -> Vec<&str> {
    query.into_iter().flat_map(|q| q.split('&')).collect()
}

// The upstream host never depends on the request, before and after the
// proxy signs it, and what it signs is the path and query it received.
fuzz_target!(|data: &[u8]| {
    let Some(request) = request(data) else {
        return;
    };
    let base = Url::parse("https://storage.example:8443/jail/").unwrap();

    let upstream = create_upstream_url(&request, &base);
    assert_eq!(Url::parse(&upstream).unwrap().origin(), base.origin());
    if upstream.parse::<Uri>().is_err() {
        return;
    }

    let tail = &request.uri().path()["/upstream".len()..];
    let path = format!("/jail/{}", tail.strip_prefix('/').unwrap_or(tail));
    let kept: Vec<&str> = pairs(request.uri().query().filter(|q| !q.is_empty()))
        .into_iter()
        .filter(|pair| !is_signature_pair(pair))
        .collect();

    let forwarded = CLIENT.with(|client| client.request_from(upstream, request.head()));
    let signed = sign_request(forwarded, &s3_config("a_secret_key"));
    assert_eq!(
        signed
            .get_uri()
            .authority()
            .map(|authority| authority.as_str()),
        Some("storage.example:8443")
    );

    assert_eq!(signed.get_uri().path(), path);
    assert_eq!(pairs(signed.get_uri().query()), kept);
});
