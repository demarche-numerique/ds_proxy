use actix_web::HttpRequest;
use aws_sigv4::http_request::SignableBody;
use aws_sigv4::http_request::SignableRequest;
use aws_sigv4::http_request::SigningInstructions;
use chrono::{DateTime, NaiveDateTime, Utc};
use std::collections::HashMap;
use std::time::Duration;

use crate::http::utils::query::Query;
use crate::s3_config::S3Config;

/// Clock skew tolerated around a signature's validity window, on both ends.
pub const SIGNATURE_GRACE: Duration = Duration::from_mins(15);

/// What a signature that validated was: the application's own, in its
/// headers, or a presigned URL, with the time it stops being accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verified {
    Header,
    Presigned { until: DateTime<Utc> },
}

pub fn is_signature_valid_with_date(
    request: &HttpRequest,
    s3_config: &S3Config,
    now: DateTime<Utc>,
) -> bool {
    Query::read(request.uri().query())
        .is_ok_and(|query| verify(request, &query, s3_config, now).is_ok())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidSignature,
    /// The `x-amz-*` headers the client sent without signing them.
    UnsignedHeaders(Vec<String>),
}

/// `query` is the query of `request`, as `admit` read it.
pub fn verify(
    request: &HttpRequest,
    query: &Query,
    s3_config: &S3Config,
    now: DateTime<Utc>,
) -> Result<Verified, Rejection> {
    let verified =
        valid_signature(request, query, s3_config, now).ok_or(Rejection::InvalidSignature)?;

    let unsigned = unsigned_amz_headers(request, query);
    if !unsigned.is_empty() {
        return Err(Rejection::UnsignedHeaders(unsigned));
    }

    Ok(verified)
}

fn valid_signature(
    request: &HttpRequest,
    query: &Query,
    s3_config: &S3Config,
    now: DateTime<Utc>,
) -> Option<Verified> {
    log::info!(
        "Verifying signature for {} {}",
        request.method(),
        request.path()
    );

    let Some(credential) = Credential::read(request, query) else {
        log::warn!("Presigned URL parameters on a request that is not one");
        return None;
    };
    let headers = header_params(request);

    let Some(provided_signature) = credential.signature() else {
        log::warn!("No signature found in request");
        return None;
    };
    let (Some(s3_date), Some(signed_pairs)) = (
        credential.date(),
        extract_signed_pairs(&credential, &headers),
    ) else {
        log::warn!("Missing or unreadable x-amz-date or SignedHeaders");
        return None;
    };

    let expires_in = credential.expires_in();
    let verified = match (&credential, expires_in) {
        (Credential::Header(_), _) => Verified::Header,
        (Credential::Presigned(_), Some(expires_in)) => Verified::Presigned {
            until: expires_at(s3_date, expires_in)?,
        },
        (Credential::Presigned(_), None) => {
            log::warn!("Missing or unreadable x-amz-expires on a presigned URL");
            return None;
        }
    };

    if !s3_date_is_valid(now, s3_date, expires_in) {
        log::warn!("S3 date is invalid or too far in the past/future");
        return None;
    }

    let body = if let Some(sha) = headers.get("x-amz-content-sha256") {
        SignableBody::Precomputed(sha.to_string())
    } else {
        SignableBody::UnsignedPayload
    };

    let url_without_signature = url_without_signature(request.uri().path(), query);

    log::debug!("method: {}", request.method());
    log::debug!("URL without_signature: {}", url_without_signature);
    log::debug!("Signed params: {:?}", signed_pairs);
    log::debug!("Body for signing: {:?}", body);

    let expected = SignableRequest::new(
        request.method().as_str(),
        url_without_signature,
        signed_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        body,
    )
    .and_then(|signable| s3_config.sign(s3_date.into(), signable, expires_in));

    let Ok((instructions, expected_signature)) = expected else {
        log::warn!("Request cannot be canonicalised");
        return None;
    };

    let mut listed = credential.signed_header_names()?;
    listed.sort();
    if covered_header_names(&instructions) != Some(listed) {
        log::warn!("SignedHeaders lists headers the signature does not cover");
        return None;
    }

    log::debug!("Expected signature: {}", expected_signature);
    log::debug!("Provided signature: {}", provided_signature);

    let matches = expected_signature.len() == provided_signature.len()
        && openssl::memcmp::eq(expected_signature.as_bytes(), provided_signature.as_bytes());

    matches.then_some(verified)
}

/// What the client signed: the request line as received, without the
/// parameters of the signature itself. Never `HttpRequest::full_url()`: its
/// scheme and host come from request headers, unchecked. The authority is a
/// placeholder: aws-sigv4 reads it only when it is handed no signed Host
/// header, and no header the client sent may then stand in for it.
fn url_without_signature(path: &str, query: &Query) -> String {
    match query.without_s3_signature() {
        Some(kept) => format!("http://ds-proxy{}?{}", path, kept),
        None => format!("http://ds-proxy{}", path),
    }
}

fn s3_date_is_valid(
    now: DateTime<Utc>,
    s3_date: DateTime<Utc>,
    expires_in: Option<Duration>,
) -> bool {
    let Some(expires_at) = expires_at(s3_date, expires_in.unwrap_or_default()) else {
        return false;
    };

    if expires_at < now - SIGNATURE_GRACE {
        return false;
    }

    if s3_date > now + SIGNATURE_GRACE {
        return false;
    }

    true
}

fn expires_at(s3_date: DateTime<Utc>, expires_in: Duration) -> Option<DateTime<Utc>> {
    chrono::TimeDelta::from_std(expires_in)
        .ok()
        .and_then(|expires_in| s3_date.checked_add_signed(expires_in))
}

/// The other parameters a presigned URL carries in its query.
const PRESIGNED_QUERY_KEYS: [&str; 5] = [
    "x-amz-algorithm",
    "x-amz-credential",
    "x-amz-date",
    "x-amz-expires",
    "x-amz-signedheaders",
];

/// The parameters of a request's signature, read where SigV4 puts them: in
/// the query for a presigned URL, in the headers otherwise. Never both: a
/// parameter found in the other place is not read.
enum Credential<'a> {
    Presigned(&'a Query),
    Header(HashMap<String, String>),
}

impl<'a> Credential<'a> {
    /// None for a request that carries the parameters of a presigned URL
    /// without its signature: no client signs that.
    fn read(request: &HttpRequest, query: &'a Query) -> Option<Self> {
        if query.s3_param("x-amz-signature").is_some() {
            Some(Credential::Presigned(query))
        } else if PRESIGNED_QUERY_KEYS
            .iter()
            .any(|key| query.s3_param(key).is_some())
        {
            None
        } else {
            Some(Credential::Header(header_params(request)))
        }
    }

    fn signature(&self) -> Option<String> {
        match self {
            Credential::Presigned(query) => query.s3_param("x-amz-signature").map(str::to_string),
            Credential::Header(headers) => headers
                .get("authorization")?
                .split(',')
                .map(|part| part.trim())
                .find(|part| part.starts_with("Signature="))
                .map(|sig| sig.trim_start_matches("Signature=").to_string()),
        }
    }

    fn date(&self) -> Option<DateTime<Utc>> {
        let amz_date = match self {
            Credential::Presigned(query) => query.s3_param("x-amz-date")?,
            Credential::Header(headers) => headers.get("x-amz-date")?,
        };
        //  it must be in the ISO 8601 basic YYYYMMDD'T'HHMMSS'Z' format. Z stands for UTC time.
        let naive = NaiveDateTime::parse_from_str(amz_date, "%Y%m%dT%H%M%SZ").ok()?;
        Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc))
    }

    /// Only a presigned URL has an expiry.
    fn expires_in(&self) -> Option<Duration> {
        match self {
            Credential::Presigned(query) => query
                .s3_param("x-amz-expires")
                .and_then(|s| s.parse::<u64>().ok())
                .map(Duration::from_secs),
            Credential::Header(_) => None,
        }
    }

    fn signed_header_names(&self) -> Option<Vec<String>> {
        let header_list = match self {
            Credential::Presigned(query) => query.s3_param("x-amz-signedheaders")?,
            Credential::Header(headers) => signed_headers_of(headers.get("authorization")?)?,
        };

        Some(header_list.split(';').map(|h| h.to_lowercase()).collect())
    }
}

fn signed_headers_of(authorization: &str) -> Option<&str> {
    authorization
        .split(',')
        .find_map(|part| part.trim().strip_prefix("SignedHeaders="))
}

/// The headers the expected signature covers, sorted. aws-sigv4 is a
/// signer: it leaves some headers out whatever it is handed, and adds
/// others. A request is only accepted when its own list says the same.
fn covered_header_names(instructions: &SigningInstructions) -> Option<Vec<String>> {
    let presigned = instructions
        .params()
        .iter()
        .find(|(name, _)| *name == "X-Amz-SignedHeaders")
        .map(|(_, list)| list.as_ref());
    let list = presigned.or_else(|| {
        instructions
            .headers()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .and_then(|(_, authorization)| signed_headers_of(authorization))
    })?;

    Some(list.split(';').map(str::to_string).collect())
}

// A header sent several times enters the canonical request as its values
// joined by a comma, the way S3 (and aws-sigv4) canonicalise it. Keeping
// only one occurrence would let a client sign one value and have the
// proxy forward another: awc keeps the first, the map kept the last.
fn header_params(request: &HttpRequest) -> HashMap<String, String> {
    request
        .headers()
        .keys()
        .map(|name| {
            let values: Vec<&str> = request
                .headers()
                .get_all(name)
                .map(|v| v.to_str().unwrap_or(""))
                .collect();
            (name.as_str().to_lowercase(), values.join(","))
        })
        .collect()
}

/// The `x-amz-*` request headers the client left out of `SignedHeaders`.
///
/// S3 refuses such requests ("There were headers present in the request
/// which were not signed"), and so must the proxy: it re-signs every
/// `x-amz-*` header with its own credentials, so an unsigned one would
/// otherwise be laundered into a trusted one (e.g. `x-amz-copy-source`).
/// `x-amz-content-sha256` is tolerated unsigned, as S3 does.
fn unsigned_amz_headers(request: &HttpRequest, query: &Query) -> Vec<String> {
    let signed = Credential::read(request, query)
        .and_then(|credential| credential.signed_header_names())
        .unwrap_or_default();

    request
        .headers()
        .keys()
        .map(|k| k.as_str())
        .filter(|name| name.starts_with("x-amz-") && *name != "x-amz-content-sha256")
        .filter(|name| !signed.iter().any(|s| s == name))
        .map(str::to_string)
        .collect()
}

fn extract_signed_pairs(
    credential: &Credential,
    headers: &HashMap<String, String>,
) -> Option<Vec<(String, String)>> {
    let pairs = credential
        .signed_header_names()?
        .into_iter()
        .filter_map(|h| headers.get(&h).map(|v| (h, v.clone())))
        .collect();

    Some(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;
    use aws_credential_types::Credentials;

    fn to_utc_datetime(s: &str) -> DateTime<Utc> {
        let naive = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%SZ").unwrap();
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
    }

    fn unsigned(request: &HttpRequest) -> Vec<String> {
        unsigned_amz_headers(request, &Query::read(request.uri().query()).unwrap())
    }

    fn verified(request: &HttpRequest, now: &str) -> Option<Verified> {
        valid_signature(
            request,
            &Query::read(request.uri().query()).unwrap(),
            &config(),
            to_utc_datetime(now),
        )
    }

    #[test]
    fn date_inside_a_15min_window_is_valid() {
        let now = Utc::now();

        let s3_date = now + chrono::Duration::minutes(10);
        assert!(s3_date_is_valid(now, s3_date, None));

        let s3_date = now - chrono::Duration::minutes(10);
        assert!(s3_date_is_valid(now, s3_date, None));

        let s3_date = now + chrono::Duration::minutes(16);
        assert!(!s3_date_is_valid(now, s3_date, None));

        let s3_date = now - chrono::Duration::minutes(16);
        assert!(!s3_date_is_valid(now, s3_date, None));

        let s3_date = now - chrono::Duration::minutes(16);
        let expires_in = Some(Duration::from_mins(2));
        assert!(s3_date_is_valid(now, s3_date, expires_in));
    }

    fn config() -> S3Config {
        S3Config::new(
            Credentials::new("an_access_key", "a_secret_key", None, None, "test"),
            "eu-west-1".to_string(),
            None,
        )
    }
    #[test]
    fn presigned_put() {
        env_logger::init();

        let uri = "/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl";

        let request = TestRequest::put()
            .uri(uri)
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
            .to_http_request();

        let now = to_utc_datetime("20251113T155445Z");

        assert!(is_signature_valid_with_date(&request, &config(), now));
    }

    // presigned_put sent with another request line: the signature holds on
    // the request line received, whatever the headers carry. In the Host
    // case, host is left out of SignedHeaders.
    #[test]
    fn headers_do_not_change_the_checked_request() {
        let signed = "/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl";
        let (signed_path, query) = signed.split_once('?').unwrap();
        let other = format!("/upstream/drive-media-storage/other.txt?{}", query);
        let carried = format!("localhost:4444{}#", signed);
        let host_unsigned = |uri: &str| uri.replace("host%3Bx-amz-acl", "x-amz-acl");
        let now = to_utc_datetime("20251113T155445Z");

        for (uri, name, value) in [
            (other.clone(), "x-forwarded-host", carried.clone()),
            (
                other.clone(),
                "x-forwarded-proto",
                format!("http://{}", carried),
            ),
            (signed_path.to_string(), "x-forwarded-host", carried),
            (
                host_unsigned(&other),
                "host",
                format!("localhost:4444{}#", host_unsigned(signed)),
            ),
        ] {
            let request = TestRequest::put()
                .uri(&uri)
                .insert_header(("host", "localhost:4444"))
                .insert_header(("x-amz-acl", "private"))
                .insert_header((name, value.as_str()))
                .to_http_request();

            assert!(
                !is_signature_valid_with_date(&request, &config(), now),
                "{} on {}",
                name,
                uri
            );
        }
    }

    // presigned_put with an empty segment in its path: S3 reads it as
    // another key, so the signature must not carry over.
    #[test]
    fn a_signature_does_not_hold_for_a_path_with_an_added_empty_segment() {
        let uri = "/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711//test.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl";

        let request = TestRequest::put()
            .uri(uri)
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
            .to_http_request();

        let now = to_utc_datetime("20251113T155445Z");

        assert!(!is_signature_valid_with_date(&request, &config(), now));
    }

    // presigned_put on other spellings of its path. The upstream URL is
    // built from the path as received: a spelling that only resolves to the
    // signed path may lead somewhere else.
    #[test]
    fn a_signature_holds_for_the_path_as_received_only() {
        let signed = "/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl";
        let now = to_utc_datetime("20251113T155445Z");

        for spelling in [
            "/upstream/../upstream/drive-media-storage/",
            "/upstream/drive-media-storage/./",
            "/upstream/drive-media-storage/other/../",
            "/upstream/drive-media-storage\\",
        ] {
            let request = TestRequest::put()
                .uri(&signed.replace("/upstream/drive-media-storage/", spelling))
                .insert_header(("host", "localhost:4444"))
                .insert_header(("x-amz-acl", "private"))
                .to_http_request();

            assert!(
                !is_signature_valid_with_date(&request, &config(), now),
                "{}",
                spelling
            );
        }
    }

    // presigned_put with the parameters of its signature sent as headers:
    // the query no longer shows a presigned URL, which the write-once guard
    // relies on. SigV4 only puts them in the query: they are not read
    // anywhere else.
    #[test]
    fn presigned_parameters_are_only_read_from_the_query() {
        let request = TestRequest::put()
            .uri("/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt")
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
            .insert_header(("x-amz-algorithm", "AWS4-HMAC-SHA256"))
            .insert_header((
                "x-amz-signature",
                "1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef",
            ))
            .insert_header((
                "x-amz-credential",
                "an_access_key/20251113/eu-west-1/s3/aws4_request",
            ))
            .insert_header(("x-amz-date", "20251113T155445Z"))
            .insert_header(("x-amz-expires", "60"))
            .insert_header(("x-amz-signedheaders", "host;x-amz-acl"))
            .to_http_request();

        let now = to_utc_datetime("20251113T155445Z");

        assert!(!is_signature_valid_with_date(&request, &config(), now));
        assert!(!unsigned(&request).is_empty());
    }

    // presigned_put with its signature sent in an Authorization header and
    // the rest of its query kept: neither a presigned URL nor a
    // header-signed request, as no client signs it.
    #[test]
    fn a_presigned_signature_only_validates_in_the_query() {
        let uri = "/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl";

        let request = TestRequest::put()
            .uri(uri)
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251113/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-acl, Signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef"))
            .to_http_request();

        let now = to_utc_datetime("20251113T155445Z");

        assert!(!is_signature_valid_with_date(&request, &config(), now));
    }

    // presigned_put and authorization_header: only a presigned URL has an
    // expiry, a header-signed request holds for the grace around its date.
    #[test]
    fn a_valid_signature_says_what_it_was() {
        let presigned = TestRequest::put()
            .uri("/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl")
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
            .to_http_request();
        assert_eq!(
            verified(&presigned, "20251113T155445Z"),
            Some(Verified::Presigned {
                until: to_utc_datetime("20251113T155545Z")
            })
        );

        let header_signed = TestRequest::get()
            .uri("/upstream/drive-media-storage/item/29f00a79-b2ff-49a4-b0d5-814863d21ea8/18-11-2025-a-18h35.ics")
            .insert_header(("host", "937d7186e461.ngrok-free.app"))
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251117/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=e09656ef6781f03e8eacd0c5a98c18c4a884254982b8a0043201aa6838e8792c"))
            .insert_header(("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
            .insert_header(("x-amz-date", "20251117T151958Z"))
            .to_http_request();
        assert_eq!(
            verified(&header_signed, "20251117T151958Z"),
            Some(Verified::Header)
        );
    }

    // put_image_and_authorization_header with a signed header left out and
    // its value sent in the query: a signed header is only read from the
    // headers.
    #[test]
    fn a_signed_header_is_only_read_from_the_headers() {
        let request = TestRequest::put()
            .uri("/upstream/coucou/image?x-amz-checksum-crc32=8Lrrxw%3D%3D")
            .insert_header(("x-amz-content-sha256", "110812f67fa1e1f0117f6f3d70241c1a42a7b07711a93c2477cc516d9042f9db"))
            .insert_header(("x-amz-date", "20251201T073220Z"))
            .insert_header(("x-amz-sdk-checksum-algorithm", "CRC32"))
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251201/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-checksum-crc32;x-amz-content-sha256;x-amz-date;x-amz-sdk-checksum-algorithm, Signature=3d6ec6fbb42c50e044607308f04b11d8d98fd402c9ccf9f997d172251b819a74"))
            .insert_header(("host", "localhost:4444"))
            .to_http_request();

        let now = to_utc_datetime("20251201T073220Z");

        assert!(!is_signature_valid_with_date(&request, &config(), now));
    }

    // authorization_header with its signature sent in the query: a presigned
    // URL always carries an expiry, so this is not one.
    #[test]
    fn a_presigned_url_without_an_expiry_does_not_validate() {
        let uri = "/upstream/drive-media-storage/item/29f00a79-b2ff-49a4-b0d5-814863d21ea8/18-11-2025-a-18h35.ics?x-amz-signature=e09656ef6781f03e8eacd0c5a98c18c4a884254982b8a0043201aa6838e8792c&x-amz-signedheaders=host%3Bx-amz-content-sha256%3Bx-amz-date&x-amz-date=20251117T151958Z";

        let request = TestRequest::get()
            .uri(uri)
            .insert_header(("host", "937d7186e461.ngrok-free.app"))
            .insert_header((
                "x-amz-content-sha256",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ))
            .insert_header(("x-amz-date", "20251117T151958Z"))
            .to_http_request();

        let now = to_utc_datetime("20251117T151958Z");

        assert!(!is_signature_valid_with_date(&request, &config(), now));
    }

    #[test]
    fn query_params_and_authorization_header() {
        let uri = "/upstream/drive-media-storage?list-type=2&encoding-type=url";

        let request = TestRequest::get()
            .uri(uri)
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
            .insert_header(("x-amz-date", "20251130T111327Z"))
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251130/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=a493bc79221f7402ed31bc65a23f1c4b4398e9c97d234d0c298f9822496b6a20"))
            .to_http_request();

        let now = to_utc_datetime("20251130T111327Z");
        assert!(is_signature_valid_with_date(&request, &config(), now));
    }

    #[test]
    fn authorization_header() {
        let uri = "/upstream/drive-media-storage/item/29f00a79-b2ff-49a4-b0d5-814863d21ea8/18-11-2025-a-18h35.ics";

        let request = TestRequest::get()
            .uri(uri)
            .insert_header(("host", "937d7186e461.ngrok-free.app"))
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251117/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=e09656ef6781f03e8eacd0c5a98c18c4a884254982b8a0043201aa6838e8792c"))
            .insert_header(("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
            .insert_header(("x-amz-date", "20251117T151958Z"))
            .to_http_request();

        let now = to_utc_datetime("20251117T151958Z");

        assert!(is_signature_valid_with_date(&request, &config(), now));
    }

    #[test]
    fn multiple_signed_headers() {
        let uri =
            "/upstream/drive-media-storage/item/969fd250-d647-48d7-a0b9-705f2cf4069c/test.txt";

        let request = TestRequest::get()
            .uri(uri)
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251118/eu-west-1/s3/aws4_request, SignedHeaders=host;range;x-amz-checksum-mode;x-amz-content-sha256;x-amz-date, Signature=df8a2df04aea3cec93826f42a38e55a13f74b63680fada05d5203cb05df9fbef"))
            .insert_header(("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
            .insert_header(("x-amz-checksum-mode", "ENABLED"))
            .insert_header(("range", "bytes=0-2047"))
            .insert_header(("x-amz-date", "20251118T135750Z"))
            .insert_header(("host", "c0f16bdf2fc8.ngrok-free.app"))
            .to_http_request();

        let now = to_utc_datetime("20251118T135750Z");

        assert!(is_signature_valid_with_date(&request, &config(), now));
    }

    // Valid signature over host;range;x-amz-checksum-mode;x-amz-content-sha256;x-amz-date
    // (same as multiple_signed_headers), plus headers the client did not sign.
    #[test]
    fn unsigned_amz_headers_are_reported_with_authorization_header() {
        let uri =
            "/upstream/drive-media-storage/item/969fd250-d647-48d7-a0b9-705f2cf4069c/test.txt";

        let request = TestRequest::get()
            .uri(uri)
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251118/eu-west-1/s3/aws4_request, SignedHeaders=host;range;x-amz-checksum-mode;x-amz-content-sha256;x-amz-date, Signature=df8a2df04aea3cec93826f42a38e55a13f74b63680fada05d5203cb05df9fbef"))
            .insert_header(("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
            .insert_header(("x-amz-checksum-mode", "ENABLED"))
            .insert_header(("range", "bytes=0-2047"))
            .insert_header(("x-amz-date", "20251118T135750Z"))
            .insert_header(("host", "c0f16bdf2fc8.ngrok-free.app"))
            // not signed: must be reported
            .insert_header(("x-amz-copy-source", "/bucket/someone-else/secret.pdf"))
            // not signed either, but not an x-amz- header: must be ignored
            .insert_header(("x-amzn-trace-id", "Root=1-5759e988-bd862e3fe1be46a994272793"))
            .insert_header(("content-type", "text/plain"))
            .to_http_request();

        assert_eq!(
            verify(
                &request,
                &Query::read(None).unwrap(),
                &config(),
                to_utc_datetime("20251118T135750Z")
            ),
            Err(Rejection::UnsignedHeaders(vec![
                "x-amz-copy-source".to_string()
            ]))
        );
    }

    #[test]
    fn signed_amz_headers_are_not_reported() {
        let request = TestRequest::get()
            .uri("/upstream/drive-media-storage/item/969fd250-d647-48d7-a0b9-705f2cf4069c/test.txt")
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251118/eu-west-1/s3/aws4_request, SignedHeaders=host;range;x-amz-checksum-mode;x-amz-content-sha256;x-amz-date, Signature=df8a2df04aea3cec93826f42a38e55a13f74b63680fada05d5203cb05df9fbef"))
            .insert_header(("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
            .insert_header(("x-amz-checksum-mode", "ENABLED"))
            .insert_header(("range", "bytes=0-2047"))
            .insert_header(("x-amz-date", "20251118T135750Z"))
            .insert_header(("host", "c0f16bdf2fc8.ngrok-free.app"))
            .to_http_request();

        assert!(unsigned(&request).is_empty());
    }

    // Presigned URL signed over host;x-amz-acl (same as presigned_put).
    // x-amz-content-sha256 is tolerated unsigned, any other x-amz- header is not.
    #[test]
    fn unsigned_amz_headers_are_reported_with_presigned_url() {
        let uri = "/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl";

        let request = TestRequest::put()
            .uri(uri)
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
            .insert_header(("x-amz-content-sha256", "UNSIGNED-PAYLOAD"))
            .to_http_request();

        assert!(unsigned(&request).is_empty());

        let request = TestRequest::put()
            .uri(uri)
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
            .insert_header(("x-amz-tagging", "owner=attacker"))
            .to_http_request();

        assert_eq!(unsigned(&request), vec!["x-amz-tagging".to_string()]);
    }

    // Same request as multiple_signed_headers, with the signed
    // x-amz-checksum-mode header sent twice. The signature covered one
    // value; the canonical request now carries both, so it no longer
    // matches, whichever occurrence carries the signed value.
    #[test]
    fn a_signed_header_sent_twice_invalidates_the_signature() {
        let uri =
            "/upstream/drive-media-storage/item/969fd250-d647-48d7-a0b9-705f2cf4069c/test.txt";
        let now = to_utc_datetime("20251118T135750Z");

        for (first, second) in [("ENABLED", "DISABLED"), ("DISABLED", "ENABLED")] {
            let request = TestRequest::get()
                .uri(uri)
                .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251118/eu-west-1/s3/aws4_request, SignedHeaders=host;range;x-amz-checksum-mode;x-amz-content-sha256;x-amz-date, Signature=df8a2df04aea3cec93826f42a38e55a13f74b63680fada05d5203cb05df9fbef"))
                .insert_header(("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
                .append_header(("x-amz-checksum-mode", first))
                .append_header(("x-amz-checksum-mode", second))
                .insert_header(("range", "bytes=0-2047"))
                .insert_header(("x-amz-date", "20251118T135750Z"))
                .insert_header(("host", "c0f16bdf2fc8.ngrok-free.app"))
                .to_http_request();

            assert!(
                !is_signature_valid_with_date(&request, &config(), now),
                "duplicated header ({}, {}) must not validate",
                first,
                second
            );
        }
    }

    #[test]
    fn put_image_and_authorization_header() {
        let uri = "/upstream/coucou/image";

        let request = TestRequest::put()
            .uri(uri)
            .insert_header(("x-amz-checksum-crc32", "8Lrrxw=="))
            .insert_header(("x-amz-content-sha256", "110812f67fa1e1f0117f6f3d70241c1a42a7b07711a93c2477cc516d9042f9db"))
            .insert_header(("x-amz-date", "20251201T073220Z"))
            .insert_header(("x-amz-sdk-checksum-algorithm", "CRC32"))
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251201/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-checksum-crc32;x-amz-content-sha256;x-amz-date;x-amz-sdk-checksum-algorithm, Signature=3d6ec6fbb42c50e044607308f04b11d8d98fd402c9ccf9f997d172251b819a74"))
            .insert_header(("host", "localhost:4444"))
            .to_http_request();

        let now = to_utc_datetime("20251201T073220Z");

        assert!(is_signature_valid_with_date(&request, &config(), now));
    }

    #[test]
    fn put_image_with_space_in_name_and_authorization_header() {
        let uri = "/upstream/coucou/une%20image";

        let request = TestRequest::put()
            .uri(uri)
            .insert_header(("x-amz-checksum-crc32", "8Lrrxw=="))
            .insert_header(("x-amz-content-sha256", "110812f67fa1e1f0117f6f3d70241c1a42a7b07711a93c2477cc516d9042f9db"))
            .insert_header(("x-amz-date", "20251201T073226Z"))
            .insert_header(("x-amz-sdk-checksum-algorithm", "CRC32"))
            .insert_header(("authorization", "AWS4-HMAC-SHA256 Credential=an_access_key/20251201/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-checksum-crc32;x-amz-content-sha256;x-amz-date;x-amz-sdk-checksum-algorithm, Signature=846cd81b55eede5c7dfce5523f968997ec99e6b7ff963334ae5fadfee7df6ce1"))
            .insert_header(("host", "localhost:4444"))
            .to_http_request();

        let now = to_utc_datetime("20251201T073226Z");

        assert!(is_signature_valid_with_date(&request, &config(), now));
    }

    const NOW: &str = "20251113T155445Z";

    fn presigned_is_valid(query: &str) -> bool {
        let request = TestRequest::put()
            .uri(&format!("/upstream/bucket/key?{}", query))
            .insert_header(("host", "localhost:4444"))
            .to_http_request();

        is_signature_valid_with_date(&request, &config(), to_utc_datetime(NOW))
    }

    // Signature computed by the SigV4 specification over the canonical query
    // p=a%20b&q=~&uploads=, as an SDK signs it.
    #[test]
    fn a_presigned_url_validates_with_the_other_pairs_as_sent() {
        assert!(presigned_is_valid(
            "uploads&p=a%20b&&q=%7E&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&X-Amz-Date=20251113T155445Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=86c632cb4577dc8fb25033a3684d3b4036c56f17765ed7ab3414d4d21b6e9352"
        ));
    }

    fn authorization_is_valid(authorization: &str, date: Option<&str>) -> bool {
        let mut request = TestRequest::get()
            .uri("/upstream/bucket/key")
            .insert_header(("host", "localhost:4444"))
            .insert_header(("authorization", authorization));
        if let Some(date) = date {
            request = request.insert_header(("x-amz-date", date));
        }

        is_signature_valid_with_date(&request.to_http_request(), &config(), to_utc_datetime(NOW))
    }

    #[test]
    fn a_missing_or_unreadable_date_does_not_validate() {
        assert!(!presigned_is_valid(
            "x-amz-signature=abc&x-amz-signedheaders=host"
        ));
        assert!(!presigned_is_valid(
            "x-amz-signature=abc&x-amz-signedheaders=host&x-amz-date=yesterday"
        ));
        assert!(!authorization_is_valid(
            "AWS4-HMAC-SHA256 Credential=an_access_key/20251113/eu-west-1/s3/aws4_request, SignedHeaders=host, Signature=abc",
            None
        ));
    }

    #[test]
    fn missing_signed_headers_do_not_validate() {
        assert!(!presigned_is_valid(
            "x-amz-signature=abc&x-amz-date=20251113T155445Z"
        ));
        assert!(!authorization_is_valid(
            "AWS4-HMAC-SHA256 Credential=an_access_key/20251113/eu-west-1/s3/aws4_request, Signature=abc",
            Some(NOW)
        ));
    }

    #[test]
    fn an_expiry_beyond_the_calendar_does_not_validate() {
        assert!(!presigned_is_valid(
            "x-amz-signature=abc&x-amz-signedheaders=host&x-amz-date=20251113T155445Z&x-amz-expires=18446744073709551615"
        ));
    }

    #[test]
    fn a_signed_name_that_cannot_be_a_header_does_not_validate() {
        assert!(!presigned_is_valid(
            "x-amz-signature=abc&x-amz-date=20251113T155445Z&x-amz-signedheaders=a%20b&a%20b=1"
        ));
    }

    #[test]
    fn a_signed_value_that_cannot_be_a_header_does_not_validate() {
        assert!(!presigned_is_valid(
            "x-amz-signature=abc&x-amz-date=20251113T155445Z&x-amz-signedheaders=nul&nul=%00"
        ));
    }
}
