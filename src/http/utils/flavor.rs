use actix_web::HttpRequest;

use crate::config::{S3Storage, Storages, SwiftStorage};
use crate::http::utils::query::Query;

/// Which storage API a given request speaks.
///
/// The proxy can serve S3 and Swift backends at the same time (dual mode). For
/// each request we need to tell them apart: S3 clients authenticate with AWS
/// SigV4 (either an `Authorization: AWS4-HMAC-SHA256 …` header or a presigned
/// URL carrying an `x-amz-signature` query param). Anything else — Swift token
/// auth, Swift TempURL, or no auth at all — is treated as Swift, whose auth is
/// delegated to the upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    S3,
    Swift,
}

/// Detect whether a request carries an S3 SigV4 signature.
///
/// Note: SigV2 presigned URLs (`AWSAccessKeyId`/`Signature`/`Expires`) are not
/// supported and are therefore seen as Swift.
///
/// A presigned URL is recognised as the signature check reads it, on the
/// same `Query`: what is routed to S3 is what the check sees as signed.
pub fn detect_flavor(req: &HttpRequest, query: &Query) -> Flavor {
    let signed_header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256"));

    if signed_header || query.s3_param("x-amz-signature").is_some() {
        Flavor::S3
    } else {
        Flavor::Swift
    }
}

/// The storage a request is relayed to.
pub(crate) enum Routed<'a> {
    S3(&'a S3Storage),
    Swift(&'a SwiftStorage),
}

/// Which storage a request goes to, decided once, when it is admitted.
/// Per-request detection only happens in dual mode; in single mode every
/// request goes to the configured storage, so unsigned clients keep working
/// as before.
pub(crate) fn route<'a>(storages: &'a Storages, req: &HttpRequest, query: &Query) -> Routed<'a> {
    match storages {
        Storages::S3(s3) => Routed::S3(s3),
        Storages::Swift(swift) => Routed::Swift(swift),
        Storages::Dual { s3, swift } => match detect_flavor(req, query) {
            Flavor::S3 => Routed::S3(s3),
            Flavor::Swift => Routed::Swift(swift),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    fn detect(req: &HttpRequest) -> Flavor {
        detect_flavor(req, &Query::read(req.uri().query()).unwrap())
    }

    #[test]
    fn authorization_header_is_s3() {
        let req = TestRequest::get()
            .uri("/upstream/bucket/key")
            .insert_header((
                "authorization",
                "AWS4-HMAC-SHA256 Credential=key/20251130/eu-west-1/s3/aws4_request, \
                 SignedHeaders=host;x-amz-date, Signature=deadbeef",
            ))
            .to_http_request();

        assert_eq!(detect(&req), Flavor::S3);
    }

    #[test]
    fn presigned_query_param_is_s3() {
        let req = TestRequest::put()
            .uri("/upstream/bucket/key?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=abc123")
            .to_http_request();

        assert_eq!(detect(&req), Flavor::S3);
    }

    #[test]
    fn presigned_query_param_is_case_insensitive() {
        let req = TestRequest::put()
            .uri("/upstream/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc123")
            .to_http_request();

        assert_eq!(detect(&req), Flavor::S3);
    }

    #[test]
    fn swift_token_is_swift() {
        let req = TestRequest::get()
            .uri("/upstream/v1/AUTH_project/container/object")
            .insert_header(("x-auth-token", "gAAAAABmtoken"))
            .to_http_request();

        assert_eq!(detect(&req), Flavor::Swift);
    }

    #[test]
    fn swift_tempurl_is_swift() {
        let req = TestRequest::get()
            .uri("/upstream/v1/AUTH_project/container/object?temp_url_sig=abcdef&temp_url_expires=1700000000")
            .to_http_request();

        assert_eq!(detect(&req), Flavor::Swift);
    }

    #[test]
    fn unsigned_request_is_swift() {
        let req = TestRequest::get()
            .uri("/upstream/bucket/key")
            .to_http_request();

        assert_eq!(detect(&req), Flavor::Swift);
    }

    // A SigV2 presigned URL is not S3-signed as far as this proxy is concerned.
    #[test]
    fn sigv2_presigned_is_swift() {
        let req = TestRequest::get()
            .uri("/upstream/bucket/key?AWSAccessKeyId=key&Signature=abc%3D&Expires=1700000000")
            .to_http_request();

        assert_eq!(detect(&req), Flavor::Swift);
    }

    // A value is not a name: only a parameter named x-amz-signature makes
    // a presigned URL.
    #[test]
    fn a_tempurl_that_mentions_a_signature_name_is_swift() {
        let req = TestRequest::get()
            .uri("/upstream/v1/AUTH_project/container/object?temp_url_sig=abcdef&temp_url_expires=1700000000&filename=x-amz-signature.pdf")
            .to_http_request();

        assert_eq!(detect(&req), Flavor::Swift);
    }
}
