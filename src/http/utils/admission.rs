use actix_web::HttpRequest;
use actix_web::http::Method;
use chrono::{DateTime, Utc};

use crate::config::HttpConfig;
use crate::http::utils::flavor::{Flavor, flavor};
use crate::http::utils::verify_signature::{
    is_presigned, is_signature_valid_with_date, s3_expires_at, unsigned_amz_headers,
};

/// What the proxy settled about a request before relaying it. Only `admit`
/// builds one, and what follows reads it instead of the request: the handlers
/// to route and sign, the write-once guard to time its lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    flavor: Flavor,
    preflight: bool,
    s3_presigned: bool,
    s3_expires_at: Option<DateTime<Utc>>,
}

impl Admitted {
    pub fn flavor(&self) -> Flavor {
        self.flavor
    }

    /// A CORS preflight carries no credential by design: nothing checked
    /// it, so it must not be signed.
    pub fn is_preflight(&self) -> bool {
        self.preflight
    }

    /// Whether the signature check read the request as a presigned URL.
    pub fn is_s3_presigned(&self) -> bool {
        self.s3_presigned
    }

    pub fn s3_expires_at(&self) -> Option<DateTime<Utc>> {
        self.s3_expires_at
    }
}

#[cfg(kani)]
impl Admitted {
    pub(super) fn any_s3_expiring_at(s3_expires_at: Option<DateTime<Utc>>) -> Self {
        Admitted {
            flavor: Flavor::S3,
            preflight: kani::any(),
            s3_presigned: kani::any(),
            s3_expires_at,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    InvalidSignature,
    UnsignedHeaders(Vec<String>),
}

pub fn admit(
    request: &HttpRequest,
    config: &HttpConfig,
    now: DateTime<Utc>,
) -> Result<Admitted, Refusal> {
    let admitted = Admitted {
        flavor: flavor(config, request),
        preflight: request.method() == Method::OPTIONS,
        s3_presigned: is_presigned(request),
        s3_expires_at: s3_expires_at(request),
    };

    // Only S3-flavored requests are signature-checked; Swift requests
    // delegate auth to the upstream.
    if admitted.flavor == Flavor::S3
        && !admitted.preflight
        && let Some(s3_config) = &config.s3_config
        && !s3_config.bypass_signature_check
    {
        if !is_signature_valid_with_date(request, s3_config, now) {
            return Err(Refusal::InvalidSignature);
        }

        // The signature only vouches for the headers the client signed.
        // Every other x-amz- header would be re-signed by the proxy with
        // its own credentials, so refuse them like S3 does.
        let unsigned = unsigned_amz_headers(request);
        if !unsigned.is_empty() {
            return Err(Refusal::UnsignedHeaders(unsigned));
        }
    }

    Ok(admitted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::default_config;
    use crate::s3_config::S3Config;
    use actix_web::test::TestRequest;
    use aws_credential_types::Credentials;
    use chrono::NaiveDateTime;

    const PRESIGNED_PUT: &str = "/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl";

    fn at(s: &str) -> DateTime<Utc> {
        let naive = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%SZ").unwrap();
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
    }

    fn checking_config() -> HttpConfig {
        let mut config = default_config("https://upstream.com/");
        config.s3_config = Some(S3Config::new(
            Credentials::new("an_access_key", "a_secret_key", None, None, "test"),
            "eu-west-1".to_string(),
            false,
            None,
        ));
        config
    }

    fn presigned_put() -> TestRequest {
        TestRequest::put()
            .uri(PRESIGNED_PUT)
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
    }

    #[test]
    fn a_checked_request_carries_the_expiry_its_signature_was_accepted_for() {
        let admitted = admit(
            &presigned_put().to_http_request(),
            &checking_config(),
            at("20251113T155445Z"),
        )
        .unwrap();

        assert_eq!(admitted.flavor(), Flavor::S3);
        assert!(!admitted.is_preflight());
        assert_eq!(admitted.s3_expires_at(), Some(at("20251113T155545Z")));
    }

    #[test]
    fn a_request_that_fails_the_check_is_not_admitted() {
        let now = at("20251113T155445Z");

        let other_object = TestRequest::put()
            .uri(&PRESIGNED_PUT.replace("test.txt", "other.txt"))
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
            .to_http_request();
        assert_eq!(
            admit(&other_object, &checking_config(), now),
            Err(Refusal::InvalidSignature)
        );

        let unsigned_header = presigned_put()
            .insert_header(("x-amz-tagging", "owner=someone"))
            .to_http_request();
        assert_eq!(
            admit(&unsigned_header, &checking_config(), now),
            Err(Refusal::UnsignedHeaders(vec!["x-amz-tagging".to_string()]))
        );
    }

    #[test]
    fn a_preflight_is_admitted_unchecked_and_marked() {
        let preflight = TestRequest::default()
            .method(Method::OPTIONS)
            .uri("/upstream/bucket/key")
            .to_http_request();

        let admitted = admit(&preflight, &checking_config(), at("20251113T155445Z")).unwrap();

        assert_eq!(admitted.flavor(), Flavor::S3);
        assert!(admitted.is_preflight());
    }
}
