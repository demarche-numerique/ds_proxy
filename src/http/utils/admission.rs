use actix_web::HttpRequest;
use actix_web::http::Method;
use chrono::{DateTime, Utc};

use crate::config::HttpConfig;
use crate::http::utils::flavor::{Flavor, flavor};
use crate::http::utils::query::Query;
use crate::http::utils::verify_signature::{Verified, unsigned_amz_headers, verify};

/// What the proxy settled about a request before relaying it. Only `admit`
/// builds one, and what follows reads it instead of the request: the handlers
/// to route and sign, the write-once guard to time its lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    flavor: Flavor,
    preflight: bool,
    s3_presigned_until: Option<DateTime<Utc>>,
    query: Query,
}

impl Admitted {
    /// The query of the request, read once.
    pub fn query(&self) -> &Query {
        &self.query
    }

    pub fn flavor(&self) -> Flavor {
        self.flavor
    }

    /// A CORS preflight carries no credential by design: nothing checked
    /// it, so it must not be signed.
    pub fn is_preflight(&self) -> bool {
        self.preflight
    }

    /// When the S3 presigned URL of the request stops being accepted. Only
    /// a presigned URL whose signature validated has one.
    pub fn s3_presigned_until(&self) -> Option<DateTime<Utc>> {
        self.s3_presigned_until
    }

    #[cfg(test)]
    pub(crate) fn s3_presigned(until: DateTime<Utc>, query: &str) -> Self {
        Admitted {
            flavor: Flavor::S3,
            preflight: false,
            s3_presigned_until: Some(until),
            query: Query::read(Some(query)).unwrap(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    DisguisedSignatureName,
    InvalidSignature,
    UnsignedHeaders(Vec<String>),
}

pub fn admit(
    request: &HttpRequest,
    config: &HttpConfig,
    now: DateTime<Utc>,
) -> Result<Admitted, Refusal> {
    let query = Query::read(request.uri().query()).map_err(|_| Refusal::DisguisedSignatureName)?;

    let mut admitted = Admitted {
        flavor: flavor(config, request, &query),
        preflight: request.method() == Method::OPTIONS,
        s3_presigned_until: None,
        query,
    };

    // Only S3-flavored requests are signature-checked; Swift requests
    // delegate auth to the upstream.
    if admitted.flavor == Flavor::S3
        && !admitted.preflight
        && let Some(s3_config) = &config.s3_config
        && config.write_once.checks_s3_signature()
    {
        match verify(request, &admitted.query, s3_config, now) {
            None => return Err(Refusal::InvalidSignature),
            Some(Verified::Presigned { until }) => admitted.s3_presigned_until = Some(until),
            Some(Verified::Header) => (),
        }

        // The signature only vouches for the headers the client signed.
        // Every other x-amz- header would be re-signed by the proxy with
        // its own credentials, so refuse them like S3 does.
        let unsigned = unsigned_amz_headers(request, &admitted.query);
        if !unsigned.is_empty() {
            return Err(Refusal::UnsignedHeaders(unsigned));
        }
    }

    Ok(admitted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WriteOnce;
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
        assert_eq!(admitted.s3_presigned_until(), Some(at("20251113T155545Z")));
    }

    // Only a signature that validated makes a presigned URL: a request
    // nothing checked has none, whatever its query carries.
    #[test]
    fn an_unchecked_request_is_never_presigned() {
        let mut config = checking_config();
        config.write_once = WriteOnce::Off {
            bypass_s3_signature_check: true,
        };

        let admitted = admit(
            &presigned_put().to_http_request(),
            &config,
            at("20251113T155445Z"),
        )
        .unwrap();

        assert_eq!(admitted.flavor(), Flavor::S3);
        assert_eq!(admitted.s3_presigned_until(), None);
    }

    // Whatever storage it is for: nothing is checked, routed or locked on
    // a query that would not read the same everywhere.
    #[test]
    fn an_encoded_signature_name_is_refused() {
        let request = TestRequest::put()
            .uri(&PRESIGNED_PUT.replace("x-amz-signature", "x-amz%2Dsignature"))
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
            .to_http_request();
        let now = at("20251113T155445Z");

        let mut dual = checking_config();
        dual.dual = true;
        dual.swift_upstream_base_url = dual.s3_upstream_base_url.clone();

        for config in [
            checking_config(),
            dual,
            default_config("https://upstream.com/"),
        ] {
            assert_eq!(
                admit(&request, &config, now),
                Err(Refusal::DisguisedSignatureName)
            );
        }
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
