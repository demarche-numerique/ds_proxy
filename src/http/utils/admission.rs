use actix_web::HttpRequest;
use actix_web::http::Method;
use chrono::{DateTime, Utc};

use crate::config::HttpConfig;
use crate::http::utils::flavor::{Flavor, Routed, route};
use crate::http::utils::presigned::TempUrl;
use crate::http::utils::query::Query;
use crate::http::utils::verify_signature::{Verified, unsigned_amz_headers, verify};
use crate::s3_config::S3Config;
use crate::upstream_url::UpstreamUrl;

/// What the proxy settled about a request before relaying it: where it
/// goes, and on what credential. Only `admit` builds one, and what follows
/// reads it instead of the request and the configuration: the handlers to
/// relay and sign, the write-once guard to time its lock.
#[derive(Debug, Clone)]
pub struct Admitted {
    upstream: UpstreamUrl,
    storage: Storage,
}

/// The storage a request is relayed to, with what that storage needs.
#[derive(Debug, Clone)]
pub(crate) enum Storage {
    /// Relayed as is: Swift authenticates it. Its TempURL, if it has one.
    Swift { temp_url: Option<TempUrl> },
    /// Relayed signed with the proxy's credentials, but a preflight.
    S3 {
        config: S3Config,
        signature: S3Signature,
    },
}

/// What the proxy knows of the signature of a request relayed to S3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum S3Signature {
    /// A CORS preflight carries no credential by design: nothing checked
    /// it, so it must not be signed.
    Preflight,
    /// The signature check is bypassed.
    Unchecked,
    Checked(Verified),
}

impl Admitted {
    pub fn upstream(&self) -> &UpstreamUrl {
        &self.upstream
    }

    pub fn flavor(&self) -> Flavor {
        match self.storage {
            Storage::Swift { .. } => Flavor::Swift,
            Storage::S3 { .. } => Flavor::S3,
        }
    }

    pub(crate) fn storage(&self) -> &Storage {
        &self.storage
    }

    #[cfg(test)]
    pub(crate) fn s3_presigned(until: DateTime<Utc>) -> Self {
        Admitted {
            upstream: crate::upstream_url::tests::upstream_url(
                "https://upstream.com/",
                "/upstream/bucket/key",
            ),
            storage: Storage::S3 {
                config: tests::s3_config(),
                signature: S3Signature::Checked(Verified::Presigned { until }),
            },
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
    let upstream = |base| UpstreamUrl::new(base, request.uri().path(), &query);

    // Only S3-flavored requests are signature-checked; Swift requests
    // delegate auth to the upstream.
    match route(&config.storages, request, &query) {
        Routed::Swift(swift) => Ok(Admitted {
            upstream: upstream(&swift.base_url),
            storage: Storage::Swift {
                temp_url: TempUrl::read(&query),
            },
        }),
        Routed::S3(s3) => {
            let signature = if request.method() == Method::OPTIONS {
                S3Signature::Preflight
            } else if !config.write_once.checks_s3_signature() {
                S3Signature::Unchecked
            } else {
                let verified =
                    verify(request, &query, &s3.config, now).ok_or(Refusal::InvalidSignature)?;

                // The signature only vouches for the headers the client
                // signed. Every other x-amz- header would be re-signed by
                // the proxy with its own credentials, so refuse them like
                // S3 does.
                let unsigned = unsigned_amz_headers(request, &query);
                if !unsigned.is_empty() {
                    return Err(Refusal::UnsignedHeaders(unsigned));
                }

                S3Signature::Checked(verified)
            };

            Ok(Admitted {
                upstream: upstream(&s3.base_url),
                storage: Storage::S3 {
                    config: s3.config.clone(),
                    signature,
                },
            })
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::tests::{base_url, default_config};
    use crate::config::{S3Storage, Storages, SwiftStorage, WriteOnce};
    use actix_web::test::TestRequest;
    use aws_credential_types::Credentials;
    use chrono::NaiveDateTime;

    const PRESIGNED_PUT: &str = "/upstream/drive-media-storage/item/2b5a76ad-4bfb-4f32-9b6d-ebdd999d3711/test.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-signature=1695606b1548dc5e8819c3a0276951ac12fb3ef58861d3f31d05c8359a06b1ef&x-amz-credential=an_access_key%2F20251113%2Feu-west-1%2Fs3%2Faws4_request&x-amz-date=20251113T155445Z&x-amz-expires=60&x-amz-signedheaders=host%3Bx-amz-acl";

    fn at(s: &str) -> DateTime<Utc> {
        let naive = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%SZ").unwrap();
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
    }

    pub(crate) fn s3_config() -> S3Config {
        S3Config::new(
            Credentials::new("an_access_key", "a_secret_key", None, None, "test"),
            "eu-west-1".to_string(),
            None,
        )
    }

    fn s3_storage() -> S3Storage {
        S3Storage {
            base_url: base_url("https://upstream.com/"),
            config: s3_config(),
        }
    }

    fn checking_config() -> HttpConfig {
        let mut config = default_config("https://upstream.com/");
        config.storages = Storages::S3(s3_storage());
        config
    }

    fn presigned_put() -> TestRequest {
        TestRequest::put()
            .uri(PRESIGNED_PUT)
            .insert_header(("host", "localhost:4444"))
            .insert_header(("x-amz-acl", "private"))
    }

    fn s3_signature(admitted: &Admitted) -> S3Signature {
        match admitted.storage() {
            Storage::S3 { signature, .. } => *signature,
            Storage::Swift { .. } => panic!("admitted to Swift"),
        }
    }

    #[test]
    fn a_checked_request_carries_the_expiry_its_signature_was_accepted_for() {
        let admitted = admit(
            &presigned_put().to_http_request(),
            &checking_config(),
            at("20251113T155445Z"),
        )
        .unwrap();

        assert_eq!(
            s3_signature(&admitted),
            S3Signature::Checked(Verified::Presigned {
                until: at("20251113T155545Z")
            })
        );
        assert_eq!(
            admitted.upstream().as_received(),
            format!(
                "https://upstream.com{}",
                &PRESIGNED_PUT["/upstream".len()..]
            )
        );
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

        assert_eq!(s3_signature(&admitted), S3Signature::Unchecked);
    }

    #[test]
    fn a_header_listed_as_signed_that_the_signature_does_not_cover_is_refused() {
        let now = at("20251113T155445Z");
        let listing = |name: &str| {
            TestRequest::put()
                .uri(&format!(
                    "{PRESIGNED_PUT}&x-amz-signedheaders=host%3Bx-amz-acl%3B{name}"
                ))
                .insert_header(("host", "localhost:4444"))
                .insert_header(("x-amz-acl", "private"))
        };

        for name in ["x-amz-user-agent", "x-amz-checksum-mode", "user-agent"] {
            let sent = listing(name)
                .insert_header((name, "anything"))
                .to_http_request();

            assert_eq!(
                admit(&sent, &checking_config(), now).unwrap_err(),
                Refusal::InvalidSignature,
                "{name}"
            );
        }

        let absent = listing("x-amz-meta-absent").to_http_request();
        assert_eq!(
            admit(&absent, &checking_config(), now).unwrap_err(),
            Refusal::InvalidSignature
        );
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
        dual.storages = Storages::Dual {
            s3: s3_storage(),
            swift: SwiftStorage {
                base_url: base_url("https://swift.example/"),
            },
        };

        for config in [
            checking_config(),
            dual,
            default_config("https://upstream.com/"),
        ] {
            assert_eq!(
                admit(&request, &config, now).unwrap_err(),
                Refusal::DisguisedSignatureName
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
            admit(&other_object, &checking_config(), now).unwrap_err(),
            Refusal::InvalidSignature
        );

        let unsigned_header = presigned_put()
            .insert_header(("x-amz-tagging", "owner=someone"))
            .to_http_request();
        assert_eq!(
            admit(&unsigned_header, &checking_config(), now).unwrap_err(),
            Refusal::UnsignedHeaders(vec!["x-amz-tagging".to_string()])
        );
    }

    #[test]
    fn a_preflight_is_admitted_unchecked_and_marked() {
        let preflight = TestRequest::default()
            .method(Method::OPTIONS)
            .uri("/upstream/bucket/key")
            .to_http_request();

        let admitted = admit(&preflight, &checking_config(), at("20251113T155445Z")).unwrap();

        assert_eq!(s3_signature(&admitted), S3Signature::Preflight);
    }

    #[test]
    fn a_swift_request_carries_its_tempurl() {
        let config = default_config("https://upstream.com/");
        let now = at("20251113T155445Z");
        let admit = |uri: &str| {
            admit(&TestRequest::put().uri(uri).to_http_request(), &config, now).unwrap()
        };

        assert!(matches!(
            admit("/upstream/c/o?temp_url_sig=abc&temp_url_expires=1700000000").storage(),
            Storage::Swift { temp_url: Some(_) }
        ));
        assert!(matches!(
            admit("/upstream/c/o").storage(),
            Storage::Swift { temp_url: None }
        ));
    }
}
