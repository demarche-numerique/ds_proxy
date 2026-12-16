//! Presigned S3 URLs and Swift TempURLs carry their credential in the query
//! string. That is what makes a request user-facing, and what the write-once
//! guard keys on.
//!
//! An S3 presigned URL is what the signature check read as one. A TempURL is
//! read here, its keys percent-decoded and lowercased as Swift reads them: a
//! spelling that Swift accepts must be seen here too.

use chrono::{DateTime, NaiveDateTime, Utc};
use std::time::Duration;
use url::form_urlencoded;

use crate::http::utils::admission::Admitted;
use crate::http::utils::flavor::Flavor;
use crate::http::utils::verify_signature::SIGNATURE_GRACE;
use crate::write_once_service::DEFAULT_LOCK_DURATION;

const TEMP_URL_KEYS: [&str; 2] = ["temp_url_sig", "temp_url_expires"];

/// Longest lock ever taken, so that a credential with an absurd expiry
/// cannot make Redis refuse the SET. A year is far beyond the seven days
/// AWS allows a presigned URL to live.
const MAX_LOCK_DURATION: Duration = Duration::from_secs(365 * 24 * 3600);

pub struct PresignedQuery {
    temp_url: bool,
    // every value: Swift reads the first one
    swift_expiries: Vec<String>,
}

fn pairs(query: &str) -> impl Iterator<Item = (String, String)> {
    form_urlencoded::parse(query.as_bytes()).map(|(k, v)| (k.to_lowercase(), v.into_owned()))
}

impl PresignedQuery {
    pub fn parse(query: Option<&str>) -> Self {
        let query = query.unwrap_or_default();
        // A semicolon separates pairs too for Swift: Python's parse_qs,
        // which it reads a TempURL with, split on it before 3.9.2.
        let swift_pairs: Vec<(String, String)> = pairs(&query.replace(';', "&")).collect();

        PresignedQuery {
            temp_url: swift_pairs
                .iter()
                .any(|(key, _)| TEMP_URL_KEYS.contains(&key.as_str())),
            swift_expiries: swift_pairs
                .into_iter()
                .filter(|(key, _)| key == "temp_url_expires")
                .map(|(_, value)| value)
                .collect(),
        }
    }

    /// True when the request carries the credential of the storage it is
    /// routed to in its query: an S3 presigned URL as the signature check
    /// reads it, or a Swift TempURL signature or expiry.
    pub fn is_presigned(&self, admitted: &Admitted) -> bool {
        match admitted.flavor() {
            Flavor::S3 => admitted.is_s3_presigned(),
            Flavor::Swift => self.temp_url,
        }
    }

    /// How long a write-once lock must hold for this credential: until it
    /// can no longer be replayed, and never less than the default.
    ///
    /// Swift reads `temp_url_expires` with Python's `int()`, which takes
    /// spellings this parser does not: an expiry that cannot be read here
    /// may still be one Swift accepts, so it gets the longest lock. The
    /// lock is only kept if the upstream then accepts the write.
    ///
    /// The S3 expiry is not read here: it is the one the signature check
    /// read, handed over by `Admitted`.
    ///
    /// A query may read as both an S3 presigned URL and a TempURL. Only the
    /// storage the request is routed to sees it: its reading times the lock.
    pub fn lock_duration(&self, admitted: &Admitted, now: DateTime<Utc>) -> Duration {
        let left = match admitted.flavor() {
            Flavor::S3 => admitted.s3_expires_at().map(|end| remaining(end, now)),
            Flavor::Swift => self
                .swift_expiries
                .iter()
                .map(|value| match parse_swift_expiry(value) {
                    Some(end) => remaining(end, now),
                    None => MAX_LOCK_DURATION,
                })
                .max(),
        };

        left.unwrap_or_default()
            .max(DEFAULT_LOCK_DURATION)
            .min(MAX_LOCK_DURATION)
    }
}

/// Time left until `end`, extended by the clock skew the signature check
/// tolerates.
fn remaining(end: DateTime<Utc>, now: DateTime<Utc>) -> Duration {
    (end - now)
        .to_std()
        .map(|left| left + SIGNATURE_GRACE)
        .unwrap_or_default()
}

fn parse_swift_expiry(value: &str) -> Option<DateTime<Utc>> {
    if let Ok(timestamp) = value.parse::<i64>() {
        return DateTime::<Utc>::from_timestamp(timestamp, 0);
    }

    let naive = NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%SZ").ok()?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc))
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::http::utils::verify_signature::{expires_at, s3_date_is_valid};

    fn any_time() -> DateTime<Utc> {
        let time = DateTime::from_timestamp(kani::any(), 0);
        kani::assume(time.is_some());
        time.unwrap()
    }

    // from 1970 to 2242
    fn any_clock() -> DateTime<Utc> {
        let seconds: i64 = kani::any();
        kani::assume((0..1 << 33).contains(&seconds));
        DateTime::from_timestamp(seconds, 0).unwrap()
    }

    fn s3_lock(expiry: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Duration {
        let query = PresignedQuery {
            temp_url: false,
            swift_expiries: vec![],
        };

        query.lock_duration(&Admitted::any_s3_expiring_at(expiry), now)
    }

    #[kani::proof]
    #[kani::solver(kissat)]
    fn an_s3_lock_lasts_between_the_default_and_the_maximum() {
        let expiry = if kani::any() { Some(any_time()) } else { None };

        let lock = s3_lock(expiry, any_time());

        assert!(DEFAULT_LOCK_DURATION <= lock && lock <= MAX_LOCK_DURATION);
    }

    #[kani::proof]
    #[kani::solver(kissat)]
    fn an_s3_lock_outlives_the_acceptance_of_its_presigned_url() {
        let s3_date = any_clock();
        let expires_in = Duration::from_secs(kani::any::<u32>().into());
        let now = any_clock();
        let later = any_clock();
        kani::assume(now <= later);
        kani::assume(s3_date_is_valid(later, s3_date, Some(expires_in)));

        let lock = s3_lock(expires_at(s3_date, expires_in), now);

        assert!(lock == MAX_LOCK_DURATION || later <= now + lock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HttpConfig;
    use crate::config::tests::default_config;
    use crate::http::utils::admission::admit;
    use crate::s3_config::S3Config;
    use actix_web::test::TestRequest;
    use aws_credential_types::Credentials;

    fn presigned_for(config: &HttpConfig, query: &str) -> bool {
        let request = TestRequest::put()
            .uri(&format!("/upstream/bucket/key?{}", query))
            .to_http_request();
        let admitted = admit(&request, config, Utc::now()).unwrap();

        PresignedQuery::parse(request.uri().query()).is_presigned(&admitted)
    }

    // routed to Swift
    fn presigned(query: &str) -> bool {
        presigned_for(&default_config("https://upstream.com/"), query)
    }

    // routed to S3
    fn s3_presigned(query: &str) -> bool {
        presigned_for(&s3_config(), query)
    }

    #[test]
    fn s3_presigned_urls_are_detected() {
        assert!(s3_presigned(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=60&X-Amz-Signature=abc"
        ));
        assert!(s3_presigned("x-amz-expires=60&x-amz-signature=abc"));
        assert!(s3_presigned("X-Amz-Signature=abc"));
    }

    #[test]
    fn swift_tempurls_are_detected() {
        assert!(presigned("temp_url_sig=abc&temp_url_expires=1700000000"));
        assert!(presigned("temp_url_sig=abc"));
        assert!(presigned("temp_url_expires=1700000000"));
    }

    #[test]
    fn percent_encoded_key_spellings_are_detected() {
        assert!(s3_presigned("X-Amz%2DExpires=60&X-Amz-Signature=abc"));
        assert!(s3_presigned("X-Amz%2DSignature=abc&X-Amz%2DExpires=60"));
        assert!(presigned(
            "temp_url%5Fexpires=1700000000&temp_url%5Fsig=abc"
        ));
        assert!(presigned("%74emp_url_sig=abc"));
    }

    // A storage only honours its own credential: the other one's does not
    // make a request presigned.
    #[test]
    fn a_credential_counts_for_the_storage_the_request_is_routed_to() {
        assert!(!presigned("X-Amz-Expires=60&X-Amz-Signature=abc"));
        assert!(!s3_presigned(
            "temp_url_sig=abc&temp_url_expires=1700000000"
        ));
    }

    // Python's parse_qs, which Swift reads a TempURL with, also split a
    // query on semicolons before 3.9.2. The S3 signature check does not.
    #[test]
    fn keys_separated_by_semicolons_are_detected() {
        assert!(presigned(
            "filename=a;temp_url_sig=abc;temp_url_expires=1700000000"
        ));
        assert!(!s3_presigned("filename=a;x-amz-signature=abc"));
        assert_eq!(
            lock_duration(
                "filename=a;temp_url_sig=abc;temp_url_expires=1789120000",
                "20260911T074640Z"
            ),
            Duration::from_secs(2 * 3600 + 900)
        );
    }

    // Swift reads the expiry with Python's int(), which takes spellings
    // this parser does not, and reads the first occurrence. Whatever Swift
    // may have read, the lock must not be shorter.
    #[test]
    fn swift_lock_is_never_shorter_than_what_swift_may_read() {
        // 1789120000 is 2026-09-11T09:46:40Z; asked two hours earlier
        let now = "20260911T074640Z";

        assert_eq!(
            lock_duration(
                "temp_url_sig=abc&temp_url_expires=1789120000&temp_url_expires=1",
                now
            ),
            Duration::from_secs(2 * 3600 + 900)
        );
        assert_eq!(
            lock_duration(
                "temp_url_sig=abc&temp_url_expires=1&temp_url_expires=1789120000",
                now
            ),
            Duration::from_secs(2 * 3600 + 900)
        );
        for unreadable in ["%201789120000", "1_789_120_000", "never"] {
            assert_eq!(
                lock_duration(
                    &format!("temp_url_sig=abc&temp_url_expires={}", unreadable),
                    now
                ),
                MAX_LOCK_DURATION,
                "{}",
                unreadable
            );
        }
    }

    fn at(s: &str) -> DateTime<Utc> {
        let naive = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%SZ").unwrap();
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
    }

    // The lock of a request as the write-once guard times it, once the
    // request is admitted for a storage.
    fn lock_duration_for(config: &HttpConfig, query: &str, now: &str) -> Duration {
        let request = TestRequest::put()
            .uri(&format!("/upstream/bucket/key?{}", query))
            .to_http_request();
        let admitted = admit(&request, config, at(now)).unwrap();

        PresignedQuery::parse(request.uri().query()).lock_duration(&admitted, at(now))
    }

    // no S3 credentials: every request is a Swift one
    fn lock_duration(query: &str, now: &str) -> Duration {
        lock_duration_for(&default_config("https://upstream.com/"), query, now)
    }

    // every request is an S3 one, admitted unchecked
    fn s3_config() -> HttpConfig {
        let mut config = default_config("https://upstream.com/");
        config.s3_config = Some(S3Config::new(
            Credentials::new("an_access_key", "a_secret_key", None, None, "test"),
            "eu-west-1".to_string(),
            true,
            None,
        ));
        config
    }

    fn s3_lock_duration(query: &str, now: &str) -> Duration {
        lock_duration_for(&s3_config(), query, now)
    }

    #[test]
    fn a_query_that_reads_both_ways_is_timed_by_the_storage_that_sees_it() {
        // 1789120000 is 2026-09-11T09:46:40Z, two hours after `now`; the S3
        // reading holds for seven days
        let now = "20260911T074640Z";
        let query = "X-Amz-Date=20260911T074640Z&X-Amz-Expires=604800&X-Amz-Signature=abc\
                     &temp_url_sig=abc&temp_url_expires=1789120000";

        assert_eq!(
            s3_lock_duration(query, now),
            Duration::from_secs(604800 + 900)
        );
        assert_eq!(
            lock_duration(query, now),
            Duration::from_secs(2 * 3600 + 900)
        );
    }

    #[test]
    fn s3_lock_holds_until_expiry_plus_grace() {
        // valid for 7 days from 12:00, asked at 12:00 → 7 days + 15 min
        let query = "X-Amz-Date=20260918T120000Z&X-Amz-Expires=604800&X-Amz-Signature=abc";
        assert_eq!(
            s3_lock_duration(query, "20260918T120000Z"),
            Duration::from_secs(604800 + 900)
        );
        // asked one day in: six days + 15 min left
        assert_eq!(
            s3_lock_duration(query, "20260919T120000Z"),
            Duration::from_secs(518400 + 900)
        );
    }

    // The signature check does not split on semicolons: what follows one
    // is part of a value to it, and must not shorten the lock.
    #[test]
    fn s3_lock_holds_as_long_as_the_signature_check_accepts() {
        let now = "20260918T120000Z";
        let issued = "X-Amz-Date=20260918T120000Z&X-Amz-Expires=604800&X-Amz-Signature=abc";

        for added in [
            "&x-amz-checksum-mode=a;temp_url_expires=1",
            "&x-amz-checksum-mode=a;x-amz-expires=1",
            "&x-amz-checksum-mode=a;x-amz-date=20200101T000000Z",
            "&temp_url_expires=1",
        ] {
            assert_eq!(
                s3_lock_duration(&format!("{issued}{added}"), now),
                Duration::from_secs(604800 + 900),
                "{}",
                added
            );
        }
    }

    #[test]
    fn swift_lock_holds_until_expiry_plus_grace() {
        // 1789120000 is 2026-09-11T09:46:40Z; asked two hours earlier
        let query = "temp_url_sig=abc&temp_url_expires=1789120000";
        assert_eq!(
            lock_duration(query, "20260911T074640Z"),
            Duration::from_secs(2 * 3600 + 900)
        );

        let query = "temp_url_sig=abc&temp_url_expires=2026-09-11T09:46:40Z";
        assert_eq!(
            lock_duration(query, "20260911T074640Z"),
            Duration::from_secs(2 * 3600 + 900)
        );
    }

    #[test]
    fn short_or_unreadable_expiry_falls_back_to_the_default() {
        // 60 seconds left: the default hour is longer
        let query = "X-Amz-Date=20260918T120000Z&X-Amz-Expires=60&X-Amz-Signature=abc";
        assert_eq!(
            s3_lock_duration(query, "20260918T120000Z"),
            DEFAULT_LOCK_DURATION
        );
        // already expired
        assert_eq!(
            s3_lock_duration(query, "20260918T130000Z"),
            DEFAULT_LOCK_DURATION
        );
        // no expiry at all, or garbage
        assert_eq!(
            s3_lock_duration("X-Amz-Signature=abc", "20260918T120000Z"),
            DEFAULT_LOCK_DURATION
        );
        assert_eq!(
            s3_lock_duration(
                "X-Amz-Date=yesterday&X-Amz-Expires=soon&X-Amz-Signature=abc",
                "20260918T120000Z"
            ),
            DEFAULT_LOCK_DURATION
        );
    }

    #[test]
    fn absurd_expiry_is_capped() {
        let query = "temp_url_sig=abc&temp_url_expires=9999999999";
        assert_eq!(lock_duration(query, "20260918T120000Z"), MAX_LOCK_DURATION);
        let query = "temp_url_sig=abc&temp_url_expires=99999999999999999999";
        assert_eq!(lock_duration(query, "20260918T120000Z"), MAX_LOCK_DURATION);
    }

    #[test]
    fn absurd_s3_expiry_is_capped() {
        let query =
            "X-Amz-Date=20260918T120000Z&X-Amz-Expires=9000000000000000000&X-Amz-Signature=abc";
        assert_eq!(
            s3_lock_duration(query, "20260918T120000Z"),
            MAX_LOCK_DURATION
        );
    }

    #[test]
    fn application_requests_are_not_presigned() {
        for routed in [presigned, s3_presigned] {
            assert!(!routed(""));
            assert!(!routed("list-type=2&encoding-type=url"));
            assert!(!routed("partNumber=1&uploadId=abc"));
            // a value is not a key
            assert!(!routed("q=x-amz-signature"));
            assert!(!routed("q=temp_url_sig"));
        }
    }
}
