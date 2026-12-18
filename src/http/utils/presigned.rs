//! A temporary URL carries its credential in the query string: an S3
//! presigned URL or a Swift TempURL. That is what makes a request
//! user-facing, and what the write-once guard locks on.
//!
//! An S3 presigned URL is one whose signature validated, handed over by
//! `Admitted` with its expiry. A TempURL is read here, its keys
//! percent-decoded and lowercased as Swift reads them: a spelling that Swift
//! accepts must be seen here too.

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

/// How long the write-once lock of a request must hold: until its temporary
/// URL can no longer be replayed, and never less than the default. None for
/// a request that carries no temporary URL of the storage it is routed to:
/// it is not locked.
///
/// A query may read as both an S3 presigned URL and a TempURL. Only the
/// storage the request is routed to sees it: its reading times the lock.
pub fn lock_duration(
    admitted: &Admitted,
    query: Option<&str>,
    now: DateTime<Utc>,
) -> Option<Duration> {
    let left = match admitted.flavor() {
        Flavor::S3 => remaining(admitted.s3_presigned_until()?, now),
        Flavor::Swift => TempUrl::read(query)?.left(now),
    };

    Some(left.max(DEFAULT_LOCK_DURATION).min(MAX_LOCK_DURATION))
}

struct TempUrl {
    // every value: Swift reads the first one
    expiries: Vec<String>,
}

impl TempUrl {
    /// None when the query holds neither a TempURL signature nor an expiry.
    fn read(query: Option<&str>) -> Option<Self> {
        // A semicolon separates pairs too for Swift: Python's parse_qs,
        // which it reads a TempURL with, split on it before 3.9.2.
        let query = query.unwrap_or_default().replace(';', "&");
        let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
            .map(|(k, v)| (k.to_lowercase(), v.into_owned()))
            .filter(|(key, _)| TEMP_URL_KEYS.contains(&key.as_str()))
            .collect();

        if pairs.is_empty() {
            return None;
        }

        Some(TempUrl {
            expiries: pairs
                .into_iter()
                .filter(|(key, _)| key == "temp_url_expires")
                .map(|(_, value)| value)
                .collect(),
        })
    }

    /// Swift reads `temp_url_expires` with Python's `int()`, which takes
    /// spellings this parser does not: an expiry that cannot be read here
    /// may still be one Swift accepts, so it gets the longest lock. The
    /// lock is only kept if the upstream then accepts the write.
    fn left(&self, now: DateTime<Utc>) -> Duration {
        self.expiries
            .iter()
            .map(|value| match parse_swift_expiry(value) {
                Some(end) => remaining(end, now),
                None => MAX_LOCK_DURATION,
            })
            .max()
            .unwrap_or_default()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::default_config;
    use crate::http::utils::admission::admit;
    use actix_web::test::TestRequest;

    fn at(s: &str) -> DateTime<Utc> {
        let naive = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%SZ").unwrap();
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
    }

    // The lock of a request routed to Swift: without S3 credentials, every
    // request is.
    fn swift_lock(query: &str, now: &str) -> Option<Duration> {
        let request = TestRequest::put()
            .uri(&format!("/upstream/bucket/key?{}", query))
            .to_http_request();
        let admitted = admit(&request, &default_config("https://upstream.com/"), at(now)).unwrap();

        lock_duration(&admitted, request.uri().query(), at(now))
    }

    fn is_locked(query: &str) -> bool {
        swift_lock(query, "20260911T074640Z").is_some()
    }

    // The lock of a request routed to S3 whose presigned URL validated.
    // Its query is not read: `query` stands for whatever it carries.
    fn s3_lock(until: &str, query: &str, now: &str) -> Duration {
        lock_duration(&Admitted::s3_presigned(at(until)), Some(query), at(now)).unwrap()
    }

    #[test]
    fn swift_tempurls_are_locked() {
        assert!(is_locked("temp_url_sig=abc&temp_url_expires=1700000000"));
        assert!(is_locked("temp_url_sig=abc"));
        assert!(is_locked("temp_url_expires=1700000000"));
    }

    #[test]
    fn percent_encoded_key_spellings_are_locked() {
        assert!(is_locked(
            "temp_url%5Fexpires=1700000000&temp_url%5Fsig=abc"
        ));
        assert!(is_locked("%74emp_url_sig=abc"));
    }

    // A storage only honours its own credential: an S3 presigned URL does
    // not lock a request routed to Swift.
    #[test]
    fn a_credential_counts_for_the_storage_the_request_is_routed_to() {
        assert!(!is_locked("X-Amz-Expires=60&X-Amz-Signature=abc"));
    }

    // Python's parse_qs, which Swift reads a TempURL with, also split a
    // query on semicolons before 3.9.2.
    #[test]
    fn keys_separated_by_semicolons_are_locked() {
        assert_eq!(
            swift_lock(
                "filename=a;temp_url_sig=abc;temp_url_expires=1789120000",
                "20260911T074640Z"
            ),
            Some(Duration::from_secs(2 * 3600 + 900))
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
            swift_lock(
                "temp_url_sig=abc&temp_url_expires=1789120000&temp_url_expires=1",
                now
            ),
            Some(Duration::from_secs(2 * 3600 + 900))
        );
        assert_eq!(
            swift_lock(
                "temp_url_sig=abc&temp_url_expires=1&temp_url_expires=1789120000",
                now
            ),
            Some(Duration::from_secs(2 * 3600 + 900))
        );
        for unreadable in ["%201789120000", "1_789_120_000", "never"] {
            assert_eq!(
                swift_lock(
                    &format!("temp_url_sig=abc&temp_url_expires={}", unreadable),
                    now
                ),
                Some(MAX_LOCK_DURATION),
                "{}",
                unreadable
            );
        }
    }

    #[test]
    fn swift_lock_holds_until_expiry_plus_grace() {
        // 1789120000 is 2026-09-11T09:46:40Z; asked two hours earlier
        let query = "temp_url_sig=abc&temp_url_expires=1789120000";
        assert_eq!(
            swift_lock(query, "20260911T074640Z"),
            Some(Duration::from_secs(2 * 3600 + 900))
        );

        let query = "temp_url_sig=abc&temp_url_expires=2026-09-11T09:46:40Z";
        assert_eq!(
            swift_lock(query, "20260911T074640Z"),
            Some(Duration::from_secs(2 * 3600 + 900))
        );
    }

    #[test]
    fn s3_lock_holds_until_expiry_plus_grace() {
        // valid for 7 days from 12:00, asked at 12:00 → 7 days + 15 min
        assert_eq!(
            s3_lock("20260925T120000Z", "", "20260918T120000Z"),
            Duration::from_secs(604800 + 900)
        );
        // asked one day in: six days + 15 min left
        assert_eq!(
            s3_lock("20260925T120000Z", "", "20260919T120000Z"),
            Duration::from_secs(518400 + 900)
        );
    }

    // A query may read as a TempURL too. Only S3 sees the request: the
    // expiry its signature was accepted for times the lock.
    #[test]
    fn s3_lock_is_timed_by_the_presigned_url_alone() {
        for query in [
            "temp_url_sig=abc&temp_url_expires=1",
            "temp_url_sig=abc&temp_url_expires=9999999999",
            "x-amz-checksum-mode=a;temp_url_expires=1",
        ] {
            assert_eq!(
                s3_lock("20260925T120000Z", query, "20260918T120000Z"),
                Duration::from_secs(604800 + 900),
                "{}",
                query
            );
        }
    }

    #[test]
    fn a_short_or_passed_expiry_falls_back_to_the_default() {
        // 60 seconds left: the default hour is longer
        assert_eq!(
            s3_lock("20260918T120100Z", "", "20260918T120000Z"),
            DEFAULT_LOCK_DURATION
        );
        // already expired, still within the grace
        assert_eq!(
            s3_lock("20260918T120100Z", "", "20260918T121000Z"),
            DEFAULT_LOCK_DURATION
        );
        // a TempURL signature without an expiry
        assert_eq!(
            swift_lock("temp_url_sig=abc", "20260918T120000Z"),
            Some(DEFAULT_LOCK_DURATION)
        );
    }

    #[test]
    fn absurd_expiry_is_capped() {
        let query = "temp_url_sig=abc&temp_url_expires=9999999999";
        assert_eq!(
            swift_lock(query, "20260918T120000Z"),
            Some(MAX_LOCK_DURATION)
        );
        let query = "temp_url_sig=abc&temp_url_expires=99999999999999999999";
        assert_eq!(
            swift_lock(query, "20260918T120000Z"),
            Some(MAX_LOCK_DURATION)
        );
        assert_eq!(
            s3_lock("20360918T120000Z", "", "20260918T120000Z"),
            MAX_LOCK_DURATION
        );
    }

    #[test]
    fn application_requests_are_not_locked() {
        assert!(!is_locked(""));
        assert!(!is_locked("list-type=2&encoding-type=url"));
        assert!(!is_locked("partNumber=1&uploadId=abc"));
        // a value is not a key
        assert!(!is_locked("q=temp_url_sig"));
    }
}
