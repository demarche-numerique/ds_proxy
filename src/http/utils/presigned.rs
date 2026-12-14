//! Presigned S3 URLs and Swift TempURLs carry their credential in the query
//! string. That is what makes a request user-facing, and what the write-once
//! guard keys on.
//!
//! Keys are read percent-decoded and lowercased, the same way the signature
//! check and the upstream read them: a spelling that they accept must be
//! seen here too.

use chrono::{DateTime, NaiveDateTime, Utc};
use std::collections::HashMap;
use std::time::Duration;
use url::form_urlencoded;

use crate::http::utils::verify_signature::SIGNATURE_GRACE;
use crate::write_once_service::DEFAULT_LOCK_DURATION;

const PRESIGNED_KEYS: [&str; 4] = [
    "x-amz-signature",
    "x-amz-expires",
    "temp_url_sig",
    "temp_url_expires",
];

/// Longest lock ever taken, so that a credential with an absurd expiry
/// cannot make Redis refuse the SET. A year is far beyond the seven days
/// AWS allows a presigned URL to live.
const MAX_LOCK_DURATION: Duration = Duration::from_secs(365 * 24 * 3600);

pub struct PresignedQuery {
    presigned: bool,
    // the last value of each key, as the signature check reads them
    s3_params: HashMap<String, String>,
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
        // which it reads a TempURL with, split on it before 3.9.2. The
        // signature check does not split on it.
        let swift_pairs: Vec<(String, String)> = pairs(&query.replace(';', "&")).collect();

        PresignedQuery {
            presigned: swift_pairs
                .iter()
                .any(|(key, _)| PRESIGNED_KEYS.contains(&key.as_str())),
            s3_params: pairs(query).collect(),
            swift_expiries: swift_pairs
                .into_iter()
                .filter(|(key, _)| key == "temp_url_expires")
                .map(|(_, value)| value)
                .collect(),
        }
    }

    /// True when the query carries an S3 presigned signature/expiry or a
    /// Swift TempURL signature/expiry.
    pub fn is_presigned(&self) -> bool {
        self.presigned
    }

    /// How long a write-once lock must hold for this credential: until it
    /// can no longer be replayed, and never less than the default.
    ///
    /// Swift reads `temp_url_expires` with Python's `int()`, which takes
    /// spellings this parser does not: an expiry that cannot be read here
    /// may still be one Swift accepts, so it gets the longest lock. The
    /// lock is only kept if the upstream then accepts the write.
    pub fn lock_duration(&self, now: DateTime<Utc>) -> Duration {
        let swift = self
            .swift_expiries
            .iter()
            .map(|value| match parse_swift_expiry(value) {
                Some(end) => remaining(end, now),
                None => MAX_LOCK_DURATION,
            })
            .max();

        let s3 = self.s3_expires_at().map(|end| remaining(end, now));

        // A query may read as both: the lock outlives whichever lasts longer.
        swift
            .max(s3)
            .unwrap_or_default()
            .max(DEFAULT_LOCK_DURATION)
            .min(MAX_LOCK_DURATION)
    }

    /// S3 `x-amz-date + x-amz-expires`, if they can be read.
    fn s3_expires_at(&self) -> Option<DateTime<Utc>> {
        let date = self.s3_params.get("x-amz-date")?;
        let expires_in: u64 = self.s3_params.get("x-amz-expires")?.parse().ok()?;
        let naive = NaiveDateTime::parse_from_str(date, "%Y%m%dT%H%M%SZ").ok()?;
        let date = DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc);

        let end = i64::try_from(expires_in)
            .ok()
            .and_then(chrono::TimeDelta::try_seconds)
            .and_then(|delta| date.checked_add_signed(delta));
        Some(end.unwrap_or(DateTime::<Utc>::MAX_UTC))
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

    fn presigned(query: &str) -> bool {
        PresignedQuery::parse(Some(query)).is_presigned()
    }

    #[test]
    fn s3_presigned_urls_are_detected() {
        assert!(presigned(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=60&X-Amz-Signature=abc"
        ));
        assert!(presigned("x-amz-expires=60&x-amz-signature=abc"));
        assert!(presigned("X-Amz-Signature=abc"));
    }

    #[test]
    fn swift_tempurls_are_detected() {
        assert!(presigned("temp_url_sig=abc&temp_url_expires=1700000000"));
        assert!(presigned("temp_url_sig=abc"));
    }

    #[test]
    fn percent_encoded_key_spellings_are_detected() {
        assert!(presigned("X-Amz%2DExpires=60&X-Amz-Signature=abc"));
        assert!(presigned("X-Amz%2DSignature=abc&X-Amz%2DExpires=60"));
        assert!(presigned("x%2Damz%2Dexpires=60"));
        assert!(presigned(
            "temp_url%5Fexpires=1700000000&temp_url%5Fsig=abc"
        ));
        assert!(presigned("%74emp_url_sig=abc"));
    }

    // Python's parse_qs, which Swift reads a TempURL with, also split a
    // query on semicolons before 3.9.2.
    #[test]
    fn keys_separated_by_semicolons_are_detected() {
        assert!(presigned(
            "filename=a;temp_url_sig=abc;temp_url_expires=1700000000"
        ));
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

    fn lock_duration(query: &str, now: &str) -> Duration {
        PresignedQuery::parse(Some(query)).lock_duration(at(now))
    }

    #[test]
    fn s3_lock_holds_until_expiry_plus_grace() {
        // valid for 7 days from 12:00, asked at 12:00 → 7 days + 15 min
        let query = "X-Amz-Date=20260918T120000Z&X-Amz-Expires=604800&X-Amz-Signature=abc";
        assert_eq!(
            lock_duration(query, "20260918T120000Z"),
            Duration::from_secs(604800 + 900)
        );
        // asked one day in: six days + 15 min left
        assert_eq!(
            lock_duration(query, "20260919T120000Z"),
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
                lock_duration(&format!("{issued}{added}"), now),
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
            lock_duration(query, "20260918T120000Z"),
            DEFAULT_LOCK_DURATION
        );
        // already expired
        assert_eq!(
            lock_duration(query, "20260918T130000Z"),
            DEFAULT_LOCK_DURATION
        );
        // no expiry at all, or garbage
        assert_eq!(
            lock_duration("X-Amz-Signature=abc", "20260918T120000Z"),
            DEFAULT_LOCK_DURATION
        );
        assert_eq!(
            lock_duration(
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
        assert_eq!(lock_duration(query, "20260918T120000Z"), MAX_LOCK_DURATION);
    }

    #[test]
    fn application_requests_are_not_presigned() {
        assert!(!presigned(""));
        assert!(!PresignedQuery::parse(None).is_presigned());
        assert!(!presigned("list-type=2&encoding-type=url"));
        assert!(!presigned("partNumber=1&uploadId=abc"));
        // a value is not a key
        assert!(!presigned("q=x-amz-signature"));
    }
}
