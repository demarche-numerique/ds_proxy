#![no_main]

use actix_web::http::Uri;
use chrono::NaiveDateTime;
use ds_proxy::config::HttpConfig;
use ds_proxy::http::middlewares::normalized_path;
use ds_proxy::http::utils::admission::admit;
use ds_proxy::http::utils::flavor::detect_flavor;
use ds_proxy::http::utils::presigned::PresignedQuery;
use ds_proxy::keyring::Keyring;
use aws_credential_types::Credentials;
use ds_proxy::redis_config::RedisConfig;
use ds_proxy::s3_config::S3Config;
use ds_proxy::write_once_service::DEFAULT_LOCK_DURATION;
use ds_proxy_fuzz::{now, request};
use libfuzzer_sys::fuzz_target;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;
use url::{Url, form_urlencoded};

const ONE_YEAR: Duration = Duration::from_secs(365 * 24 * 3600);

// With S3 credentials every request is an S3 one, without them a Swift one.
// Either way it is admitted unchecked.
fn config(s3_config: Option<S3Config>) -> HttpConfig {
    HttpConfig {
        s3_upstream_base_url: Some(Url::parse("https://s3.example/").unwrap()),
        swift_upstream_base_url: Some(Url::parse("https://swift.example/").unwrap()),
        dual: false,
        keyring: Keyring::new(HashMap::new()),
        address: None,
        socket_path: None,
        local_encryption_directory: PathBuf::new(),
        s3_config,
        backend_connection_timeout: Duration::from_secs(1),
        write_once: true,
        redis_config: RedisConfig::default(),
        bypass_ssl_certificate_check: false,
    }
}

static S3_CONFIG: LazyLock<HttpConfig> = LazyLock::new(|| {
    config(Some(S3Config::new(
        Credentials::new("an_access_key", "a_secret_key", None, None, "fuzz"),
        "eu-west-1".to_string(),
        true,
        None,
    )))
});

static SWIFT_CONFIG: LazyLock<HttpConfig> = LazyLock::new(|| config(None));

// Swift's reading of temp_url_expires, after its tempurl middleware: the
// first occurrence, pairs split on & and ; as Python's parse_qs did before
// 3.9.2, the value through int() then the ISO 8601 format.
fn swift_expiry(query: &str) -> Option<i128> {
    let value = query
        .split(['&', ';'])
        .filter_map(|pair| form_urlencoded::parse(pair.as_bytes()).next())
        .find(|(key, _)| key == "temp_url_expires")?
        .1;

    python_int(&value).or_else(|| {
        NaiveDateTime::parse_from_str(&value, "%Y-%m-%dT%H:%M:%SZ")
            .ok()
            .map(|date| date.and_utc().timestamp() as i128)
    })
}

// int() takes surrounding whitespace, a sign, and single underscores
// between digits.
fn python_int(value: &str) -> Option<i128> {
    let value = value.trim();
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'_')
    {
        return None;
    }

    let magnitude: i128 = digits.replace('_', "").parse().ok()?;
    Some(if value.starts_with('-') {
        -magnitude
    } else {
        magnitude
    })
}

fuzz_target!(|data: &[u8]| {
    let Some(request) = request(data) else {
        return;
    };

    detect_flavor(&request);

    let query = request.uri().query().unwrap_or_default();
    let presigned = PresignedQuery::parse(Some(query));

    // Routed to S3, the lock outlives the presigned URL, as the signature
    // check reads its expiry.
    let admitted = admit(&request, &S3_CONFIG, now()).unwrap();
    let lock_duration = presigned.lock_duration(&admitted, now());
    assert!((DEFAULT_LOCK_DURATION..=ONE_YEAR).contains(&lock_duration));
    if let Some(left) = admitted
        .s3_expires_at()
        .and_then(|end| (end - now()).to_std().ok())
    {
        assert!(
            lock_duration >= left.min(ONE_YEAR),
            "{:?} for {}",
            lock_duration,
            query
        );
    }

    // Routed to Swift, the lock outlives the TempURL, as Swift would read
    // its expiry.
    let admitted = admit(&request, &SWIFT_CONFIG, now()).unwrap();
    let lock_duration = presigned.lock_duration(&admitted, now());
    assert!((DEFAULT_LOCK_DURATION..=ONE_YEAR).contains(&lock_duration));
    if let Some(expiry) = swift_expiry(query) {
        let left = expiry.saturating_sub(now().timestamp() as i128);
        if left > 0 {
            let left = Duration::from_secs(left.min(ONE_YEAR.as_secs() as i128) as u64);
            assert!(lock_duration >= left, "{:?} for {}", lock_duration, query);
        }
    }

    // The storage decodes the path once and names the object after the
    // result, dot segments and backslashes included: the lock is that name,
    // so two objects never share one and two spellings of an object do.
    let path = request.uri().path();
    let decoded: Vec<u8> = percent_decode_str(path).collect();
    if let Ok(name) = std::str::from_utf8(&decoded) {
        assert_eq!(normalized_path(request.uri()), name);
    }

    let fully_encoded = format!("/{}", percent_encode(&decoded[1..], NON_ALPHANUMERIC));
    let respelled: Uri = fully_encoded.parse().unwrap();
    assert_eq!(
        normalized_path(request.uri()),
        normalized_path(&respelled),
        "{} and {}",
        path,
        fully_encoded
    );
});
