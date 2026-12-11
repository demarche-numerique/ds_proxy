#![no_main]

use actix_web::test::TestRequest;
use ds_proxy::config::HttpConfig;
use ds_proxy::keyring::Keyring;
use ds_proxy::redis_config::RedisConfig;
use libfuzzer_sys::fuzz_target;
use libsodium_rs::crypto_secretstream::Key;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

// The directory the resolved path must never leave.
const DIRECTORY: &str = "/ds-proxy-local";

static CONFIG: LazyLock<HttpConfig> = LazyLock::new(|| HttpConfig {
    s3_upstream_base_url: None,
    swift_upstream_base_url: None,
    dual: false,
    keyring: Keyring::new(HashMap::from([(1, Key::from_bytes(&[7; 32]).unwrap())])),
    address: None,
    socket_path: None,
    local_encryption_directory: PathBuf::from(DIRECTORY),
    s3_config: None,
    backend_connection_timeout: Duration::from_secs(1),
    write_once: false,
    redis_config: RedisConfig::default(),
    bypass_ssl_certificate_check: false,
});

// Whatever the requested name, a /local path is one file name directly
// inside its directory: never `.`, `..`, an absolute path or an escape
// above it.
fuzz_target!(|data: &[u8]| {
    let Ok(name) = std::str::from_utf8(data) else {
        return;
    };
    let request = TestRequest::default()
        .param("name", name.to_string())
        .to_http_request();

    if let Some(path) = CONFIG.local_encryption_path_for(&request) {
        assert_eq!(path.parent(), Some(Path::new(DIRECTORY)), "{}", name);
        assert!(path.file_name().is_some(), "{}", name);
    }
});
