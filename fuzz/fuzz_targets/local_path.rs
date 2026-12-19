#![no_main]

use actix_web::test::TestRequest;
use ds_proxy::config::{HttpConfig, Storages, SwiftStorage, WriteOnce};
use ds_proxy::keyring::Keyring;
use libfuzzer_sys::fuzz_target;
use libsodium_rs::crypto_secretstream::Key;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use url::Url;

// The directory the resolved path must never leave.
const DIRECTORY: &str = "/ds-proxy-local";

static CONFIG: LazyLock<HttpConfig> = LazyLock::new(|| HttpConfig {
    storages: Storages::Swift(SwiftStorage {
        base_url: Url::parse("https://swift.example/").unwrap(),
    }),
    keyring: Keyring::new(HashMap::from([(1, Key::from_bytes(&[7; 32]).unwrap())])),
    address: None,
    socket_path: None,
    local_encryption_directory: PathBuf::from(DIRECTORY),
    backend_connection_timeout: Duration::from_secs(1),
    write_once: WriteOnce::Off {
        bypass_s3_signature_check: false,
    },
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
