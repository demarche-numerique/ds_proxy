mod helpers;
pub use helpers::*;

use assert_cmd::cargo;
use std::time::Duration;

#[test]
#[serial(servers)]
fn the_proxy_does_not_start_with_write_once_and_no_signature_check() {
    let output = assert_cmd::Command::new(cargo::cargo_bin!("ds_proxy"))
        .arg("proxy")
        .arg("--address=localhost:4444")
        .arg("--upstream-url=http://localhost:3333")
        .arg("--s3-access-key=key")
        .arg("--s3-secret-key=secret")
        .arg("--s3-region=region")
        .arg("--bypass-s3-signature-check")
        .arg("--write-once")
        .env("DS_KEYRING", DS_KEYRING)
        .env("DS_PASSWORD", PASSWORD)
        .timeout(Duration::from_secs(5))
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("--write-once cannot be combined with --bypass-s3-signature-check"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
