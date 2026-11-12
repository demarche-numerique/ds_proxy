use assert_cmd::cargo;
use std::io::Read;
use std::process::{Command, Stdio};
use std::{thread, time};

mod helpers;
pub use helpers::*;

// A browser that follows a link from a presigned URL sends that URL, with
// its signature, as the Referer of its next request. The credential must
// not reach the logs that way.
#[test]
#[serial(servers)]
fn a_presigned_url_sent_as_referer_is_not_logged() {
    let mut proxy = Command::new(cargo::cargo_bin!("ds_proxy"))
        .arg("proxy")
        .arg("--address=localhost:4444")
        .arg("--upstream-url=http://localhost:3333/jail/cell")
        .env("DS_KEYRING", DS_KEYRING)
        .env("DS_PASSWORD", PASSWORD)
        .env("RUST_LOG", "info")
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to execute ds_proxy");
    thread::sleep(time::Duration::from_secs(4));

    let status = curl_get_status_with_headers(
        "localhost:4444/ping",
        &["Referer: http://localhost:4444/upstream/doc?X-Amz-Signature=a-leaked-signature"],
    );
    assert_eq!(status, "200");

    proxy.kill().unwrap();
    proxy.wait().unwrap();
    let mut logs = String::new();
    proxy
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut logs)
        .unwrap();

    assert!(logs.contains("GET /ping"), "no access log in: {}", logs);
    assert!(!logs.contains("a-leaked-signature"), "{}", logs);
}
