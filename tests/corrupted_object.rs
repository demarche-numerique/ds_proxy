mod helpers;
pub use helpers::*;

// A stored object whose ciphertext does not authenticate cannot be served.
// The proxy drops the answer, and goes on serving the next requests however
// many times it happens.
#[test]
#[serial(servers)]
fn a_corrupted_object_does_not_take_the_proxy_down() {
    let uploaded_path = "tests/fixtures/server-static/uploads/jail/cell/corrupted.enc";
    let mut corrupted = ENCRYPTED_COMPUTER_SVG_BYTES.to_vec();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 1;
    std::fs::write(uploaded_path, corrupted).expect("write failed");

    let _proxy_node_and_redis = ProxyAndNode::start();

    for _ in 0..200 {
        let download = curl_get("localhost:4444/upstream/corrupted.enc");
        assert_ne!(download.stdout, COMPUTER_SVG_BYTES);
    }

    assert_eq!(curl_get_status("localhost:4444/ping"), "200");
}
