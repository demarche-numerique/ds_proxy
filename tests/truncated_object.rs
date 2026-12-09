mod helpers;
pub use helpers::*;

// A stored ds object too short to hold its own headers cannot be decrypted:
// the proxy says so instead of answering for the storage.
#[test]
#[serial(servers)]
fn an_object_cut_inside_its_headers_is_refused() {
    let uploaded_path = "tests/fixtures/server-static/uploads/jail/cell/truncated.enc";
    std::fs::write(uploaded_path, &ENCRYPTED_COMPUTER_SVG_BYTES[..60]).expect("write failed");

    let _proxy_node_and_redis = ProxyAndNode::start();

    assert_eq!(
        curl_get_status("localhost:4444/upstream/truncated.enc"),
        "502"
    );
}
