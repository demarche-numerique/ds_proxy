#![no_main]

use ds_proxy::http::utils::verify_signature::{is_signature_valid_with_date, unsigned_amz_headers};
use ds_proxy_fuzz::{now, query, request, s3_config};
use libfuzzer_sys::fuzz_target;

// Nothing validates against a secret no seed was signed with.
fuzz_target!(|data: &[u8]| {
    let Some(request) = request(data) else {
        return;
    };
    let config = s3_config("a_secret_no_seed_was_signed_with");

    assert!(!is_signature_valid_with_date(&request, &config, now()));
    if let Some(query) = query(&request) {
        unsigned_amz_headers(&request, &query);
    }
});
