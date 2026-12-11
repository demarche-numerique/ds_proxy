#![no_main]

use ds_proxy::http::utils::verify_signature::{SIGNATURE_GRACE, is_signature_valid_with_date};
use ds_proxy_fuzz::{now, request, s3_config};
use libfuzzer_sys::fuzz_target;
use std::time::Duration;

// The presigned PUT of fuzz/seeds/requests/presigned_put was issued for 60
// seconds. Once those and the tolerated clock skew are over, no rewriting
// of it is accepted.
fuzz_target!(|data: &[u8]| {
    let Some(request) = request(data) else {
        return;
    };
    let too_late = now() + Duration::from_secs(60) + SIGNATURE_GRACE + Duration::from_secs(1);

    assert!(!is_signature_valid_with_date(
        &request,
        &s3_config("a_secret_key"),
        too_late
    ));
});
