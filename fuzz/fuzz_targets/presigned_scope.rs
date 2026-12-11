#![no_main]

use ds_proxy_fuzz::issued::{accepted, assert_same_operation, fixed};
use ds_proxy_fuzz::request;
use libfuzzer_sys::fuzz_target;

// Any request, starting from the seeds: the holder of the issued URL sends
// what they like.
fuzz_target!(|data: &[u8]| {
    let Some(request) = request(data) else {
        return;
    };

    if accepted(&request) {
        assert_same_operation(&request, &fixed());
    }
});
