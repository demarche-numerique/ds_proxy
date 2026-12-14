#![no_main]

use ds_proxy_fuzz::issued::{HEADERS, QUERY, accepted, assert_same_operation, fixed};
use ds_proxy_fuzz::request;
use libfuzzer_sys::fuzz_target;

// The issued URL with its signature kept whole, and everything around it
// rewritten: "METHOD path", a query put before the issued one, a query put
// after it, then headers added to the issued ones.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.splitn(4, '\n');
    let request_line = lines.next().unwrap_or_default();
    let before = lines.next().unwrap_or_default();
    let after = lines.next().unwrap_or_default();
    let headers = lines.next().unwrap_or_default();

    let query: Vec<&str> = [before, QUERY, after]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect();
    let rewritten = format!(
        "{}?{}\n{}\n{}",
        request_line,
        query.join("&"),
        HEADERS,
        headers
    );

    let Some(request) = request(rewritten.as_bytes()) else {
        return;
    };

    if accepted(&request) {
        assert_same_operation(&request, &fixed());
    }
});
