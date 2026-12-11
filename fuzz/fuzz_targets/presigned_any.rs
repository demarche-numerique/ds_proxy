#![no_main]

use ds_proxy_fuzz::issued::{accepted, assert_same_operation, presign};
use ds_proxy_fuzz::request;
use libfuzzer_sys::fuzz_target;

// The application presigns any "METHOD path" (first line). Its holder then
// sends another "METHOD path" (second line) with the issued query between
// a query put before it and one put after, and headers of their own.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.splitn(5, '\n');
    let issued_line = lines.next().unwrap_or_default();
    let request_line = lines.next().unwrap_or_default();
    let before = lines.next().unwrap_or_default();
    let after = lines.next().unwrap_or_default();
    let headers = lines.next().unwrap_or_default();

    let Some(to_issue) = request(issued_line.as_bytes()) else {
        return;
    };
    let (method, path) = (to_issue.method().as_str(), to_issue.uri().path());
    let Some(issued_query) = presign(method, path) else {
        return;
    };

    let issued = format!("{} {}?{}\nhost: localhost:4444", method, path, issued_query);
    let issued = request(issued.as_bytes()).unwrap();
    assert!(accepted(&issued), "{} {}", method, path);

    let query: Vec<&str> = [before, &issued_query, after]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect();
    let rewritten = format!(
        "{}?{}\nhost: localhost:4444\n{}",
        request_line,
        query.join("&"),
        headers
    );
    let Some(rewritten) = request(rewritten.as_bytes()) else {
        return;
    };

    if accepted(&rewritten) {
        assert_same_operation(&rewritten, &issued);
    }
});
