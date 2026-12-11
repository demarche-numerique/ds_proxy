#![no_main]

use ds_proxy::config::create_upstream_url;
use ds_proxy::http::utils::s3_helper::sign_request;
use ds_proxy_fuzz::{request, s3_config};
use libfuzzer_sys::fuzz_target;
use url::Url;

thread_local! {
    static CLIENT: awc::Client = awc::Client::new();
}

// The upstream host never depends on the request, before and after the
// proxy signs it.
fuzz_target!(|data: &[u8]| {
    let Some(request) = request(data) else {
        return;
    };
    let base = Url::parse("https://storage.example:8443/jail/").unwrap();

    let upstream = create_upstream_url(&request, &base);
    assert_eq!(Url::parse(&upstream).unwrap().origin(), base.origin());

    let forwarded = CLIENT.with(|client| client.request_from(upstream, request.head()));
    let signed = sign_request(forwarded, &s3_config("a_secret_key"));
    assert_eq!(
        signed
            .get_uri()
            .authority()
            .map(|authority| authority.as_str()),
        Some("storage.example:8443")
    );
});
