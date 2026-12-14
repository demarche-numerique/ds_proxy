use actix_web::http::Uri;
use url::Url;

use crate::http::utils::s3_helper::query_without_s3_signature;

/// Where a request is relayed: a base the operator configured, then the
/// path and query of the request as received.
///
/// Scheme, host and port only ever come from the base. The path and query
/// are read once, from the request line, and never go through `url::Url`:
/// every URL the proxy relays to, signs for or dials is one of the outputs
/// below, not a string derived again from another.
#[derive(Debug, Clone)]
pub struct UpstreamUrl {
    // always ends with '/'
    base: Url,
    tail: String,
    query: Option<String>,
}

impl UpstreamUrl {
    pub fn new(base: &Url, received: &Uri) -> Self {
        let path = received.path();
        let tail = path
            .strip_prefix("/upstream/")
            .or_else(|| path.strip_prefix("/upstream"))
            .unwrap_or("");

        UpstreamUrl {
            base: base.clone(),
            tail: tail.to_string(),
            query: received
                .query()
                .filter(|query| !query.is_empty())
                .map(str::to_string),
        }
    }

    /// The request as received, on the upstream.
    pub fn as_received(&self) -> String {
        self.with_query(self.query.as_deref())
    }

    /// The same, less the pairs of the client's own S3 signature: what the
    /// proxy signs with its credentials.
    pub fn without_s3_signature(&self) -> String {
        let kept = self.query.as_deref().and_then(query_without_s3_signature);
        self.with_query(kept.as_deref())
    }

    /// The Host the upstream expects, whatever address is dialed.
    pub fn host(&self) -> String {
        authority(&self.base)
    }

    /// The same path and query on the address to dial instead of the
    /// upstream: only scheme, host and port change.
    pub fn dialed_at(&self, connect: &Url) -> UpstreamUrl {
        let base = format!(
            "{}://{}{}",
            connect.scheme(),
            authority(connect),
            self.base.path()
        );

        UpstreamUrl {
            base: Url::parse(&base).expect("connect url should be valid"),
            tail: self.tail.clone(),
            query: self.query.clone(),
        }
    }

    fn with_query(&self, query: Option<&str>) -> String {
        match query {
            Some(query) => format!("{}{}?{}", self.base, self.tail, query),
            None => format!("{}{}", self.base, self.tail),
        }
    }
}

// `port()` keeps an explicit port and omits a default one.
fn authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();

    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn upstream_url(base: &str, received: &str) -> UpstreamUrl {
        UpstreamUrl::new(&Url::parse(base).unwrap(), &received.parse().unwrap())
    }

    fn as_received(base: &str, received: &str) -> String {
        upstream_url(base, received).as_received()
    }

    #[test]
    fn test_as_received() {
        let base = "https://upstream.com/";
        let jailed = "https://upstream.com/jail/cell/";

        // Simple file
        assert_eq!(
            as_received(base, "/upstream/file"),
            "https://upstream.com/file"
        );
        assert_eq!(
            as_received(jailed, "/upstream/file"),
            "https://upstream.com/jail/cell/file"
        );

        // Subdirectory
        assert_eq!(
            as_received(base, "/upstream/sub/dir/file"),
            "https://upstream.com/sub/dir/file"
        );
        assert_eq!(
            as_received(jailed, "/upstream/sub/dir/file"),
            "https://upstream.com/jail/cell/sub/dir/file"
        );

        // Query string preserved
        assert_eq!(
            as_received(base, "/upstream/bucket/file.zip?p1=ok1&p2=ok2"),
            "https://upstream.com/bucket/file.zip?p1=ok1&p2=ok2"
        );

        // No name — returns base URL
        assert_eq!(as_received(base, "/upstream"), "https://upstream.com/");

        // Encoding preserved transparently (no decode → re-encode cycle)
        assert_eq!(
            as_received(base, "/upstream/plop%20plop%27plop.png"),
            "https://upstream.com/plop%20plop%27plop.png"
        );

        // ".." forwarded as-is (not resolved) — upstream handles it
        assert_eq!(
            as_received(base, "/upstream/../escape"),
            "https://upstream.com/../escape"
        );
        assert_eq!(
            as_received(jailed, "/upstream/../escape"),
            "https://upstream.com/jail/cell/../escape"
        );
    }

    // Proof that Url::join is vulnerable to scheme-relative SSRF (RFC 3986 §4.2)
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn test_ssrf_url_join_replaces_host() {
        let base = Url::parse("https://upstream.com/jail/cell/").unwrap();
        let ssrf = base.join("//evil.com:8080/secret").unwrap();
        assert_eq!(ssrf.host_str().unwrap(), "evil.com");
    }

    // With string concatenation, the host is NEVER replaced
    #[test]
    fn test_ssrf_eliminated_by_concatenation() {
        let upstream = upstream_url(
            "https://upstream.com/",
            "/upstream///evil.com:8080/secret?X-Amz-Signature=abc",
        );

        for url in [upstream.as_received(), upstream.without_s3_signature()] {
            assert!(
                url.starts_with("https://upstream.com/"),
                "host must always be upstream.com, got: {}",
                url
            );
        }
        assert_eq!(upstream.host(), "upstream.com");
    }

    #[test]
    fn test_without_s3_signature() {
        let upstream = upstream_url(
            "https://upstream.com/",
            "/upstream/bucket/key?uploads&p=a%20b;c&&X-Amz-Signature=abc&q=%7E",
        );
        assert_eq!(
            upstream.without_s3_signature(),
            "https://upstream.com/bucket/key?uploads&p=a%20b;c&&q=%7E"
        );

        let only_signature = upstream_url(
            "https://upstream.com/",
            "/upstream/bucket/key?X-Amz-Signature=abc",
        );
        assert_eq!(
            only_signature.without_s3_signature(),
            "https://upstream.com/bucket/key"
        );
    }

    #[test]
    fn test_host() {
        assert_eq!(
            upstream_url("https://upstream.com:1234/", "/upstream/file").host(),
            "upstream.com:1234"
        );
        assert_eq!(
            upstream_url("https://upstream.com:443/", "/upstream/file").host(),
            "upstream.com"
        );
    }

    #[test]
    fn test_dialed_at() {
        let received = "/upstream/bucket/file?x=1";
        let upstream = upstream_url("https://s3.sbg.io.cloud.ovh.net/", received);

        // Only scheme/host/port are swapped; path and query stay.
        let connect = Url::parse("http://192.168.33.70:8006").unwrap();
        assert_eq!(
            upstream.dialed_at(&connect).as_received(),
            "http://192.168.33.70:8006/bucket/file?x=1"
        );
        // The Host stays the upstream's.
        assert_eq!(upstream.host(), "s3.sbg.io.cloud.ovh.net");

        // A dot segment in the key is a distinct object for the storage; the
        // dialed request is signed on the path as received, so swapping the
        // connect target must not resolve the path either.
        let dotted = upstream_url(
            "https://s3.sbg.io.cloud.ovh.net/",
            "/upstream/bucket/a/../b?x=1",
        );
        assert_eq!(
            dotted.dialed_at(&connect).as_received(),
            "http://192.168.33.70:8006/bucket/a/../b?x=1"
        );

        // A connect target without explicit port falls back to the scheme default.
        let connect = Url::parse("http://192.168.33.70").unwrap();
        assert_eq!(
            upstream.dialed_at(&connect).as_received(),
            "http://192.168.33.70/bucket/file?x=1"
        );

        // The base path of the upstream is part of what is relayed.
        let jailed = upstream_url("https://upstream.com/jail/cell/", received);
        assert_eq!(
            jailed.dialed_at(&connect).without_s3_signature(),
            "http://192.168.33.70/jail/cell/bucket/file?x=1"
        );
    }
}
