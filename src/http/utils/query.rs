//! The query of a request, split and decoded once, when it is admitted.
//! Nothing else splits or decodes it: the signature check, the write-once
//! guard and the upstream URL each ask it for their own reading.

use url::form_urlencoded;

use crate::http::utils::s3_helper::S3_SIGNATURE_RELATED_KEYS;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pairs: Vec<Pair>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Pair {
    // as received, byte for byte
    raw: String,
    name: String,
    value: String,
}

impl Query {
    pub fn read(query: Option<&str>) -> Self {
        let pairs = query
            .filter(|query| !query.is_empty())
            .into_iter()
            .flat_map(|query| query.split('&'))
            .map(|raw| {
                let (name, value) = form_urlencoded::parse(raw.as_bytes())
                    .next()
                    .unwrap_or_default();

                Pair {
                    raw: raw.to_string(),
                    name: name.to_lowercase(),
                    value: value.into_owned(),
                }
            })
            .collect();

        Query { pairs }
    }

    /// The query as received, None when there is none.
    pub fn as_received(&self) -> Option<String> {
        self.joined(self.pairs.iter())
    }

    /// The same, less the pairs of the client's own S3 signature. The kept
    /// pairs keep their bytes.
    pub fn without_s3_signature(&self) -> Option<String> {
        self.joined(
            self.pairs
                .iter()
                .filter(|pair| !S3_SIGNATURE_RELATED_KEYS.contains(&pair.name.as_str())),
        )
    }

    /// The value of a parameter as S3 reads it, name in lowercase. The
    /// last one when it is given several times.
    pub fn s3_param(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .rev()
            .find(|pair| pair.name == name)
            .map(|pair| pair.value.as_str())
    }

    /// The pairs as Swift reads them, names in lowercase. A semicolon
    /// separates pairs too: Python's parse_qs, which Swift reads a TempURL
    /// with, split on it before 3.9.2.
    pub fn swift_params(&self) -> Vec<(String, String)> {
        let query = self.as_received().unwrap_or_default().replace(';', "&");

        form_urlencoded::parse(query.as_bytes())
            .map(|(name, value)| (name.to_lowercase(), value.into_owned()))
            .collect()
    }

    fn joined<'a>(&self, pairs: impl Iterator<Item = &'a Pair>) -> Option<String> {
        let raw: Vec<&str> = pairs.map(|pair| pair.raw.as_str()).collect();

        if raw.is_empty() {
            None
        } else {
            Some(raw.join("&"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_given_back_as_received() {
        for query in ["a=1", "uploads&p=a%20b;c&&q=%7E", "=&=", "a=1&"] {
            assert_eq!(
                Query::read(Some(query)).as_received().as_deref(),
                Some(query)
            );
        }
        assert_eq!(Query::read(None).as_received(), None);
        assert_eq!(Query::read(Some("")).as_received(), None);
    }

    #[test]
    fn the_pairs_kept_without_the_signature_keep_their_bytes() {
        let query = Query::read(Some("uploads&p=a%20b;c&&X-Amz-Signature=abc&q=%7E"));

        assert_eq!(
            query.without_s3_signature().as_deref(),
            Some("uploads&p=a%20b;c&&q=%7E")
        );
        assert_eq!(
            Query::read(Some("X-Amz-Signature=abc")).without_s3_signature(),
            None
        );
    }

    #[test]
    fn an_s3_parameter_is_read_decoded_whatever_its_case() {
        let query = Query::read(Some("X-Amz-SignedHeaders=host%3Bx-amz-acl&q=x-amz-date"));

        assert_eq!(
            query.s3_param("x-amz-signedheaders"),
            Some("host;x-amz-acl")
        );
        assert_eq!(query.s3_param("x-amz-date"), None);
    }

    #[test]
    fn swift_also_splits_on_semicolons() {
        let query = Query::read(Some("filename=a;temp_url%5Fsig=abc"));

        assert_eq!(
            query.swift_params(),
            [
                ("filename".to_string(), "a".to_string()),
                ("temp_url_sig".to_string(), "abc".to_string())
            ]
        );
        assert_eq!(query.s3_param("temp_url_sig"), None);
    }
}
