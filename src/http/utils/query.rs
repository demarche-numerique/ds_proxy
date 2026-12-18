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
    // as written, in lowercase: not decoded
    name: String,
    value: String,
}

/// A parameter whose name only reads as one of a signature once decoded.
#[derive(Debug, PartialEq, Eq)]
pub struct DisguisedSignatureName;

impl Query {
    /// The name of a signature parameter counts as written, whatever its
    /// case: no client percent-encodes it. A query that holds one under an
    /// encoded spelling is not read at all, so that no reader can take it
    /// for something else than the next one does.
    pub fn read(query: Option<&str>) -> Result<Self, DisguisedSignatureName> {
        let pairs = query
            .filter(|query| !query.is_empty())
            .into_iter()
            .flat_map(|query| query.split('&'))
            .map(|raw| {
                let (decoded, value) = form_urlencoded::parse(raw.as_bytes())
                    .next()
                    .unwrap_or_default();
                let decoded = decoded.to_lowercase();
                let name = raw.split('=').next().unwrap_or_default().to_lowercase();

                if decoded != name && S3_SIGNATURE_RELATED_KEYS.contains(&decoded.as_str()) {
                    return Err(DisguisedSignatureName);
                }

                Ok(Pair {
                    raw: raw.to_string(),
                    name,
                    value: value.into_owned(),
                })
            })
            .collect::<Result<_, _>>()?;

        Ok(Query { pairs })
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

    fn read(query: &str) -> Query {
        Query::read(Some(query)).unwrap()
    }

    #[test]
    fn a_query_is_given_back_as_received() {
        for query in ["a=1", "uploads&p=a%20b;c&&q=%7E", "=&=", "a=1&"] {
            assert_eq!(read(query).as_received().as_deref(), Some(query));
        }
        assert_eq!(Query::read(None).unwrap().as_received(), None);
        assert_eq!(read("").as_received(), None);
    }

    #[test]
    fn the_pairs_kept_without_the_signature_keep_their_bytes() {
        assert_eq!(
            read("uploads&p=a%20b;c&&X-Amz-Signature=abc&q=%7E")
                .without_s3_signature()
                .as_deref(),
            Some("uploads&p=a%20b;c&&q=%7E")
        );
        assert_eq!(read("X-Amz-Signature=abc").without_s3_signature(), None);
    }

    #[test]
    fn an_s3_parameter_is_read_decoded_whatever_its_case() {
        let query = read("X-Amz-SignedHeaders=host%3Bx-amz-acl&q=x-amz-date");

        assert_eq!(
            query.s3_param("x-amz-signedheaders"),
            Some("host;x-amz-acl")
        );
        assert_eq!(query.s3_param("x-amz-date"), None);
    }

    // Rails, boto and the S3 documentation all write these names as they
    // are. An encoded spelling is refused instead of being read one way
    // here and another way there.
    #[test]
    fn a_signature_name_only_counts_as_written() {
        for query in [
            "X-Amz%2DSignature=abc",
            "a=1&%58-Amz-Date=20251113T155445Z",
            "x-amz-expire%73=60",
            "x-amz%2Dchecksum-mode=ENABLED",
            "%53ignature=abc",
        ] {
            assert_eq!(
                Query::read(Some(query)),
                Err(DisguisedSignatureName),
                "{}",
                query
            );
        }
    }

    #[test]
    fn an_encoded_name_that_is_not_one_of_a_signature_is_read() {
        for query in [
            "q=X-Amz%2DSignature",
            "temp_url%5Fsig=abc",
            "p%61rtNumber=1",
        ] {
            assert_eq!(read(query).as_received().as_deref(), Some(query));
        }
    }

    #[test]
    fn swift_also_splits_on_semicolons_and_decodes_names() {
        let query = read("filename=a;temp_url%5Fsig=abc");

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
