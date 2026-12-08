use std::time::{Duration, SystemTime};

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PercentEncodingMode, SignableRequest, SignatureLocation, SigningError, SigningInstructions,
    SigningSettings, UriPathNormalizationMode, sign,
};
use aws_sigv4::sign::v4::SigningParams;
use url::Url;

#[derive(Debug, Clone)]
pub struct S3Config {
    pub bypass_signature_check: bool,
    credentials: Credentials,
    region: String,
    // Optional connect target: when set, the actual TCP connection is made to
    // this scheme/host/port instead of the upstream, while the S3 signature and
    // the Host header still reference the upstream. S3-only by nature.
    pub connect_base_url: Option<Url>,
}

impl S3Config {
    pub fn new(
        credentials: Credentials,
        region: String,
        bypass_signature_check: bool,
        connect_base_url: Option<Url>,
    ) -> Self {
        S3Config {
            bypass_signature_check,
            credentials,
            region,
            connect_base_url,
        }
    }

    pub fn sign<'a>(
        &self,
        time: SystemTime,
        request: SignableRequest<'a>,
        expires_in: Option<Duration>,
    ) -> Result<(SigningInstructions, String), SigningError> {
        let mut settings = SigningSettings::default();
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        // S3 signs the path as written: an empty segment is part of the key.
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        settings.expires_in = expires_in;

        if expires_in.is_some() {
            settings.signature_location = SignatureLocation::QueryParams;
        }

        let identity = self.credentials.clone().into();
        let signing_params = SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name("s3")
            .time(time)
            .settings(settings)
            .build()
            .unwrap()
            .into();

        sign(request, &signing_params).map(|output| output.into_parts())
    }
}
