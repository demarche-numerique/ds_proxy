use super::s3_config::S3Config;
use super::{args, keyring::Keyring, keyring_utils::load_keyring};
use crate::redis_config::RedisConfig;
use actix_web::HttpRequest;
use actix_web::http::Uri;
use awc::ClientRequest;
use aws_credential_types::Credentials;
use std::any::type_name;
use std::env;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;
use url::Url;

// match nginx default (proxy_buffer_size in ngx_stream_proxy_module)
pub const DEFAULT_CHUNK_SIZE: usize = 16 * 1024;
pub const DEFAULT_LOCAL_ENCRYPTION_DIRECTORY: &str = "ds_proxy/local_encryption/";

#[allow(clippy::large_enum_variant)]
pub enum Config {
    Decrypt(DecryptConfig),
    Encrypt(EncryptConfig),
    Http(HttpConfig),
    AddKeyConfig(AddKeyConfig),
    RotatePassword(RotatePasswordConfig),
    InitKeyring(InitKeyringConfig),
}

#[derive(Debug, Clone)]
pub struct DecryptConfig {
    pub keyring: Keyring,
    pub input_file: String,
    pub output_file: String,
}

#[derive(Debug, Clone)]
pub struct EncryptConfig {
    pub keyring: Keyring,
    pub input_file: String,
    pub output_file: String,
}

#[derive(Debug, Clone)]
pub struct HttpConfig {
    // Resolved upstream per flavor. In single mode exactly one is Some and every
    // request uses it; in dual mode both are Some and requests are routed by
    // their detected flavor.
    pub s3_upstream_base_url: Option<Url>,
    pub swift_upstream_base_url: Option<Url>,
    // True only when both an S3 upstream and an explicit Swift upstream are
    // configured together with S3 credentials: requests are then dispatched per
    // their detected flavor. Otherwise the proxy serves a single backend.
    pub dual: bool,
    pub keyring: Keyring,
    pub address: Option<SocketAddr>,
    pub socket_path: Option<PathBuf>,
    pub local_encryption_directory: PathBuf,
    pub s3_config: Option<S3Config>,
    pub backend_connection_timeout: Duration,
    pub write_once: bool,
    pub redis_config: RedisConfig,
    pub bypass_ssl_certificate_check: bool,
}

#[derive(Debug, Clone)]
pub struct AddKeyConfig {
    pub password: String,
    pub keyring_file: String,
}

#[derive(Debug, Clone)]
pub struct RotatePasswordConfig {
    pub password: String,
    pub keyring_file: String,
}

#[derive(Debug, Clone)]
pub struct InitKeyringConfig {
    pub keyring_file: String,
}

impl Config {
    pub fn create_config(args: &args::Args) -> Config {
        if args.cmd_init_keyring {
            let keyring_file = string_from(&args.flag_keyring_file, "DS_KEYRING");
            return Config::InitKeyring(InitKeyringConfig { keyring_file });
        }

        let password = match &args.flag_password_file {
            Some(password_file) => read_file_content(password_file),
            None => env::var("DS_PASSWORD")
                .expect("Missing password, use DS_PASSWORD env or --password-file cli argument"),
        };

        let keyring_file = string_from(&args.flag_keyring_file, "DS_KEYRING");

        if args.cmd_add_key {
            return Config::AddKeyConfig(AddKeyConfig {
                password,
                keyring_file,
            });
        }

        if args.cmd_rotate_password {
            return Config::RotatePassword(RotatePasswordConfig {
                password,
                keyring_file,
            });
        }

        let keyring = load_keyring(&keyring_file, password);

        if args.cmd_encrypt {
            Config::Encrypt(EncryptConfig {
                keyring,
                input_file: args.arg_input_file.clone().unwrap(),
                output_file: args.arg_output_file.clone().unwrap(),
            })
        } else if args.cmd_decrypt {
            Config::Decrypt(DecryptConfig {
                keyring,
                input_file: args.arg_input_file.clone().unwrap(),
                output_file: args.arg_output_file.clone().unwrap(),
            })
        } else {
            let local_encryption_directory = from_flag_or_env(
                &args.flag_local_encryption_directory,
                "DS_LOCAL_ENCRYPTION_DIRECTORY",
            )
            .map(PathBuf::from)
            .unwrap_or_else(|| env::temp_dir().join(DEFAULT_LOCAL_ENCRYPTION_DIRECTORY));

            std::fs::create_dir_all(local_encryption_directory.clone()).unwrap_or_else(|why| {
                panic!(
                    "Cannot create tmp directory {:?}: {}",
                    local_encryption_directory, why
                )
            });

            // --upstream-url is the shared default; a flavor-specific flag
            // overrides it for that flavor.
            let raw_upstream = from_flag_or_env(&args.flag_upstream_url, "DS_UPSTREAM_URL");
            let raw_s3_upstream =
                from_flag_or_env(&args.flag_s3_upstream_url, "DS_S3_UPSTREAM_URL");
            let raw_swift_upstream =
                from_flag_or_env(&args.flag_swift_upstream_url, "DS_SWIFT_UPSTREAM_URL");

            let s3_upstream_base_url = raw_s3_upstream
                .or_else(|| raw_upstream.clone())
                .map(normalize_and_parse_upstream_url);
            let swift_upstream_base_url = raw_swift_upstream
                .clone()
                .or_else(|| raw_upstream.clone())
                .map(normalize_and_parse_upstream_url);

            let s3_connect_base_url =
                from_flag_or_env(&args.flag_s3_connect_url, "DS_S3_CONNECT_URL")
                    .map(|raw| Url::parse(&raw).expect("DS_S3_CONNECT_URL is not a valid URL"));
            if let Some(connect) = &s3_connect_base_url {
                log::info!("s3_connect_base_url: {}", connect);
            }

            let address = from_flag_or_env(&args.flag_address, "DS_ADDRESS").map(|address| {
                match address.to_socket_addrs() {
                    Ok(mut sockets) => sockets.next().expect("Unable to parse the address"),
                    _ => panic!("Unable to parse the address"),
                }
            });

            let socket_path =
                from_flag_or_env(&args.flag_socket_path, "DS_SOCKET_PATH").map(PathBuf::from);
            if let Some(path) = &socket_path {
                log::info!("listening on unix socket: {:?}", path);
            }

            if address.is_none() && socket_path.is_none() {
                panic!(
                    "Missing listener, use --address/DS_ADDRESS and/or --socket-path/DS_SOCKET_PATH"
                );
            }

            let backend_connection_timeout = Duration::from_secs(
                from_flag_or_env(
                    &args.flag_backend_connection_timeout,
                    "BACKEND_CONNECTION_TIMEOUT",
                )
                .unwrap_or(1),
            );
            log::info!(
                "backend_connection_timeout: {:?}",
                backend_connection_timeout
            );

            let write_once = bool_from(args.flag_write_once, "WRITE_ONCE");

            let bypass_ssl_certificate_check = bool_from(
                args.flag_bypass_ssl_certificate_check,
                "BYPASS_SSL_CERTIFICATE_CHECK",
            );
            log::info!(
                "bypass_ssl_certificate_check: {:?}",
                bypass_ssl_certificate_check
            );

            let s3_config = match (
                &args.flag_s3_access_key,
                &args.flag_s3_secret_key,
                &args.flag_s3_region,
            ) {
                (Some(s3_access_key), Some(s3_secret_key), Some(region)) => {
                    let bypass_signature_check = bool_from(
                        args.flag_bypass_s3_signature_check,
                        "BYPASS_S3_SIGNATURE_CHECK",
                    );

                    Some(S3Config::new(
                        Credentials::new(
                            s3_access_key,
                            s3_secret_key,
                            None,
                            None,
                            "cli-credentials",
                        ),
                        region.to_string(),
                        bypass_signature_check,
                        s3_connect_base_url,
                    ))
                }
                (None, None, None) => {
                    if s3_connect_base_url.is_some() {
                        log::warn!("s3_connect_url is set but no S3 credentials: ignoring it");
                    }
                    None
                }
                _ => panic!(
                    "Incomplete S3 configuration: --s3-access-key, --s3-secret-key and \
                     --s3-region must be provided together"
                ),
            };

            if write_once
                && s3_config
                    .as_ref()
                    .is_some_and(|s3_config| s3_config.bypass_signature_check)
            {
                panic!(
                    "--write-once cannot be combined with --bypass-s3-signature-check: \
                     without the check, the proxy does not enforce the expiry of an S3 \
                     presigned URL, so no lock can outlast it"
                );
            }

            // Dual mode requires an explicit Swift upstream *and* the ability to
            // sign S3 traffic. An explicit Swift upstream without credentials
            // degrades to Swift-only.
            let dual = raw_swift_upstream.is_some() && s3_config.is_some();
            if raw_swift_upstream.is_some() && s3_config.is_none() {
                log::warn!(
                    "--swift-upstream-url set without S3 credentials: running in Swift-only \
                     mode (no S3 traffic)"
                );
            }

            if s3_config.is_some() && s3_upstream_base_url.is_none() {
                panic!(
                    "S3 credentials provided but no S3 upstream: set --upstream-url \
                     or --s3-upstream-url"
                );
            }
            if s3_config.is_none() && swift_upstream_base_url.is_none() {
                panic!(
                    "No upstream configured: set --upstream-url, --s3-upstream-url \
                     or --swift-upstream-url"
                );
            }

            log::info!(
                "mode: {}",
                if dual {
                    "dual S3+Swift"
                } else if s3_config.is_some() {
                    "S3"
                } else {
                    "Swift"
                }
            );

            Config::Http(HttpConfig {
                keyring,
                s3_upstream_base_url,
                swift_upstream_base_url,
                dual,
                address,
                socket_path,
                local_encryption_directory,
                s3_config,
                backend_connection_timeout,
                write_once,
                redis_config: RedisConfig::create_redis_config(args),
                bypass_ssl_certificate_check,
            })
        }
    }
}

fn bool_from(flag: bool, env_var: &str) -> bool {
    flag || from_flag_or_env(&None, env_var).unwrap_or(false)
}

// The flag wins over the environment variable. A variable that does not parse
// stops the start, without printing its value: it may be a secret.
pub fn from_flag_or_env<T: FromStr + Clone>(flag: &Option<T>, env_var: &str) -> Option<T> {
    flag.clone().or_else(|| {
        env::var(env_var).ok().map(|value| {
            value
                .parse()
                .unwrap_or_else(|_| panic!("{} is not a valid {}", env_var, type_name::<T>()))
        })
    })
}

fn string_from(flag: &Option<String>, env_var: &str) -> String {
    from_flag_or_env(flag, env_var)
        .unwrap_or_else(|| panic!("Missing {}, use env or cli argument", env_var))
}

// ensure upstream_url ends with a "/ to avoid
// upstream url: "https://upstream/dir"
// request: "https://proxy/file"
// "https://upstream/dir".join('file') => https://upstream/file
// instead ".../upstream/dir/".join('file') => https://upstream/dir/file
fn normalize_and_parse_upstream_url(mut url: String) -> Url {
    if !url.ends_with('/') {
        url.push('/');
    }
    Url::parse(&url).unwrap()
}

// Build the upstream URL for a request, given the already-resolved upstream
// base (see http::utils::flavor::route). The base always ends with '/'.
pub fn create_upstream_url(req: &HttpRequest, base: &Url) -> String {
    let raw_path = req.uri().path();
    // Strip the /upstream/ prefix to get the raw tail, preserving original encoding
    let tail = raw_path
        .strip_prefix("/upstream/")
        .or_else(|| raw_path.strip_prefix("/upstream"))
        .unwrap_or("");

    let base = base.as_str(); // always ends with '/'
    let url = if req.query_string().is_empty() {
        format!("{}{}", base, tail)
    } else {
        format!("{}{}?{}", base, tail, req.query_string())
    };

    log::debug!("Created upstream url: {}", url);

    url
}

impl HttpConfig {
    // Points an already-signed request at the connect target, if one is
    // configured. Only the dialed scheme/host/port change; the signature and the
    // Host header stay on the upstream.
    pub fn apply_s3_connect_url(&self, req: ClientRequest) -> ClientRequest {
        let connection_url = self.connection_url(&req.get_uri().to_string());
        req.uri(connection_url)
    }

    fn connection_url(&self, upstream_url: &str) -> String {
        let connect = self
            .s3_config
            .as_ref()
            .and_then(|c| c.connect_base_url.as_ref());

        match connect {
            None => upstream_url.to_string(),
            Some(connect) => {
                // Keep path and query verbatim (not via `url::Url`). `port()`
                // keeps an explicit port and omits a default one, as the previous
                // `url::Url` form did.
                let uri = Uri::from_str(upstream_url).expect("upstream url should be valid");
                let host = connect.host_str().unwrap_or_default();
                let authority = match connect.port() {
                    Some(port) => format!("{host}:{port}"),
                    None => host.to_string(),
                };
                let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
                let url = format!("{}://{}{}", connect.scheme(), authority, path_and_query);
                log::debug!("Created connection url: {}", url);
                url
            }
        }
    }

    pub fn local_encryption_path_for(&self, req: &HttpRequest) -> Option<PathBuf> {
        let name = req.match_info().get("name").unwrap();
        let safe_name = Path::new(name).file_name()?;

        let mut filepath = self.local_encryption_directory.clone();
        filepath.push(safe_name);

        Some(filepath)
    }
}

fn read_file_content(path_string: &str) -> String {
    match std::fs::read(path_string) {
        Err(why) => panic!("couldn't open {}: {}", path_string, why),
        // FromUtf8Error's Debug output includes the bytes it failed on, that
        // is the whole password file: do not let unwrap print it.
        Ok(file) => {
            String::from_utf8(file).unwrap_or_else(|_| panic!("{} is not valid UTF-8", path_string))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use super::*;
    use actix_web::test::TestRequest;

    #[test]
    fn local_encryption_path_for() {
        let config = default_config("https://upstream.com/");

        let test_path = |name: &str, expected: Option<&str>| {
            let req = TestRequest::default()
                .param("name", name.to_string())
                .to_http_request();

            assert_eq!(
                config
                    .local_encryption_path_for(&req)
                    .map(|x| x.to_str().unwrap().to_string()),
                expected.map(|x| x.to_string())
            );
        };

        test_path("a_file", Some("ds_proxy/local_encryption/a_file"));

        test_path("../a_file", Some("ds_proxy/local_encryption/a_file"));

        test_path(
            "dir/subdir/a_file.txt",
            Some("ds_proxy/local_encryption/a_file.txt"),
        );

        test_path("..", None);

        test_path("/", None);

        test_path("", None);
    }

    #[test]
    fn test_normalize_and_parse_upstream_url() {
        assert_eq!(
            normalize_and_parse_upstream_url("https://upstream.com/dir".to_string()),
            Url::parse("https://upstream.com/dir/").unwrap()
        );
    }

    #[test]
    fn test_create_upstream_url() {
        let config = default_config("https://upstream.com/");
        let jailed_config = default_config("https://upstream.com/jail/cell/");

        // Simple file
        let req = TestRequest::default()
            .uri("/upstream/file")
            .to_http_request();
        assert_eq!(upstream_url(&config, &req), "https://upstream.com/file");
        assert_eq!(
            upstream_url(&jailed_config, &req),
            "https://upstream.com/jail/cell/file"
        );

        // Subdirectory
        let req = TestRequest::default()
            .uri("/upstream/sub/dir/file")
            .to_http_request();
        assert_eq!(
            upstream_url(&config, &req),
            "https://upstream.com/sub/dir/file"
        );
        assert_eq!(
            upstream_url(&jailed_config, &req),
            "https://upstream.com/jail/cell/sub/dir/file"
        );

        // Query string preserved
        let req = TestRequest::default()
            .uri("/upstream/bucket/file.zip?p1=ok1&p2=ok2")
            .to_http_request();
        assert_eq!(
            upstream_url(&config, &req),
            "https://upstream.com/bucket/file.zip?p1=ok1&p2=ok2"
        );

        // No name — returns base URL
        let req = TestRequest::default().uri("/upstream").to_http_request();
        assert_eq!(upstream_url(&config, &req), "https://upstream.com/");

        // Encoding preserved transparently (no decode → re-encode cycle)
        let req = TestRequest::default()
            .uri("/upstream/plop%20plop%27plop.png")
            .to_http_request();
        assert_eq!(
            upstream_url(&config, &req),
            "https://upstream.com/plop%20plop%27plop.png"
        );

        // ".." forwarded as-is (not resolved) — upstream handles it
        let req = TestRequest::default()
            .uri("/upstream/../escape")
            .to_http_request();
        assert_eq!(
            upstream_url(&config, &req),
            "https://upstream.com/../escape"
        );
        assert_eq!(
            upstream_url(&jailed_config, &req),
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
        let config = default_config("https://upstream.com/");

        let req = TestRequest::default()
            .uri("/upstream///evil.com:8080/secret")
            .to_http_request();

        let url = upstream_url(&config, &req);
        assert!(
            url.starts_with("https://upstream.com/"),
            "host must always be upstream.com, got: {}",
            url
        );
    }

    #[test]
    fn test_connection_url() {
        // Without a connect target, the connection url is the upstream unchanged.
        let config = default_config("https://s3.sbg.io.cloud.ovh.net/");
        let upstream = "https://s3.sbg.io.cloud.ovh.net/bucket/file?x=1";
        assert_eq!(config.connection_url(upstream), upstream);

        // With a connect target, only scheme/host/port are swapped; path and query stay.
        let mut connected = default_config("https://s3.sbg.io.cloud.ovh.net/");
        connected.s3_config = Some(s3_config_with_connect("http://192.168.33.70:8006"));
        assert_eq!(
            connected.connection_url(upstream),
            "http://192.168.33.70:8006/bucket/file?x=1"
        );

        // A dot segment in the key is a distinct object for the storage; the
        // dialed request is signed on the path as received, so swapping the
        // connect target must not resolve the path either.
        let dotted = "https://s3.sbg.io.cloud.ovh.net/bucket/a/../b?x=1";
        assert_eq!(
            connected.connection_url(dotted),
            "http://192.168.33.70:8006/bucket/a/../b?x=1"
        );

        // A connect target without explicit port falls back to the scheme default.
        let mut connected_default_port = default_config("https://s3.sbg.io.cloud.ovh.net/");
        connected_default_port.s3_config = Some(s3_config_with_connect("http://192.168.33.70"));
        assert_eq!(
            connected_default_port.connection_url(upstream),
            "http://192.168.33.70/bucket/file?x=1"
        );
    }

    fn s3_config_with_connect(connect: &str) -> S3Config {
        S3Config::new(
            Credentials::new("key", "secret", None, None, "test"),
            "region".to_string(),
            true,
            Some(Url::parse(connect).unwrap()),
        )
    }

    // Builds the upstream url using the config's S3 upstream as the base, the
    // way a routed S3 request would.
    fn upstream_url(config: &HttpConfig, req: &HttpRequest) -> String {
        create_upstream_url(req, config.s3_upstream_base_url.as_ref().unwrap())
    }

    pub(crate) fn default_config(upstream_base_url: &str) -> HttpConfig {
        let keyring = Keyring::new(HashMap::new());

        HttpConfig {
            keyring,
            s3_upstream_base_url: Some(normalize_and_parse_upstream_url(
                upstream_base_url.to_string(),
            )),
            swift_upstream_base_url: None,
            dual: false,
            address: Some("127.0.0.1:1234".to_socket_addrs().unwrap().next().unwrap()),
            socket_path: None,
            local_encryption_directory: PathBuf::from(DEFAULT_LOCAL_ENCRYPTION_DIRECTORY),
            s3_config: None,
            backend_connection_timeout: Duration::from_secs(1),
            write_once: false,
            redis_config: RedisConfig::default(),
            bypass_ssl_certificate_check: true,
        }
    }
}
