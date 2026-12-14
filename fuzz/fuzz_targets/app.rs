#![no_main]

use actix_http::Request;
use actix_service::boxed::{self, BoxService};
use actix_web::body::to_bytes;
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::{Method, StatusCode, header};
use actix_web::{App, Error, test};
use aws_credential_types::Credentials;
use ds_proxy::config::{DEFAULT_CHUNK_SIZE, HttpConfig};
use ds_proxy::crypto::header::PREFIX;
use ds_proxy::crypto::{decode, encode, encrypted_content_length, read_ds_header};
use ds_proxy::http::routes;
use ds_proxy::keyring::Keyring;
use ds_proxy::redis_config::RedisConfig;
use ds_proxy::s3_config::S3Config;
use ds_proxy_fuzz::upstream::{Answer, Received, Upstream};
use ds_proxy_fuzz::{is_token, parse, pieces};
use futures::TryStreamExt;
use futures::executor::block_on;
use libfuzzer_sys::fuzz_target;
use libsodium_rs::crypto_secretstream::Key;
use percent_encoding::percent_decode_str;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;
use url::Url;

#[derive(Debug)]
struct Case<'a> {
    mode: Mode,
    request: &'a [u8],
    body: &'a [u8],
    announce_body_length: bool,
    content_length: Option<usize>,
    status: Status,
    stored: Stored<'a>,
    announce_stored_length: bool,
    upstream_headers: Vec<(&'a str, &'a str)>,
}

const SEPARATOR: &[u8] = b"\n--\n";

impl<'a> Case<'a> {
    // Four option bytes and a newline, then the request, its body, the
    // stored object, the headers the storage adds and an optional declared
    // content length, "\n--\n" between them.
    // The option bytes are read so that a digit means something: mode
    // (0 verifying, 1 bypassing, 2 Swift), status (0 is 200), flags (7 is
    // everything announced and the object encrypted), chunk size.
    fn parse(data: &'a [u8]) -> Option<Self> {
        let (options, rest) = data.split_at_checked(5)?;
        let mut sections = split(rest, SEPARATOR);
        let request = sections.next()?;
        let body = sections.next().unwrap_or_default();
        let clear = sections.next().unwrap_or_default();
        let upstream_headers = sections.next().unwrap_or_default();
        let content_length = sections
            .next()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.trim().parse().ok());

        Some(Case {
            mode: [Mode::Verifying, Mode::Bypassing, Mode::Swift][options[0] as usize % 3],
            request,
            body,
            announce_body_length: options[2] & 1 != 0,
            content_length,
            status: [
                Status::Ok,
                Status::Partial,
                Status::NoContent,
                Status::NotModified,
                Status::Redirect,
                Status::Forbidden,
                Status::NotFound,
                Status::Failing,
            ][options[1] as usize % 8],
            stored: if options[2] & 4 != 0 {
                Stored::Encrypted {
                    clear,
                    chunk_size: options[3],
                }
            } else {
                Stored::Clear(clear)
            },
            announce_stored_length: options[2] & 2 != 0,
            upstream_headers: upstream_headers
                .split(|byte| *byte == b'\n')
                .filter_map(|line| std::str::from_utf8(line).ok())
                .filter_map(|line| line.split_once(": "))
                .collect(),
        })
    }
}

fn split<'a>(data: &'a [u8], separator: &'static [u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut rest = Some(data);

    std::iter::from_fn(move || {
        let data = rest?;
        match data
            .windows(separator.len())
            .position(|window| window == separator)
        {
            Some(position) => {
                rest = Some(&data[position + separator.len()..]);
                Some(&data[..position])
            }
            None => {
                rest = None;
                Some(data)
            }
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    // dual S3 + Swift, signatures checked
    Verifying,
    // S3 alone, signatures not checked: every request reaches its handler
    Bypassing,
    Swift,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Status {
    Ok,
    Partial,
    NoContent,
    NotModified,
    Redirect,
    Forbidden,
    NotFound,
    Failing,
}

impl Status {
    fn code(self) -> u16 {
        match self {
            Status::Ok => 200,
            Status::Partial => 206,
            Status::NoContent => 204,
            Status::NotModified => 304,
            Status::Redirect => 307,
            Status::Forbidden => 403,
            Status::NotFound => 404,
            Status::Failing => 500,
        }
    }
}

#[derive(Debug)]
enum Stored<'a> {
    Encrypted { clear: &'a [u8], chunk_size: u8 },
    Clear(&'a [u8]),
}

type App_ = BoxService<Request, ServiceResponse, Error>;

static UPSTREAM: LazyLock<Upstream> = LazyLock::new(Upstream::start);

thread_local! {
    static RUNTIME: actix_rt::Runtime = actix_rt::Runtime::new().unwrap();
    static APPS: [App_; 3] = [app(Mode::Verifying), app(Mode::Bypassing), app(Mode::Swift)];
}

struct Outcome {
    status: StatusCode,
    content_range: Option<String>,
    body: Option<Vec<u8>>,
}

fuzz_target!(|data: &[u8]| {
    let Some(case) = Case::parse(data) else {
        return;
    };
    let Some(parsed) = parse(
        case.request,
        &[
            "content-length",
            "transfer-encoding",
            "expect",
            "connection",
        ],
    ) else {
        return;
    };
    // actix routes on the decoded path
    if percent_decode_str(parsed.uri.path())
        .decode_utf8_lossy()
        .starts_with("/local")
    {
        return;
    }
    let stored = match case.stored {
        Stored::Encrypted { clear, chunk_size } => encrypt(clear, chunk_size as usize + 1),
        Stored::Clear(clear) if clear.starts_with(PREFIX) => return,
        Stored::Clear(clear) => clear.to_vec(),
    };
    let expected = match case.stored {
        Stored::Encrypted { clear, .. } | Stored::Clear(clear) => clear,
    };
    let upstream_headers: Vec<(String, String)> = case
        .upstream_headers
        .iter()
        .filter(|(name, value)| {
            !name.is_empty()
                && name.bytes().all(is_token)
                && value.bytes().all(|byte| (b' '..0x7f).contains(&byte))
        })
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    let plain_answer = upstream_headers.is_empty();

    UPSTREAM.script(Answer {
        status: case.status.code(),
        headers: upstream_headers,
        body: stored,
        announce_length: case.announce_stored_length,
    });

    let announced = case
        .content_length
        .or_else(|| case.announce_body_length.then_some(case.body.len()));

    let mut request = parsed.request.set_payload(case.body.to_vec());
    if let Some(length) = announced {
        request = request.insert_header((header::CONTENT_LENGTH, length));
    }
    let outcome = call(case.mode, request.to_request());
    let received = UPSTREAM.received();

    // A declared length whose encrypted size overflows a usize is refused
    // before anything reaches the storage: nothing is sent upstream and the
    // client gets no success.
    if parsed.method == Method::PUT
        && announced
            .is_some_and(|length| encrypted_content_length(length, DEFAULT_CHUNK_SIZE).is_none())
    {
        assert!(received.is_none(), "{:?}", received);
        assert!(!outcome.status.is_success(), "{}", outcome.status);
        return;
    }

    if outcome.status == StatusCode::INTERNAL_SERVER_ERROR {
        assert!(received.is_some() && case.status == Status::Failing);
    }

    let Some(received) = received else {
        return;
    };
    assert!(received.complete, "{:?}", received);

    // No input carries a valid signature: when signatures are checked,
    // nothing reaches the S3 storage, where the proxy signs with its own
    // credentials. A preflight goes there unsigned.
    if case.mode == Mode::Verifying && parsed.method != Method::OPTIONS {
        let target = received.head.split(' ').nth(1).unwrap_or_default();
        assert!(!target.starts_with("/s3/"), "{:?}", received);
    }

    if parsed.method == Method::PUT && (announced.is_none() || announced == Some(case.body.len())) {
        assert_eq!(decrypt(&received), case.body);
    }

    if parsed.method == Method::GET {
        // The proxy copies the upstream status, overriding it to 206 only when
        // it slices a 200 upstream for a client range. So a 200 out is always
        // the whole object, whatever headers the storage added; a 206 out is
        // the proxy's own slice only when the upstream answered a plain 200 (an
        // upstream 206 is relayed whole, and its body is not checked here).
        let plain_200 = case.status == Status::Ok && plain_answer;
        match outcome.status {
            StatusCode::OK => {
                assert_eq!(outcome.body.expect("the body of a stored object"), expected);
            }
            StatusCode::PARTIAL_CONTENT if plain_200 => {
                let body = outcome.body.expect("the body of a stored object");
                let (start, end, total) = content_range(&outcome.content_range.unwrap());
                assert_eq!(total, expected.len());
                assert_eq!(body, &expected[start..=end]);
            }
            status if plain_200 => panic!("{} for a stored object", status),
            _ => {}
        }
    }
});

fn call(mode: Mode, request: Request) -> Outcome {
    RUNTIME.with(|runtime| {
        APPS.with(|apps| {
            runtime.block_on(async {
                match apps[mode as usize].call(request).await {
                    Ok(response) => Outcome {
                        status: response.status(),
                        content_range: response
                            .headers()
                            .get(header::CONTENT_RANGE)
                            .map(|range| range.to_str().unwrap().to_string()),
                        body: to_bytes(response.into_body())
                            .await
                            .ok()
                            .map(|body| body.to_vec()),
                    },
                    Err(error) => Outcome {
                        status: error.as_response_error().status_code(),
                        content_range: None,
                        body: None,
                    },
                }
            })
        })
    })
}

fn app(mode: Mode) -> App_ {
    let config = config(mode);

    RUNTIME.with(|runtime| {
        runtime.block_on(async {
            boxed::service(test::init_service(App::new().configure(routes(config, None))).await)
        })
    })
}

fn config(mode: Mode) -> HttpConfig {
    let base = |flavor: &str| {
        Some(Url::parse(&format!("http://127.0.0.1:{}/{}/", UPSTREAM.port, flavor)).unwrap())
    };
    let s3_config = |bypass_signature_check| {
        Some(S3Config::new(
            Credentials::new("fuzz_proxy_key", "fuzz_proxy_secret", None, None, "fuzz"),
            "eu-west-1".to_string(),
            bypass_signature_check,
            None,
        ))
    };

    HttpConfig {
        s3_upstream_base_url: if mode == Mode::Swift {
            None
        } else {
            base("s3")
        },
        swift_upstream_base_url: if mode == Mode::Bypassing {
            None
        } else {
            base("swift")
        },
        dual: mode == Mode::Verifying,
        keyring: keyring(),
        address: None,
        socket_path: None,
        local_encryption_directory: PathBuf::from("/ds-proxy-fuzz-no-such-directory"),
        s3_config: match mode {
            Mode::Verifying => s3_config(false),
            Mode::Bypassing => s3_config(true),
            Mode::Swift => None,
        },
        backend_connection_timeout: Duration::from_secs(1),
        write_once: false,
        redis_config: RedisConfig::default(),
        bypass_ssl_certificate_check: false,
    }
}

fn key() -> Key {
    Key::from_bytes(&[7; 32]).unwrap()
}

fn keyring() -> Keyring {
    Keyring::new(HashMap::from([(1, key())]))
}

fn encrypt(clear: &[u8], chunk_size: usize) -> Vec<u8> {
    let encrypted: Vec<_> =
        block_on(encode(key(), 1, chunk_size, pieces(clear, 4096)).try_collect()).unwrap();

    encrypted.concat()
}

// What the storage received must be the client's body, encrypted.
fn decrypt(received: &Received) -> Vec<u8> {
    if received.body.is_empty() {
        return Vec::new();
    }
    assert!(received.body.starts_with(PREFIX), "{:?}", received);

    let mut input = pieces(&received.body, 4096);
    let (decipher_type, buffer) = block_on(read_ds_header(&mut input));
    let decrypted: Vec<_> =
        block_on(decode(keyring(), input, decipher_type, buffer).try_collect()).unwrap();

    decrypted.concat()
}

// "bytes start-end/total"
fn content_range(value: &str) -> (usize, usize, usize) {
    let (range, total) = value
        .strip_prefix("bytes ")
        .unwrap()
        .split_once('/')
        .unwrap();
    let (start, end) = range.split_once('-').unwrap();

    (
        start.parse().unwrap(),
        end.parse().unwrap(),
        total.parse().unwrap(),
    )
}
