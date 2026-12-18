extern crate ds_proxy;

use actix_web::guard::{Get, Put};
use actix_web::middleware::from_fn;
use actix_web::rt::time::{sleep, timeout};
use actix_web::web::resource;
use actix_web::{App, HttpResponse, HttpServer, web};
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{SignableBody, SignableRequest};
use ds_proxy::config::{HttpConfig, WriteOnce};
use ds_proxy::http::middlewares::{ensure_write_once, verify_s3_signature};
use ds_proxy::http::routes;
use ds_proxy::keyring_utils::load_keyring;
use ds_proxy::redis_config::RedisConfig;
use ds_proxy::s3_config::S3Config;
use ds_proxy::write_once_service::WriteOnceService;
use std::net::SocketAddr;
use std::thread;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;
use url::form_urlencoded::Serializer;
mod helpers;
pub use helpers::*;

pub async fn mock_success() -> HttpResponse {
    let mut response = HttpResponse::Ok();

    response.body("Hello, world!")
}

pub async fn mock_found() -> HttpResponse {
    let mut response = HttpResponse::Found();
    response.insert_header(("Location", "http://example.com"));

    response.body("Redirecting...")
}

pub async fn mock_bad_gateway() -> Result<HttpResponse, actix_web::Error> {
    Err(actix_web::error::ErrorBadGateway("upstream unreachable"))
}

// Like the storage, answers once it has the whole body.
pub async fn mock_upload(_body: web::Bytes) -> HttpResponse {
    HttpResponse::Ok().finish()
}

// Takes the whole body and never answers.
pub async fn mock_stalled_upload(_body: web::Bytes) -> HttpResponse {
    std::future::pending().await
}

const PRESIGNED: &str = "?temp_url_sig=abc&temp_url_expires=9999999999";

// No S3 credentials: the signature check admits every request unchecked.
fn swift_config() -> HttpConfig {
    HttpConfig {
        s3_upstream_base_url: None,
        swift_upstream_base_url: Some(Url::parse("http://localhost:3333/jail/cell/").unwrap()),
        dual: false,
        keyring: load_keyring(DS_KEYRING, PASSWORD.to_string()),
        address: None,
        socket_path: None,
        local_encryption_directory: std::env::temp_dir(),
        s3_config: None,
        backend_connection_timeout: Duration::from_secs(1),
        write_once: WriteOnce::On(RedisConfig::default()),
        bypass_ssl_certificate_check: false,
    }
}

fn s3_credentials() -> S3Config {
    S3Config::new(
        Credentials::new("an_access_key", "a_secret_key", None, None, "test"),
        "eu-west-1".to_string(),
        None,
    )
}

// Every request is an S3 one, and its signature is checked.
fn s3_config() -> HttpConfig {
    HttpConfig {
        s3_upstream_base_url: Some(Url::parse("http://localhost:3333/jail/cell/").unwrap()),
        swift_upstream_base_url: None,
        s3_config: Some(s3_credentials()),
        ..swift_config()
    }
}

const S3_HOST: (&str, &str) = ("host", "localhost");

// `GET path` as the application presigns it now, over the host header.
fn s3_presigned(path: &str, expires_in: u64) -> String {
    let signable = SignableRequest::new(
        "GET",
        format!("http://ds-proxy{}", path),
        std::iter::once(S3_HOST),
        SignableBody::UnsignedPayload,
    )
    .unwrap();
    let (instructions, _) = s3_credentials()
        .sign(
            SystemTime::now(),
            signable,
            Some(Duration::from_secs(expires_in)),
        )
        .unwrap();

    let mut query = Serializer::new(String::new());
    for (name, value) in instructions.params() {
        query.append_pair(name, value);
    }

    format!("{}?{}", path, query.finish())
}

// Client disconnects only reach the middleware through a real connection.
fn start_upload_server(redis_pool: deadpool_redis::Pool) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(swift_config()))
            .app_data(web::Data::new(WriteOnceService::new(redis_pool.clone())))
            .service(
                resource("/upload")
                    .guard(Put())
                    .wrap(from_fn(ensure_write_once))
                    .wrap(from_fn(verify_s3_signature))
                    .to(mock_upload),
            )
            .service(
                resource("/stalled")
                    .guard(Put())
                    .wrap(from_fn(ensure_write_once))
                    .wrap(from_fn(verify_s3_signature))
                    .to(mock_stalled_upload),
            )
    })
    .workers(1)
    .listen(listener)
    .unwrap()
    .run();
    actix_web::rt::spawn(server);
    address
}

// Sends `sent` bytes of a `length` byte body, then resets the connection.
async fn put_then_reset(address: SocketAddr, path: &str, length: usize, sent: usize) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let head = format!(
        "PUT {}{} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        path, PRESIGNED, length
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&vec![b'a'; sent]).await.unwrap();
    sleep(Duration::from_millis(200)).await;
    stream.set_zero_linger().unwrap();
}

async fn put_status(address: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let request = format!(
        "PUT {}{} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\naaaaa",
        path, PRESIGNED
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    timeout(Duration::from_secs(5), stream.read_to_string(&mut response))
        .await
        .expect("no response")
        .unwrap();
    response[9..12].to_string()
}

fn launch_redis_with_delay() -> ChildGuard {
    let redis = launch_redis(PrintServerLogs::No);
    thread::sleep(std::time::Duration::from_secs(4));
    redis
}

#[cfg(test)]
mod tests {

    use super::*;
    use actix_web::test;
    use deadpool_redis::redis::AsyncCommands;
    use ds_proxy::redis_utils::configure_redis_pool;

    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_blocks_same_path_regardless_of_query_params() {
        let _redis_process = launch_redis_with_delay();

        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let redis_pool = configure_redis_pool(config).await;

        let mut actix_app = App::new().service(
            resource("/test-path")
                .guard(Get())
                .wrap(from_fn(ensure_write_once))
                .wrap(from_fn(verify_s3_signature))
                .to(mock_success),
        );

        actix_app = actix_app
            .app_data(web::Data::new(swift_config()))
            .app_data(web::Data::new(WriteOnceService::new(redis_pool.clone())));

        match redis_pool.get().await {
            Ok(mut conn) => {
                let _: () = conn
                    .del(WriteOnceService::hash_key("/test-path"))
                    .await
                    .unwrap();
            }
            Err(_err) => panic!("Failed to get Redis connection"),
        }

        let app = test::init_service(actix_app).await;

        // First request: should pass and lock the path
        let req = test::TestRequest::get()
            .uri("/test-path?temp_url_expires=1234567890&a=1")
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);

        let bypass_attempts = [
            "/test-path?temp_url_expires=1234567890&a=1", // identical
            "/test-path?a=1&temp_url_expires=1234567890", // reordered
            "/test-path?temp_url_expires=1234567890&toto=plop1", // extra param
            "/test-path?temp_url_expires=9999999999",     // different values
            "/test-path?temp_url%5Fexpires=1234567890",   // encoded key
            "/test-path?temp_url_sig=abc",                // signature only
            "/test-path?temp%5Furl%5Fsig=abc",            // encoded signature key
        ];

        for uri in bypass_attempts {
            let req = test::TestRequest::get().uri(uri).to_request();
            let resp = test::try_call_service(&app, req).await;
            match resp {
                Ok(resp) => panic!("Expected 403 for {}, got {}", uri, resp.status()),
                Err(err) => assert_eq!(err.error_response().status(), 403),
            }
        }
    }

    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_blocks_s3_presigned_url() {
        let _redis_process = launch_redis_with_delay();

        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let redis_pool = configure_redis_pool(config).await;

        let mut actix_app = App::new().service(
            resource("/s3-path")
                .guard(Get())
                .wrap(from_fn(ensure_write_once))
                .wrap(from_fn(verify_s3_signature))
                .to(mock_success),
        );

        actix_app = actix_app
            .app_data(web::Data::new(s3_config()))
            .app_data(web::Data::new(WriteOnceService::new(redis_pool.clone())));

        match redis_pool.get().await {
            Ok(mut conn) => {
                let _: () = conn
                    .del(WriteOnceService::hash_key("/s3-path"))
                    .await
                    .unwrap();
            }
            Err(_err) => panic!("Failed to get Redis connection"),
        }

        let app = test::init_service(actix_app).await;

        // First request: an S3 presigned URL should pass and lock
        let presigned = s3_presigned("/s3-path", 60);
        let req = test::TestRequest::get()
            .uri(&presigned)
            .insert_header(S3_HOST)
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);

        // Subsequent presigned writes on the same path are denied, and a
        // parameter name written encoded is refused before any lock is read.
        let bypass_attempts = [
            (presigned.clone(), 403),             // identical
            (s3_presigned("/s3-path", 120), 403), // another URL, same object
            (presigned.replace("X-Amz-Expires", "X-Amz%2DExpires"), 400),
            (
                presigned
                    .replace("X-Amz-Expires", "X-Amz%2DExpires")
                    .replace("X-Amz-Signature", "X-Amz%2DSignature"),
                400,
            ),
        ];

        for (uri, status) in &bypass_attempts {
            let req = test::TestRequest::get()
                .uri(uri)
                .insert_header(S3_HOST)
                .to_request();
            let resp = test::try_call_service(&app, req).await;
            match resp {
                Ok(resp) => panic!("Expected {} for {}, got {}", status, uri, resp.status()),
                Err(err) => assert_eq!(err.error_response().status(), *status, "{}", uri),
            }
        }
    }

    // A proxy-side failure (502 from an unreachable upstream) stored nothing:
    // the credential stays usable.
    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_unlocks_on_handler_error() {
        let _redis_process = launch_redis_with_delay();
        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let redis_pool = configure_redis_pool(config).await;

        let mut actix_app = App::new().service(
            resource("/error-path")
                .guard(Get())
                .wrap(from_fn(ensure_write_once))
                .wrap(from_fn(verify_s3_signature))
                .to(mock_bad_gateway),
        );
        actix_app = actix_app
            .app_data(web::Data::new(swift_config()))
            .app_data(web::Data::new(WriteOnceService::new(redis_pool)));
        let app = test::init_service(actix_app).await;

        for _ in 0..2 {
            let req = test::TestRequest::get()
                .uri("/error-path?temp_url_expires=1234567890")
                .to_request();
            // actix turns the handler error into a plain 502 response; the
            // second attempt must get the same 502, not a 403 from the lock
            let status = match test::try_call_service(&app, req).await {
                Ok(resp) => resp.status(),
                Err(err) => err.error_response().status(),
            };
            assert_eq!(status, 502);
        }
    }

    // The lock outlives the credential: a URL presigned for seven days keeps
    // its path locked for seven days (plus the signature grace), not one hour.
    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_lock_lasts_as_long_as_the_presigned_url() {
        let _redis_process = launch_redis_with_delay();

        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let redis_pool = configure_redis_pool(config).await;

        let mut actix_app = App::new().service(
            resource("/week-path")
                .guard(Get())
                .wrap(from_fn(ensure_write_once))
                .wrap(from_fn(verify_s3_signature))
                .to(mock_success),
        );

        actix_app = actix_app
            .app_data(web::Data::new(s3_config()))
            .app_data(web::Data::new(WriteOnceService::new(redis_pool.clone())));

        let key = WriteOnceService::hash_key("/week-path");
        let mut conn = redis_pool
            .get()
            .await
            .expect("Failed to get Redis connection");
        let _: () = conn.del(&key).await.unwrap();

        let app = test::init_service(actix_app).await;

        let req = test::TestRequest::get()
            .uri(&s3_presigned("/week-path", 604800))
            .insert_header(S3_HOST)
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);

        let ttl: i64 = conn.ttl(&key).await.unwrap();
        // seven days plus the 15 minute grace, minus the seconds this test took
        assert!(
            ttl > 604800 + 900 - 60 && ttl <= 604800 + 900,
            "lock ttl should follow the presigned validity, got {}",
            ttl
        );
    }

    // The lock is keyed on the path decoded once, as the storage identifies an
    // object. An encoded byte decodes to the same object and shares its lock; a
    // literal dot segment is a distinct object, kept apart: S3 and Swift read
    // dot segments as ordinary name bytes, not as a path to resolve.
    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_keys_the_lock_on_the_decoded_path() {
        let _redis_process = launch_redis_with_delay();

        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let redis_pool = configure_redis_pool(config).await;

        let mut actix_app = App::new().service(
            resource("/{tail}*")
                .guard(Get())
                .wrap(from_fn(ensure_write_once))
                .wrap(from_fn(verify_s3_signature))
                .to(mock_success),
        );

        actix_app = actix_app
            .app_data(web::Data::new(s3_config()))
            .app_data(web::Data::new(WriteOnceService::new(redis_pool.clone())));

        match redis_pool.get().await {
            Ok(mut conn) => {
                let _: () = conn
                    .del(WriteOnceService::hash_key("/bucket/item/file"))
                    .await
                    .unwrap();
                let _: () = conn
                    .del(WriteOnceService::hash_key("/bucket/item/./file"))
                    .await
                    .unwrap();
            }
            Err(_err) => panic!("Failed to get Redis connection"),
        }

        let app = test::init_service(actix_app).await;

        // First request: passes and locks the object.
        let req = test::TestRequest::get()
            .uri(&s3_presigned("/bucket/item/file", 60))
            .insert_header(S3_HOST)
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);

        // An encoded spelling decodes to the same object and is denied.
        let req = test::TestRequest::get()
            .uri(&s3_presigned("/bucket/item/%66ile", 60))
            .insert_header(S3_HOST)
            .to_request();
        match test::try_call_service(&app, req).await {
            Ok(resp) => panic!("Expected 403, got {}", resp.status()),
            Err(err) => assert_eq!(err.error_response().status(), 403),
        }

        // A literal dot segment is a distinct object: its first write passes.
        let req = test::TestRequest::get()
            .uri(&s3_presigned("/bucket/item/./file", 60))
            .insert_header(S3_HOST)
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
    }

    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_skips_private_uri() {
        let _redis_process = launch_redis_with_delay();

        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let redis_pool = configure_redis_pool(config).await;

        let mut actix_app = App::new().service(
            resource("/test-path")
                .guard(Get())
                .wrap(from_fn(ensure_write_once))
                .wrap(from_fn(verify_s3_signature))
                .to(mock_success),
        );

        actix_app = actix_app
            .app_data(web::Data::new(swift_config()))
            .app_data(web::Data::new(WriteOnceService::new(redis_pool.clone())));

        match redis_pool.get().await {
            Ok(mut conn) => {
                let _: () = conn
                    .del(WriteOnceService::hash_key("/test-path"))
                    .await
                    .unwrap();
            }
            Err(_err) => panic!("Failed to get Redis connection"),
        }

        let app = test::init_service(actix_app).await;

        // Private URIs (no temp_url_expires) bypass write_once entirely
        for _ in 0..2 {
            let req = test::TestRequest::get().uri("/test-path").to_request();
            let resp = test::call_service(&app, req).await;
            assert_eq!(resp.status(), 200);
        }
    }

    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_unlocks_on_non_success_response() {
        let _redis_process = launch_redis_with_delay();
        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let redis_pool = configure_redis_pool(config).await;

        let mut actix_app = App::new().service(
            resource("/test-not-success-path")
                .guard(Get())
                .wrap(from_fn(ensure_write_once))
                .wrap(from_fn(verify_s3_signature))
                .to(mock_found),
        );

        actix_app = actix_app
            .app_data(web::Data::new(swift_config()))
            .app_data(web::Data::new(WriteOnceService::new(redis_pool)));

        let app = test::init_service(actix_app).await;

        // Non-success responses (302) should not consume the write-once token
        for _ in 0..2 {
            let req = test::TestRequest::get()
                .uri("/test-not-success-path?temp_url_expires=1234567890")
                .to_request();
            let resp = test::call_service(&app, req).await;
            assert_eq!(resp.status(), 302);
        }
    }

    // The guard times its lock on what the signature check read. Mounted
    // without the check, it refuses the request and locks nothing.
    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_refuses_a_request_the_signature_check_did_not_see() {
        let _redis_process = launch_redis_with_delay();
        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let redis_pool = configure_redis_pool(config).await;

        let key = WriteOnceService::hash_key("/unchecked-path");
        let mut conn = redis_pool.get().await.unwrap();
        let _: () = conn.del(&key).await.unwrap();

        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(WriteOnceService::new(redis_pool.clone())))
                .service(
                    resource("/unchecked-path")
                        .guard(Get())
                        .wrap(from_fn(ensure_write_once))
                        .to(mock_success),
                ),
        )
        .await;

        let req = test::TestRequest::get()
            .uri("/unchecked-path?temp_url_expires=1234567890")
            .to_request();
        let status = match test::try_call_service(&app, req).await {
            Ok(resp) => resp.status(),
            Err(err) => err.error_response().status(),
        };
        assert_eq!(status, 500);

        let locked: bool = conn.exists(&key).await.unwrap();
        assert!(!locked);
    }

    // The application's own routes, with write-once on: the signature check
    // runs before the guard, and a presigned write succeeds once.
    #[actix_web::test]
    #[serial(servers)]
    async fn test_routes_let_a_presigned_write_succeed_once() {
        let _redis_process = launch_redis(PrintServerLogs::No);
        let _node = launch_node_with_latency(None, PrintServerLogs::No);
        thread::sleep(Duration::from_secs(4));

        let uploaded = "tests/fixtures/server-static/uploads/jail/cell/written_once";
        ensure_is_absent(uploaded);

        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let redis_pool = configure_redis_pool(config).await;
        let mut conn = redis_pool.get().await.unwrap();
        let _: () = conn
            .del(WriteOnceService::hash_key("/upstream/written_once"))
            .await
            .unwrap();

        let app =
            test::init_service(App::new().configure(routes(swift_config(), Some(redis_pool))))
                .await;

        let put = || {
            test::TestRequest::put()
                .uri("/upstream/written_once?temp_url_sig=abc&temp_url_expires=9999999999")
                .set_payload("content")
                .to_request()
        };

        let resp = test::call_service(&app, put()).await;
        assert!(resp.status().is_success(), "first write: {}", resp.status());

        let status = match test::try_call_service(&app, put()).await {
            Ok(resp) => resp.status(),
            Err(err) => err.error_response().status(),
        };
        assert_eq!(status, 403);

        ensure_is_absent(uploaded);
    }

    // The client resets the connection before sending its whole body: nothing
    // was stored, so the same presigned URL must work when replayed.
    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_unlocks_when_the_client_aborts_its_upload() {
        let _redis_process = launch_redis_with_delay();
        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let address = start_upload_server(configure_redis_pool(config).await);

        put_then_reset(address, "/upload", 10, 5).await;
        sleep(Duration::from_millis(200)).await;

        assert_eq!(put_status(address, "/upload").await, "200");
    }

    // The client resets the connection after sending its whole body, before
    // the upstream answered: the object may have been stored, so the URL
    // must stay spent.
    #[actix_web::test]
    #[serial(servers)]
    async fn test_ensure_write_once_stays_locked_when_the_client_aborts_after_its_body() {
        let _redis_process = launch_redis_with_delay();
        let config = RedisConfig {
            url: Url::parse("redis://127.0.0.1:5555").unwrap(),
            ..RedisConfig::default()
        };
        let address = start_upload_server(configure_redis_pool(config).await);

        put_then_reset(address, "/stalled", 10, 10).await;
        sleep(Duration::from_millis(200)).await;

        assert_eq!(put_status(address, "/stalled").await, "403");
    }
}
