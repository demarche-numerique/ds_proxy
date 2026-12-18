use super::super::config::{HttpConfig, WriteOnce};
use super::handlers::*;
use super::middlewares::*;
use crate::redis_utils::configure_redis_pool;
use crate::write_once_service::WriteOnceService;
use actix_web::guard::{Get, Put};
use actix_web::{
    App, HttpServer, middleware,
    middleware::from_fn,
    web::{Data, ServiceConfig, resource, scope},
};
use deadpool_redis::Pool;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

const SOCKET_MODE: u32 = 0o660;

#[actix_web::main]
pub async fn main(config: HttpConfig) -> std::io::Result<()> {
    let address = config.address;
    let socket_path = config.socket_path.clone();
    let redis_pool = match &config.write_once {
        WriteOnce::On(redis_config) => Some(configure_redis_pool(redis_config.clone()).await),
        WriteOnce::Off { .. } => None,
    };

    let mut server = HttpServer::new(move || {
        App::new()
            .wrap(access_log())
            .configure(routes(config.clone(), redis_pool.clone()))
    })
    .keep_alive(actix_web::http::KeepAlive::Disabled)
    .auto_h2c(false);

    if let Some(address) = address {
        server = server.bind(address)?;
    }

    if let Some(path) = socket_path {
        server = server.bind_uds(&path).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("cannot bind unix socket {:?}: {}", path, e),
            )
        })?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(SOCKET_MODE)).map_err(
            |e| {
                std::io::Error::new(
                    e.kind(),
                    format!("cannot set permissions on unix socket {:?}: {}", path, e),
                )
            },
        )?;
    }

    server.run().await
}

/// Writes are guarded by the write-once lock when write-once is on, and
/// that takes the Redis pool `main` opens for it.
pub fn routes(config: HttpConfig, redis_pool: Option<Pool>) -> impl FnOnce(&mut ServiceConfig) {
    move |app| {
        let write_once = match (&config.write_once, redis_pool) {
            (WriteOnce::On(_), Some(pool)) => Some(WriteOnceService::new(pool)),
            (WriteOnce::Off { .. }, None) => None,
            (WriteOnce::On(_), None) => panic!("write-once needs a Redis pool"),
            (WriteOnce::Off { .. }, Some(_)) => panic!("a Redis pool without write-once"),
        };

        let mut awc_connector = awc::Connector::new().timeout(config.backend_connection_timeout); // max time to connect to remote host including dns name resolution
        if config.bypass_ssl_certificate_check {
            let mut ssl_builder = SslConnector::builder(SslMethod::tls()).unwrap();
            ssl_builder.set_verify(SslVerifyMode::NONE);
            let ssl_connector = ssl_builder.build();
            awc_connector = awc_connector.openssl(ssl_connector);
        }

        app.app_data(Data::new(
            awc::Client::builder()
                .connector(awc_connector)
                .timeout(RESPONSE_TIMEOUT) // the total time before a response must be received
                // a redirect from the upstream is refused by the handlers, never followed
                .disable_redirects()
                .finish(),
        ))
        .service(resource("/ping").guard(Get()).to(ping))
        .service({
            let scope = scope("/upstream")
                .service(resource("").guard(Get()).to(fetch)) // for ex: used for listing bucket  (?list-type=2&encoding-type=url)
                .service(resource("{name}*").guard(Get()).to(fetch));

            let upstream_put = resource("{name}*").guard(Put()).to(forward);

            let scope = if write_once.is_some() {
                scope.service(upstream_put.wrap(from_fn(ensure_write_once)))
            } else {
                scope.service(upstream_put)
            }
            .service(resource("{name}*").to(simple_proxy));

            scope.wrap(from_fn(verify_s3_signature))
        })
        .service(
            scope("/local")
                .service(resource("encrypt/{name}").guard(Put()).to(encrypt_to_file))
                .service(resource("encrypt/{name}").guard(Get()).to(fetch_file)),
        );

        if let Some(write_once) = write_once {
            app.app_data(Data::new(write_once));
        }

        app.app_data(Data::new(config));
    }
}

// The default access log prints the request line with its query string,
// which is where presigned URLs carry their signature. Log the same line
// without the query: the credential must not end up in the logs. The Referer
// is cut the same way: a browser coming from a presigned URL sends it whole.
fn access_log() -> middleware::Logger {
    middleware::Logger::new(r#"%a "%{REQUEST_LINE}xi" %s %b "%{REFERER}xi" "%{User-Agent}i" %T"#)
        .custom_request_replace("REQUEST_LINE", request_line)
        .custom_request_replace("REFERER", referer)
}

fn request_line(req: &actix_web::dev::ServiceRequest) -> String {
    format!("{} {} {:?}", req.method(), req.path(), req.version())
}

fn referer(req: &actix_web::dev::ServiceRequest) -> String {
    req.headers()
        .get(actix_web::http::header::REFERER)
        .and_then(|referer| referer.to_str().ok())
        .and_then(|referer| referer.split(['?', '#']).next())
        .unwrap_or("-")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    #[test]
    fn request_line_has_no_query_string() {
        let req = TestRequest::put()
            .uri("/upstream/bucket/key?X-Amz-Signature=secret&X-Amz-Expires=60")
            .to_srv_request();

        assert_eq!(request_line(&req), "PUT /upstream/bucket/key HTTP/1.1");
    }
}
