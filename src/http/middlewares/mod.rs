use super::super::config::HttpConfig;
use super::utils::flavor::{Flavor, detect_flavor};
use super::utils::presigned::PresignedQuery;
use super::utils::verify_signature::{is_signature_valid, unsigned_amz_headers};
use crate::write_once_service::WriteOnceService;
use actix_web::http::{Method, Uri};
use actix_web::{
    Error, HttpMessage,
    body::MessageBody,
    dev::{Payload, ServiceRequest, ServiceResponse},
    error::{ErrorForbidden, ErrorUnauthorized},
    middleware::Next,
    web,
};
use chrono::Utc;
use futures::{StreamExt, stream};
use percent_encoding::percent_decode_str;
use std::cell::Cell;
use std::rc::Rc;
use std::task::Poll;

pub async fn ensure_write_once(
    mut req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    let uri = req.uri();

    // Only guard presigned/user-facing writes: Swift TempURLs and S3
    // presigned URLs, recognised on decoded query keys. Both flavors are
    // covered so write-once holds in dual mode too.
    let presigned = PresignedQuery::parse(uri.query());
    if !presigned.is_presigned() {
        return next.call(req).await;
    }

    // The lock must outlive the credential, or the URL becomes replayable
    // again once the lock expires.
    let lock_duration = presigned.lock_duration(Utc::now());

    let write_once_service = req
        .app_data::<web::Data<WriteOnceService>>()
        .unwrap()
        .clone();

    let path = normalized_path(uri);

    // key was set before, early return and deny access because we only write once
    let lock = match write_once_service.lock(&path, lock_duration).await {
        Ok(true) => {
            let body_received = Rc::new(Cell::new(false));
            let payload = req.take_payload();
            req.set_payload(signal_end(payload, Rc::clone(&body_received)));
            Some(HeldLock {
                service: write_once_service,
                path: Some(path),
                body_received,
            })
        }
        Ok(false) => {
            log::warn!("Access denied: Redis key already exists: {:?}", path);
            return Err(ErrorForbidden("Access denied"));
        }
        // Redis unavailable: the request goes through unguarded. Say so
        // loudly, since write-once is silently suspended for as long as
        // this lasts.
        Err(err) => {
            log::error!(
                "write-once lock unavailable, letting {:?} through unguarded: {}",
                path,
                err
            );
            None
        }
    };

    // proceed with the request
    let result = next.call(req).await;

    // Only a successful upstream answer consumes the lock. Anything else
    // (upstream refusal, proxy error) stored nothing, so the credential
    // must stay usable.
    if let Some(lock) = lock {
        if matches!(&result, Ok(response) if response.status().is_success()) {
            lock.consume();
        } else {
            lock.release().await;
        }
    }

    result
}

// Dropped unanswered when the client goes away. An incomplete body cannot have
// been stored, so the lock is released; a complete one may have been.
struct HeldLock {
    service: web::Data<WriteOnceService>,
    path: Option<String>,
    body_received: Rc<Cell<bool>>,
}

impl HeldLock {
    fn consume(mut self) {
        self.path = None;
    }

    async fn release(mut self) {
        if let Some(path) = self.path.take() {
            unlock(&self.service, &path).await;
        }
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && !self.body_received.get()
        {
            let service = self.service.clone();
            actix_web::rt::spawn(async move { unlock(&service, &path).await });
        }
    }
}

async fn unlock(service: &WriteOnceService, path: &str) {
    if let Err(err) = service.unlock(path).await {
        log::error!("Failed to release write-once lock on {:?}: {}", path, err);
    }
}

fn signal_end(payload: Payload, ended: Rc<Cell<bool>>) -> Payload {
    let end = stream::poll_fn(move |_| {
        ended.set(true);
        Poll::Ready(None)
    });
    Payload::Stream {
        payload: Box::pin(payload.chain(end)),
    }
}

// The lock must hold on the object the request addresses. S3 and Swift, and
// OpenIO's S3 API, identify an object by the request path decoded once, byte
// for byte: `%2F` becomes a slash, but dot segments and backslashes stay
// literal and nothing else is normalized. A Swift TempURL is signed over that
// decoded path, so every spelling that decodes alike reaches one object and
// must share one lock. The key is decoded, hence logged with `{:?}`: a decoded
// control character must not reach the log as is.
//
// Why this normalization, backend by backend (verified in these sources):
// - S3 keys are opaque UTF-8 in a flat namespace, `/` is only a convention,
//   and S3 does not resolve `.`/`..` (section "Period-only path segments"):
//   https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-keys.html
// - S3 URI-encodes each path byte once, so a slash kept in the key stays part
//   of the signed path:
//   https://docs.aws.amazon.com/AWSJavaSDK/latest/javadoc/com/amazonaws/services/s3/internal/AWSS3V4Signer.html
// - Swift splits PATH_INFO on `/` only, with no dot or backslash handling
//   (split_path), and signs the TempURL HMAC over that same decoded path:
//   https://github.com/openstack/swift/blob/8f86452ed3b4eb127b9a585bc4af7c58658adfbc/swift/common/utils/base.py#L85-L131
//   https://github.com/openstack/swift/blob/8f86452ed3b4eb127b9a585bc4af7c58658adfbc/swift/common/middleware/tempurl.py#L759-L785
// - OpenIO's S3 gateway keeps the signed raw path (RAW_PATH_INFO) apart from
//   the decoded PATH_INFO it derives the object from, as this proxy does:
//   https://github.com/open-io/swift3/blob/3b531903dc3c6641300d043f072e9aae28eeb33a/swift3/request.py#L312-L316
// Decoding the path exactly once follows from these (the backends act on the
// already percent-decoded WSGI path); none states it in one quotable line.
// Confirmed live against two independent S3 implementations: `%2F` decodes to a
// slash (same object), while dot segments, a backslash (raw or `%5C`), empty
// segments and NFC vs NFD byte sequences each stay a distinct object.
pub fn normalized_path(uri: &Uri) -> String {
    percent_decode_str(uri.path())
        .decode_utf8_lossy()
        .into_owned()
}

pub async fn verify_s3_signature(
    service_request: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    if service_request.method() == Method::OPTIONS {
        return next.call(service_request).await;
    }

    let config = service_request.app_data::<web::Data<HttpConfig>>().unwrap();

    // In dual mode only S3-flavored requests are signature-checked; Swift
    // requests delegate auth to the upstream. In single mode every request is
    // treated as S3 when credentials are configured (unchanged behavior).
    let is_s3_request = !config.dual || detect_flavor(service_request.request()) == Flavor::S3;

    if let Some(s3_config) = &config.s3_config
        && is_s3_request
        && !s3_config.bypass_signature_check
    {
        if !is_signature_valid(service_request.request(), s3_config) {
            log::warn!(
                "Invalid S3 signature for {} {}",
                service_request.method(),
                service_request.path()
            );
            return Err(ErrorUnauthorized("Invalid S3 signature"));
        }

        // The signature only vouches for the headers the client signed.
        // Every other x-amz- header would be re-signed by the proxy with
        // its own credentials, so refuse them like S3 does.
        let unsigned = unsigned_amz_headers(service_request.request());
        if !unsigned.is_empty() {
            log::warn!(
                "Unsigned x-amz- headers {:?} for {} {}",
                unsigned,
                service_request.method(),
                service_request.path()
            );
            return Err(ErrorForbidden(
                "There were headers present in the request which were not signed",
            ));
        }
    }

    next.call(service_request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock_key(path: &str) -> String {
        normalized_path(&path.parse::<Uri>().unwrap())
    }

    #[test]
    fn every_encoded_spelling_of_an_object_shares_one_write_once_lock() {
        for spelling in [
            "/upstream/v1/AUTH_project/container/folder/document.pdf",
            "/upstream/v1/AUTH_project/container/folder/d%6Fcument.pdf",
            "/upstream/v1/AUTH_project/container/folder/d%6fcument.pdf",
            "/upstream/v1/AUTH_project/container/folder%2Fdocument.pdf",
        ] {
            assert_eq!(
                lock_key(spelling),
                "/upstream/v1/AUTH_project/container/folder/document.pdf",
                "{} has its own lock",
                spelling
            );
        }
    }

    #[test]
    fn a_backslash_written_raw_or_encoded_shares_one_write_once_lock() {
        assert_eq!(
            lock_key("/upstream/v1/AUTH_project/container/folder\\document.pdf"),
            lock_key("/upstream/v1/AUTH_project/container/folder%5Cdocument.pdf"),
        );
    }

    #[test]
    fn the_lock_path_is_decoded_once_after_dot_segments() {
        assert_eq!(
            lock_key("/upstream/v1/AUTH_project/container/100%2525.pdf"),
            "/upstream/v1/AUTH_project/container/100%25.pdf"
        );
        assert_eq!(
            lock_key("/upstream/v1/AUTH_project/container/x%2F..%2Fdocument.pdf"),
            "/upstream/v1/AUTH_project/container/x/../document.pdf"
        );
    }

    #[test]
    fn a_backslash_before_dot_segments_shares_one_write_once_lock() {
        for spelling in [
            "/upstream/v1/AUTH_project/container/a\\..\\b",
            "/upstream/v1/AUTH_project/container/a%5C..%5Cb",
        ] {
            assert_eq!(
                lock_key(spelling),
                "/upstream/v1/AUTH_project/container/a\\..\\b",
                "{} has its own lock",
                spelling
            );
        }
    }

    #[test]
    fn distinct_objects_keep_distinct_locks() {
        assert_eq!(
            lock_key("/upstream/v1/AUTH_project/container/a/../b"),
            "/upstream/v1/AUTH_project/container/a/../b"
        );
        assert_ne!(
            lock_key("/upstream/v1/AUTH_project/container/a/../b"),
            lock_key("/upstream/v1/AUTH_project/container/b")
        );
        assert_eq!(
            lock_key("/upstream/v1/AUTH_project/container/dir\\obj"),
            "/upstream/v1/AUTH_project/container/dir\\obj"
        );
        assert_ne!(
            lock_key("/upstream/v1/AUTH_project/container/dir\\obj"),
            lock_key("/upstream/v1/AUTH_project/container/dir/obj")
        );
    }
}
