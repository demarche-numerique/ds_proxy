use super::*;
use crate::http::utils::{flavor::route, partial_extractor::*};
use actix_files::HttpRange;
use actix_web::http::StatusCode;

pub async fn fetch(
    req: HttpRequest,
    admitted: web::ReqData<Admitted>,
    client: web::Data<Client>,
    config: web::Data<HttpConfig>,
) -> Result<HttpResponse, Error> {
    let get_url = route(&config, &admitted, &req);

    let mut fetch_req = client
        .request_from(get_url.as_received(), req.head())
        .force_close();

    let raw_range = req
        .headers()
        .get(header::RANGE)
        .and_then(|l| l.to_str().ok());

    for header in &FETCH_REQUEST_HEADERS_TO_REMOVE {
        fetch_req.headers_mut().remove(header);
    }

    let mut res = sign_for_upstream(&config, &admitted, &get_url, fetch_req)?
        .send()
        .await
        .map_err(|e| upstream_error(&req, e))?;

    trace!("backend response for GET {:?} : {:?}", get_url, res);

    refuse_redirect(&req, res.status())?;

    let upstream_status = res.status();
    let mut client_resp = client_response(&req, &res, &FETCH_RESPONSE_HEADERS_TO_REMOVE);

    let original_length = content_length(res.headers());

    let (cypher_type, buff) = read_ds_header(&mut res).await;

    let fetch_length = original_length
        .map(|content_length| {
            decrypted_content_length(content_length, cypher_type).ok_or_else(|| {
                error!(
                    "upstream object too short to be decrypted for {} {}",
                    req.method(),
                    req.path()
                );
                actix_web::error::ErrorBadGateway("upstream object too short")
            })
        })
        .transpose()?;

    let decoder = decode(config.keyring.clone(), res, cypher_type, buff);

    if let Some(length) = fetch_length {
        let range = raw_range.map(|r| HttpRange::parse(r, length.try_into().unwrap()));

        let served_range = match (upstream_status, range) {
            (StatusCode::OK, Some(Ok(v))) => v.first().copied().filter(|r| r.length > 0),
            _ => None,
        };

        match served_range {
            Some(r) => {
                let range_start = r.start.try_into().unwrap();
                let range_end = (r.start + r.length - 1).try_into().unwrap();

                let pe = extract_range(decoder, range_start, range_end);

                client_resp.append_header((
                    header::CONTENT_RANGE,
                    format!("bytes {}-{}/{}", range_start, range_end, length),
                ));

                // What we hand back is a slice, and only a 206 says so
                client_resp.status(StatusCode::PARTIAL_CONTENT);

                Ok(client_resp.no_chunking(r.length).streaming(pe))
            }
            None => Ok(client_resp.no_chunking(length as u64).streaming(decoder)),
        }
    } else {
        Ok(client_resp.streaming(decoder))
    }
}
