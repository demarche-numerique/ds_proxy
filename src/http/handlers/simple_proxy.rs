use actix_web::http::Method;

use crate::http::utils::flavor::route;

use super::*;

pub async fn simple_proxy(
    req: HttpRequest,
    admitted: web::ReqData<Admitted>,
    payload: web::Payload,
    client: web::Data<Client>,
    config: web::Data<HttpConfig>,
) -> Result<HttpResponse, Error> {
    let upstream = route(&config, &admitted, &req);

    let mut proxied_req = client
        .request_from(upstream.as_received(), req.head())
        .force_close();

    for header in &FETCH_REQUEST_HEADERS_TO_REMOVE {
        proxied_req.headers_mut().remove(header);
    }

    let res = sign_for_upstream(&config, &admitted, &upstream, proxied_req)?
        .send_stream(payload)
        .await
        .map_err(|e| upstream_error(&req, e))?;

    let mut client_resp = client_response(&req, &res, &FETCH_RESPONSE_HEADERS_TO_REMOVE);

    if req.method() == Method::HEAD
        && let Some(content_length) = res.headers().get("x-amz-meta-original-content-length")
    {
        client_resp.insert_header(("content-length", content_length.clone()));
    }

    Ok(client_resp.streaming(res))
}
