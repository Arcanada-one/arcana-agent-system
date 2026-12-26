//! Dependency-seam re-exports and the production `reqwest`-backed [`HttpSeam`].
//!
//! Connectors inject [`HttpSeam`] so production clients use [`ReqwestHttpSeam`]
//! while offline contract tests exercise parsing, retry classification, and
//! fail-closed paths without binding any sockets.

use std::sync::Arc;

pub use arcana_core::seams::{
    ClockSeam, EnvSeam, HttpError, HttpMethod, HttpRequest, HttpResponse, HttpSeam, SeamError,
    SystemClock, SystemEnv, SystemSeams,
};
use async_trait::async_trait;

#[cfg(feature = "test-seams")]
pub use arcana_core::seams::{TestClock, TestEnv, TestHttp, TestSeams};

/// Whether the opt-in `test-seams` Cargo feature is enabled in `arcana-connectors`.
pub const TEST_SEAMS_FEATURE_ENABLED: bool = cfg!(feature = "test-seams");

/// Production [`HttpSeam`] adapter backed by a configured [`reqwest::Client`].
#[derive(Debug, Clone)]
pub struct ReqwestHttpSeam {
    client: reqwest::Client,
}

impl ReqwestHttpSeam {
    /// Wrap an existing [`reqwest::Client`] in the [`HttpSeam`] trait.
    #[must_use]
    pub const fn new(client: reqwest::Client) -> Self {
        Self { client }
    }

    fn build_request(&self, request: HttpRequest) -> reqwest::RequestBuilder {
        let method = match request.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Put => reqwest::Method::PUT,
            HttpMethod::Patch => reqwest::Method::PATCH,
            HttpMethod::Delete => reqwest::Method::DELETE,
            HttpMethod::Head => reqwest::Method::HEAD,
        };
        let mut builder = self.client.request(method, request.url);
        for (name, value) in request.headers {
            builder = builder.header(name, value);
        }
        if let Some(timeout) = request.timeout {
            builder = builder.timeout(timeout);
        }
        if !request.body.is_empty() {
            builder = builder.body(request.body);
        }
        builder
    }
}

/// Format a `reqwest::Error` together with its deduplicated `source()` chain.
pub(crate) fn format_reqwest_chain(err: &reqwest::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(cause) = source {
        let rendered = cause.to_string();
        if parts.last().is_none_or(|last| last != &rendered) {
            parts.push(rendered);
        }
        source = cause.source();
    }
    parts.join(": ")
}

pub(crate) fn map_reqwest_error(err: &reqwest::Error) -> HttpError {
    let detail = format_reqwest_chain(err);
    if err.is_timeout() {
        HttpError::Timeout {
            is_connect: err.is_connect(),
            detail,
        }
    } else if err.is_connect() {
        HttpError::Connect { detail }
    } else if err.is_decode() || err.is_body() {
        HttpError::Body { detail }
    } else if err.is_builder() {
        HttpError::Builder { detail }
    } else {
        HttpError::Transport { detail }
    }
}

fn extract_headers(headers: &reqwest::header::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|val| (name.as_str().to_owned(), val.to_owned()))
        })
        .collect()
}

#[async_trait]
impl HttpSeam for ReqwestHttpSeam {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let resp = self
            .build_request(request)
            .send()
            .await
            .map_err(|err| map_reqwest_error(&err))?;
        let status = resp.status().as_u16();
        let headers = extract_headers(resp.headers());
        let body = resp
            .bytes()
            .await
            .map_err(|err| map_reqwest_error(&err))?
            .to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }

    async fn send_bounded(
        &self,
        request: HttpRequest,
        max_body_bytes: usize,
    ) -> Result<HttpResponse, HttpError> {
        let mut resp = self
            .build_request(request)
            .send()
            .await
            .map_err(|err| map_reqwest_error(&err))?;
        let status = resp.status().as_u16();
        let headers = extract_headers(resp.headers());
        let cap_u64 = u64::try_from(max_body_bytes).unwrap_or(u64::MAX);
        if resp.content_length().is_some_and(|len| len > cap_u64) {
            return Err(HttpError::BodyTooLarge {
                max_bytes: max_body_bytes,
            });
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| map_reqwest_error(&err))? {
            if body.len().saturating_add(chunk.len()) > max_body_bytes {
                return Err(HttpError::BodyTooLarge {
                    max_bytes: max_body_bytes,
                });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// Construct a production [`SystemSeams`] bundle with a live [`ReqwestHttpSeam`].
#[must_use]
pub fn system_seams_with_http(client: reqwest::Client) -> SystemSeams {
    SystemSeams::new().with_http(Arc::new(ReqwestHttpSeam::new(client)))
}
