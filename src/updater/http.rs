//! HTTPS transport and per-hop [`oms_contracts::RedirectPolicy`] enforcement for the self-updater
//! (`RFC-0001 §4.3, B5`).

use std::{future::Future, pin::Pin, time::Duration};

use oms_contracts::RedirectPolicy;
use reqwest::Client;
use url::Url;

use crate::error::{SessionOpsError, redact_diagnostic_text};

/// Maximum redirect hops followed when permitted by [`RedirectPolicy`].
pub const MAX_REDIRECT_HOPS: usize = 5;

/// Canonical GitHub API and release asset CDN origins allowed by [`github_asset_redirect_policy`].
pub const GITHUB_ASSET_ALLOWED_ORIGINS: &[&str] = &[
    "https://api.github.com",
    "https://github.com",
    "https://objects.githubusercontent.com",
    "https://release-assets.githubusercontent.com",
];

/// Build the explicit GitHub release asset host allowlist [`RedirectPolicy`].
pub fn github_asset_redirect_policy() -> RedirectPolicy {
    RedirectPolicy::AllowListedOrigins {
        origins: GITHUB_ASSET_ALLOWED_ORIGINS
            .iter()
            .map(|origin| (*origin).to_owned())
            .collect(),
    }
}

/// Response returned by a single non-redirecting HTTP hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportResponse {
    /// HTTP status code.
    pub status: u16,
    /// Optional `Location` header value on `3xx` responses.
    pub location: Option<String>,
    /// Response payload bytes (bounded by caller `max_bytes`).
    pub body: Vec<u8>,
}

/// Object-safe single-hop transport abstraction enabling deterministic offline updater tests.
pub trait ReleaseTransport: Send + Sync {
    /// Execute a single HTTP `GET` request without automatic redirect following.
    fn get_once<'a>(
        &'a self,
        url: &'a Url,
        headers: &'a [(String, String)],
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<TransportResponse, SessionOpsError>> + Send + 'a>>;
}

/// Production `reqwest` transport configured with `redirect::Policy::none()` and rustls TLS.
#[derive(Debug, Clone)]
pub struct ReqwestReleaseTransport {
    client: Client,
}

impl ReqwestReleaseTransport {
    /// Build a non-redirecting HTTPS client with an explicit request timeout.
    pub fn new(timeout_ms: u64) -> Result<Self, SessionOpsError> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(timeout_ms.max(1_000)))
            .user_agent("oms-session-ops-updater/0.1")
            .build()
            .map_err(|err| {
                SessionOpsError::Network(redact_diagnostic_text(&format!(
                    "failed to construct HTTPS updater client: {err}"
                )))
            })?;
        Ok(Self { client })
    }
}

impl ReleaseTransport for ReqwestReleaseTransport {
    fn get_once<'a>(
        &'a self,
        url: &'a Url,
        headers: &'a [(String, String)],
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<TransportResponse, SessionOpsError>> + Send + 'a>> {
        Box::pin(async move {
            let mut request = self.client.get(url.as_str());
            for (name, val) in headers {
                request = request.header(name.as_str(), val.as_str());
            }
            let mut response = request.send().await.map_err(|err| {
                SessionOpsError::Network(redact_diagnostic_text(&format!(
                    "HTTPS request failed: {err}"
                )))
            })?;
            let status = response.status().as_u16();
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|val| val.to_str().ok())
                .map(str::to_owned);

            if let Some(content_len) = response.content_length() {
                let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
                if content_len > max_u64 {
                    return Err(SessionOpsError::LimitExceeded {
                        resource: "updater_http_response_bytes",
                        observed: content_len,
                        max: max_u64,
                    });
                }
            }

            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|err| {
                SessionOpsError::Network(redact_diagnostic_text(&format!(
                    "failed reading HTTPS response stream: {err}"
                )))
            })? {
                let next_len = body
                    .len()
                    .checked_add(chunk.len())
                    .ok_or(SessionOpsError::ArithmeticOverflow("http_body_len"))?;
                if next_len > max_bytes {
                    return Err(SessionOpsError::LimitExceeded {
                        resource: "updater_http_response_bytes",
                        observed: u64::try_from(next_len).unwrap_or(u64::MAX),
                        max: u64::try_from(max_bytes).unwrap_or(u64::MAX),
                    });
                }
                body.extend_from_slice(&chunk);
            }

            Ok(TransportResponse {
                status,
                location,
                body,
            })
        })
    }
}

/// Validate that `url` uses HTTPS, carries no embedded userinfo, and return its canonical origin.
pub fn canonical_https_origin(url: &Url) -> Result<String, SessionOpsError> {
    if url.scheme() != "https" {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "updater requires HTTPS URLs; rejected scheme `{}`",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SessionOpsError::SecurityPolicy(
            "updater rejects URLs carrying embedded credentials".to_owned(),
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(SessionOpsError::SecurityPolicy(
            "updater URL must include a host".to_owned(),
        ));
    };
    let lower_host = host.to_ascii_lowercase();
    match url.port() {
        None | Some(443) => Ok(format!("https://{lower_host}")),
        Some(port) => Ok(format!("https://{lower_host}:{port}")),
    }
}

/// Validate a single HTTP redirect hop against `policy` and HTTPS-only rules (`RFC-0001 B5`).
pub fn validate_redirect_hop(
    current_url: &Url,
    location: &str,
    policy: &RedirectPolicy,
) -> Result<Url, SessionOpsError> {
    if matches!(policy, RedirectPolicy::DenyAll) {
        return Err(SessionOpsError::SecurityPolicy(
            "HTTP redirect denied by RedirectPolicy::DenyAll".to_owned(),
        ));
    }
    let next_url = current_url.join(location).map_err(|err| {
        SessionOpsError::SecurityPolicy(format!("invalid redirect Location URL: {err}"))
    })?;
    let current_origin = canonical_https_origin(current_url)?;
    let next_origin = canonical_https_origin(&next_url)?;

    match policy {
        RedirectPolicy::DenyAll => Err(SessionOpsError::SecurityPolicy(
            "HTTP redirect denied by RedirectPolicy::DenyAll".to_owned(),
        )),
        RedirectPolicy::SameOriginOnly => {
            if next_origin != current_origin {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "cross-origin redirect to `{next_origin}` denied by RedirectPolicy::SameOriginOnly"
                )));
            }
            Ok(next_url)
        }
        RedirectPolicy::AllowListedOrigins { origins } => {
            let permitted = origins.iter().any(|allowed| {
                Url::parse(allowed)
                    .ok()
                    .and_then(|parsed| canonical_https_origin(&parsed).ok())
                    .is_some_and(|norm| norm == next_origin)
            });
            if !permitted {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "redirect to unauthorized origin `{next_origin}` denied by RedirectPolicy::AllowListedOrigins"
                )));
            }
            Ok(next_url)
        }
    }
}

/// Execute a bounded HTTPS `GET` enforcing `policy` on every redirect hop and stripping
/// sensitive authentication/session headers (`Authorization`, `Proxy-Authorization`, `Cookie`,
/// `X-Api-Key`) whenever crossing origins.
pub async fn fetch_with_redirect_policy(
    transport: &dyn ReleaseTransport,
    initial_url: &Url,
    initial_headers: &[(String, String)],
    policy: &RedirectPolicy,
    max_bytes: usize,
) -> Result<Vec<u8>, SessionOpsError> {
    let initial_origin = canonical_https_origin(initial_url)?;
    let mut current_url = initial_url.clone();
    let mut current_origin = initial_origin.clone();
    let mut active_headers: Vec<(String, String)> = initial_headers.to_vec();

    for hop in 0..=MAX_REDIRECT_HOPS {
        let response = transport
            .get_once(&current_url, &active_headers, max_bytes)
            .await?;

        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_REDIRECT_HOPS {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "redirect limit ({MAX_REDIRECT_HOPS} hops) exceeded"
                )));
            }
            let Some(ref location) = response.location else {
                return Err(SessionOpsError::Network(
                    "HTTP redirect response missing Location header".to_owned(),
                ));
            };
            let next_url = validate_redirect_hop(&current_url, location, policy)?;
            let next_origin = canonical_https_origin(&next_url)?;
            if next_origin != current_origin || next_origin != initial_origin {
                // Never forward credentials or session tokens across origins (RFC-0001 §4.3 B5).
                active_headers.retain(|(name, _)| !is_sensitive_redirect_header(name));
            }
            current_url = next_url;
            current_origin = next_origin;
            continue;
        }

        if response.status == 200 {
            if response.body.len() > max_bytes {
                return Err(SessionOpsError::LimitExceeded {
                    resource: "updater_http_response_bytes",
                    observed: u64::try_from(response.body.len()).unwrap_or(u64::MAX),
                    max: u64::try_from(max_bytes).unwrap_or(u64::MAX),
                });
            }
            return Ok(response.body);
        }

        return Err(SessionOpsError::Network(format!(
            "unexpected HTTP status {} from `{current_origin}`",
            response.status
        )));
    }

    Err(SessionOpsError::SecurityPolicy(format!(
        "redirect limit ({MAX_REDIRECT_HOPS} hops) exceeded"
    )))
}

fn is_sensitive_redirect_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("x-api-key")
}
