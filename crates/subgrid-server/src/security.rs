//! HTTP security middleware: strict security headers, cache controls,
//! HSTS (when TLS is configured), and bounded in-memory rate limiting for
//! unauthenticated sensitive endpoints.

use crate::http::AppState;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderName, HeaderValue, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Client IP address injected into request extensions by custom TLS/mTLS
/// listeners (since `hyper` direct serving does not populate `ConnectInfo`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerClientIp(pub IpAddr);

/// Per-endpoint sliding-window rate limit configuration.
#[derive(Clone, Debug)]
pub struct RateLimitConfig {
    pub window_secs: i64,
    pub max_keys: usize,
    pub auth_login_max: usize,
    pub device_flow_max: usize,
    pub enroll_max: usize,
    pub bundle_download_max: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            window_secs: 60,
            max_keys: 4096,
            auth_login_max: 30,
            device_flow_max: 120,
            enroll_max: 30,
            bundle_download_max: 30,
        }
    }
}

#[derive(Debug)]
struct Bucket {
    timestamps: VecDeque<i64>,
    last_seen: i64,
}

/// Bounded in-memory sliding-window rate limiter keyed by `(client_ip, group)`.
/// Memory is strictly bounded by `max_keys` so IP spraying cannot OOM the server.
#[derive(Clone, Debug)]
pub struct RateLimiter {
    cfg: RateLimitConfig,
    buckets: Arc<Mutex<HashMap<(IpAddr, &'static str), Bucket>>>,
    rejections: Arc<AtomicU64>,
}

impl RateLimiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            buckets: Arc::new(Mutex::new(HashMap::new())),
            rejections: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn default_limiter() -> Self {
        Self::new(RateLimitConfig::default())
    }

    /// Classify a request path into a rate-limited unauthenticated bucket group.
    pub fn classify_path(&self, path: &str) -> Option<(&'static str, usize)> {
        if path == "/api/v1/auth/login" || path.starts_with("/api/v1/auth/passkey/login/") {
            Some(("auth_login", self.cfg.auth_login_max))
        } else if path == "/api/v1/device-flow/start" || path == "/api/v1/device-flow/poll" {
            Some(("device_flow", self.cfg.device_flow_max))
        } else if path == "/api/v1/enroll" {
            Some(("enroll", self.cfg.enroll_max))
        } else if path.starts_with("/api/v1/bundles/download/") {
            Some(("bundle_download", self.cfg.bundle_download_max))
        } else {
            None
        }
    }

    /// Check and record one request for `(ip, group)` at `now` (Unix seconds).
    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` when rate-limited.
    pub fn check(
        &self,
        ip: IpAddr,
        group: &'static str,
        max_requests: usize,
        now: i64,
    ) -> Result<(), u64> {
        let window = self.cfg.window_secs.max(1);
        let cutoff = now - window;
        let mut map = match self.buckets.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        // Bound map size before inserting a brand-new key.
        let key = (ip, group);
        if !map.contains_key(&key) && map.len() >= self.cfg.max_keys.max(1) {
            // First pass: drop idle/expired buckets.
            map.retain(|_, b| b.last_seen > cutoff);
            // Second pass: if still at capacity, evict the least-recently-seen key.
            if map.len() >= self.cfg.max_keys.max(1)
                && let Some(oldest_key) =
                    map.iter().min_by_key(|(_, b)| b.last_seen).map(|(k, _)| *k)
            {
                map.remove(&oldest_key);
            }
        }

        let bucket = map.entry(key).or_insert_with(|| Bucket {
            timestamps: VecDeque::new(),
            last_seen: now,
        });
        while let Some(&ts) = bucket.timestamps.front() {
            if ts <= cutoff {
                bucket.timestamps.pop_front();
            } else {
                break;
            }
        }
        bucket.last_seen = now;

        if bucket.timestamps.len() >= max_requests {
            let oldest = bucket.timestamps.front().copied().unwrap_or(now);
            let retry_after = (oldest + window - now).max(1) as u64;
            self.rejections.fetch_add(1, Ordering::Relaxed);
            return Err(retry_after);
        }

        bucket.timestamps.push_back(now);
        Ok(())
    }

    /// Total number of requests rejected with 429 since process start.
    pub fn rejection_count(&self) -> u64 {
        self.rejections.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn tracked_keys(&self) -> usize {
        self.buckets.lock().map(|m| m.len()).unwrap_or(0)
    }
}

/// Extract the best-known peer IP from request extensions.
/// Never trusts spoofable `X-Forwarded-For` headers.
fn extract_peer_ip(req: &Request<Body>) -> IpAddr {
    if let Some(PeerClientIp(ip)) = req.extensions().get::<PeerClientIp>() {
        return *ip;
    }
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip();
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

/// Rate-limiting middleware for unauthenticated sensitive endpoints.
pub async fn rate_limit_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if let Some((group, max_requests)) = state.rate_limiter.classify_path(path) {
        let ip = extract_peer_ip(&req);
        let now = state.now();
        if let Err(retry_after) = state.rate_limiter.check(ip, group, max_requests, now) {
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                axum::Json(json!({
                    "code": "rate_limited",
                    "error": "too many requests; retry later",
                    "retry_after_secs": retry_after,
                })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            return resp;
        }
    }
    next.run(req).await
}

const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Strict HTTP security headers middleware applied to every response.
pub async fn security_headers_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let is_static_asset = path.starts_with("/console/assets/");
    let is_api_or_console = path.starts_with("/api/") || path.starts_with("/console");
    let tls_enabled =
        state.cfg.server.tls_cert.is_some() || state.cfg.server.cluster_tls_cert_file.is_some();

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER),
    );

    if is_api_or_console && !is_static_asset {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }

    if tls_enabled {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }

    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_enforces_limit_window_and_bounded_memory() {
        let limiter = RateLimiter::new(RateLimitConfig {
            window_secs: 60,
            max_keys: 4,
            auth_login_max: 2,
            ..RateLimitConfig::default()
        });
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert!(limiter.check(ip1, "auth_login", 2, 1000).is_ok());
        assert!(limiter.check(ip1, "auth_login", 2, 1005).is_ok());
        let retry = limiter.check(ip1, "auth_login", 2, 1010).unwrap_err();
        assert_eq!(retry, 50);

        // After the 60s window expires, requests are allowed again.
        assert!(limiter.check(ip1, "auth_login", 2, 1061).is_ok());

        // Spraying 20 distinct IPs never exceeds max_keys = 4.
        for last in 10..30u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, last));
            let _ = limiter.check(ip, "auth_login", 2, 1061 + i64::from(last));
            assert!(limiter.tracked_keys() <= 4);
        }
    }
}
