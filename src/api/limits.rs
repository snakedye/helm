//! Request hardening: fixed-window rate limiting, request IDs, and the outer
//! error-body finalizer.

use super::ApiError;
use super::dto::{ApiErrorBody, StructuredBody};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(60);
const SWEEP_AFTER: Duration = Duration::from_secs(120);
const SWEEP_EVERY: u64 = 256;

#[derive(Debug)]
struct Window {
    start: Instant,
    last_seen: Instant,
    count: u32,
}

/// A fixed-window per-IP rate limiter.
#[derive(Debug)]
pub struct RateLimiter {
    limit: u32,
    windows: HashMap<IpAddr, Window>,
    checks: u64,
}

impl RateLimiter {
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            windows: HashMap::new(),
            checks: 0,
        }
    }

    /// Record a check at `now` and return whether it is allowed.
    pub fn check_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.limit == 0 {
            return true;
        }

        self.checks = self.checks.wrapping_add(1);
        if self.checks % SWEEP_EVERY == 0 {
            self.windows
                .retain(|_, window| now.duration_since(window.last_seen) < SWEEP_AFTER);
        }

        let window = self.windows.entry(ip).or_insert_with(|| Window {
            start: now,
            last_seen: now,
            count: 0,
        });

        if now.duration_since(window.start) >= WINDOW {
            window.start = now;
            window.count = 0;
        }
        window.last_seen = now;
        window.count = window.count.saturating_add(1);
        window.count <= self.limit
    }

    #[cfg(test)]
    fn tracked(&self, ip: IpAddr) -> bool {
        self.windows.contains_key(&ip)
    }
}

/// Middleware state shared by every request.
pub type SharedRateLimiter = Arc<Mutex<RateLimiter>>;

pub async fn rate_limit(
    State(limiter): State<SharedRateLimiter>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let exempt = req.method() == axum::http::Method::OPTIONS
        || matches!(path, "/health" | "/version" | "/openapi.json");
    if exempt {
        return next.run(req).await;
    }

    let ip = addr.ip();
    let allowed = limiter
        .lock()
        .map(|mut limiter| limiter.check_at(ip, Instant::now()))
        .unwrap_or(true);

    if allowed {
        next.run(req).await
    } else {
        ApiError::RateLimited {
            retry_after_secs: WINDOW.as_secs(),
        }
        .into_response()
    }
}

/// Request ID carried through request extensions.
#[derive(Clone, Debug)]
pub struct RequestId(pub String);

fn valid_request_id(value: &HeaderValue) -> Option<String> {
    let value = value.to_str().ok()?;
    if value.is_empty() || value.len() > 128 || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    Some(value.to_owned())
}

fn generate_request_id() -> String {
    const_hex::encode(rand::random::<u128>().to_be_bytes())
}

pub async fn request_id(mut req: Request, next: Next) -> Response {
    let id = req
        .headers()
        .get("x-request-id")
        .and_then(valid_request_id)
        .unwrap_or_else(generate_request_id);
    req.extensions_mut().insert(RequestId(id.clone()));

    let mut response = next.run(req).await;
    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}

fn status_code(status: StatusCode) -> (&'static str, &'static str) {
    match status {
        StatusCode::BAD_REQUEST => ("invalid_request", "bad request"),
        StatusCode::NOT_FOUND => ("not_found", "not found"),
        StatusCode::METHOD_NOT_ALLOWED => ("invalid_request", "method not allowed"),
        StatusCode::REQUEST_TIMEOUT => ("request_timeout", "request timed out"),
        StatusCode::PAYLOAD_TOO_LARGE => ("payload_too_large", "payload too large"),
        StatusCode::TOO_MANY_REQUESTS => ("rate_limited", "rate limit exceeded"),
        StatusCode::SERVICE_UNAVAILABLE => ("node_unavailable", "node unavailable"),
        StatusCode::INTERNAL_SERVER_ERROR => ("internal", "internal server error"),
        _ => ("internal", "request failed"),
    }
}

fn json_response(mut parts: axum::http::response::Parts, body: &ApiErrorBody) -> Response {
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    parts.headers.remove(header::CONTENT_LENGTH);
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

pub async fn error_body(req: Request, next: Next) -> Response {
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map(|id| id.0.clone())
        .unwrap_or_default();

    let response = next.run(req).await;
    if response.extensions().get::<StructuredBody>().is_some() {
        return response;
    }

    if let Some(body) = response.extensions().get::<ApiErrorBody>().cloned() {
        let mut body = body;
        body.request_id = request_id;
        let (parts, _) = response.into_parts();
        return json_response(parts, &body);
    }

    let status = response.status();
    if status.is_client_error() || status.is_server_error() {
        let (code, message) = status_code(status);
        let body = ApiErrorBody {
            code: code.into(),
            message: message.into(),
            details: None,
            request_id,
        };
        let (parts, _) = response.into_parts();
        return json_response(parts, &body);
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([127, 0, 0, last])
    }

    #[test]
    fn fixed_window_allows_120_then_rejects() {
        let mut limiter = RateLimiter::new(120);
        let start = Instant::now();
        for _ in 0..120 {
            assert!(limiter.check_at(ip(1), start));
        }
        assert!(!limiter.check_at(ip(1), start + Duration::from_secs(1)));
        assert!(limiter.check_at(ip(1), start + Duration::from_secs(61)));
    }

    #[test]
    fn zero_disables_the_limiter() {
        let mut limiter = RateLimiter::new(0);
        let start = Instant::now();
        for _ in 0..10_000 {
            assert!(limiter.check_at(ip(1), start));
        }
    }

    #[test]
    fn idle_keys_are_swept() {
        let mut limiter = RateLimiter::new(120);
        let start = Instant::now();
        assert!(limiter.check_at(ip(7), start));
        assert!(limiter.tracked(ip(7)));

        // 256 checks well past two windows trigger the sweep.
        let later = start + Duration::from_secs(180);
        for _ in 0..SWEEP_EVERY {
            limiter.check_at(ip(8), later);
        }
        assert!(!limiter.tracked(ip(7)));
    }
}
