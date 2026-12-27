//! v0.2 Wave 1 HTTP surface:
//! - GET /api/v1/audit: filtered, paginated audit log browser (JSON or CSV export).
//! - GET /console/audit: bilingual SSR audit browser with filter form and export links.
//! - GET /metrics: Prometheus text exposition, loopback-or-authorized access only.

use crate::console;
use crate::http::{ApiError, AppState, extract_locale, require_capability, require_session};
use crate::security::PeerClientIp;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;
use std::fmt::Write as _;
use std::net::SocketAddr;
use subgrid_store::auth::AuditEvent;
use subgrid_store::hygiene::{AuditQueryFilter, MAX_AUDIT_PAGE_SIZE};
use subgrid_store::{OperatorCapability, now_unix};

#[derive(Clone, Debug, Default, Deserialize)]
pub struct AuditBrowserQuery {
    pub lang: Option<String>,
    pub limit: Option<String>,
    pub offset: Option<String>,
    /// Preferred filter name.
    pub action_prefix: Option<String>,
    /// Legacy alias kept for the original M1 /api/v1/audit?action=... clients.
    pub action: Option<String>,
    pub actor: Option<String>,
    pub target_type: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub format: Option<String>,
}

fn parse_usize(raw: Option<&str>, name: &str) -> Result<Option<usize>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => s
            .parse::<usize>()
            .map(Some)
            .map_err(|_| format!("{name} must be a non-negative integer")),
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Format Unix seconds as UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ).
pub fn format_utc_iso(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Parse a Unix timestamp or UTC ISO-8601 / YYYY-MM-DD value.
pub fn parse_time_bound(raw: &str, end_of_day: bool) -> Result<i64, String> {
    let s = raw.trim();
    if let Ok(n) = s.parse::<i64>() {
        return if n > 0 {
            Ok(n)
        } else {
            Err("timestamp must be positive".to_owned())
        };
    }
    let bad =
        || format!("invalid time '{s}' (use Unix seconds, YYYY-MM-DD, or YYYY-MM-DDTHH:MM:SSZ)");
    let (date, time) = match s.split_once(['T', ' ']) {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() != 3 {
        return Err(bad());
    }
    let y: i64 = parts[0].parse().map_err(|_| bad())?;
    let m: u32 = parts[1].parse().map_err(|_| bad())?;
    let d: u32 = parts[2].parse().map_err(|_| bad())?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || !(1970..=9999).contains(&y) {
        return Err(bad());
    }
    let mut ts = days_from_civil(y, m, d) * 86_400;
    match time {
        None => {
            if end_of_day {
                ts += 86_399;
            }
        }
        Some(t) => {
            let t = t.trim_end_matches('Z');
            let t = t.split(['+', '.']).next().unwrap_or(t);
            let tp: Vec<&str> = t.split(':').collect();
            if tp.len() < 2 || tp.len() > 3 {
                return Err(bad());
            }
            let hh: i64 = tp[0].parse().map_err(|_| bad())?;
            let mm: i64 = tp[1].parse().map_err(|_| bad())?;
            let ss: i64 = if tp.len() == 3 {
                tp[2].parse().map_err(|_| bad())?
            } else {
                0
            };
            if hh > 23 || mm > 59 || ss > 60 {
                return Err(bad());
            }
            ts += hh * 3600 + mm * 60 + ss;
        }
    }
    Ok(ts.max(1))
}

fn bounded_text(raw: Option<&str>, name: &str, max: usize) -> Result<Option<String>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) if s.len() > max || s.chars().any(char::is_control) => {
            Err(format!("{name} is too long or contains control characters"))
        }
        Some(s) => Ok(Some(s.to_owned())),
    }
}

impl AuditBrowserQuery {
    pub fn to_filter(&self) -> Result<AuditQueryFilter, String> {
        let limit = parse_usize(self.limit.as_deref(), "limit")?;
        if let Some(l) = limit
            && (l == 0 || l > MAX_AUDIT_PAGE_SIZE)
        {
            return Err(format!("limit must be between 1 and {MAX_AUDIT_PAGE_SIZE}"));
        }
        let offset = parse_usize(self.offset.as_deref(), "offset")?;
        if offset.is_some_and(|o| o > 1_000_000) {
            return Err("offset must be at most 1000000".to_owned());
        }
        let prefix = self
            .action_prefix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(self.action.as_deref());
        let since = match self
            .since
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(parse_time_bound(s, false)?),
            None => None,
        };
        let until = match self
            .until
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(parse_time_bound(s, true)?),
            None => None,
        };
        if let (Some(a), Some(b)) = (since, until)
            && a > b
        {
            return Err("since must not be later than until".to_owned());
        }
        Ok(AuditQueryFilter {
            limit,
            offset,
            action_prefix: bounded_text(prefix, "action_prefix", 64)?,
            actor: bounded_text(self.actor.as_deref(), "actor", 64)?,
            target_type: bounded_text(self.target_type.as_deref(), "target_type", 32)?,
            since,
            until,
        })
    }
}

/// Neutralize spreadsheet formula injection and escape a CSV field (RFC 4180).
pub fn csv_field(value: &str) -> String {
    let mut v = value.to_owned();
    let first = v.chars().next();
    if matches!(first, Some('=' | '+' | '-' | '@' | '\t' | '\r')) {
        v.insert(0, '\'');
    }
    if v.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v
    }
}

pub fn audit_events_csv(events: &[AuditEvent]) -> String {
    let mut out = String::from(
        "id,created_at,created_at_utc,actor_id,action,target_type,target_id,outcome,detail\r\n",
    );
    for ev in events {
        let cols = [
            ev.id.to_string(),
            ev.created_at.to_string(),
            format_utc_iso(ev.created_at),
            ev.actor_id.clone(),
            ev.action.clone(),
            ev.target_type.clone(),
            ev.target_id.clone(),
            ev.outcome.clone(),
            ev.detail.clone(),
        ];
        out.push_str(
            &cols
                .iter()
                .map(|c| csv_field(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

fn query_page(
    state: &AppState,
    filter: &AuditQueryFilter,
) -> Result<(Vec<AuditEvent>, i64), ApiError> {
    let store = state.store.lock().map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_lock",
            "store lock poisoned",
        )
    })?;
    let events = store
        .query_audit_logs(filter)
        .map_err(ApiError::from_store)?;
    let total = store
        .count_audit_logs(filter)
        .map_err(ApiError::from_store)?;
    Ok((events, total))
}

/// GET /api/v1/audit
pub async fn api_audit_query(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditBrowserQuery>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(&state, &session, OperatorCapability::Audit, "audit.list")?;
    let filter = q
        .to_filter()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_query", e))?;
    let format = q
        .format
        .as_deref()
        .unwrap_or("json")
        .trim()
        .to_ascii_lowercase();
    if !matches!(format.as_str(), "json" | "csv") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "format must be json or csv",
        ));
    }
    let (events, total) = query_page(&state, &filter)?;
    let limit = filter.effective_limit();
    let offset = filter.effective_offset();
    if format == "csv" {
        let body = audit_events_csv(&events);
        let filename = format!("subgrid-audit-{}.csv", now_unix());
        let mut resp = body.into_response();
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
            h.insert(header::CONTENT_DISPOSITION, v);
        }
        return Ok(resp);
    }
    let next_offset = if (offset + events.len()) < usize::try_from(total).unwrap_or(usize::MAX) {
        Some(offset + events.len())
    } else {
        None
    };
    Ok(Json(json!({
        "events": events,
        "total": total,
        "limit": limit,
        "offset": offset,
        "next_offset": next_offset,
    }))
    .into_response())
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Build a query string preserving the active filters.
pub fn audit_query_string(
    q: &AuditBrowserQuery,
    lang: &str,
    offset: usize,
    limit: usize,
    format: Option<&str>,
) -> String {
    let mut parts = vec![format!("lang={}", url_encode(lang))];
    let prefix = q
        .action_prefix
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(q.action.as_deref());
    for (k, v) in [
        ("action_prefix", prefix),
        ("actor", q.actor.as_deref()),
        ("target_type", q.target_type.as_deref()),
        ("since", q.since.as_deref()),
        ("until", q.until.as_deref()),
    ] {
        if let Some(v) = v.map(str::trim).filter(|s| !s.is_empty()) {
            parts.push(format!("{k}={}", url_encode(v)));
        }
    }
    parts.push(format!("limit={limit}"));
    if offset > 0 {
        parts.push(format!("offset={offset}"));
    }
    if let Some(f) = format {
        parts.push(format!("format={f}"));
    }
    parts.join("&amp;")
}

/// GET /console/audit
pub async fn console_audit_browser(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditBrowserQuery>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let locale = extract_locale(&state, q.lang.as_deref());
    if require_capability(&state, &session, OperatorCapability::Audit, "console.audit").is_err() {
        return (
            StatusCode::FORBIDDEN,
            Html(console::render_forbidden(
                state.version,
                locale,
                &session.operator,
            )),
        )
            .into_response();
    }
    let filter = match q.to_filter() {
        Ok(f) => f,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Html(console::render_audit_browser(
                    state.version,
                    locale,
                    &session.operator,
                    &session.csrf_token,
                    &q,
                    &AuditQueryFilter::default(),
                    &[],
                    0,
                    Some(&err),
                )),
            )
                .into_response();
        }
    };
    match query_page(&state, &filter) {
        Ok((events, total)) => Html(console::render_audit_browser(
            state.version,
            locale,
            &session.operator,
            &session.csrf_token,
            &q,
            &filter,
            &events,
            total,
            None,
        ))
        .into_response(),
        Err(err) => err.into_response(),
    }
}

fn request_peer_ip(
    peer: Option<Extension<PeerClientIp>>,
    connect: Option<ConnectInfo<SocketAddr>>,
) -> Option<std::net::IpAddr> {
    if let Some(Extension(PeerClientIp(ip))) = peer {
        return Some(ip);
    }
    connect.map(|ConnectInfo(addr)| addr.ip())
}

fn prometheus_escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn render_prometheus(state: &AppState) -> Result<String, String> {
    let now = state.now();
    let snap = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_owned())?;
        store
            .collect_metrics_snapshot(now)
            .map_err(|e| e.to_string())?
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# HELP subgrid_build_info Subgrid server build information."
    );
    let _ = writeln!(out, "# TYPE subgrid_build_info gauge");
    let _ = writeln!(
        out,
        "subgrid_build_info{{version=\"{}\"}} 1",
        prometheus_escape_label(state.version)
    );

    let _ = writeln!(
        out,
        "# HELP subgrid_nodes_total Managed nodes by status and node type."
    );
    let _ = writeln!(out, "# TYPE subgrid_nodes_total gauge");
    for (status, node_type, count) in &snap.nodes_by_status_type {
        let _ = writeln!(
            out,
            "subgrid_nodes_total{{status=\"{}\",node_type=\"{}\"}} {count}",
            prometheus_escape_label(status),
            prometheus_escape_label(node_type)
        );
    }

    let _ = writeln!(
        out,
        "# HELP subgrid_peers_liveness_total Peers by latest passive liveness state."
    );
    let _ = writeln!(out, "# TYPE subgrid_peers_liveness_total gauge");
    for state_name in ["online", "degraded", "offline", "unknown"] {
        let count = snap
            .peers_by_liveness
            .iter()
            .find(|(s, _)| s == state_name)
            .map_or(0, |(_, c)| *c);
        let _ = writeln!(
            out,
            "subgrid_peers_liveness_total{{state=\"{state_name}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP subgrid_hub_reloads_total Hub reload snapshots by outcome."
    );
    let _ = writeln!(out, "# TYPE subgrid_hub_reloads_total counter");
    for status in ["applied", "rolled_back", "failed"] {
        let count = snap
            .hub_reloads_by_status
            .iter()
            .find(|(s, _)| s == status)
            .map_or(0, |(_, c)| *c);
        let _ = writeln!(
            out,
            "subgrid_hub_reloads_total{{status=\"{status}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP subgrid_cluster_epoch Current cluster HA epoch."
    );
    let _ = writeln!(out, "# TYPE subgrid_cluster_epoch gauge");
    let _ = writeln!(out, "subgrid_cluster_epoch {}", snap.cluster_epoch);

    let _ = writeln!(
        out,
        "# HELP subgrid_remote_hubs_total Registered remote hubs."
    );
    let _ = writeln!(out, "# TYPE subgrid_remote_hubs_total gauge");
    let _ = writeln!(out, "subgrid_remote_hubs_total {}", snap.remote_hubs_total);

    let _ = writeln!(out, "# HELP subgrid_backups_total Recorded online backups.");
    let _ = writeln!(out, "# TYPE subgrid_backups_total gauge");
    let _ = writeln!(out, "subgrid_backups_total {}", snap.backups_total);

    let _ = writeln!(
        out,
        "# HELP subgrid_active_sessions Active operator sessions."
    );
    let _ = writeln!(out, "# TYPE subgrid_active_sessions gauge");
    let _ = writeln!(out, "subgrid_active_sessions {}", snap.active_sessions);

    let _ = writeln!(
        out,
        "# HELP subgrid_audit_events_total Audit events recorded."
    );
    let _ = writeln!(out, "# TYPE subgrid_audit_events_total gauge");
    let _ = writeln!(
        out,
        "subgrid_audit_events_total {}",
        snap.audit_events_total
    );

    let _ = writeln!(
        out,
        "# HELP subgrid_rate_limit_rejections_total Requests rejected by the unauthenticated endpoint rate limiter."
    );
    let _ = writeln!(out, "# TYPE subgrid_rate_limit_rejections_total counter");
    let _ = writeln!(
        out,
        "subgrid_rate_limit_rejections_total {}",
        state.rate_limiter.rejection_count()
    );

    let stats = &state.background_stats;
    use std::sync::atomic::Ordering;
    let _ = writeln!(
        out,
        "# HELP subgrid_background_runs_total Background scheduler runs by job and result."
    );
    let _ = writeln!(out, "# TYPE subgrid_background_runs_total counter");
    for (job, result, v) in [
        (
            "passive_poll",
            "ok",
            stats.passive_polls_ok.load(Ordering::Relaxed),
        ),
        (
            "passive_poll",
            "failed",
            stats.passive_polls_failed.load(Ordering::Relaxed),
        ),
        (
            "hygiene_sweep",
            "ok",
            stats.hygiene_sweeps_ok.load(Ordering::Relaxed),
        ),
        (
            "hygiene_sweep",
            "failed",
            stats.hygiene_sweeps_failed.load(Ordering::Relaxed),
        ),
    ] {
        let _ = writeln!(
            out,
            "subgrid_background_runs_total{{job=\"{job}\",result=\"{result}\"}} {v}"
        );
    }
    if state.cfg.server.managed_policy_checks {
        crate::posture::metrics(state, &mut out)?;
    }
    if state.cfg.server.managed_host_checks {
        managed_host_metrics(
            &mut out,
            std::path::Path::new("/var/lib/subgrid-host-subgrid/health.json"),
            now,
        );
    }
    Ok(out)
}

#[derive(Deserialize)]
pub(crate) struct HostReceipt {
    pub checked_at: i64,
    pub service_ok: bool,
    pub clock_ok: bool,
}

pub(crate) fn host_receipt(path: &std::path::Path, now: i64) -> Option<HostReceipt> {
    use std::io::Read;
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() > 1024 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1 {
            return None;
        }
    }
    let file = std::fs::File::open(path).ok()?;
    let receipt: HostReceipt = serde_json::from_reader(file.take(1025)).ok()?;
    (0..=90)
        .contains(&now.checked_sub(receipt.checked_at)?)
        .then_some(receipt)
}

pub(crate) fn managed_host_metrics(out: &mut String, path: &std::path::Path, now: i64) {
    let receipt = host_receipt(path, now);
    for (name, ok) in [
        ("receipt_fresh", receipt.is_some()),
        ("clock_ok", receipt.as_ref().is_some_and(|r| r.clock_ok)),
        ("service_ok", receipt.as_ref().is_some_and(|r| r.service_ok)),
    ] {
        let _ = writeln!(out, "# TYPE subgrid_host_{name} gauge");
        let _ = writeln!(out, "subgrid_host_{name} {}", u8::from(ok));
    }
}

/// GET /metrics
///
/// Allowed for loopback clients (local Prometheus / node exporter scrapers), for an
/// authenticated operator holding the Diagnostics capability (admins always qualify), or —
/// when `server.metrics_bearer_token_path` is configured — for a request carrying
/// `Authorization: Bearer <token>` that matches the configured token in constant time.
/// Unknown peer addresses are treated as non-loopback (fail closed).
pub async fn metrics(State(state): State<AppState>, req: axum::extract::Request) -> Response {
    let headers = req.headers().clone();
    let peer = req
        .extensions()
        .get::<PeerClientIp>()
        .copied()
        .map(Extension);
    let connect = req.extensions().get::<ConnectInfo<SocketAddr>>().copied();
    let loopback = request_peer_ip(peer, connect).is_some_and(|ip| {
        ip.is_loopback()
            || matches!(ip, std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()))
    });
    let bearer_ok = !loopback && metrics_bearer_matches(&state, &headers);
    if !loopback && !bearer_ok {
        let Ok(session) = require_session(&state, &headers) else {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"code": "forbidden", "error": "metrics require loopback access or an authorized operator session"})),
            )
                .into_response();
        };
        if require_capability(
            &state,
            &session,
            OperatorCapability::Diagnostics,
            "metrics.scrape",
        )
        .is_err()
        {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"code": "forbidden", "error": "metrics require loopback access or diagnostics capability"})),
            )
                .into_response();
        }
    }
    match render_prometheus(&state) {
        Ok(body) => {
            let mut resp = body.into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"code": "metrics_failed", "error": err})),
        )
            .into_response(),
    }
}

/// Constant-time comparison of the presented `Authorization: Bearer` token against the
/// configured metrics token. Both sides are SHA-256 hashed first so the comparison time
/// does not depend on token length. Returns false when no token is configured.
fn metrics_bearer_matches(state: &AppState, headers: &HeaderMap) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    let Some(expected) = state.metrics_bearer_token.as_deref() else {
        return false;
    };
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some((scheme, presented)) = value.trim().split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let presented = presented.trim();
    if presented.is_empty() {
        return false;
    }
    let a = Sha256::digest(presented.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    bool::from(a.ct_eq(&b))
}

/// GET /api/v1/keys/status — Admin-only key status summary.
///
/// Reports the active signing `key_id`, the previous (overlap) signing `key_id` if
/// configured, whether the rollover overlap window is active, and the distribution of
/// stored link-PSK envelope versions (`psk_version`) across all nodes.
pub async fn api_keys_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(s) => s,
        Err(err) => return err.into_response(),
    };
    if let Err(err) = crate::http::require_admin(&state, &session, "keys.status") {
        return err.into_response();
    }
    match collect_key_status(&state) {
        Ok(status) => Json(status).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"code": "keys_status_failed", "error": err})),
        )
            .into_response(),
    }
}

/// Shared key status snapshot used by the API and the console panel.
#[derive(Clone, Debug, serde::Serialize)]
pub struct KeyStatus {
    pub active_signing_key_id: String,
    pub previous_signing_key_id: Option<String>,
    pub overlap_active: bool,
    pub last_seen_signing_key_id: Option<String>,
    pub total_nodes: u64,
    pub min_psk_version: Option<u32>,
    pub max_psk_version: Option<u32>,
    pub versions: Vec<subgrid_store::metadata::PskVersionCount>,
}

pub fn collect_key_status(state: &AppState) -> Result<KeyStatus, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_owned())?;
    let dist = store
        .psk_version_distribution()
        .map_err(|e| e.to_string())?;
    let last_seen = store
        .get_metadata(subgrid_store::metadata::ACTIVE_SIGNING_KEY_ID)
        .map_err(|e| e.to_string())?;
    let previous = state.previous_signing_key.as_ref().map(|k| k.key_id());
    Ok(KeyStatus {
        active_signing_key_id: state.signing_key.key_id(),
        overlap_active: previous.is_some(),
        previous_signing_key_id: previous,
        last_seen_signing_key_id: last_seen,
        total_nodes: dist.total_nodes,
        min_psk_version: dist.min_psk_version,
        max_psk_version: dist.max_psk_version,
        versions: dist.versions,
    })
}
