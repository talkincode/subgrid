//! v0.2 Wave 4 HTTP handlers: structured topology graph, dedicated topology page,
//! and webhook test alert endpoints (API + no-JS console form).

use crate::alerts::{self, DispatchOutcome};
use crate::console::{self, Locale};
use crate::http::{ApiError, AppState, require_capability, require_session, verify_csrf};
use crate::http_m2::ConsoleLangQuery;
use crate::topology::{build_topology, render_topology_svg};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::json;
use subgrid_store::OperatorCapability;

/// `GET /api/v1/topology` — structured topology graph (Diagnostics capability).
pub async fn api_topology(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "topology.read",
    )?;
    let graph = build_topology(&state).map_err(ApiError::from_store)?;
    Ok(Json(graph).into_response())
}

fn console_guard(
    state: &AppState,
    headers: &HeaderMap,
    locale: Locale,
    action: &str,
) -> Result<subgrid_store::auth::ActiveSession, Response> {
    let session = match require_session(state, headers) {
        Ok(s) => s,
        Err(_) => return Err(Redirect::to("/console/login").into_response()),
    };
    if require_capability(state, &session, OperatorCapability::Diagnostics, action).is_err() {
        return Err((
            StatusCode::FORBIDDEN,
            Html(console::render_forbidden(
                state.version,
                locale,
                &session.operator,
            )),
        )
            .into_response());
    }
    Ok(session)
}

/// `GET /console/topology` — dedicated live SVG topology page.
pub async fn console_topology(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ConsoleLangQuery>,
) -> Response {
    let locale = Locale::parse(q.lang.as_deref(), &state.cfg.server.default_locale);
    let session = match console_guard(&state, &headers, locale, "console.topology") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svg = match build_topology(&state) {
        Ok(graph) => render_topology_svg(&graph, locale),
        Err(_) => String::new(),
    };
    Html(console::render_topology_page(
        locale,
        &session.operator,
        &session.csrf_token,
        &svg,
        state.version,
    ))
    .into_response()
}

/// `POST /api/v1/alerts/test` — deliver a test webhook (Admin or Diagnostics + CSRF).
pub async fn api_alerts_test(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "alerts.test",
    )?;
    match alerts::send_test_alert(&state, &session.operator.id).await {
        DispatchOutcome::Sent { http_status } => Ok(Json(json!({
            "ok": true,
            "http_status": http_status,
            "signed": state.alerts.is_signed(),
        }))
        .into_response()),
        DispatchOutcome::NotConfigured => Err(ApiError::new(
            StatusCode::CONFLICT,
            "alerts_not_configured",
            "alert_webhook_url is not configured",
        )),
        DispatchOutcome::Failed { error } => Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "alert_delivery_failed",
            error,
        )),
        DispatchOutcome::SuppressedCooldown { retry_after_secs } => Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "alert_cooldown",
            format!("alert suppressed by cooldown; retry after {retry_after_secs}s"),
        )),
    }
}

#[derive(Deserialize)]
pub struct ConsoleAlertTestQuery {
    pub lang: Option<String>,
    pub alert: Option<String>,
    pub tab: Option<String>,
}

#[derive(Deserialize)]
pub struct ConsoleAlertTestForm {
    pub csrf_token: Option<String>,
}

/// `POST /console/diagnostics/alerts/test` — no-JS form target; CSRF token comes from
/// the hidden form field and is compared in constant time with the session token.
pub async fn console_alerts_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ConsoleAlertTestQuery>,
    axum::Form(form): axum::Form<ConsoleAlertTestForm>,
) -> Response {
    let locale = Locale::parse(q.lang.as_deref(), &state.cfg.server.default_locale);
    let lang = locale.html_lang();
    let session = match console_guard(&state, &headers, locale, "console.alerts.test") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let provided = form.csrf_token.as_deref().unwrap_or("");
    if !subgrid_store::auth::constant_time_eq_str(provided, &session.csrf_token) {
        if let Ok(store) = state.store.lock() {
            let _ = store.record_audit(
                &session.operator.id,
                "auth.csrf_denied",
                "session",
                &session.session_id,
                "denied",
                "missing or mismatched console alert test CSRF token",
                state.now(),
            );
        }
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
    let flash = match alerts::send_test_alert(&state, &session.operator.id).await {
        DispatchOutcome::Sent { .. } => "sent",
        DispatchOutcome::NotConfigured => "not_configured",
        _ => "failed",
    };
    Redirect::to(&format!(
        "/console/diagnostics?lang={lang}&tab=alerts&alert={flash}#alerts"
    ))
    .into_response()
}

/// Render the alerts panel for the diagnostics page.
pub fn alerts_panel_html(
    state: &AppState,
    locale: Locale,
    csrf_token: &str,
    flash: Option<&str>,
) -> String {
    let target = state.alerts.target_display();
    console::render_alerts_panel(
        locale,
        csrf_token,
        state.alerts.is_configured(),
        state.alerts.is_signed(),
        target.as_deref(),
        state.alerts.cooldown_secs(),
        flash,
    )
}
