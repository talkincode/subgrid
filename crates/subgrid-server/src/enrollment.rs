//! Optional local enrollment authority. Only the provider handles device keys.
use crate::http::{ApiError, AppState, require_capability, require_session, verify_csrf};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subgrid_store::{
    OperatorCapability,
    auth::{ActiveSession, DEFAULT_REVIEW_TTL_SECS, PendingReview},
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    action: String,
    label: String,
    target: String,
    id: String,
    revision: String,
}
#[derive(Serialize, Deserialize)]
struct Service {
    id: String,
    label: String,
    ready: bool,
}
#[derive(Serialize, Deserialize)]
struct Device {
    id: String,
    label: String,
    target: String,
    state: String,
    ready: bool,
}
#[derive(Serialize, Deserialize)]
struct Inventory {
    revision: String,
    services: Vec<Service>,
    devices: Vec<Device>,
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "provider_unavailable",
        "Check the enrollment provider and refresh before retrying.",
    )
}
fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "invalid_selection",
        "Selection changed or unavailable. Refresh the inventory.",
    )
}
fn check(state: &AppState, s: &ActiveSession) -> Result<(), ApiError> {
    require_capability(
        state,
        s,
        OperatorCapability::Onboarding,
        "service.enrollment",
    )?;
    if state.cfg.server.enrollment_socket.is_none() {
        return Err(unavailable());
    }
    Ok(())
}
fn reply(value: Value) -> Response {
    ([("cache-control", "no-store")], Json(value)).into_response()
}
async fn provider(state: &AppState, s: &ActiveSession, change: Value) -> Result<Value, ApiError> {
    let path = std::path::Path::new(
        state
            .cfg
            .server
            .enrollment_socket
            .as_deref()
            .ok_or_else(unavailable)?,
    );
    let request =
        json!({"version":1,"hub":state.cfg.default_hub.id,"actor":s.operator.id,"change":change});
    let exchange = async {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !path.is_absolute()
            || !meta.file_type().is_socket()
            || meta.permissions().mode() & 0o777 != 0o600
        {
            return None;
        }
        let mut conn = tokio::net::UnixStream::connect(path).await.ok()?;
        conn.write_all(format!("{request}\n").as_bytes())
            .await
            .ok()?;
        let mut line = String::new();
        tokio::io::BufReader::new(conn.take(131072))
            .read_line(&mut line)
            .await
            .ok()?;
        if !line.ends_with('\n') {
            return None;
        }
        serde_json::from_str::<Value>(&line).ok()
    };
    let value = tokio::time::timeout(std::time::Duration::from_secs(6), exchange)
        .await
        .ok()
        .flatten()
        .ok_or_else(unavailable)?;
    if value["ok"] != true {
        return Err(conflict());
    }
    Ok(value)
}
async fn inventory(state: &AppState, s: &ActiveSession) -> Result<Inventory, ApiError> {
    let mut data = provider(state, s, json!({"action":"list"})).await?;
    serde_json::from_value(data["inventory"].take()).map_err(|_| unavailable())
}
pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    check(&state, &session)?;
    Ok(reply(json!(inventory(&state, &session).await?)))
}
pub async fn review(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> Result<Response, ApiError> {
    let s = require_session(&state, &headers)?;
    verify_csrf(&state, &s, &headers)?;
    check(&state, &s)?;
    let data = inventory(&state, &s).await?;
    if change.revision != data.revision
        || !(1..=32).contains(&change.label.len())
        || !change
            .label
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(conflict());
    }
    let existing = data.devices.iter().find(|d| d.label == change.label);
    let destination = data
        .services
        .iter()
        .find(|d| d.id == change.target && d.ready);
    let summary = match (change.action.as_str(), existing, destination) {
        ("issue", None, Some(t)) if change.id.is_empty() => format!(
            "Authorize first scan / 授权首次扫码 · {} → {} [{}]",
            change.label, t.label, t.id
        ),
        ("switch", Some(d), Some(t))
            if d.id == change.id && d.state == "active" && d.target != change.target =>
        {
            format!(
                "Switch / 切换 · {} [{}] → {} [{}]",
                change.label, d.target, t.label, t.id
            )
        }
        ("revoke", Some(d), _) if d.id == change.id && change.target == d.target => {
            format!("Revoke / 吊销 · {} [{}]", change.label, d.id)
        }
        _ => return Err(conflict()),
    };
    let now = state.now();
    let store = state.store.lock().expect("store");
    let r = store
        .create_pending_review(
            &s.operator.id,
            &s.session_id,
            "service.enrollment",
            "service_enrollment",
            &change.label,
            &summary,
            &json!(change).to_string(),
            DEFAULT_REVIEW_TTL_SECS,
            now,
        )
        .map_err(ApiError::from_store)?;
    let step = store
        .count_passkeys(&s.operator.id)
        .map_err(ApiError::from_store)?
        > 0
        || s.operator.passkey_required;
    Ok(reply(
        json!({"review_token":r.token,"summary":summary,"requires_passkey_step_up":step,"step_up_active":s.has_fresh_step_up(now)}),
    ))
}
pub async fn execute(
    state: &AppState,
    s: &ActiveSession,
    r: &PendingReview,
    now: i64,
) -> Result<Response, ApiError> {
    check(state, s)?;
    let c: Change = serde_json::from_str(&r.payload_json).map_err(|_| conflict())?;
    let result = provider(state, s, json!(c)).await;
    state
        .store
        .lock()
        .expect("store")
        .record_audit(
            &s.operator.id,
            &format!("enrollment.{}", c.action),
            "service_device",
            &c.label,
            if result.is_ok() { "ok" } else { "failed" },
            &r.summary,
            now,
        )
        .map_err(ApiError::from_store)?;
    let response = result?;
    if c.action == "issue" {
        let ticket = response["ticket"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 1024)
            .ok_or_else(unavailable)?;
        let svg = crate::http_sublink::render_qr_svg(ticket).map_err(|_| unavailable())?;
        return Ok(reply(
            json!({"svg":svg,"expires":response["expires"].as_i64().ok_or_else(unavailable)?}),
        ));
    }
    Ok(reply(json!({"accepted":true})))
}
