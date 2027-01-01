//! Optional local enrollment authority. Only the provider handles device keys.
mod bandwidth;

use crate::http::{ApiError, AppState, require_capability, require_session, verify_csrf};
use axum::{
    Json,
    extract::{Query, State},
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    application: String,
    #[serde(default, skip_serializing)]
    code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bandwidth: Option<bandwidth::Limits>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lab: Option<u8>,
    // An empty string allows editing. An absent field means unsupported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alias: Option<String>,
    // Only the independently configured helper may advertise a rate limit.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    bandwidth: Option<bandwidth::Status>,
}
impl Service {
    fn review_name(&self) -> String {
        let mut name = String::new();
        if let Some(n) = self.lab {
            let number = "一二三四五六七八九十"
                .chars()
                .nth(usize::from(n) - 1)
                .map_or_else(|| n.to_string(), |c| c.to_string());
            name = format!("Lab {n} / {number}号实验室 · ");
        }
        if let Some(alias) = self.alias.as_deref().filter(|a| !a.is_empty()) {
            name.push_str(alias);
            name.push_str(" · ");
        }
        format!("{name}{} [{}]", self.label, self.id)
    }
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
    #[serde(skip_deserializing, skip_serializing_if = "std::ops::Not::not")]
    bandwidth_unavailable: bool,
    #[serde(default)]
    default_node: Option<String>,
    #[serde(default)]
    private_follows_device: bool,
    revision: String,
    services: Vec<Service>,
    devices: Vec<Device>,
}

// Reject invisible formatting (including bidi overrides), non-printing
// characters and ambiguous spaces. A blank value explicitly clears an alias.
fn valid_alias(value: &str) -> bool {
    let count = value.chars().count();
    // Printable quotes and backslashes gain one extra escape character each.
    if count > 48
        || value.trim() != value
        || value.contains("  ")
        || value.escape_debug().count() != count + value.matches(['\'', '"', '\\']).count()
    {
        return false;
    }
    // Only the provider can assign the numbers shown on a client.
    let key = value.to_ascii_lowercase();
    let english = key.strip_prefix("lab").is_some_and(|s| {
        let n = s.trim_start();
        !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
    });
    let chinese = key.strip_suffix("号实验室").is_some_and(|n| {
        !n.is_empty()
            && n.chars()
                .all(|c| c.is_ascii_digit() || "一二三四五六七八九十百零〇两".contains(c))
    });
    !english && !chinese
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
    if state.cfg.server.enrollment_socket.is_none() && state.cfg.server.applications.is_empty() {
        return Err(unavailable());
    }
    Ok(())
}
fn reply(value: Value) -> Response {
    ([("cache-control", "no-store")], Json(value)).into_response()
}
async fn provider(
    state: &AppState,
    s: &ActiveSession,
    app: &str,
    change: Value,
) -> Result<Value, ApiError> {
    let config = &state.cfg.server;
    let (path, request) = if app.is_empty() {
        (
            config.enrollment_socket.as_ref().ok_or_else(conflict)?,
            json!({"version":1,"hub":state.cfg.default_hub.id,"actor":s.operator.id,"change":change}),
        )
    } else {
        (
            config.applications.get(app).ok_or_else(conflict)?,
            json!({"version":2,"application":app,"hub":state.cfg.default_hub.id,"actor":s.operator.id,"change":change}),
        )
    };
    let value = socket_request(path, request, std::time::Duration::from_secs(6))
        .await
        .ok_or_else(unavailable)?;
    if value["ok"] != true || (!app.is_empty() && value["application"] != app) {
        return Err(conflict());
    }
    Ok(value)
}

async fn socket_request(path: &str, request: Value, timeout: std::time::Duration) -> Option<Value> {
    let path = std::path::Path::new(path);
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
    tokio::time::timeout(timeout, exchange).await.ok().flatten()
}
async fn inventory(state: &AppState, s: &ActiveSession, app: &str) -> Result<Inventory, ApiError> {
    let mut data = provider(state, s, app, json!({"action":"list"})).await?;
    if app.is_empty() {
        // A v1 provider has no lab mapping or device-bound policy contract.
        if let Some(view) = data["inventory"].as_object_mut() {
            view.remove("private_follows_device");
            if let Some(nodes) = view.get_mut("services").and_then(Value::as_array_mut) {
                for node in nodes.iter_mut().filter_map(Value::as_object_mut) {
                    node.remove("lab");
                    node.remove("alias");
                }
            }
        }
    }
    let inventory: Inventory =
        serde_json::from_value(data["inventory"].take()).map_err(|_| unavailable())?;
    // Slots and display names must identify exactly one gateway within this application.
    let mut services = std::collections::HashSet::new();
    let mut labs = std::collections::HashSet::new();
    let mut names: std::collections::HashSet<_> = inventory
        .services
        .iter()
        .map(|s| s.label.to_lowercase())
        .collect();
    if inventory.revision.is_empty()
        || inventory.services.iter().any(|s| {
            s.id.is_empty()
                || !services.insert(&s.id)
                || s.lab
                    .is_some_and(|n| !(1..=128).contains(&n) || !labs.insert(n))
                || s.alias.as_ref().is_some_and(|a| {
                    !a.is_empty() && (!valid_alias(a) || !names.insert(a.to_lowercase()))
                })
        })
    {
        return Err(unavailable());
    }
    Ok(inventory)
}
#[derive(Deserialize)]
pub struct Selection {
    #[serde(default)]
    application: String,
}
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<Selection>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    check(&state, &session)?;
    let mut data = inventory(&state, &session, &q.application).await?;
    if bandwidth::attach(&state, &q.application, &mut data)
        .await
        .is_err()
    {
        data.bandwidth_unavailable = true;
    }
    Ok(reply(json!(data)))
}
fn check_action(state: &AppState, s: &ActiveSession, c: &Change) -> Result<(), ApiError> {
    if !matches!(c.action.as_str(), "issue" | "switch" | "revoke") {
        if c.application.is_empty() {
            return Err(conflict());
        }
        crate::http::require_admin(state, s, "application.manage")?;
    }
    if (c.action == "bandwidth") != c.bandwidth.is_some()
        || c.bandwidth
            .as_ref()
            .is_some_and(|b| !b.valid() || !c.code.is_empty())
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_bandwidth",
            "Provide a current revision and integer rates of 64 to 1000000 kbps or zero for unlimited.",
        ));
    }
    if (c.action == "alias") != c.alias.is_some()
        || c.alias
            .as_ref()
            .is_some_and(|a| !valid_alias(a) || !c.code.is_empty())
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_alias",
            "Use up to 48 printable characters with single spaces, or clear the display name.",
        ));
    }
    Ok(())
}
pub async fn review(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut change): Json<Change>,
) -> Result<Response, ApiError> {
    let s = require_session(&state, &headers)?;
    verify_csrf(&state, &s, &headers)?;
    check(&state, &s)?;
    let app = change.application.clone();
    check_action(&state, &s, &change)?;
    let mut data = inventory(&state, &s, &app).await?;
    if change.revision != data.revision
        || (change.label.is_empty() && change.action != "reject")
        || change.label.len() > 32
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
        ("pair" | "reject", _, _) if change.id.is_empty() && change.target.is_empty() => {
            if change.action == "pair"
                && data.services.iter().any(|s| {
                    s.alias
                        .as_ref()
                        .is_some_and(|a| a.to_lowercase() == change.label)
                })
            {
                return Err(conflict());
            }
            if change.code.len() != 8 || !change.code.bytes().all(|b| b.is_ascii_digit()) {
                return Err(conflict());
            }
            let resolved = provider(
                &state,
                &s,
                &app,
                json!({"action":"resolve","code":change.code}),
            )
            .await?;
            let field = |k: &str| {
                resolved[k]
                    .as_str()
                    .filter(|v| {
                        (16..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                    .ok_or_else(unavailable)
            };
            change.id = field("request")?.to_owned();
            let key = field("fingerprint")?;
            if change.action == "reject" && change.label.is_empty() {
                change.label = format!("request-{}", change.id[..16].to_ascii_lowercase());
            }
            let verb = if change.action == "pair" {
                "Pair node / 配对节点"
            } else {
                "Reject node / 拒绝节点"
            };
            format!(
                "{verb} · {} · Verify fingerprint / 核对指纹 {key}",
                change.label
            )
        }
        ("bandwidth", _, _) => {
            bandwidth::attach(&state, &app, &mut data).await?;
            bandwidth::review(&data, &change)?
        }
        ("alias" | "default" | "remove", _, _) if change.target.is_empty() => {
            let node = data
                .services
                .iter()
                .find(|t| t.id == change.id && t.label == change.label)
                .ok_or_else(conflict)?;
            if change.action == "alias" {
                let old = node.alias.as_deref().ok_or_else(conflict)?;
                let new = change.alias.as_deref().ok_or_else(conflict)?;
                let key = new.to_lowercase();
                if old == new
                    || (!new.is_empty()
                        && data.services.iter().any(|s| {
                            s.label.to_lowercase() == key
                                || (s.id != node.id
                                    && s.alias.as_ref().is_some_and(|a| a.to_lowercase() == key))
                        }))
                {
                    return Err(conflict());
                }
                if new.is_empty() {
                    format!(
                        "Clear gateway display name / 清除网关管理名称 · {}",
                        node.review_name()
                    )
                } else {
                    format!(
                        "Set gateway display name / 设置网关管理名称 · {} → {new}",
                        node.review_name()
                    )
                }
            } else {
                let verb = if change.action == "default" && node.ready {
                    "Set default / 设为默认"
                } else if change.action == "remove"
                    && !data.devices.iter().any(|d| d.target == node.id)
                {
                    "Remove node / 移除节点"
                } else {
                    return Err(conflict());
                };
                format!("{verb} · {}", node.review_name())
            }
        }
        ("issue", None, Some(t)) if change.id.is_empty() => format!(
            "Authorize first scan / 授权首次扫码 · {} → {}",
            change.label,
            t.review_name()
        ),
        ("switch", Some(d), Some(t))
            if d.id == change.id && d.state == "active" && d.target != change.target =>
        {
            let previous = data
                .services
                .iter()
                .find(|s| s.id == d.target)
                .map_or_else(|| format!("[{}]", d.target), Service::review_name);
            let effect = if data.private_follows_device {
                "The device keeps its private access rules. / 该设备的内网白名单保持不变。"
            } else {
                "Existing private access rules will be cleared. / 该设备的内网白名单将被清空。"
            };
            format!(
                "Switch / 切换 · {} · {previous} → {}\n{effect}",
                change.label,
                t.review_name()
            )
        }
        ("revoke", Some(d), _) if d.id == change.id && change.target == d.target => {
            format!("Revoke / 吊销 · {} [{}]", change.label, d.id)
        }
        _ => return Err(conflict()),
    };
    let summary = if app.is_empty() {
        summary
    } else {
        format!("[{app}] {summary}")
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
    check_action(state, s, &c)?;
    let result = if c.action == "bandwidth" {
        bandwidth::apply(state, s, &c, &r.summary).await
    } else {
        let mut payload = json!(c);
        payload
            .as_object_mut()
            .ok_or_else(conflict)?
            .remove("application");
        provider(state, s, &c.application, payload).await
    };
    state
        .store
        .lock()
        .expect("store")
        .record_audit(
            &s.operator.id,
            &format!("enrollment.{}", c.action),
            if c.action == "bandwidth" {
                "service_gateway"
            } else {
                "service_device"
            },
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
