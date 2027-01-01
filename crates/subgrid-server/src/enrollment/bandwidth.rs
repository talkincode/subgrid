//! Per-gateway limits come from a separate helper. Only it knows the interface
//! mapping and holds network privileges. The application provider cannot set rates.
use super::{
    ActiveSession, ApiError, AppState, Change, Inventory, StatusCode, conflict, inventory,
    socket_request,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashMap, time::Duration};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Limits {
    revision: String,
    download_kbps: u32,
    upload_kbps: u32,
}

impl Limits {
    pub(super) fn valid(&self) -> bool {
        (1..=256).contains(&self.revision.len())
            && !self.revision.chars().any(char::is_control)
            && [self.download_kbps, self.upload_kbps]
                .into_iter()
                .all(|n| n == 0 || (64..=1_000_000).contains(&n))
    }

    fn same_rates(&self, other: &Self) -> bool {
        self.download_kbps == other.download_kbps && self.upload_kbps == other.upload_kbps
    }

    fn describe(&self) -> String {
        let rate = |n| {
            if n == 0 {
                "Unlimited / 不限速".to_owned()
            } else {
                format!("{} Mbps", f64::from(n) / 1000.0)
            }
        };
        let down = rate(self.download_kbps);
        let up = rate(self.upload_kbps);
        format!("Download / 下载 {down}, upload / 上传 {up}")
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct Status {
    #[serde(flatten)]
    limits: Limits,
    applied: bool,
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "bandwidth_unavailable",
        "Check the bandwidth helper and refresh the gateway before retrying.",
    )
}

pub(super) async fn attach(
    state: &AppState,
    app: &str,
    data: &mut Inventory,
) -> Result<(), ApiError> {
    let Some(path) = &state.cfg.server.bandwidth_socket else {
        return Ok(());
    };
    if app.is_empty() || !data.services.iter().any(|s| s.lab.is_some()) {
        return Ok(());
    }
    let mut response = socket_request(
        path,
        json!({"action":"list", "application":app}),
        Duration::from_millis(1500),
    )
    .await
    .ok_or_else(unavailable)?;
    if response["ok"] != true || response["application"] != app {
        return Err(unavailable());
    }
    let mut rates: HashMap<String, Status> =
        serde_json::from_value(response["services"].take()).map_err(|_| unavailable())?;
    if rates.values().any(|entry| !entry.limits.valid()) {
        return Err(unavailable());
    }
    for node in data.services.iter_mut().filter(|s| s.lab.is_some()) {
        node.bandwidth = rates.remove(&node.id);
    }
    Ok(())
}

pub(super) fn review(data: &Inventory, c: &Change) -> Result<String, ApiError> {
    let node = data
        .services
        .iter()
        .find(|s| s.id == c.id && s.label == c.label && s.lab.is_some())
        .ok_or_else(conflict)?;
    let old = node.bandwidth.as_ref().ok_or_else(conflict)?;
    let new = c.bandwidth.as_ref().ok_or_else(conflict)?;
    if !c.target.is_empty()
        || c.revision != data.revision
        || old.limits.revision != new.revision
        || (old.applied && old.limits.same_rates(new))
    {
        return Err(conflict());
    }
    let name = node.review_name();
    let current = old.limits.describe();
    let proposed = new.describe();
    let status = if old.applied {
        ""
    } else {
        " (not applied / 未生效)"
    };
    Ok(format!(
        "Shared bandwidth for all devices / 所有设备共享带宽 · {name}\nCurrent setting / 变更前　{current}{status}\nNew setting / 变更后　{proposed}"
    ))
}

pub(super) async fn apply(
    state: &AppState,
    session: &ActiveSession,
    c: &Change,
    approved: &str,
) -> Result<Value, ApiError> {
    let path = state
        .cfg
        .server
        .bandwidth_socket
        .as_ref()
        .ok_or_else(conflict)?;
    let app = &c.application;
    let new = c.bandwidth.as_ref().ok_or_else(conflict)?;
    // Recheck the provider's revision and the exact gateway identity displayed
    // in the review, even if the provider forgot to revision a name or lab change.
    let mut data = inventory(state, session, app).await?;
    attach(state, app, &mut data).await?;
    let summary = review(&data, c)?;
    if format!("[{app}] {summary}") != approved {
        return Err(conflict());
    }
    let mut response = socket_request(
        path,
        json!({"action":"set","application":app,"id":c.id,"revision":new.revision,
               "download_kbps":new.download_kbps,"upload_kbps":new.upload_kbps}),
        Duration::from_secs(12),
    )
    .await
    .ok_or_else(unavailable)?;
    if response["ok"] == false && response["error"] == "conflict" {
        return Err(conflict());
    }
    if response["ok"] != true || response["application"] != *app || response["id"] != c.id {
        return Err(unavailable());
    }
    let actual: Status =
        serde_json::from_value(response["bandwidth"].take()).map_err(|_| unavailable())?;
    if !actual.applied
        || !actual.limits.valid()
        || !actual.limits.same_rates(new)
        || actual.limits.revision == new.revision
    {
        return Err(unavailable());
    }
    Ok(json!({"ok":true}))
}
