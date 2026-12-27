//! Per-spoke management ingress. Only inventory identities enter reviews.
//! The deployment agent verifies a signed, destination-bound policy offline.
use crate::http::{ApiError, AppState, require_admin, require_capability, require_session};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subgrid_store::{OperatorCapability, Store, StoreError, auth::ActiveSession};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    source: String,
    protocol: String,
    port: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub node_id: String,
    pub revision: u64,
    pub grants: Vec<Grant>,
}

pub fn authorize(state: &AppState, session: &ActiveSession, action: &str) -> Result<(), ApiError> {
    require_admin(state, session, action)?;
    require_capability(state, session, OperatorCapability::Routing, action)
}

impl Policy {
    fn key(&self) -> String {
        format!("guard/{}", self.node_id)
    }

    pub fn resolve(&self, store: &Store, hub_id: &str) -> Result<Value, StoreError> {
        let target = store.get_node(&self.node_id)?;
        if target.hub_id != hub_id || target.status == "suspended" || self.grants.len() > 32 {
            return Err(StoreError::InvalidInput(
                "expected active local target and at most 32 grants".into(),
            ));
        }
        let mut rules = Vec::new();
        for grant in &self.grants {
            let src = store.get_node(&grant.source)?;
            if src.hub_id != hub_id
                || src.id == target.id
                || src.status == "suspended"
                || !matches!(
                    (grant.protocol.as_str(), grant.port),
                    ("tcp" | "udp", Some(1..)) | ("icmp", None)
                )
            {
                return Err(StoreError::InvalidInput(
                    "invalid management source, protocol or port".into(),
                ));
            }
            let rule =
                json!({"source":src.overlay_ip, "protocol":grant.protocol,"port":grant.port});
            if rules.contains(&rule) {
                return Err(StoreError::InvalidInput(
                    "duplicate management grant".into(),
                ));
            }
            rules.push(rule);
        }
        Ok(
            json!({"kind":"subgrid.management.v1","node_id":self.node_id,"hub_id":hub_id,
                  "destination":target.overlay_ip,"revision":self.revision,"grants":rules}),
        )
    }

    pub fn validate_next(&self, store: &Store, hub_id: &str) -> Result<Value, StoreError> {
        let current = load(store, &self.node_id)?.map_or(0, |p| p.revision);
        if current.checked_add(1) != Some(self.revision) {
            return Err(StoreError::Conflict("stale management revision".into()));
        }
        self.resolve(store, hub_id)
    }

    pub fn publish(&self, state: &AppState, actor: &str, now: i64) -> Result<Value, ApiError> {
        if state.cfg.server.signing_key_file.is_none() {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "signing_key_required",
                "configure a persistent signing key before publishing management policy",
            ));
        }
        let store = state.store.lock().expect("store lock");
        let hub = &state.cfg.default_hub.id;
        store
            .record_verified_activation(|store| {
                let body = self.validate_next(store, hub)?;
                // Keep the exact signed document. A later suspension or signing-key
                // rollover must not silently change an already reviewed revision.
                let previous = load(store, &self.node_id)?;
                let prior = previous
                    .as_ref()
                    .map(|p| {
                        serde_json::from_str::<Value>(p.envelope["payload"].as_str().unwrap_or(""))
                            .map_err(|_| StoreError::InvalidInput("invalid prior policy".into()))
                    })
                    .transpose()?;
                let old = prior
                    .as_ref()
                    .map(|v| {
                        v["grants"]
                            .as_array()
                            .ok_or_else(|| StoreError::InvalidInput("invalid prior grants".into()))
                    })
                    .transpose()?
                    .map_or(&[][..], Vec::as_slice);
                let new = body["grants"].as_array().expect("resolved grant list");
                let added = new.iter().filter(|rule| !old.contains(rule)).count();
                let removed = old.iter().filter(|rule| !new.contains(rule)).count();
                let envelope = signed(state, body);
                let data = json!({"revision":self.revision,"envelope":envelope}).to_string();
                store.set_metadata(&self.key(), &data, now)?;
                for grant in &self.grants {
                    store.set_metadata(
                        &format!("guard-source/{}", grant.source),
                        "reserved",
                        now,
                    )?;
                }
                store.record_audit(
                    actor,
                    "management.publish",
                    "node",
                    &self.node_id,
                    "ok",
                    &format!(
                        "revision={} grants={} added={added} removed={removed}",
                        self.revision,
                        self.grants.len()
                    ),
                    now,
                )?;
                Ok(envelope)
            })
            .map_err(ApiError::from_store)
    }
}

#[derive(Deserialize)]
struct Publication {
    revision: u64,
    envelope: Value,
}

fn load(store: &Store, id: &str) -> Result<Option<Publication>, StoreError> {
    store
        .get_metadata(&format!("guard/{id}"))?
        .map(|s| serde_json::from_str(&s).map_err(|e| StoreError::InvalidInput(e.to_string())))
        .transpose()
}

fn signed(state: &AppState, body: Value) -> Value {
    let payload = body.to_string();
    json!({"signature":state.signing_key.sign_management(&payload),"payload":payload})
}

pub async fn download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let session = require_session(&state, &headers)?;
    authorize(&state, &session, "management.read")?;
    let store = state.store.lock().expect("store lock");
    let policy = load(&store, &id)
        .map_err(ApiError::from_store)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no_policy", "no published policy"))?;
    store.get_node(&id).map_err(ApiError::from_store)?;
    Ok(Json(policy.envelope))
}
