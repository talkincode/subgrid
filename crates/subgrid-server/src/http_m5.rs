//! M5 HTTP handlers: Remote Hub cluster registration & HA epoch fencing,
//! strict TLS 1.3 mTLS agent sync/heartbeat endpoints, verified SQLite online
//! backup/verify APIs, and bilingual `/console/cluster` SSR page.

use crate::console::{
    Locale, TabItem, escape_html, keep_query_in_lang_links, render_shell, render_tabs, resolve_tab,
};
use crate::http::{
    ApiError, AppState, extract_locale, require_admin, require_session,
    require_step_up_if_enrolled, verify_csrf,
};
use crate::reload::compile_hub_config;
use crate::tls::PeerClientCert;
use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::{Component, Path, PathBuf};
use subgrid_core::SubnetraNodeConfig;
use subgrid_core::cluster::{ClusterRole, HaPattern, HubClusterSyncEnvelope, HubClusterSyncInput};
use subgrid_store::auth::{ActiveSession, DEFAULT_REVIEW_TTL_SECS, PendingReview};
use subgrid_store::backup::{manifest_path_for, verify_backup_files};
use subgrid_store::cluster::{HubHeartbeatInput, NewRemoteHub};
use subgrid_store::{LATEST_SCHEMA_VERSION, OperatorLevel};

const CLUSTER_SYNC_TTL_SECS: i64 = 300;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum M5ReviewMutation {
    EpochBump { hub_id: String },
    DeleteRemoteHub { id: String },
}

#[derive(Deserialize)]
pub struct RegisterRemoteHubReq {
    pub name: String,
    pub cluster_role: String,
    pub ha_pattern: String,
    pub client_cert_fingerprint_sha256: String,
    #[serde(default)]
    pub endpoint_url: String,
}

#[derive(Deserialize, Default)]
pub struct EpochBumpReq {
    #[serde(default)]
    pub review_token: Option<String>,
}

#[derive(Deserialize)]
pub struct ConsoleLangQuery {
    pub lang: Option<String>,
    pub tab: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct DeleteHubQuery {
    #[serde(default)]
    pub review_token: Option<String>,
}

#[derive(Deserialize)]
pub struct AgentHeartbeatReq {
    pub status: String,
    pub current_epoch: i64,
    pub last_applied_revision: i64,
    #[serde(default)]
    pub last_error: String,
}

#[derive(Deserialize)]
pub struct VerifyBackupReq {
    pub db_path: String,
    #[serde(default)]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub allow_stale: bool,
}

/// `GET /api/v1/cluster/hubs` (Admin-only)
pub async fn api_cluster_hubs_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_admin(&state, &session, "cluster.hubs.list")?;

    let hub_id = &state.cfg.default_hub.id;
    let store = state.store.lock().expect("store lock");
    let epoch = store
        .get_cluster_epoch(hub_id)
        .map_err(ApiError::from_store)?;
    let hubs = store
        .list_remote_hubs(hub_id)
        .map_err(ApiError::from_store)?;
    let hub = store.get_hub(hub_id).map_err(ApiError::from_store)?;

    Ok(Json(json!({
        "hub_id": hub_id,
        "config_revision": hub.config_revision,
        "epoch": epoch,
        "hubs": hubs,
        "signing_public_key": state.signing_key.public_key_hex(),
    }))
    .into_response())
}

/// `POST /api/v1/cluster/hubs` (Admin-only + CSRF)
pub async fn api_cluster_hubs_register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRemoteHubReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_admin(&state, &session, "cluster.hubs.register")?;

    let cluster_role = ClusterRole::parse(&req.cluster_role).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "cluster_role must be primary, standby, or shard",
        )
    })?;
    let ha_pattern = HaPattern::parse(&req.ha_pattern).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "ha_pattern must be pattern_a or pattern_b",
        )
    })?;

    let now = state.now();
    let hub_id = state.cfg.default_hub.id.clone();
    let store = state.store.lock().expect("store lock");
    let record = store
        .register_remote_hub(
            NewRemoteHub {
                hub_id,
                name: req.name,
                cluster_role,
                ha_pattern,
                client_cert_fingerprint_sha256: req.client_cert_fingerprint_sha256,
                endpoint_url: req.endpoint_url,
            },
            now,
        )
        .map_err(ApiError::from_store)?;

    let _ = store.record_audit(
        &session.operator.id,
        "cluster.hub.register",
        "cluster",
        &record.id,
        "ok",
        &format!(
            "registered remote hub '{}' role={} pattern={}",
            record.name, record.cluster_role, record.ha_pattern
        ),
        now,
    );

    Ok((StatusCode::CREATED, Json(json!({ "hub": record }))).into_response())
}

/// `DELETE /api/v1/cluster/hubs/{id}` (Admin-only + CSRF + two-step review)
pub async fn api_cluster_hubs_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<DeleteHubQuery>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_admin(&state, &session, "cluster.hubs.delete")?;

    let now = state.now();
    let supplied_token = query.review_token.or_else(|| {
        headers
            .get("x-subgrid-review-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    });

    if let Some(token) = supplied_token {
        let review = {
            let mut store = state.store.lock().expect("store lock");
            require_step_up_if_enrolled(&store, &session, "cluster.hub.delete", &id, now)?;
            store
                .consume_pending_review(&token, &session.operator.id, &session.session_id, now)
                .map_err(ApiError::from_store)?
        };
        return execute_m5_review(&state, &session, &review, now).await;
    }

    let store = state.store.lock().expect("store lock");
    let existing = store
        .get_remote_hub(&id)
        .map_err(ApiError::from_store)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "remote hub not found"))?;
    let mutation = M5ReviewMutation::DeleteRemoteHub { id: id.clone() };
    let payload_json = serde_json::to_string(&mutation).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;
    let summary = format!("Remove remote hub '{}' ({})", existing.name, existing.id);
    let review = store
        .create_pending_review(
            &session.operator.id,
            &session.session_id,
            "cluster.hub.delete",
            "cluster",
            &id,
            &summary,
            &payload_json,
            DEFAULT_REVIEW_TTL_SECS,
            now,
        )
        .map_err(ApiError::from_store)?;
    let requires_passkey_step_up = store.count_passkeys(&session.operator.id).unwrap_or(0) > 0
        || session.operator.passkey_required;
    let _ = store.record_audit(
        &session.operator.id,
        "review.create",
        "cluster",
        &id,
        "ok",
        &summary,
        now,
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "review_token": review.token,
            "action": review.action,
            "summary": review.summary,
            "requires_passkey_step_up": requires_passkey_step_up,
            "step_up_active": session.has_fresh_step_up(now),
            "expires_at": review.expires_at,
        })),
    )
        .into_response())
}

/// `POST /api/v1/cluster/epoch/bump` (Admin-only + CSRF + two-step review)
pub async fn api_cluster_epoch_bump(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Option<Json<EpochBumpReq>>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_admin(&state, &session, "cluster.epoch.bump")?;

    let now = state.now();
    let hub_id = state.cfg.default_hub.id.clone();
    let body = req.map(|Json(v)| v).unwrap_or_default();

    if let Some(token) = body.review_token {
        let review = {
            let mut store = state.store.lock().expect("store lock");
            require_step_up_if_enrolled(&store, &session, "cluster.epoch.bump", &hub_id, now)?;
            store
                .consume_pending_review(&token, &session.operator.id, &session.session_id, now)
                .map_err(ApiError::from_store)?
        };
        return execute_m5_review(&state, &session, &review, now).await;
    }

    let store = state.store.lock().expect("store lock");
    let cur = store
        .get_cluster_epoch(&hub_id)
        .map_err(ApiError::from_store)?;
    let mutation = M5ReviewMutation::EpochBump {
        hub_id: hub_id.clone(),
    };
    let payload_json = serde_json::to_string(&mutation).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;
    let summary = format!(
        "Bump HA cluster fencing epoch for hub '{}' from {} to {}",
        hub_id,
        cur.current_epoch,
        cur.current_epoch + 1
    );
    let review = store
        .create_pending_review(
            &session.operator.id,
            &session.session_id,
            "cluster.epoch.bump",
            "cluster",
            &hub_id,
            &summary,
            &payload_json,
            DEFAULT_REVIEW_TTL_SECS,
            now,
        )
        .map_err(ApiError::from_store)?;
    let requires_passkey_step_up = store.count_passkeys(&session.operator.id).unwrap_or(0) > 0
        || session.operator.passkey_required;
    let _ = store.record_audit(
        &session.operator.id,
        "review.create",
        "cluster",
        &hub_id,
        "ok",
        &summary,
        now,
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "review_token": review.token,
            "action": review.action,
            "summary": review.summary,
            "requires_passkey_step_up": requires_passkey_step_up,
            "step_up_active": session.has_fresh_step_up(now),
            "expires_at": review.expires_at,
        })),
    )
        .into_response())
}

/// Execute a consumed M5 two-step review (`target_type == "cluster"`).
pub async fn execute_m5_review(
    state: &AppState,
    session: &ActiveSession,
    review: &PendingReview,
    now: i64,
) -> Result<Response, ApiError> {
    require_admin(state, session, &review.action)?;
    let mutation: M5ReviewMutation = serde_json::from_str(&review.payload_json).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;

    let store = state.store.lock().expect("store lock");
    match mutation {
        M5ReviewMutation::EpochBump { hub_id } => {
            let epoch = store
                .bump_cluster_epoch(&hub_id, &session.operator.username, now)
                .map_err(ApiError::from_store)?;
            let _ = store.record_audit(
                &session.operator.id,
                "cluster.epoch.bump",
                "cluster",
                &hub_id,
                "ok",
                &format!("bumped cluster epoch to {}", epoch.current_epoch),
                now,
            );
            Ok(Json(json!({ "epoch": epoch })).into_response())
        }
        M5ReviewMutation::DeleteRemoteHub { id } => {
            store.delete_remote_hub(&id).map_err(ApiError::from_store)?;
            let _ = store.record_audit(
                &session.operator.id,
                "cluster.hub.delete",
                "cluster",
                &id,
                "ok",
                "removed remote hub registration",
                now,
            );
            Ok(Json(json!({ "deleted": id })).into_response())
        }
    }
}

/// `GET /api/v1/cluster/agent/sync` (mTLS client cert fingerprint pinned in `remote_hubs`)
pub async fn api_cluster_agent_sync(
    State(state): State<AppState>,
    peer_cert: Option<Extension<PeerClientCert>>,
) -> Result<Response, ApiError> {
    let Extension(cert) = peer_cert.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "mtls_required",
            "TLS 1.3 client certificate authentication is required",
        )
    })?;

    let now = state.now();
    let store = state.store.lock().expect("store lock");
    let Some(remote_hub) = store
        .get_remote_hub_by_fingerprint(&cert.fingerprint_sha256)
        .map_err(ApiError::from_store)?
    else {
        let _ = store.record_audit(
            "mtls-agent",
            "cluster.agent.sync",
            "cluster",
            &cert.fingerprint_sha256[..16.min(cert.fingerprint_sha256.len())],
            "denied",
            "unpinned client certificate fingerprint rejected",
            now,
        );
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "unpinned_client_cert",
            "client certificate fingerprint is not registered in remote_hubs",
        ));
    };

    let compiled = compile_hub_config(&store, &state.master_key, &remote_hub.hub_id)
        .map_err(|msg| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "compile_failed", msg))?;
    let epoch_rec = store
        .get_cluster_epoch(&remote_hub.hub_id)
        .map_err(ApiError::from_store)?;
    let hub_rec = store
        .get_hub(&remote_hub.hub_id)
        .map_err(ApiError::from_store)?;

    let cluster_role = ClusterRole::parse(&remote_hub.cluster_role).unwrap_or(ClusterRole::Standby);
    let ha_pattern = HaPattern::parse(&remote_hub.ha_pattern).unwrap_or(HaPattern::PatternA);

    let config: SubnetraNodeConfig = serde_json::from_str(&compiled.config_json).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "compile_parse_failed",
            e.to_string(),
        )
    })?;
    let envelope = HubClusterSyncEnvelope::sign(
        &state.signing_key,
        HubClusterSyncInput {
            hub_id: remote_hub.hub_id.clone(),
            cluster_role,
            ha_pattern,
            epoch: epoch_rec.current_epoch,
            config_revision: hub_rec.config_revision,
            issued_at: now,
            expires_at: now + CLUSTER_SYNC_TTL_SECS,
            config,
        },
    )
    .map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "signing_failed",
            e.to_string(),
        )
    })?;

    let _ = store.record_audit(
        &remote_hub.id,
        "cluster.agent.sync",
        "cluster",
        &remote_hub.hub_id,
        "ok",
        &format!(
            "issued signed cluster sync envelope epoch={} rev={}",
            envelope.epoch, envelope.config_revision
        ),
        now,
    );

    Ok(Json(envelope).into_response())
}

/// `POST /api/v1/cluster/agent/heartbeat` (mTLS client cert fingerprint pinned in `remote_hubs`)
pub async fn api_cluster_agent_heartbeat(
    State(state): State<AppState>,
    peer_cert: Option<Extension<PeerClientCert>>,
    Json(req): Json<AgentHeartbeatReq>,
) -> Result<Response, ApiError> {
    let Extension(cert) = peer_cert.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "mtls_required",
            "TLS 1.3 client certificate authentication is required",
        )
    })?;

    let now = state.now();
    let store = state.store.lock().expect("store lock");
    let Some(remote_hub) = store
        .get_remote_hub_by_fingerprint(&cert.fingerprint_sha256)
        .map_err(ApiError::from_store)?
    else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "unpinned_client_cert",
            "client certificate fingerprint is not registered in remote_hubs",
        ));
    };

    let updated = store
        .record_hub_heartbeat(
            &remote_hub.id,
            HubHeartbeatInput {
                status: req.status,
                current_epoch: req.current_epoch,
                last_applied_revision: req.last_applied_revision,
                last_error: req.last_error,
            },
            now,
        )
        .map_err(ApiError::from_store)?;

    Ok(Json(json!({ "hub": updated })).into_response())
}

/// `GET /api/v1/backups` (Admin-only)
pub async fn api_backups_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_admin(&state, &session, "backup.list")?;

    let store = state.store.lock().expect("store lock");
    let backups = store
        .list_backup_records(50)
        .map_err(ApiError::from_store)?;
    Ok(Json(json!({
        "backups": backups,
        "backup_dir": state.cfg.server.effective_backup_dir().to_string_lossy(),
        "signing_public_key": state.signing_key.public_key_hex(),
    }))
    .into_response())
}

/// `POST /api/v1/backups` (Admin-only + CSRF)
pub async fn api_backups_create(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_admin(&state, &session, "backup.create")?;

    let now = state.now();
    let hub_id = state.cfg.default_hub.id.clone();
    let backup_dir = state.cfg.server.effective_backup_dir();

    let store = state.store.lock().expect("store lock");
    require_step_up_if_enrolled(&store, &session, "backup.create", &hub_id, now)?;
    let created = store
        .create_verified_online_backup(
            &hub_id,
            &backup_dir,
            &state.signing_key,
            Some(&session.operator.id),
            now,
        )
        .map_err(ApiError::from_store)?;

    let _ = store.record_audit(
        &session.operator.id,
        "backup.create",
        "backup",
        &created.record.id,
        "ok",
        &format!(
            "verified online backup schema=v{} epoch={} rev={} bytes={}",
            created.record.schema_version,
            created.record.cluster_epoch,
            created.record.config_revision,
            created.record.db_size_bytes
        ),
        now,
    );

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Strictly confine a user-supplied backup or manifest path to `backup_dir`.
/// Rejects empty paths, `..` parent traversal segments, symlinks escaping
/// `backup_dir`, non-regular files, and arbitrary filesystem paths.
fn confine_to_backup_dir(backup_dir: &Path, candidate: &Path) -> Result<PathBuf, ApiError> {
    if candidate.as_os_str().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_path",
            "backup path must not be empty",
        ));
    }
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_path",
            "backup path must not contain parent directory traversal",
        ));
    }
    let canon_dir = fs::canonicalize(backup_dir).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_path",
            "configured backup directory does not exist",
        )
    })?;
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canon_dir.join(candidate)
    };
    if resolved.is_symlink() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_path",
            "backup symlinks are not allowed",
        ));
    }
    let canon_file = fs::canonicalize(&resolved).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_path",
            "backup file not found inside backup directory",
        )
    })?;
    if !canon_file.starts_with(&canon_dir) || !canon_file.is_file() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_path",
            "backup path must resolve to a regular file inside the configured backup directory",
        ));
    }
    Ok(canon_file)
}

/// `POST /api/v1/backups/verify` (Admin-only + CSRF)
pub async fn api_backups_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<VerifyBackupReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_admin(&state, &session, "backup.verify")?;

    let backup_dir = state.cfg.server.effective_backup_dir();
    subgrid_store::backup::validate_private_directory(&backup_dir).map_err(ApiError::from_store)?;
    let db_path = confine_to_backup_dir(&backup_dir, Path::new(&req.db_path))?;
    let manifest_raw = req
        .manifest_path
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_path_for(&db_path));
    let manifest_path = confine_to_backup_dir(&backup_dir, &manifest_raw)?;

    let hub_id = &state.cfg.default_hub.id;
    let now = state.now();
    let (cur_epoch, cur_rev) = {
        let store = state.store.lock().expect("store lock");
        let ep = store
            .get_cluster_epoch(hub_id)
            .ok()
            .map(|r| r.current_epoch);
        let rev = store.get_hub(hub_id).ok().map(|h| h.config_revision);
        (ep, rev)
    };

    let vk = state.signing_key.verifying_key();
    let report = verify_backup_files(
        &db_path,
        &manifest_path,
        &vk,
        LATEST_SCHEMA_VERSION,
        cur_epoch,
        cur_rev,
        req.allow_stale,
    )
    .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "backup_invalid", e.to_string()))?;

    let store = state.store.lock().expect("store lock");
    let _ = store.record_audit(
        &session.operator.id,
        "backup.verify",
        "backup",
        &report.actual_sha256[..16],
        "ok",
        &format!(
            "verified backup schema=v{} epoch={} rev={}",
            report.actual_schema_version,
            report.manifest.cluster_epoch,
            report.manifest.config_revision
        ),
        now,
    );

    Ok(Json(report).into_response())
}

/// `GET /console/cluster` (Admin-only bilingual SSR console page)
pub async fn console_cluster(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ConsoleLangQuery>,
) -> Response {
    let locale = extract_locale(&state, q.lang.as_deref());
    let session = match require_session(&state, &headers) {
        Ok(s) => s,
        Err(_) => {
            return Redirect::to(&format!("/console/login?lang={}", locale.html_lang()))
                .into_response();
        }
    };
    if !matches!(session.operator.access().level(), OperatorLevel::Admin) {
        let msg = match locale {
            Locale::En => {
                "Admin role is required to manage remote Hub clusters and SQLite backups."
            }
            Locale::ZhCn => "管理远端 Hub 集群与 SQLite 备份需要管理员（Admin）权限。",
        };
        let body = format!(
            r#"<section class="sg-card"><h2>403</h2><p class="sg-muted">{}</p></section>"#,
            escape_html(msg)
        );
        return (
            StatusCode::FORBIDDEN,
            Html(render_shell(
                "Cluster & Backup",
                locale,
                state.version,
                "cluster",
                Some(&session.operator),
                Some(&session.csrf_token),
                &body,
            )),
        )
            .into_response();
    }

    let hub_id = &state.cfg.default_hub.id;
    let store = state.store.lock().expect("store lock");
    let epoch = store.get_cluster_epoch(hub_id).ok();
    let hubs = store.list_remote_hubs(hub_id).unwrap_or_default();
    let backups = store.list_backup_records(25).unwrap_or_default();
    let pubkey_hex = state.signing_key.public_key_hex();

    let (
        title,
        epoch_h,
        hubs_h,
        bkp_h,
        bump_btn,
        reg_btn,
        bkp_btn,
        col_name,
        col_role,
        col_status,
        col_epoch,
        col_fp,
        col_bkp_id,
        col_bkp_schema,
        col_bkp_sha,
        col_actions,
        del_btn,
        verify_btn,
    ) = match locale {
        Locale::En => (
            "Cluster & Backup",
            "HA Epoch Fencing",
            "Remote Hub Cluster (mTLS)",
            "Verified SQLite Online Backups",
            "Bump Fencing Epoch (Failover)",
            "Register Remote Hub",
            "Create Verified Backup",
            "Name",
            "Role / Pattern",
            "Status",
            "Epoch / Rev",
            "Pinned Cert SHA-256",
            "Backup ID",
            "Schema / Epoch / Rev",
            "SHA-256",
            "Actions",
            "Delete",
            "Verify",
        ),
        Locale::ZhCn => (
            "集群与备份",
            "高可用 Epoch 栅栏",
            "远端 Hub 集群（mTLS）",
            "经校验的 SQLite 在线备份",
            "递增栅栏 Epoch（主备切换）",
            "注册远端 Hub",
            "创建经校验在线备份",
            "名称",
            "角色 / 模式",
            "状态",
            "Epoch / 版本",
            "固定证书 SHA-256",
            "备份 ID",
            "Schema / Epoch / 版本",
            "SHA-256",
            "操作",
            "删除",
            "校验",
        ),
    };

    let epoch_val = epoch.as_ref().map(|e| e.current_epoch).unwrap_or(1);
    let epoch_by = epoch
        .as_ref()
        .map(|e| e.last_promoted_by.as_str())
        .unwrap_or("system");

    let mut hub_rows = String::new();
    for h in &hubs {
        let short_fp =
            &h.client_cert_fingerprint_sha256[..16.min(h.client_cert_fingerprint_sha256.len())];
        hub_rows.push_str(&format!(
            r#"<tr><td><strong>{}</strong></td><td>{} / {}</td><td><span class="sg-badge {}">{}</span></td><td>e{} / r{}</td><td><code>{}…</code></td><td class="sg-cell-actions"><button type="button" class="sg-btn sg-btn-danger" data-sg-delete-hub="{}" data-sg-hub-name="{}">{}</button></td></tr>"#,
            escape_html(&h.name),
            escape_html(&h.cluster_role),
            escape_html(&h.ha_pattern),
            crate::console::state_badge_class(&h.status),
            escape_html(&h.status),
            h.current_epoch,
            h.last_applied_revision,
            escape_html(short_fp),
            escape_html(&h.id),
            escape_html(&h.name),
            escape_html(del_btn),
        ));
    }
    if hub_rows.is_empty() {
        let empty = match locale {
            Locale::En => "No remote hubs registered yet.",
            Locale::ZhCn => "暂未注册远端 Hub。",
        };
        hub_rows = format!(r#"<tr><td colspan="6">{empty}</td></tr>"#);
    }

    let mut bkp_rows = String::new();
    for b in &backups {
        let short_sha = &b.db_sha256[..16.min(b.db_sha256.len())];
        bkp_rows.push_str(&format!(
            r#"<tr><td><code>{}</code></td><td>v{} / e{} / r{}</td><td><code>{}…</code> ({} B)</td><td><button type="button" class="sg-btn" data-sg-verify-backup="{}" data-sg-verify-manifest="{}">{}</button></td></tr>"#,
            escape_html(&b.id),
            b.schema_version,
            b.cluster_epoch,
            b.config_revision,
            escape_html(short_sha),
            b.db_size_bytes,
            escape_html(&b.backup_path),
            escape_html(&manifest_path_for(Path::new(&b.backup_path)).to_string_lossy()),
            escape_html(verify_btn),
        ));
    }
    if bkp_rows.is_empty() {
        let empty = match locale {
            Locale::En => "No backups created yet.",
            Locale::ZhCn => "暂未创建备份。",
        };
        bkp_rows = format!(r#"<tr><td colspan="4">{empty}</td></tr>"#);
    }

    let zh = locale == Locale::ZhCn;
    let tt = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let pagehead = crate::console::page_head(
        title,
        tt(
            "Remote Hub cluster membership, the HA fencing epoch and verified SQLite online backups.",
            "远端 Hub 集群成员、高可用栅栏 Epoch 与经校验的 SQLite 在线备份。",
        ),
        "",
    );
    let l_hub = "Hub";
    let l_epoch = "Epoch";
    let l_by = tt("Promoted by", "提升者");
    let l_pub = tt("Ed25519 signing public key", "Ed25519 签名公钥");
    let l_role = tt("Cluster role", "集群角色");
    let l_pattern = tt("HA pattern", "高可用模式");
    let l_endpoint = tt("Endpoint URL", "端点 URL");
    let hub_id = escape_html(hub_id);
    let epoch_by = escape_html(epoch_by);
    let pubkey = escape_html(&pubkey_hex);
    let tab = resolve_tab(q.tab.as_deref(), &["hubs", "backups"]);
    let tabs = render_tabs(
        "/console/cluster",
        locale,
        tab,
        &[
            TabItem {
                key: "hubs",
                label: tt("Cluster & Remote Hubs", "集群与远端 Hub"),
                count: Some(hubs.len()),
            },
            TabItem {
                key: "backups",
                label: tt("Backups", "备份"),
                count: Some(backups.len()),
            },
        ],
        tt("Cluster sections", "集群页面分区"),
    );
    let panel = if tab == "backups" {
        format!(
            r#"<section class="sg-card">
  <div class="sg-card-row"><h2>{bkp_h}</h2><button type="button" class="sg-btn" data-sg-action="backup-create">{bkp_btn}</button></div>
  <p id="cluster-status" class="sg-status" role="status"></p>
  <div class="sg-table-wrap"><table class="sg-table">
    <thead><tr><th>{col_bkp_id}</th><th>{col_bkp_schema}</th><th>{col_bkp_sha}</th><th class="sg-th-actions">{col_actions}</th></tr></thead>
    <tbody>{bkp_rows}</tbody>
  </table></div>
</section>
"#,
        )
    } else {
        format!(
            r#"<section class="sg-card">
  <div class="sg-epoch-row">
    <div>
      <h2>{epoch_h}</h2>
      <p class="sg-epoch-meta"><span>{l_hub} <code>{hub_id}</code></span><span>{l_epoch} <strong>{epoch_val}</strong></span><span>{l_by} <code>{epoch_by}</code></span></p>
    </div>
    <button type="button" class="sg-btn" data-sg-action="cluster-epoch-bump">{bump_btn}</button>
  </div>
  <p class="sg-keyline"><span class="sg-muted">{l_pub}</span> <code>{pubkey}</code></p>
</section>
<section class="sg-card">
  <h2>{hubs_h}</h2>
  <div class="sg-table-wrap"><table class="sg-table">
    <thead><tr><th>{col_name}</th><th>{col_role}</th><th>{col_status}</th><th>{col_epoch}</th><th>{col_fp}</th><th class="sg-th-actions">{col_actions}</th></tr></thead>
    <tbody>{hub_rows}</tbody>
  </table></div>
</section>
<details class="sg-disclosure" id="register-hub">
  <summary>{reg_btn}</summary>
  <div class="sg-disclosure-body">
  <form class="sg-form" data-sg-form="cluster-hub-register">
    <div class="sg-form-grid">
    <label>{col_name}<input name="name" placeholder="standby-tokyo" required></label>
    <label>{l_role}<select name="cluster_role"><option value="standby">standby</option><option value="primary">primary</option><option value="shard">shard</option></select></label>
    <label>{l_pattern}<select name="ha_pattern"><option value="pattern_a">pattern_a</option><option value="pattern_b">pattern_b</option></select></label>
    <label>{col_fp}<input name="client_cert_fingerprint_sha256" placeholder="64-hex SHA-256 cert fingerprint" required></label>
    <label>{l_endpoint}<input name="endpoint_url" placeholder="https://standby.example.net:9443"></label>
    </div>
    <div class="sg-form-actions sg-actions-end"><button type="submit" class="sg-btn sg-btn-primary">{reg_btn}</button></div>
  </form>
  </div>
</details>
"#,
        )
    };

    let body = format!(
        r#"{pagehead}
{tabs}
{panel}"#
    );
    Html(keep_query_in_lang_links(
        render_shell(
            title,
            locale,
            state.version,
            "cluster",
            Some(&session.operator),
            Some(&session.csrf_token),
            &body,
        ),
        &[("tab", tab)],
    ))
    .into_response()
}
