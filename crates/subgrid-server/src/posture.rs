//! Local, read-only security evidence. Only the scheduled observer writes audit transitions.
use crate::{
    console::{self, Locale, escape_html},
    http::{ApiError, AppState, extract_locale, require_session},
    http_v02::{format_utc_iso, host_receipt},
};
use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    fs,
    io::Read,
    path::Path,
};
use subgrid_store::{
    OperatorCapability, OperatorLevel, Store, StoreError,
    auth::{AuditEvent, OperatorRecord},
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Verified,
    Drift,
    Pending,
    Missing,
    Stale,
    Invalid,
    Unavailable,
    Disabled,
    Unpublished,
    Review,
}

impl Status {
    fn problem(self) -> bool {
        !matches!(self, Self::Verified | Self::Disabled | Self::Unpublished)
    }
    fn label(self, zh: bool) -> &'static str {
        let (en, cn) = match self {
            Self::Verified => ("Verified", "已核验"),
            Self::Drift => ("Drift", "策略偏差"),
            Self::Pending => ("Pending activation", "待生效"),
            Self::Missing => ("No report", "未上报"),
            Self::Stale => ("Expired", "已过期"),
            Self::Invalid => ("Invalid evidence", "证据无效"),
            Self::Unavailable => ("Check failed", "检查失败"),
            Self::Disabled => ("Not monitored", "未监测"),
            Self::Unpublished => ("No policy", "未签发"),
            Self::Review => ("Review grants", "授权需复核"),
        };
        if zh { cn } else { en }
    }
}

#[derive(Serialize)]
struct Check {
    kind: &'static str,
    target_id: String,
    name: String,
    status: Status,
    checked_at: Option<i64>,
    expected_revision: Option<u64>,
    reported_revision: Option<u64>,
    repaired_at: Option<i64>,
    #[serde(skip)]
    fingerprint: Option<String>,
}

impl Check {
    fn new(kind: &'static str, id: &str, name: &str, status: Status) -> Self {
        Self {
            kind,
            target_id: id.into(),
            name: name.into(),
            status,
            checked_at: None,
            expected_revision: None,
            reported_revision: None,
            repaired_at: None,
            fingerprint: None,
        }
    }
}

#[derive(Serialize)]
struct Report {
    hub_id: String,
    revision: i64,
    observed_at: i64,
    checks: Vec<Check>,
    changes: Vec<AuditEvent>,
}

#[derive(Deserialize)]
struct Receipt {
    status: Status,
    checked_at: i64,
    node_id: Option<String>,
    hub_id: Option<String>,
    revision: Option<u64>,
    payload_sha256: Option<String>,
    repaired_at: Option<i64>,
    config_sha256: Option<String>,
    policy_sha256: Option<String>,
    socket_inode: Option<u64>,
    socket_ctime_ns: Option<i64>,
}

fn receipt(path: &Path, now: i64) -> Result<Receipt, Status> {
    let meta = path.symlink_metadata().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Status::Missing
        } else {
            Status::Invalid
        }
    })?;
    if !meta.is_file() || meta.len() > 4096 {
        return Err(Status::Invalid);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let parent = path
            .parent()
            .ok_or(Status::Invalid)?
            .symlink_metadata()
            .map_err(|_| Status::Invalid)?;
        if !parent.is_dir()
            || parent.permissions().mode() & 0o7777 != 0o700
            || meta.uid() != parent.uid()
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
        {
            return Err(Status::Invalid);
        }
    }
    let file = fs::File::open(path).map_err(|_| Status::Invalid)?;
    let r: Receipt = serde_json::from_reader(file.take(4097)).map_err(|_| Status::Invalid)?;
    if r.checked_at <= 0
        || r.checked_at > now
        || r.repaired_at.is_some_and(|t| t <= 0 || t > r.checked_at)
        || !matches!(
            r.status,
            Status::Verified | Status::Drift | Status::Pending | Status::Unavailable
        )
    {
        return Err(Status::Invalid);
    }
    Ok(r)
}

fn assess(
    check: &mut Check,
    path: &Path,
    now: i64,
    verify: impl FnOnce(&mut Check, Receipt) -> Status,
) {
    check.status = match receipt(path, now) {
        Err(s) => s,
        Ok(r) => {
            check.checked_at = Some(r.checked_at);
            if now - r.checked_at > 90 {
                Status::Stale
            } else {
                verify(check, r)
            }
        }
    }
}

#[cfg(unix)]
fn same_socket(path: &Path, r: &Receipt) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    path.symlink_metadata().is_ok_and(|meta| {
        meta.file_type().is_socket()
            && meta.mode() & 0o7777 == 0o600
            && Some(meta.ino()) == r.socket_inode
            && Some(
                meta.ctime()
                    .saturating_mul(1_000_000_000)
                    .saturating_add(meta.ctime_nsec()),
            ) == r.socket_ctime_ns
    })
}
#[cfg(not(unix))]
fn same_socket(_: &Path, _: &Receipt) -> bool {
    false
}

#[derive(Deserialize)]
struct Baseline {
    peers: Vec<Peer>,
    lan_groups: Vec<Group>,
}
#[derive(Deserialize)]
struct Peer {
    node_id: String,
    config_version: i64,
}
#[derive(Deserialize)]
struct Group {
    id: String,
    peer_ids: Vec<u32>,
}

fn decode<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, StoreError> {
    serde_json::from_str(s)
        .map_err(|_| StoreError::InvalidInput("invalid security baseline".into()))
}

fn collect(state: &AppState, store: &Store, now: i64) -> Result<Report, StoreError> {
    let cfg = &state.cfg;
    let id = &cfg.default_hub.id;
    let hub = store.get_hub(id)?;
    let rev = hub.config_revision;
    let enabled = cfg.server.managed_policy_checks;
    let mut checks = vec![];
    let mut inventory = Check::new("inventory", id, "", Status::Pending);
    let mut policy = Check::new("hub_policy", id, "", Status::Disabled);
    let baseline = store.security_baseline(id, rev)?;
    let nodes = store.list_nodes(Some(id))?;
    let active: Vec<_> = nodes.iter().filter(|n| n.status != "suspended").collect();
    let ids: BTreeSet<_> = active.iter().map(|n| n.id.as_str()).collect();
    let sources: BTreeSet<_> = active.iter().map(|n| n.overlay_ip.as_str()).collect();
    if let Some((_, raw)) = &baseline {
        let prior: Baseline = decode(raw)?;
        let expected: BTreeMap<_, _> = prior
            .peers
            .into_iter()
            .map(|p| (p.node_id, p.config_version))
            .collect();
        let groups: BTreeMap<_, _> = prior
            .lan_groups
            .into_iter()
            .map(|g| (g.id, g.peer_ids))
            .collect();
        let current = store
            .list_lan_groups(Some(id))?
            .into_iter()
            .filter_map(|g| {
                let pids: Vec<_> = g
                    .member_node_ids
                    .iter()
                    .zip(g.member_peer_ids)
                    .filter_map(|(k, p)| ids.contains(k.as_str()).then_some(p))
                    .collect();
                (pids.len() >= 2).then_some((g.id, pids))
            })
            .collect::<BTreeMap<_, _>>();
        if expected.len() == active.len()
            && active
                .iter()
                .all(|n| expected.get(&n.id) == Some(&n.config_version))
            && current == groups
        {
            inventory.status = Status::Verified;
        }
    }
    if enabled {
        let sock = Path::new(&cfg.default_hub.uds_socket);
        assess(
            &mut policy,
            &sock.with_file_name("hub-policy.health.json"),
            now,
            |c, r| {
                if r.status != Status::Verified {
                    return r.status;
                }
                if !same_socket(sock, &r) {
                    return Status::Unavailable;
                }
                let Some(hash) = r
                    .policy_sha256
                    .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                else {
                    return Status::Invalid;
                };
                let Some((sha, _)) = &baseline else {
                    return Status::Pending;
                };
                if r.config_sha256.as_ref() != Some(sha) {
                    return Status::Drift;
                }
                c.fingerprint = Some(hash);
                Status::Verified
            },
        );
    }
    checks.extend([inventory, policy]);
    let host = cfg.server.managed_host_checks;
    let health = host
        .then(|| host_receipt(Path::new("/var/lib/subgrid-host-subgrid/health.json"), now))
        .flatten();
    for (kind, ok) in [
        ("clock", health.as_ref().is_some_and(|h| h.clock_ok)),
        ("service", health.as_ref().is_some_and(|h| h.service_ok)),
    ] {
        let mut c = Check::new(
            kind,
            id,
            "",
            if !host {
                Status::Disabled
            } else if ok {
                Status::Verified
            } else {
                Status::Unavailable
            },
        );
        c.checked_at = health.as_ref().map(|h| h.checked_at);
        checks.push(c);
    }
    let reports = Path::new(&cfg.server.database).with_file_name("security-reports");
    for node in active {
        let mut c = Check::new("spoke", &node.id, &node.name, Status::Unpublished);
        if let Some(raw) = store.get_metadata(&format!("guard/{}", node.id))? {
            #[derive(Deserialize)]
            struct Published {
                revision: u64,
                envelope: Envelope,
            }
            #[derive(Deserialize)]
            struct Envelope {
                payload: String,
            }
            #[derive(Deserialize)]
            struct Grants {
                grants: Vec<Source>,
            }
            #[derive(Deserialize)]
            struct Source {
                source: String,
            }
            let published: Published = decode(&raw)?;
            let payload = published.envelope.payload;
            let rules: Grants = decode(&payload)?;
            c.expected_revision = Some(published.revision);
            c.status = Status::Disabled;
            if enabled
                && node
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                assess(
                    &mut c,
                    &reports.join(format!("{}.json", node.id)),
                    now,
                    |c, r| {
                        if r.node_id.as_deref() != Some(&node.id) || r.hub_id.as_deref() != Some(id)
                        {
                            return Status::Invalid;
                        }
                        c.reported_revision = r.revision;
                        if r.status != Status::Verified {
                            return r.status;
                        }
                        if r.revision != c.expected_revision
                            || r.payload_sha256
                                != Some(format!("{:x}", Sha256::digest(payload.as_bytes())))
                        {
                            return Status::Drift;
                        }
                        c.repaired_at = r.repaired_at;
                        Status::Verified
                    },
                );
            }
            if rules
                .grants
                .iter()
                .any(|g| !sources.contains(g.source.as_str()))
            {
                c.status = Status::Review;
            }
        }
        checks.push(c);
    }
    Ok(Report {
        hub_id: id.clone(),
        revision: rev,
        observed_at: now,
        checks,
        changes: vec![],
    })
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Observation {
    status: Status,
    revision: Option<u64>,
    fingerprint: Option<String>,
    repaired_at: Option<i64>,
}

fn record(store: &Store, report: &Report) -> Result<(), StoreError> {
    let prefix = format!(
        "security-posture/{:x}/",
        Sha256::digest(report.hub_id.as_bytes())
    );
    store.record_verified_activation(|store| {
        let mut old: BTreeMap<_, _> = store.posture_rows(&prefix)?.into_iter().collect();
        for c in &report.checks {
            let mut key = format!("{prefix}{}", c.kind);
            if c.kind == "spoke" {
                key.push('/');
                key.push_str(&c.target_id);
            }
            let prior = old.remove(&key);
            let observation = prior.as_deref().map(decode::<Observation>).transpose()?;
            let previous = observation.as_ref();
            let prev = previous.map(|o| o.status);
            let action =
                if prev.is_none() && matches!(c.status, Status::Disabled | Status::Unpublished) {
                    None
                } else if prev != Some(c.status) {
                    Some(
                        if c.status == Status::Verified && prev.is_some_and(Status::problem) {
                            "security.recovered"
                        } else if c.status.problem() {
                            "security.attention"
                        } else {
                            "security.observed"
                        },
                    )
                } else if c.fingerprint.is_some()
                    && previous.and_then(|o| o.fingerprint.as_ref()) != c.fingerprint.as_ref()
                {
                    Some("security.policy_changed")
                } else {
                    None
                };
            let audit = |action: &str, outcome: &str, detail: &str| {
                store.record_audit(
                    "system",
                    action,
                    c.kind,
                    &c.target_id,
                    outcome,
                    detail,
                    report.observed_at,
                )
            };
            if let Some(event) = action {
                let mut detail = format!(
                    "{} -> {} (hub revision {})",
                    prev.map_or("Initial", |s| s.label(false)),
                    c.status.label(false),
                    report.revision
                );
                if let Some(v) = c.expected_revision {
                    let _ = write!(detail, " expected={v}");
                }
                if let Some(v) = c.reported_revision {
                    let _ = write!(detail, " reported={v}");
                }
                if let Some(hash) = &c.fingerprint {
                    let _ = write!(detail, " policy={}", &hash[..12]);
                }
                audit(
                    event,
                    if c.status.problem() { "failed" } else { "ok" },
                    &detail,
                )?;
            }
            let prior_repair = previous.and_then(|o| o.repaired_at);
            if let Some(at) = c.repaired_at.filter(|t| Some(*t) > prior_repair) {
                audit(
                    "security.reconciled",
                    "ok",
                    &format!("spoke guard repaired at {}", format_utc_iso(at)),
                )?;
            }
            let next = Observation {
                status: c.status,
                revision: c.expected_revision,
                fingerprint: c.fingerprint.clone(),
                repaired_at: c.repaired_at.max(prior_repair),
            };
            if previous != Some(&next) {
                store.set_metadata(
                    &key,
                    &serde_json::to_string(&next)
                        .map_err(|_| StoreError::InvalidInput("security state".into()))?,
                    report.observed_at,
                )?;
            }
        }
        for key in old.keys() {
            store.remove_posture_row(key)?;
        }
        Ok(())
    })
}

pub fn observe(state: &AppState) -> Result<(), StoreError> {
    let store = state.store.lock().expect("store lock");
    let report = collect(state, &store, state.now())?;
    record(&store, &report)
}

pub fn metrics(state: &AppState, out: &mut String) -> Result<(), String> {
    let store = state.store.lock().map_err(|_| "store unavailable")?;
    let report = collect(state, &store, state.now()).map_err(|_| "security summary unavailable")?;
    let _ = writeln!(out, "# TYPE subgrid_security_checks gauge");
    for kind in ["inventory", "hub_policy", "spoke"] {
        for status in [
            Status::Verified,
            Status::Pending,
            Status::Stale,
            Status::Missing,
            Status::Invalid,
            Status::Drift,
            Status::Review,
            Status::Unavailable,
            Status::Unpublished,
        ] {
            let count = report
                .checks
                .iter()
                .filter(|c| c.kind == kind && c.status == status)
                .count();
            let _ = writeln!(
                out,
                "subgrid_security_checks{{kind=\"{kind}\",status={}}} {count}",
                serde_json::json!(status)
            );
        }
    }
    Ok(())
}

pub fn can_read(op: &OperatorRecord) -> bool {
    op.access_level != OperatorLevel::Viewer
        && op.access().allows(OperatorCapability::Audit)
        && op.access().allows(OperatorCapability::Diagnostics)
}

fn authorize(state: &AppState, op: &OperatorRecord) -> Result<(), ApiError> {
    if can_read(op) {
        return Ok(());
    }
    let _ = state.store.lock().expect("store lock").record_audit(
        &op.id,
        "auth.denied",
        "security",
        "posture",
        "denied",
        "security summary access denied",
        state.now(),
    );
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "forbidden",
        "operator with audit and diagnostics required",
    ))
}

async fn read(state: AppState) -> Result<Report, ApiError> {
    let failure = || {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "security_unavailable",
            "security summary unavailable",
        )
    };
    tokio::task::spawn_blocking(move || {
        let store = state.store.lock().map_err(|_| failure())?;
        let mut report = collect(&state, &store, state.now()).map_err(|_| failure())?;
        report.changes = store.security_changes().map_err(|_| failure())?;
        Ok(report)
    })
    .await
    .map_err(|_| failure())?
}

pub async fn api(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    authorize(&state, &session.operator)?;
    Ok(([("cache-control", "no-store")], Json(read(state).await?)).into_response())
}

pub async fn page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> Result<Response, ApiError> {
    let Ok(session) = require_session(&state, &headers) else {
        return Ok(Redirect::to("/console/login").into_response());
    };
    let locale = extract_locale(&state, q.get("lang").map(String::as_str));
    if authorize(&state, &session.operator).is_err() {
        return Ok((
            StatusCode::FORBIDDEN,
            Html(console::render_forbidden(
                state.version,
                locale,
                &session.operator,
            )),
        )
            .into_response());
    }
    let version = state.version;
    let report = read(state).await?;
    let title = if locale == Locale::ZhCn {
        "安全态势"
    } else {
        "Security posture"
    };
    let body = render(&report, locale, title);
    let html = console::render_shell(
        title,
        locale,
        version,
        "security",
        Some(&session.operator),
        Some(&session.csrf_token),
        &body,
    );
    Ok(([("cache-control", "no-store")], Html(html)).into_response())
}

fn render(report: &Report, locale: Locale, title: &str) -> String {
    let zh = locale == Locale::ZhCn;
    let t = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let lang = locale.html_lang();
    let mut out = console::page_head(
        title,
        t(
            "Local Hub and collected spoke evidence · UTC",
            "本地 Hub 与分支回执 · UTC",
        ),
        &format!(
            r#"<a class="sg-btn" href="/console/security?lang={lang}">{}</a><a class="sg-btn" href="/console/audit?lang={lang}&amp;action_prefix=security.">{}</a>"#,
            t("Refresh", "刷新"),
            t("Check history", "检查记录")
        ),
    );
    let spoke = |s| {
        report
            .checks
            .iter()
            .filter(|c| c.kind == "spoke" && c.status == s)
            .count()
    };
    out.push_str(r#"<section class="sg-kpi-grid">"#);
    let total = report.checks.iter().filter(|c| c.kind == "spoke").count();
    for (label, value) in [
        (t("Hub revision", "Hub 版本"), report.revision.to_string()),
        (
            t("Needs attention", "需处理"),
            report
                .checks
                .iter()
                .filter(|c| c.status.problem())
                .count()
                .to_string(),
        ),
        (
            t("Verified spokes", "已核验分支"),
            format!("{} / {total}", spoke(Status::Verified)),
        ),
        (
            t("Without a policy", "未签发策略"),
            spoke(Status::Unpublished).to_string(),
        ),
    ] {
        let _ = write!(
            out,
            r#"<article class="sg-kpi"><div class="sg-kpi-label">{label}</div><div class="sg-kpi-value">{value}</div></article>"#
        );
    }
    out.push_str("</section>");
    let _ = write!(
        out,
        r#"<section class="sg-panel"><div class="sg-panel-head"><h2>{}</h2><small>{} · {}</small></div>
    <p class="sg-muted">{}</p><div class="sg-table-wrap"><table class="sg-table"><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>"#,
        t("Current checks", "当前检查"),
        escape_html(&report.hub_id),
        format_utc_iso(report.observed_at),
        t(
            "Spoke policies require a separate installation report. Reports expire after 90 seconds.",
            "分支策略签发后需要独立的安装回执，回执在 90 秒后过期。"
        ),
        t("Scope", "范围"),
        t("Status", "状态"),
        t("Published / reported", "签发 / 上报版本"),
        t("Evidence time", "回执时间")
    );
    let mut rows: Vec<_> = report.checks.iter().collect();
    rows.sort_by_key(|c| (c.kind == "spoke", !c.status.problem()));
    let rev = |n: Option<u64>| n.map_or_else(|| "—".to_string(), |i| i.to_string());
    for c in rows {
        let scope = match c.kind {
            "inventory" => t("Configuration consistency", "配置一致性"),
            "hub_policy" => t("Hub policy", "Hub 策略"),
            "clock" => t("Clock", "时钟同步"),
            "service" => t("Service privileges", "服务权限"),
            _ => &c.name,
        };
        let badge = match c.status {
            Status::Verified => "sg-good",
            Status::Unpublished | Status::Disabled => "",
            Status::Pending | Status::Stale | Status::Missing => "sg-warn",
            _ => "sg-bad",
        };
        let revisions = if c.kind == "spoke" {
            format!(
                "{} / {}",
                rev(c.expected_revision),
                rev(c.reported_revision)
            )
        } else {
            "—".into()
        };
        let _ = write!(
            out,
            r#"<tr><td>{}</td><td><span class="sg-badge {badge}">{}</span></td><td>{revisions}</td><td>{}</td></tr>"#,
            escape_html(scope),
            c.status.label(zh),
            c.checked_at.map_or_else(|| "—".to_string(), format_utc_iso)
        );
    }
    let _ = write!(
        out,
        r#"</tbody></table></div></section><section class="sg-panel"><div class="sg-panel-head"><h2>{}</h2><a href="/console/audit?lang={lang}">{}</a></div><ul class="sg-list sg-audit-list">"#,
        t("Recent security changes", "近期安全变更"),
        t("Full audit log", "完整审计日志")
    );
    if report.changes.is_empty() {
        let _ = write!(out, "<li>{}</li>", t("No changes recorded.", "暂无变更。"));
    }
    for event in &report.changes {
        let _ = write!(
            out,
            r#"<li><div class="sg-audit-item"><div class="sg-audit-line"><span class="sg-code sg-audit-action">{}</span><span class="sg-badge {}">{}</span></div><small>{} · {} → {} · {}</small><small class="sg-audit-detail">{}</small></div></li>"#,
            escape_html(&event.action),
            console::state_badge_class(&event.outcome),
            escape_html(&event.outcome),
            format_utc_iso(event.created_at),
            escape_html(&event.actor_id),
            escape_html(&event.target_type),
            escape_html(&event.target_id),
            escape_html(&event.detail)
        );
    }
    out.push_str("</ul></section>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_observations_fit_metadata_and_expire_on_retirement() {
        let store = Store::open_memory().unwrap();
        let mut report = Report {
            hub_id: "example".into(),
            revision: 4,
            observed_at: 100,
            checks: (0..128)
                .map(|i| Check::new("spoke", &format!("node_{i:024x}"), "", Status::Verified))
                .collect(),
            changes: vec![],
        };
        record(&store, &report).unwrap();
        report.checks.pop();
        record(&store, &report).unwrap();
        assert_eq!(store.posture_rows("security-posture/").unwrap().len(), 127);
        assert_eq!(
            store
                .list_audit_events(200, Some("security."))
                .unwrap()
                .len(),
            128
        );
    }

    #[test]
    fn policy_changes_and_repair_timestamps_are_recorded_once() {
        let store = Store::open_memory().unwrap();
        let mut hub = Check::new("hub_policy", "example", "", Status::Verified);
        hub.fingerprint = Some("a".repeat(64));
        let mut report = Report {
            hub_id: "example".into(),
            revision: 4,
            observed_at: 100,
            checks: vec![
                hub,
                Check::new("spoke", "example-node", "", Status::Verified),
            ],
            changes: vec![],
        };
        record(&store, &report).unwrap();
        report.checks[0].fingerprint = Some("b".repeat(64));
        report.checks[1].repaired_at = Some(99);
        record(&store, &report).unwrap();
        record(&store, &report).unwrap();
        report.checks[1].status = Status::Stale;
        report.checks[1].repaired_at = None;
        record(&store, &report).unwrap();
        report.checks[1].status = Status::Verified;
        report.checks[1].repaired_at = Some(99);
        record(&store, &report).unwrap();
        let events = store.security_changes().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|e| e.action == "security.reconciled")
                .count(),
            1
        );
        let changes: Vec<_> = events
            .iter()
            .filter(|e| e.action == "security.policy_changed")
            .collect();
        assert_eq!(changes.len(), 1);
        assert!(changes[0].detail.ends_with("policy=bbbbbbbbbbbb"));
    }

    #[test]
    fn observations_are_deduplicated_and_failed_batches_roll_back() {
        let store = Store::open_memory().unwrap();
        let mut report = Report {
            hub_id: "example".into(),
            revision: 4,
            observed_at: 100,
            checks: vec![Check::new("hub_policy", "example", "", Status::Verified)],
            changes: vec![],
        };
        record(&store, &report).unwrap();
        report.observed_at += 1;
        record(&store, &report).unwrap();
        assert_eq!(store.security_changes().unwrap().len(), 1);
        report.checks[0].status = Status::Drift;
        report
            .checks
            .push(Check::new("spoke", &"a".repeat(65), "", Status::Invalid));
        assert!(record(&store, &report).is_err());
        assert_eq!(store.security_changes().unwrap().len(), 1);
        report.checks.pop();
        record(&store, &report).unwrap();
        record(&store, &report).unwrap();
        report.checks[0].status = Status::Verified;
        record(&store, &report).unwrap();
        let events = store.security_changes().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].action, "security.recovered");
        assert_eq!(events[1].action, "security.attention");
    }
}
