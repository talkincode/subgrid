//! v0.2 Wave 1 store support: background hygiene/expiry sweep, filtered & paginated
//! audit-log queries, and the lightweight metrics snapshot used by GET /metrics.

use crate::onboarding::expire_stale_device_flows_tx;
use crate::{Store, StoreError};
use rusqlite::params;
use serde::Serialize;

/// Hard upper bound for audit-log page size.
pub const MAX_AUDIT_PAGE_SIZE: usize = 500;
/// Default audit-log page size.
pub const DEFAULT_AUDIT_PAGE_SIZE: usize = 50;

/// Counts of records removed or transitioned by one hygiene sweep.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HygieneSweepReport {
    pub swept_at: i64,
    pub expired_sessions_purged: usize,
    pub auth_challenges_purged: usize,
    pub pending_reviews_purged: usize,
    pub device_flow_requests_expired: usize,
    pub device_flow_requests_purged: usize,
    pub offline_bundles_purged: usize,
    pub ip_quarantine_released: usize,
    pub telemetry_snapshots_pruned: usize,
    pub probe_runs_pruned: usize,
}

impl HygieneSweepReport {
    pub fn total_changes(&self) -> usize {
        self.expired_sessions_purged
            + self.auth_challenges_purged
            + self.pending_reviews_purged
            + self.device_flow_requests_expired
            + self.device_flow_requests_purged
            + self.offline_bundles_purged
            + self.ip_quarantine_released
            + self.telemetry_snapshots_pruned
            + self.probe_runs_pruned
    }
}

/// Filter for [Store::query_audit_logs].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditQueryFilter {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    /// Matches actions starting with this prefix (literal, wildcards escaped).
    pub action_prefix: Option<String>,
    /// Exact actor_id match.
    pub actor: Option<String>,
    /// Exact target_type match.
    pub target_type: Option<String>,
    /// Inclusive lower bound on created_at (Unix seconds).
    pub since: Option<i64>,
    /// Inclusive upper bound on created_at (Unix seconds).
    pub until: Option<i64>,
}

impl AuditQueryFilter {
    pub fn effective_limit(&self) -> usize {
        self.limit
            .unwrap_or(DEFAULT_AUDIT_PAGE_SIZE)
            .clamp(1, MAX_AUDIT_PAGE_SIZE)
    }

    pub fn effective_offset(&self) -> usize {
        self.offset.unwrap_or(0)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MetricsSnapshot {
    /// (status, node_type, count)
    pub nodes_by_status_type: Vec<(String, String, i64)>,
    /// (liveness_state, count) over the latest snapshot of each (hub, peer).
    pub peers_by_liveness: Vec<(String, i64)>,
    /// (reload status, count)
    pub hub_reloads_by_status: Vec<(String, i64)>,
    pub cluster_epoch: i64,
    pub remote_hubs_total: i64,
    pub backups_total: i64,
    pub active_sessions: i64,
    pub audit_events_total: i64,
}

fn like_prefix_pattern(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1);
    for ch in prefix.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

fn clean_opt(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

impl Store {
    /// Purge expired/consumed transient auth state, release expired Device Flow IP
    /// reservations, and prune diagnostics history older than retention_days.
    /// Runs atomically in a single transaction. Active records are preserved, and the
    /// most recent telemetry snapshot of each peer is always kept so liveness state
    /// survives long quiet periods. retention_days == 0 disables history pruning.
    pub fn run_hygiene_sweep(
        &mut self,
        now: i64,
        retention_days: u32,
    ) -> Result<HygieneSweepReport, StoreError> {
        let now = now.max(1);
        let tx = self.conn.transaction()?;
        let mut report = HygieneSweepReport {
            swept_at: now,
            ..HygieneSweepReport::default()
        };

        report.expired_sessions_purged = tx.execute(
            "DELETE FROM operator_sessions
             WHERE expires_at <= ?1 OR (revoked_at IS NOT NULL AND revoked_at <= ?1)",
            params![now],
        )?;
        report.auth_challenges_purged = tx.execute(
            "DELETE FROM auth_challenges WHERE expires_at <= ?1 OR consumed_at IS NOT NULL",
            params![now],
        )?;
        report.pending_reviews_purged = tx.execute(
            "DELETE FROM pending_reviews WHERE expires_at <= ?1 OR consumed_at IS NOT NULL",
            params![now],
        )?;
        report.device_flow_requests_expired = expire_stale_device_flows_tx(&tx, now)?;

        let retention_secs = i64::from(retention_days).saturating_mul(86_400);
        let history_cutoff = now.saturating_sub(retention_secs);
        // Terminal Device Flow rows keep only hashed device codes; drop them after retention.
        report.device_flow_requests_purged = tx.execute(
            "DELETE FROM device_flow_requests
             WHERE state IN ('denied', 'expired', 'consumed')
               AND reserved_peer_id IS NULL
               AND expires_at <= ?1",
            params![history_cutoff],
        )?;
        report.offline_bundles_purged = tx.execute(
            "DELETE FROM offline_bundles WHERE expires_at <= ?1 OR consumed_at IS NOT NULL",
            params![now],
        )?;
        report.ip_quarantine_released = tx.execute(
            "DELETE FROM ip_quarantine WHERE release_after <= ?1",
            params![now],
        )?;

        if retention_days > 0 {
            report.telemetry_snapshots_pruned = tx.execute(
                "DELETE FROM peer_telemetry_snapshots
                 WHERE captured_at < ?1
                   AND id NOT IN (
                       SELECT id FROM (
                           SELECT id, ROW_NUMBER() OVER (
                               PARTITION BY hub_id, peer_id
                               ORDER BY captured_at DESC, id DESC
                           ) AS rn
                           FROM peer_telemetry_snapshots
                       ) WHERE rn = 1
                   )",
                params![history_cutoff],
            )?;
            report.probe_runs_pruned = tx.execute(
                "DELETE FROM probe_runs WHERE finished_at < ?1",
                params![history_cutoff],
            )?;
        }

        tx.commit()?;
        Ok(report)
    }

    fn audit_where(filter: &AuditQueryFilter) -> (String, Vec<rusqlite::types::Value>) {
        use rusqlite::types::Value;
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        if let Some(prefix) = clean_opt(filter.action_prefix.as_deref()) {
            clauses.push(format!("action LIKE ?{} ESCAPE '\\'", values.len() + 1));
            values.push(Value::Text(like_prefix_pattern(prefix)));
        }
        if let Some(actor) = clean_opt(filter.actor.as_deref()) {
            clauses.push(format!("actor_id = ?{}", values.len() + 1));
            values.push(Value::Text(actor.to_owned()));
        }
        if let Some(tt) = clean_opt(filter.target_type.as_deref()) {
            clauses.push(format!("target_type = ?{}", values.len() + 1));
            values.push(Value::Text(tt.to_owned()));
        }
        if let Some(since) = filter.since {
            clauses.push(format!("created_at >= ?{}", values.len() + 1));
            values.push(Value::Integer(since));
        }
        if let Some(until) = filter.until {
            clauses.push(format!("created_at <= ?{}", values.len() + 1));
            values.push(Value::Integer(until));
        }
        let sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        (sql, values)
    }

    /// Filtered, paginated audit log query (newest first). limit is capped at 500.
    pub fn query_audit_logs(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<Vec<crate::auth::AuditEvent>, StoreError> {
        let (where_sql, mut values) = Self::audit_where(filter);
        let limit_idx = values.len() + 1;
        let offset_idx = values.len() + 2;
        let sql = format!(
            "SELECT id, actor_id, action, target_type, target_id, outcome, detail, created_at
             FROM audit_events{where_sql}
             ORDER BY id DESC
             LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
        );
        values.push(rusqlite::types::Value::Integer(
            i64::try_from(filter.effective_limit()).unwrap_or(MAX_AUDIT_PAGE_SIZE as i64),
        ));
        values.push(rusqlite::types::Value::Integer(
            i64::try_from(filter.effective_offset()).unwrap_or(i64::MAX),
        ));
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), |row| {
            Ok(crate::auth::AuditEvent {
                id: row.get(0)?,
                actor_id: row.get(1)?,
                action: row.get(2)?,
                target_type: row.get(3)?,
                target_id: row.get(4)?,
                outcome: row.get(5)?,
                detail: row.get(6)?,
                created_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Count audit events matching filter (limit/offset ignored).
    pub fn count_audit_logs(&self, filter: &AuditQueryFilter) -> Result<i64, StoreError> {
        let (where_sql, values) = Self::audit_where(filter);
        let sql = format!("SELECT COUNT(*) FROM audit_events{where_sql}");
        Ok(self
            .conn
            .query_row(&sql, rusqlite::params_from_iter(values.iter()), |row| {
                row.get(0)
            })?)
    }

    /// Lightweight aggregate snapshot for Prometheus exposition.
    pub fn collect_metrics_snapshot(&self, now: i64) -> Result<MetricsSnapshot, StoreError> {
        let mut snap = MetricsSnapshot::default();
        {
            let mut stmt = self.conn.prepare(
                "SELECT status, node_type, COUNT(*) FROM nodes
                 GROUP BY status, node_type ORDER BY status, node_type",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            for row in rows {
                snap.nodes_by_status_type.push(row?);
            }
        }
        {
            let mut stmt = self.conn.prepare(
                "SELECT liveness_state, COUNT(*) FROM (
                     SELECT liveness_state, ROW_NUMBER() OVER (
                         PARTITION BY hub_id, peer_id ORDER BY captured_at DESC, id DESC
                     ) AS rn
                     FROM peer_telemetry_snapshots
                 ) WHERE rn = 1
                 GROUP BY liveness_state ORDER BY liveness_state",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            for row in rows {
                snap.peers_by_liveness.push(row?);
            }
        }
        {
            let mut stmt = self.conn.prepare(
                "SELECT status, COUNT(*) FROM hub_reload_snapshots GROUP BY status ORDER BY status",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            for row in rows {
                snap.hub_reloads_by_status.push(row?);
            }
        }
        snap.cluster_epoch = self.conn.query_row(
            "SELECT COALESCE(MAX(current_epoch), 1) FROM cluster_epochs",
            [],
            |r| r.get(0),
        )?;
        snap.remote_hubs_total =
            self.conn
                .query_row("SELECT COUNT(*) FROM remote_hubs", [], |r| r.get(0))?;
        snap.backups_total =
            self.conn
                .query_row("SELECT COUNT(*) FROM backup_records", [], |r| r.get(0))?;
        snap.active_sessions = self.conn.query_row(
            "SELECT COUNT(*) FROM operator_sessions WHERE expires_at > ?1 AND revoked_at IS NULL",
            params![now],
            |r| r.get(0),
        )?;
        snap.audit_events_total =
            self.conn
                .query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))?;
        Ok(snap)
    }

    /// Run PRAGMA wal_checkpoint(TRUNCATE). Returns (busy, log_frames, checkpointed_frames).
    pub fn wal_checkpoint_truncate(&self) -> Result<(i64, i64, i64), StoreError> {
        Ok(self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NewOperator;
    use crate::onboarding::NewDeviceFlowRequest;
    use crate::{ALL_CAPABILITIES, OperatorLevel};
    use subgrid_core::NodeType;

    fn setup() -> Store {
        let store = Store::open_memory().unwrap();
        store
            .ensure_default_hub(
                "hub-default",
                "Default Hub",
                1,
                "203.0.113.10:18020",
                18020,
                "10.70.0.0/24",
                true,
                true,
                1_700_000_000,
            )
            .unwrap();
        store
    }

    fn count(store: &Store, sql: &str) -> i64 {
        store.connection().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn hygiene_sweep_purges_expired_state_and_releases_device_flow_ip() {
        let mut store = setup();
        let now = 1_700_000_000;
        let admin = store
            .create_operator(
                NewOperator {
                    id: None,
                    username: "hygieneadmin".to_owned(),
                    display_name: "Hygiene Admin".to_owned(),
                    password: "synthetic-hygiene-pass".to_owned(),
                    access_level: OperatorLevel::Admin,
                    capabilities: ALL_CAPABILITIES,
                    passkey_required: false,
                    must_change_password: false,
                },
                now,
            )
            .unwrap();
        let live = store
            .create_session(&admin, "password", 86_400 * 3, now)
            .unwrap();
        let _expired = store.create_session(&admin, "password", 600, now).unwrap();
        let revoked = store
            .create_session(&admin, "password", 86_400 * 3, now)
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE operator_sessions SET revoked_at = ?1 WHERE id = ?2",
                params![now + 10, revoked.session_id],
            )
            .unwrap();

        store
            .connection()
            .execute_batch(&format!(
                "INSERT INTO auth_challenges (id, purpose, challenge, expires_at, consumed_at, created_at) VALUES
                   ('ch-live', 'passkey_login', randomblob(32), {later}, NULL, {now}),
                   ('ch-expired', 'passkey_login', randomblob(32), {soon}, NULL, {now}),
                   ('ch-consumed', 'passkey_login', randomblob(32), {later}, {now}, {now});
                 INSERT INTO pending_reviews (token, operator_id, session_id, action, target_type, target_id, summary, payload_json, expires_at, consumed_at, created_at) VALUES
                   ('{a}', '{op}', '{sid}', 'node.delete', 'node', 'n1', 'live', '{{}}', {later}, NULL, {now}),
                   ('{b}', '{op}', '{sid}', 'node.delete', 'node', 'n2', 'expired', '{{}}', {soon}, NULL, {now}),
                   ('{c}', '{op}', '{sid}', 'node.delete', 'node', 'n3', 'consumed', '{{}}', {later}, {now}, {now});",
                later = now + 86_400 * 2,
                soon = now + 60,
                now = now,
                a = "a".repeat(64),
                b = "b".repeat(64),
                c = "c".repeat(64),
                op = admin.id,
                sid = live.session_id,
            ))
            .unwrap();

        // Pending Device Flow reserving peer 3 for 60 s.
        let (df, _) = store
            .start_device_flow(
                NewDeviceFlowRequest {
                    hub_id: "hub-default".to_owned(),
                    requested_name: "hygiene-laptop".to_owned(),
                    display_name: None,
                    node_type: NodeType::GeneralHost,
                    source_ip: "198.51.100.10".to_owned(),
                    lan_group_id: None,
                    requested_exports: vec![],
                    underlay_subnets: vec![],
                    device_pubkey_hex: None,
                    ttl_secs: Some(60),
                },
                now,
            )
            .unwrap();
        assert_eq!(df.reserved_peer_id, Some(3));

        let sweep_at = now + 3600;
        let report = store.run_hygiene_sweep(sweep_at, 30).unwrap();
        assert_eq!(report.expired_sessions_purged, 2);
        assert_eq!(report.auth_challenges_purged, 2);
        assert_eq!(report.pending_reviews_purged, 2);
        assert_eq!(report.device_flow_requests_expired, 1);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM operator_sessions"), 1);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM auth_challenges"), 1);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM pending_reviews"), 1);
        assert_eq!(
            count(
                &store,
                "SELECT COUNT(*) FROM device_flow_requests WHERE reserved_peer_id IS NOT NULL"
            ),
            0
        );

        // The released /32 slot 3 is allocatable again.
        let (df2, _) = store
            .start_device_flow(
                NewDeviceFlowRequest {
                    hub_id: "hub-default".to_owned(),
                    requested_name: "hygiene-laptop-2".to_owned(),
                    display_name: None,
                    node_type: NodeType::GeneralHost,
                    source_ip: "198.51.100.11".to_owned(),
                    lan_group_id: None,
                    requested_exports: vec![],
                    underlay_subnets: vec![],
                    device_pubkey_hex: None,
                    ttl_secs: Some(600),
                },
                sweep_at + 1,
            )
            .unwrap();
        assert_eq!(df2.reserved_peer_id, Some(3));

        // Second sweep is a no-op for still-active records.
        let again = store.run_hygiene_sweep(sweep_at + 2, 30).unwrap();
        assert_eq!(again.expired_sessions_purged, 0);
        assert_eq!(again.device_flow_requests_expired, 0);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM operator_sessions"), 1);
    }

    #[test]
    fn hygiene_sweep_prunes_old_diagnostics_but_keeps_latest_per_peer() {
        let mut store = setup();
        let now = 1_800_000_000;
        let old = now - 40 * 86_400;
        for (peer, ts) in [(3, old), (3, old + 60), (3, now - 10), (4, old)] {
            store
                .connection()
                .execute(
                    "INSERT INTO peer_telemetry_snapshots (hub_id, peer_id, captured_at, liveness_state, root_cause)
                     VALUES ('hub-default', ?1, ?2, 'online', 'healthy')",
                    params![peer, ts],
                )
                .unwrap();
        }
        // retention 0 keeps all history.
        let keep = store.run_hygiene_sweep(now, 0).unwrap();
        assert_eq!(keep.telemetry_snapshots_pruned, 0);
        let report = store.run_hygiene_sweep(now, 30).unwrap();
        assert_eq!(report.telemetry_snapshots_pruned, 2);
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM peer_telemetry_snapshots"),
            2
        );
        // Peer 4's only (old) snapshot is preserved as its latest state.
        assert_eq!(
            count(
                &store,
                "SELECT COUNT(*) FROM peer_telemetry_snapshots WHERE peer_id = 4"
            ),
            1
        );
        let snap = store.collect_metrics_snapshot(now).unwrap();
        assert_eq!(snap.peers_by_liveness, vec![("online".to_owned(), 2)]);
    }

    #[test]
    fn audit_query_filters_paginates_and_escapes_like_wildcards() {
        let store = setup();
        let base = 1_700_000_000;
        for i in 0..12 {
            let action = if i % 3 == 0 {
                "node.create"
            } else if i % 3 == 1 {
                "node_x.create"
            } else {
                "auth.login"
            };
            let actor = if i % 2 == 0 { "alice" } else { "bob" };
            store
                .record_audit(
                    actor,
                    action,
                    if i % 2 == 0 { "node" } else { "session" },
                    "t",
                    "ok",
                    "",
                    base + i,
                )
                .unwrap();
        }
        let all = AuditQueryFilter {
            limit: Some(1000),
            ..Default::default()
        };
        assert_eq!(all.effective_limit(), MAX_AUDIT_PAGE_SIZE);
        assert_eq!(
            store
                .count_audit_logs(&AuditQueryFilter::default())
                .unwrap(),
            12
        );

        let node_dot = AuditQueryFilter {
            action_prefix: Some("node.".into()),
            ..Default::default()
        };
        assert_eq!(store.count_audit_logs(&node_dot).unwrap(), 4);
        let node_us = AuditQueryFilter {
            action_prefix: Some("node_".into()),
            ..Default::default()
        };
        assert_eq!(store.count_audit_logs(&node_us).unwrap(), 4);

        let alice_nodes = AuditQueryFilter {
            actor: Some("alice".into()),
            target_type: Some("node".into()),
            ..Default::default()
        };
        assert_eq!(store.count_audit_logs(&alice_nodes).unwrap(), 6);

        let window = AuditQueryFilter {
            since: Some(base + 2),
            until: Some(base + 4),
            ..Default::default()
        };
        assert_eq!(store.count_audit_logs(&window).unwrap(), 3);

        let page = store
            .query_audit_logs(&AuditQueryFilter {
                limit: Some(5),
                offset: Some(5),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.len(), 5);
        assert_eq!(page[0].created_at, base + 6);
        let tail = store
            .query_audit_logs(&AuditQueryFilter {
                limit: Some(5),
                offset: Some(10),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(tail.len(), 2);
    }

    #[test]
    fn wal_checkpoint_truncate_runs_on_file_database() {
        let dir = std::env::temp_dir().join(format!("subgrid-wal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(dir.join("subgrid.db")).unwrap();
        store
            .record_audit("t", "test.event", "test", "1", "ok", "", 1_700_000_000)
            .unwrap();
        let (busy, _, _) = store.wal_checkpoint_truncate().unwrap();
        assert_eq!(busy, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
