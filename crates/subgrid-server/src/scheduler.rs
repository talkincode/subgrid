//! v0.2 background scheduler: periodic passive UDS diagnostics polling and
//! hygiene/expiry sweeps, driven by a shutdown watch signal.
//!
//! The passive poller silently tolerates a missing or offline Hub UDS socket:
//! it logs the first failure and then at most once per hour while the socket
//! stays unavailable, and logs recovery once.

use crate::diagnostics::collect_passive_diagnostics;
use crate::http::AppState;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use subgrid_store::hygiene::HygieneSweepReport;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Minimum spacing between repeated "UDS unavailable" log lines.
const UDS_WARN_REPEAT_SECS: i64 = 3600;

/// Observable counters for background jobs (exposed via GET /metrics).
#[derive(Debug, Default)]
pub struct BackgroundStats {
    pub passive_polls_ok: AtomicU64,
    pub passive_polls_failed: AtomicU64,
    pub hygiene_sweeps_ok: AtomicU64,
    pub hygiene_sweeps_failed: AtomicU64,
}

/// Handles for spawned background tasks.
pub struct BackgroundTasks {
    handles: Vec<JoinHandle<()>>,
}

impl BackgroundTasks {
    /// Wait (bounded) for background tasks to observe shutdown and finish.
    pub async fn join_all(self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        for handle in self.handles {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let mut handle = handle;
            if tokio::time::timeout(remaining, &mut handle).await.is_err() {
                handle.abort();
            }
        }
    }
}

/// Sleep for interval unless shutdown is signalled first. Returns false on shutdown.
async fn sleep_or_shutdown(shutdown: &mut watch::Receiver<bool>, interval: Duration) -> bool {
    if *shutdown.borrow() {
        return false;
    }
    tokio::select! {
        _ = tokio::time::sleep(interval) => !*shutdown.borrow(),
        changed = shutdown.changed() => changed.is_ok() && !*shutdown.borrow(),
    }
}

/// Spawn configured background tasks. Intervals of 0 disable the respective task.
pub fn spawn_background_tasks(state: AppState, shutdown: watch::Receiver<bool>) -> BackgroundTasks {
    let stats = state.background_stats.clone();
    let mut handles = Vec::new();

    if state.cfg.server.managed_policy_checks || state.cfg.server.managed_host_checks {
        let st = state.clone();
        let mut stop = shutdown.clone();
        handles.push(tokio::spawn(async move {
            loop {
                let app = st.clone();
                let result =
                    tokio::task::spawn_blocking(move || crate::posture::observe(&app)).await;
                if !matches!(result, Ok(Ok(()))) {
                    eprintln!("security observation failed");
                }
                if !sleep_or_shutdown(&mut stop, Duration::from_secs(10)).await {
                    break;
                }
            }
        }));
    }

    let poll_secs = state.cfg.server.diagnostics_poll_interval_secs;
    if poll_secs > 0 {
        let st = state.clone();
        let stats_ref = stats.clone();
        let sd = shutdown.clone();
        handles.push(tokio::spawn(async move {
            passive_poll_loop(st, stats_ref, sd, Duration::from_secs(poll_secs)).await;
        }));
    } else {
        println!(
            "background passive diagnostics poller disabled (diagnostics_poll_interval_secs = 0)"
        );
    }

    let sweep_secs = state.cfg.server.hygiene_sweep_interval_secs;
    if sweep_secs > 0 {
        let st = state.clone();
        let stats_ref = stats.clone();
        handles.push(tokio::spawn(async move {
            hygiene_loop(st, stats_ref, shutdown, Duration::from_secs(sweep_secs)).await;
        }));
    } else {
        println!("background hygiene sweeper disabled (hygiene_sweep_interval_secs = 0)");
    }

    let _ = stats;
    BackgroundTasks { handles }
}

async fn passive_poll_loop(
    state: AppState,
    stats: Arc<BackgroundStats>,
    mut shutdown: watch::Receiver<bool>,
    interval: Duration,
) {
    let hub_id = state.cfg.default_hub.id.clone();
    let mut failing_since: Option<i64> = None;
    let mut last_warn_at: i64 = 0;
    loop {
        if !sleep_or_shutdown(&mut shutdown, interval).await {
            break;
        }
        let now = state.now();
        match collect_passive_diagnostics(&state, &hub_id, now).await {
            Ok(report) => {
                stats.passive_polls_ok.fetch_add(1, Ordering::Relaxed);
                if failing_since.take().is_some() {
                    println!(
                        "background diagnostics: hub UDS reachable again ({} peers sampled)",
                        report.snapshots.len()
                    );
                }
            }
            Err(err) => {
                stats.passive_polls_failed.fetch_add(1, Ordering::Relaxed);
                let should_log = failing_since.is_none()
                    || now.saturating_sub(last_warn_at) >= UDS_WARN_REPEAT_SECS;
                if should_log {
                    eprintln!(
                        "background diagnostics: passive poll skipped (hub UDS unavailable): {err}"
                    );
                    last_warn_at = now;
                }
                if failing_since.is_none() {
                    failing_since = Some(now);
                }
            }
        }
    }
}

/// Run one hygiene sweep against the store.
pub fn run_hygiene_once(state: &AppState) -> Result<HygieneSweepReport, String> {
    let now = state.now();
    let retention = state.cfg.server.diagnostics_retention_days;
    let mut store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_owned())?;
    store
        .run_hygiene_sweep(now, retention)
        .map_err(|e| e.to_string())
}

async fn hygiene_loop(
    state: AppState,
    stats: Arc<BackgroundStats>,
    mut shutdown: watch::Receiver<bool>,
    interval: Duration,
) {
    loop {
        if !sleep_or_shutdown(&mut shutdown, interval).await {
            break;
        }
        // SQLite work is short but blocking; keep it off the async worker threads.
        let st = state.clone();
        let result = tokio::task::spawn_blocking(move || run_hygiene_once(&st)).await;
        match result {
            Ok(Ok(report)) => {
                stats.hygiene_sweeps_ok.fetch_add(1, Ordering::Relaxed);
                if report.total_changes() > 0 {
                    println!(
                        "background hygiene sweep: sessions={} challenges={} reviews={} device_flows_expired={} device_flows_purged={} bundles={} quarantine={} snapshots={} probes={}",
                        report.expired_sessions_purged,
                        report.auth_challenges_purged,
                        report.pending_reviews_purged,
                        report.device_flow_requests_expired,
                        report.device_flow_requests_purged,
                        report.offline_bundles_purged,
                        report.ip_quarantine_released,
                        report.telemetry_snapshots_pruned,
                        report.probe_runs_pruned,
                    );
                }
            }
            Ok(Err(err)) => {
                stats.hygiene_sweeps_failed.fetch_add(1, Ordering::Relaxed);
                eprintln!("background hygiene sweep failed: {err}");
            }
            Err(err) => {
                stats.hygiene_sweeps_failed.fetch_add(1, Ordering::Relaxed);
                eprintln!("background hygiene sweep task failed: {err}");
            }
        }
    }
}
