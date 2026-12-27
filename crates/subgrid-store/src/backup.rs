//! Verified SQLite online backup and disaster-recovery restore.
//!
//! Backups use SQLite's native online backup API (`rusqlite::backup::Backup`)
//! to produce a consistent point-in-time snapshot without blocking readers,
//! persist the file with `0600` permissions + `fsync`, compute SHA-256, and
//! sign a sibling `BackupManifest` with the Hub's Ed25519 signing key.
//!
//! Restore verifies the manifest signature, file SHA-256, SQLite
//! `PRAGMA integrity_check`, `PRAGMA user_version` schema compatibility, and
//! freshness against the live database's cluster epoch / config revision before
//! taking a pre-restore safety snapshot and atomically swapping the database.

use crate::{LATEST_SCHEMA_VERSION, Store, StoreError};
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use subgrid_core::cluster::{BackupManifest, BackupManifestInput};
use subgrid_core::crypto::encode_hex;
use subgrid_core::signing::{HubSigningKey, HubVerifyingKey};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: String,
    pub backup_path: String,
    pub schema_version: i64,
    pub cluster_epoch: i64,
    pub config_revision: i64,
    pub db_sha256: String,
    pub db_size_bytes: i64,
    pub created_by_operator_id: Option<String>,
    pub status: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupCreated {
    pub record: BackupRecord,
    pub manifest: BackupManifest,
    pub db_path: String,
    pub manifest_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupVerificationReport {
    pub manifest: BackupManifest,
    pub integrity_check: String,
    pub actual_schema_version: i64,
    pub actual_sha256: String,
    pub actual_size_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RestoreReport {
    pub restored_db_path: String,
    pub pre_restore_snapshot_path: Option<String>,
    pub manifest: BackupManifest,
    pub schema_version: i64,
}

fn generate_backup_id() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let mut id = String::with_capacity(20);
    id.push_str("bkp_");
    for b in bytes {
        id.push_str(&format!("{b:02x}"));
    }
    id
}

fn sha256_file(path: &Path) -> Result<(String, u64), StoreError> {
    let mut file = File::open(path)
        .map_err(|e| StoreError::InvalidInput(format!("failed to open {}: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16384];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            StoreError::InvalidInput(format!("failed to read {}: {e}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((encode_hex(&hasher.finalize()), total))
}

fn enforce_0600(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            StoreError::InvalidInput(format!("failed to chmod 0600 {}: {e}", path.display()))
        })?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn fsync_file(path: &Path) -> Result<(), StoreError> {
    let file = OpenOptions::new().read(true).open(path).map_err(|e| {
        StoreError::InvalidInput(format!("failed to open {} for fsync: {e}", path.display()))
    })?;
    file.sync_all().map_err(|e| {
        StoreError::InvalidInput(format!("failed to fsync {}: {e}", path.display()))
    })?;
    Ok(())
}

fn fsync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

fn write_file_0600_fsync(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| StoreError::InvalidInput(format!("failed to open {}: {e}", path.display())))?;
    file.write_all(bytes).map_err(|e| {
        StoreError::InvalidInput(format!("failed to write {}: {e}", path.display()))
    })?;
    file.sync_all().map_err(|e| {
        StoreError::InvalidInput(format!("failed to fsync {}: {e}", path.display()))
    })?;
    Ok(())
}

pub fn manifest_path_for(db_path: &Path) -> PathBuf {
    let mut name = db_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "backup.db".to_owned());
    name.push_str(".manifest.json");
    db_path.with_file_name(name)
}

/// Build a `file:` URI that opens a SQLite database in immutable mode.
fn immutable_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::from("file:");
    for b in raw.bytes() {
        match b {
            b'%' => out.push_str("%25"),
            b'?' => out.push_str("%3F"),
            b'#' => out.push_str("%23"),
            _ => out.push(b as char),
        }
    }
    out.push_str("?immutable=1");
    out
}

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut name = base
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "subgrid.db".to_owned());
    name.push_str(suffix);
    base.with_file_name(name)
}

fn reserve_private(path: &Path) -> Result<(), StoreError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| StoreError::InvalidInput(format!("private backup file: {e}")))?;
    Ok(())
}

pub fn validate_private_directory(dir: &Path) -> Result<(), StoreError> {
    let m = fs::symlink_metadata(dir).map_err(|e| StoreError::InvalidInput(e.to_string()))?;
    if !m.is_dir() || m.mode() & 0o777 != 0o700 {
        return Err(StoreError::InvalidInput(
            "backup directory must be a private 0700 directory".into(),
        ));
    }
    Ok(())
}

impl Store {
    /// Create a consistent SQLite online backup using `rusqlite::backup::Backup`,
    /// write a signed sibling `BackupManifest`, and record it in `backup_records`.
    pub fn create_verified_online_backup(
        &self,
        hub_id: &str,
        backup_dir: impl AsRef<Path>,
        signing_key: &HubSigningKey,
        created_by_operator_id: Option<&str>,
        now: i64,
    ) -> Result<BackupCreated, StoreError> {
        let dir = backup_dir.as_ref();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                StoreError::InvalidInput(format!(
                    "failed to create backup directory {}: {e}",
                    dir.display()
                ))
            })?;

        validate_private_directory(dir)?;
        let id = generate_backup_id();
        let schema_version = self.schema_version()?;
        let epoch_rec = self.get_cluster_epoch(hub_id)?;
        let hub = self.get_hub(hub_id)?;

        let final_db_path = dir.join(format!("subgrid-{now}-{id}.db"));
        let tmp_db_path = dir.join(format!(".subgrid-{now}-{id}.db.tmp"));
        let manifest_path = manifest_path_for(&final_db_path);

        {
            reserve_private(&tmp_db_path)?;
            let mut dst = Connection::open(&tmp_db_path)?;
            let backup = Backup::new(&self.conn, &mut dst)?;
            backup.run_to_completion(256, Duration::from_millis(5), None)?;
        }
        enforce_0600(&tmp_db_path)?;
        fsync_file(&tmp_db_path)?;
        fs::rename(&tmp_db_path, &final_db_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_db_path);
            StoreError::InvalidInput(format!(
                "failed to finalize backup file {}: {e}",
                final_db_path.display()
            ))
        })?;
        fsync_parent_dir(&final_db_path);

        let (db_sha256, db_size_bytes) = sha256_file(&final_db_path)?;
        let manifest = BackupManifest::sign(
            signing_key,
            BackupManifestInput {
                schema_version,
                hub_id: hub_id.to_owned(),
                cluster_epoch: epoch_rec.current_epoch,
                config_revision: hub.config_revision,
                db_sha256: db_sha256.clone(),
                db_size_bytes,
                created_at: now,
            },
        )
        .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

        let manifest_json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| StoreError::InvalidInput(format!("manifest serialize error: {e}")))?;
        write_file_0600_fsync(&manifest_path, &manifest_json)?;
        fsync_parent_dir(&manifest_path);

        verify_backup_files(
            &final_db_path,
            &manifest_path,
            &signing_key.verifying_key(),
            schema_version,
            Some(epoch_rec.current_epoch),
            Some(hub.config_revision),
            false,
        )?;

        let db_path_str = final_db_path.to_string_lossy().into_owned();
        let db_size_i64 = i64::try_from(db_size_bytes).unwrap_or(i64::MAX);
        self.conn.execute(
            "INSERT INTO backup_records (
                id, backup_path, schema_version, cluster_epoch, config_revision,
                db_sha256, db_size_bytes, created_by_operator_id, status, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'verified', ?9)",
            params![
                id,
                db_path_str,
                schema_version,
                epoch_rec.current_epoch,
                hub.config_revision,
                db_sha256,
                db_size_i64,
                created_by_operator_id,
                now
            ],
        )?;

        let record = BackupRecord {
            id,
            backup_path: db_path_str.clone(),
            schema_version,
            cluster_epoch: epoch_rec.current_epoch,
            config_revision: hub.config_revision,
            db_sha256,
            db_size_bytes: db_size_i64,
            created_by_operator_id: created_by_operator_id.map(str::to_owned),
            status: "verified".to_owned(),
            created_at: now,
        };

        Ok(BackupCreated {
            record,
            manifest,
            db_path: db_path_str,
            manifest_path: manifest_path.to_string_lossy().into_owned(),
        })
    }

    pub fn list_backup_records(&self, limit: usize) -> Result<Vec<BackupRecord>, StoreError> {
        let lim = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let mut stmt = self.conn.prepare(
            "SELECT id, backup_path, schema_version, cluster_epoch, config_revision,
                    db_sha256, db_size_bytes, created_by_operator_id, status, created_at
             FROM backup_records
             ORDER BY created_at DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![lim], |row| {
                Ok(BackupRecord {
                    id: row.get(0)?,
                    backup_path: row.get(1)?,
                    schema_version: row.get(2)?,
                    cluster_epoch: row.get(3)?,
                    config_revision: row.get(4)?,
                    db_sha256: row.get(5)?,
                    db_size_bytes: row.get(6)?,
                    created_by_operator_id: row.get(7)?,
                    status: row.get(8)?,
                    created_at: row.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

/// Strictly verify a SQLite backup file and its signed `BackupManifest` without
/// modifying any live database.
pub fn verify_backup_files(
    db_path: impl AsRef<Path>,
    manifest_path: impl AsRef<Path>,
    verifying_key: &HubVerifyingKey,
    expected_schema_version: i64,
    current_cluster_epoch: Option<i64>,
    current_config_revision: Option<i64>,
    allow_stale: bool,
) -> Result<BackupVerificationReport, StoreError> {
    let db_path = db_path.as_ref();
    let manifest_path = manifest_path.as_ref();
    for p in [db_path, manifest_path] {
        let m = fs::symlink_metadata(p).map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        if !m.is_file() || m.nlink() != 1 || m.mode() & 0o777 != 0o600 {
            return Err(StoreError::InvalidInput(
                "backup and manifest must be private 0600 files".into(),
            ));
        }
    }

    let manifest_raw = fs::read_to_string(manifest_path).map_err(|e| {
        StoreError::InvalidInput(format!(
            "failed to read backup manifest {}: {e}",
            manifest_path.display()
        ))
    })?;
    let manifest: BackupManifest = serde_json::from_str(&manifest_raw).map_err(|e| {
        StoreError::InvalidInput(format!(
            "invalid backup manifest JSON {}: {e}",
            manifest_path.display()
        ))
    })?;

    manifest.verify(verifying_key).map_err(|e| {
        StoreError::InvalidInput(format!("manifest signature verification failed: {e}"))
    })?;

    let (actual_sha256, actual_size_bytes) = sha256_file(db_path)?;
    if actual_sha256 != manifest.db_sha256 {
        return Err(StoreError::InvalidInput(
            "backup database SHA-256 mismatch (file tampered or corrupted)".to_owned(),
        ));
    }
    if actual_size_bytes != manifest.db_size_bytes {
        return Err(StoreError::InvalidInput(format!(
            "backup database size mismatch: expected {} bytes, got {actual_size_bytes}",
            manifest.db_size_bytes
        )));
    }

    // Open immutable so verifying a WAL-mode backup never creates or mutates
    // `-wal` / `-shm` sidecar files next to the backup (keeps the backup
    // directory clean and lets verification work on read-only mounts).
    let ro_conn = Connection::open_with_flags(
        immutable_uri(db_path),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let integrity_check: String =
        ro_conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if !integrity_check.eq_ignore_ascii_case("ok") {
        return Err(StoreError::InvalidInput(format!(
            "SQLite integrity_check failed: {integrity_check}"
        )));
    }
    let actual_schema_version: i64 =
        ro_conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if actual_schema_version != manifest.schema_version {
        return Err(StoreError::InvalidInput(format!(
            "backup database user_version ({actual_schema_version}) does not match manifest schema_version ({})",
            manifest.schema_version
        )));
    }

    manifest
        .validate_restore_compatibility(
            expected_schema_version,
            current_cluster_epoch,
            current_config_revision,
            allow_stale,
        )
        .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

    Ok(BackupVerificationReport {
        manifest,
        integrity_check,
        actual_schema_version,
        actual_sha256,
        actual_size_bytes,
    })
}

fn read_live_db_freshness(target_db_path: &Path, hub_id: &str) -> (Option<i64>, Option<i64>) {
    if !target_db_path.exists() {
        return (None, None);
    }
    let Ok(conn) = Connection::open_with_flags(
        target_db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return (None, None);
    };
    let cur_epoch: Option<i64> = conn
        .query_row(
            "SELECT current_epoch FROM cluster_epochs WHERE hub_id = ?1",
            params![hub_id],
            |row| row.get(0),
        )
        .ok();
    let cur_rev: Option<i64> = conn
        .query_row(
            "SELECT config_revision FROM hubs WHERE id = ?1",
            params![hub_id],
            |row| row.get(0),
        )
        .ok();
    (cur_epoch, cur_rev)
}

/// Restore a verified SQLite backup into `target_db_path` with pre-restore
/// safety snapshot and automatic rollback if post-restore verification fails.
pub fn restore_verified_backup(
    backup_db_path: impl AsRef<Path>,
    manifest_path: impl AsRef<Path>,
    target_db_path: impl AsRef<Path>,
    verifying_key: &HubVerifyingKey,
    allow_stale: bool,
) -> Result<RestoreReport, StoreError> {
    let backup_db_path = backup_db_path.as_ref();
    let manifest_path = manifest_path.as_ref();
    let target_db_path = target_db_path.as_ref();

    // Peek manifest hub_id first so we can check freshness against the live DB.
    let manifest_raw = fs::read_to_string(manifest_path).map_err(|e| {
        StoreError::InvalidInput(format!(
            "failed to read backup manifest {}: {e}",
            manifest_path.display()
        ))
    })?;
    let peek_manifest: BackupManifest = serde_json::from_str(&manifest_raw)
        .map_err(|e| StoreError::InvalidInput(format!("invalid backup manifest JSON: {e}")))?;

    let (cur_epoch, cur_rev) = read_live_db_freshness(target_db_path, &peek_manifest.hub_id);
    let verified = verify_backup_files(
        backup_db_path,
        manifest_path,
        verifying_key,
        LATEST_SCHEMA_VERSION,
        cur_epoch,
        cur_rev,
        allow_stale,
    )?;

    if let Some(parent) = target_db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|e| {
            StoreError::InvalidInput(format!(
                "failed to create target directory {}: {e}",
                parent.display()
            ))
        })?;
    }

    // Create a consistent pre-restore safety snapshot of the live DB if it exists.
    let pre_restore_path = if target_db_path.exists() {
        let snap = sidecar_path(target_db_path, ".pre-restore.bak");
        let src = Connection::open(target_db_path)?;
        let staging = sidecar_path(&snap, &format!(".{}", generate_backup_id()));
        reserve_private(&staging)?;
        let mut dst = Connection::open(&staging)?;
        {
            let bkp = Backup::new(&src, &mut dst)?;
            bkp.run_to_completion(256, Duration::from_millis(5), None)?;
        }
        drop(dst);
        fs::rename(&staging, &snap).map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        enforce_0600(&snap)?;
        fsync_file(&snap)?;
        Some(snap)
    } else {
        None
    };

    // Stage candidate DB into sibling temp file with 0600 + fsync.
    let tmp_path = sidecar_path(
        target_db_path,
        &format!(".restore.{}", generate_backup_id()),
    );
    reserve_private(&tmp_path)?;
    fs::copy(backup_db_path, &tmp_path).map_err(|e| {
        StoreError::InvalidInput(format!(
            "failed to stage restore candidate {}: {e}",
            tmp_path.display()
        ))
    })?;
    enforce_0600(&tmp_path)?;
    fsync_file(&tmp_path)?;

    // Remove WAL/SHM sidecars before swapping so SQLite never replays old WAL frames.
    let _ = fs::remove_file(sidecar_path(target_db_path, "-wal"));
    let _ = fs::remove_file(sidecar_path(target_db_path, "-shm"));

    if let Err(e) = fs::rename(&tmp_path, target_db_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::InvalidInput(format!(
            "failed to atomically replace target database {}: {e}",
            target_db_path.display()
        )));
    }
    fsync_parent_dir(target_db_path);

    // Post-restore verification with automatic rollback on any failure.
    let post_check = (|| -> Result<i64, StoreError> {
        let reopened = Store::open(target_db_path)?;
        let integrity: String = reopened
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(StoreError::InvalidInput(format!(
                "post-restore integrity_check failed: {integrity}"
            )));
        }
        let ver = reopened.schema_version()?;
        if ver != LATEST_SCHEMA_VERSION {
            return Err(StoreError::InvalidInput(format!(
                "post-restore schema_version mismatch: got {ver}, expected {LATEST_SCHEMA_VERSION}"
            )));
        }
        Ok(ver)
    })();

    match post_check {
        Ok(schema_version) => Ok(RestoreReport {
            restored_db_path: target_db_path.to_string_lossy().into_owned(),
            pre_restore_snapshot_path: pre_restore_path.map(|p| p.to_string_lossy().into_owned()),
            manifest: verified.manifest,
            schema_version,
        }),
        Err(err) => {
            if let Some(snap) = pre_restore_path.as_ref() {
                let _ = fs::remove_file(sidecar_path(target_db_path, "-wal"));
                let _ = fs::remove_file(sidecar_path(target_db_path, "-shm"));
                let _ = fs::copy(snap, target_db_path);
                let _ = enforce_0600(target_db_path);
                fsync_parent_dir(target_db_path);
            }
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_unix;

    fn temp_dir(label: &str) -> PathBuf {
        let mut r = [0u8; 6];
        OsRng.fill_bytes(&mut r);
        let dir = std::env::temp_dir().join(format!(
            "subgrid-m5-backup-{label}-{:02x}{:02x}{:02x}{:02x}",
            r[0], r[1], r[2], r[3]
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn online_backup_verify_restore_and_reject_tamper_schema_and_stale() {
        let dir = temp_dir("e2e");
        let live_db = dir.join("live.db");
        let bkp_dir = dir.join("backups");
        let signing_key = HubSigningKey::generate();
        let vk = signing_key.verifying_key();

        let store = Store::open(&live_db).unwrap();
        let now = now_unix();
        store
            .ensure_default_hub(
                "hub-default",
                "Default Hub",
                1,
                "127.0.0.1:18020",
                18020,
                "10.70.0.0/24",
                true,
                true,
                now,
            )
            .unwrap();
        store.set_hub_config_revision("hub-default", 3).unwrap();
        store
            .bump_cluster_epoch("hub-default", "admin", now)
            .unwrap();

        let created = store
            .create_verified_online_backup("hub-default", &bkp_dir, &signing_key, None, now)
            .unwrap();
        assert_eq!(created.record.schema_version, LATEST_SCHEMA_VERSION);
        assert_eq!(created.record.cluster_epoch, 2);
        assert_eq!(created.record.config_revision, 3);

        // Verify passes
        verify_backup_files(
            &created.db_path,
            &created.manifest_path,
            &vk,
            LATEST_SCHEMA_VERSION,
            Some(2),
            Some(3),
            false,
        )
        .unwrap();

        // Advance live DB epoch to 3 -> backup at epoch 2 is now stale and refused by default
        store
            .bump_cluster_epoch("hub-default", "admin", now + 10)
            .unwrap();
        drop(store);

        assert!(
            restore_verified_backup(
                &created.db_path,
                &created.manifest_path,
                &live_db,
                &vk,
                false
            )
            .is_err()
        );

        // With allow_stale = true, restore succeeds and rolls epoch back to 2
        let report = restore_verified_backup(
            &created.db_path,
            &created.manifest_path,
            &live_db,
            &vk,
            true,
        )
        .unwrap();
        assert!(report.pre_restore_snapshot_path.is_some());
        let reopened = Store::open(&live_db).unwrap();
        assert_eq!(
            reopened
                .get_cluster_epoch("hub-default")
                .unwrap()
                .current_epoch,
            2
        );
        drop(reopened);

        // Tamper backup DB -> SHA-256 mismatch refused
        let tampered_db = dir.join("tampered.db");
        fs::copy(&created.db_path, &tampered_db).unwrap();
        let mut f = OpenOptions::new().append(true).open(&tampered_db).unwrap();
        f.write_all(b"corrupted").unwrap();
        drop(f);
        assert!(
            verify_backup_files(
                &tampered_db,
                &created.manifest_path,
                &vk,
                LATEST_SCHEMA_VERSION,
                None,
                None,
                true
            )
            .is_err()
        );

        // Mismatched schema_version refused
        assert!(
            verify_backup_files(
                &created.db_path,
                &created.manifest_path,
                &vk,
                LATEST_SCHEMA_VERSION + 1,
                None,
                None,
                true
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

/// Prefix used for automatically generated online backup database files.
pub const BACKUP_FILE_PREFIX: &str = "subgrid-";

/// Returns true when `name` matches the file names produced by
/// [`Store::create_verified_online_backup`]: `subgrid-<unix_ts>-bkp_<16 hex>.db`.
#[must_use]
pub fn is_managed_backup_db_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(BACKUP_FILE_PREFIX) else {
        return false;
    };
    let Some(stem) = rest.strip_suffix(".db") else {
        return false;
    };
    let Some((ts, id)) = stem.split_once('-') else {
        return false;
    };
    let Some(hex) = id.strip_prefix("bkp_") else {
        return false;
    };
    !ts.is_empty()
        && ts.bytes().all(|b| b.is_ascii_digit())
        && hex.len() == 16
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BackupPruneReport {
    /// Managed backup pairs remaining on disk after pruning.
    pub retained: usize,
    /// Managed backup pairs removed by pruning.
    pub pruned: usize,
}

/// Prune the oldest managed backup pairs (`subgrid-<ts>-bkp_<id>.db` plus its
/// sibling `.manifest.json`) inside `backup_dir` so that at most `retain`
/// pairs remain. `retain == 0` disables pruning. Only regular files directly
/// inside `backup_dir` are considered; symlinks and unrelated files are never
/// touched, and `keep_db_path` (the freshly created backup) is never removed.
pub fn prune_backup_pairs(
    backup_dir: impl AsRef<Path>,
    retain: usize,
    keep_db_path: impl AsRef<Path>,
) -> Result<BackupPruneReport, StoreError> {
    let dir = backup_dir.as_ref();
    let keep_name = keep_db_path
        .as_ref()
        .file_name()
        .map(|s| s.to_string_lossy().into_owned());

    let mut pairs: Vec<(i64, std::time::SystemTime, String, PathBuf)> = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| {
        StoreError::InvalidInput(format!(
            "failed to list backup directory {}: {e}",
            dir.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            StoreError::InvalidInput(format!(
                "failed to read backup directory entry in {}: {e}",
                dir.display()
            ))
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_managed_backup_db_name(&name) {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path()).map_err(|e| {
            StoreError::InvalidInput(format!("failed to stat {}: {e}", entry.path().display()))
        })?;
        if !meta.file_type().is_file() {
            continue;
        }
        let ts = name
            .strip_prefix(BACKUP_FILE_PREFIX)
            .and_then(|r| r.split_once('-'))
            .and_then(|(ts, _)| ts.parse::<i64>().ok())
            .unwrap_or(0);
        let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        pairs.push((ts, mtime, name, entry.path()));
    }
    // Oldest first: filename timestamp, then mtime (breaks same-second ties), then name.
    pairs.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let total = pairs.len();
    if retain == 0 || total <= retain {
        return Ok(BackupPruneReport {
            retained: total,
            pruned: 0,
        });
    }

    let mut to_remove = total - retain;
    let mut pruned = 0usize;
    for (_, _, name, db_path) in &pairs {
        if to_remove == 0 {
            break;
        }
        if keep_name.as_deref() == Some(name.as_str()) {
            continue;
        }
        let manifest = manifest_path_for(db_path);
        // Never follow or remove symlinked manifests.
        if let Ok(meta) = fs::symlink_metadata(&manifest)
            && meta.file_type().is_file()
        {
            fs::remove_file(&manifest).map_err(|e| {
                StoreError::InvalidInput(format!("failed to prune {}: {e}", manifest.display()))
            })?;
        }
        fs::remove_file(db_path).map_err(|e| {
            StoreError::InvalidInput(format!("failed to prune {}: {e}", db_path.display()))
        })?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let side = sidecar_path(db_path, suffix);
            if let Ok(meta) = fs::symlink_metadata(&side)
                && meta.file_type().is_file()
            {
                let _ = fs::remove_file(&side);
            }
        }
        pruned += 1;
        to_remove -= 1;
    }
    fsync_parent_dir(&dir.join("x"));
    Ok(BackupPruneReport {
        retained: total - pruned,
        pruned,
    })
}
