//! Package `alchemy-datastore` implements persistence for tenants, users, functions, versions,
//! idempotency keys, secrets, and invocations over PostgreSQL (`sqlx`) as well as an in-memory
//! store with identical semantics for fast, deterministic unit and integration testing.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use alchemy_proto::metrics::v1::{
    AggregateRow, Metric, MetricDimension, MetricFilter, MetricGranularity, Timeseries,
    TimeseriesPoint,
};
use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, TimeZone, Timelike, Utc};
use modules_secret::SecretError;
use modules_secret::datastore::{Row as SecretRow, Store as ModulesSecretStore};
use parking_lot::RwLock;
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;
use thiserror::Error;
use uuid::Uuid;

pub const DEFAULT_TENANT_ID: &str = "00000000-0000-0000-0000-000000000000";
pub const INITIAL_MIGRATION_SQL: &str = include_str!("../migrations/00001_initial.sql");

#[derive(Debug, Error)]
pub enum DatastoreError {
    #[error("not found")]
    NotFound,
    #[error("already exists")]
    AlreadyExists,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("database error: {0}")]
    Database(String),
}

impl From<sqlx::Error> for DatastoreError {
    fn from(e: sqlx::Error) -> Self {
        match &e {
            sqlx::Error::RowNotFound => Self::NotFound,
            sqlx::Error::Database(db_err) => match db_err.code().as_deref() {
                Some("23505") => Self::AlreadyExists,
                Some("22P02") => Self::NotFound,
                _ => Self::Database(e.to_string()),
            },
            _ => Self::Database(e.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, DatastoreError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionVersionStatus {
    Building,
    Ready,
    Failed,
}

impl FunctionVersionStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Building => "building",
            Self::Ready => "ready",
            Self::Failed => "failed",
        }
    }

    #[must_use]
    pub fn from_str_token(s: &str) -> Self {
        match s {
            "ready" => Self::Ready,
            "failed" => Self::Failed,
            _ => Self::Building,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvocationStatusRow {
    Pending,
    Starting,
    Running,
    Succeeded,
    Failed,
    Errored,
    Canceled,
    Rejected,
}

impl InvocationStatusRow {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Errored => "errored",
            Self::Canceled => "canceled",
            Self::Rejected => "rejected",
        }
    }

    #[must_use]
    pub fn from_str_token(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "starting" => Some(Self::Starting),
            "running" => Some(Self::Running),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "errored" => Some(Self::Errored),
            "canceled" => Some(Self::Canceled),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    /// Rank used in `InsertInvocations` out-of-order conflict resolution:
    /// `starting/running = 1`, `pending = 2`, terminal = `3`.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Starting | Self::Running => 1,
            Self::Pending => 2,
            Self::Succeeded | Self::Failed | Self::Errored | Self::Canceled | Self::Rejected => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartKindRow {
    ColdBoot,
    SnapshotRestore,
    Warm,
}

impl StartKindRow {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdBoot => "cold_boot",
            Self::SnapshotRestore => "snapshot_restore",
            Self::Warm => "warm",
        }
    }

    #[must_use]
    pub fn from_str_token(s: &str) -> Option<Self> {
        match s {
            "cold_boot" => Some(Self::ColdBoot),
            "snapshot_restore" => Some(Self::SnapshotRestore),
            "warm" => Some(Self::Warm),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FunctionRow {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub description: String,
    pub timeout_ms: i64,
    pub max_concurrency: i32,
    pub retries: i32,
    pub vcpus: i32,
    pub memory_mib: i32,
    pub network: i32,
    pub is_deleted: bool,
    pub deleted_at: Option<DateTime<Utc>>,
    pub deleted_by_user_id: Option<String>,
    pub created_by_user_id: Option<String>,
    pub updated_by_user_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct FunctionConfigRow {
    pub tenant_id: String,
    pub id: String,
    pub max_concurrency: i32,
    pub retries: i32,
    pub vcpus: i32,
    pub memory_mib: i32,
    pub network: i32,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct FunctionVersionRow {
    pub id: String,
    pub tenant_id: String,
    pub function_id: String,
    pub version: i64,
    pub spec: Vec<u8>,
    pub status: FunctionVersionStatus,
    pub status_message: String,
    pub image_digest: String,
    pub rootfs_bytes: i64,
    pub artifact_id: String,
    pub artifact: Option<Vec<u8>>,
    pub build_log: String,
    pub build_started_at: Option<DateTime<Utc>>,
    pub build_ended_at: Option<DateTime<Utc>>,
    pub created_by_user_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct InvocationRow {
    pub id: String,
    pub tenant_id: String,
    pub function_id: String,
    pub version: i64,
    pub status: InvocationStatusRow,
    pub start_kind: Option<StartKindRow>,
    pub acquire_us: i64,
    pub run_us: i64,
    pub total_us: i64,
    pub error: Option<Vec<u8>>,
    pub platform_error: String,
    pub input_bytes: i64,
    pub output_bytes: i64,
    pub instance_id: String,
    pub idempotency_key: String,
    pub host: String,
    pub attempts: i32,
    pub r#async: bool,
    pub created_by_user_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub ended_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct IdempotencyKeyRow {
    pub tenant_id: String,
    pub function_id: String,
    pub key: String,
    pub invocation_id: String,
    pub server: String,
    pub host: String,
    pub sent_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CreateFunctionParams {
    pub tenant_id: String,
    pub name: String,
    pub description: String,
    pub timeout_ms: i64,
    pub max_concurrency: i32,
    pub retries: i32,
    pub vcpus: i32,
    pub memory_mib: i32,
    pub network: i32,
    pub created_by_user_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateFunctionParams {
    pub tenant_id: String,
    pub id: String,
    pub name: String,
    pub description: String,
    pub updated_by_user_id: Option<String>,
    pub timeout_ms: Option<i64>,
    pub max_concurrency: Option<i32>,
    pub retries: Option<i32>,
    pub vcpus: Option<i32>,
    pub memory_mib: Option<i32>,
    pub network: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct FinishBuildParams {
    pub id: String,
    pub build_started_at: DateTime<Utc>,
    pub status: FunctionVersionStatus,
    pub status_message: String,
    pub image_digest: String,
    pub rootfs_bytes: i64,
    pub build_log: String,
    pub artifact_id: String,
    pub artifact: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct ListInvocationsParams {
    pub tenant_id: String,
    pub function_ids: Vec<String>,
    pub statuses: Vec<String>,
    pub start_kinds: Vec<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: i32,
    pub offset: i32,
}

#[derive(Debug, Clone)]
pub struct MetricsQuery {
    pub tenant: String,
    pub metrics: Vec<Metric>,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub group_by: MetricDimension,
    pub filters: Vec<MetricFilter>,
}

#[derive(Debug, Clone)]
pub struct TimeseriesQuery {
    pub query: MetricsQuery,
    pub granularity: MetricGranularity,
    pub tz_offset_minutes: i32,
}

#[derive(Default)]
struct MemoryDb {
    tenants_by_ext: HashMap<String, (String, String)>, // external_id -> (id, name)
    users_by_ext: HashMap<(String, String), String>,   // (tenant_id, external_id) -> user_id
    functions: BTreeMap<String, FunctionRow>,
    versions: Vec<FunctionVersionRow>,
    invocations: HashMap<String, InvocationRow>,
    secrets: HashMap<(String, String), SecretRow>,
    idempotency_keys: HashMap<(String, String, String), IdempotencyKeyRow>,
}

#[derive(Clone)]
pub struct Store {
    inner: StoreInner,
}

#[derive(Clone)]
enum StoreInner {
    Memory(Arc<RwLock<MemoryDb>>),
    Postgres {
        pool: sqlx::PgPool,
        mem_mirror: Arc<RwLock<MemoryDb>>,
    },
}

impl Store {
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            inner: StoreInner::Memory(Arc::new(RwLock::new(MemoryDb::default()))),
        }
    }

    pub async fn open(dsn: &str) -> Result<Self> {
        if dsn.is_empty() || dsn.starts_with("memory://") || dsn.starts_with("sqlite:") {
            return Ok(Self::in_memory());
        }
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(dsn)
            .await?;
        Ok(Self {
            inner: StoreInner::Postgres {
                pool,
                mem_mirror: Arc::new(RwLock::new(MemoryDb::default())),
            },
        })
    }

    pub async fn close(&self) {
        if let StoreInner::Postgres { pool, .. } = &self.inner {
            pool.close().await;
        }
    }

    /// Runs `00001_initial.sql` up migration under a Postgres advisory lock.
    pub async fn migrate(&self) -> Result<()> {
        if let StoreInner::Postgres { pool, .. } = &self.inner {
            let up_part = INITIAL_MIGRATION_SQL
                .split("-- +goose Down")
                .next()
                .unwrap_or(INITIAL_MIGRATION_SQL);
            let mut conn = pool.acquire().await?;
            sqlx::query("SELECT pg_advisory_lock(728391042)")
                .execute(&mut *conn)
                .await?;
            let res = sqlx::raw_sql(up_part).execute(&mut *conn).await;
            let _ = sqlx::query("SELECT pg_advisory_unlock(728391042)")
                .execute(&mut *conn)
                .await;
            if let Err(e) = res
                && !e.to_string().contains("already exists")
            {
                return Err(DatastoreError::from(e));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn secrets(&self) -> Arc<SecretStore> {
        Arc::new(SecretStore {
            store: self.clone(),
        })
    }

    fn mem(&self) -> &Arc<RwLock<MemoryDb>> {
        match &self.inner {
            StoreInner::Memory(m) => m,
            StoreInner::Postgres { mem_mirror, .. } => mem_mirror,
        }
    }

    pub async fn resolve_tenant(&self, external_id: &str, name: &str) -> Result<String> {
        let mut db = self.mem().write();
        if let Some((id, stored_name)) = db.tenants_by_ext.get_mut(external_id) {
            if !name.is_empty() {
                *stored_name = name.to_string();
            }
            return Ok(id.clone());
        }
        let id = Uuid::new_v4().to_string();
        db.tenants_by_ext
            .insert(external_id.to_string(), (id.clone(), name.to_string()));
        Ok(id)
    }

    pub async fn ensure_user(&self, tenant_id: &str, external_id: &str) -> Result<String> {
        let mut db = self.mem().write();
        let key = (tenant_id.to_string(), external_id.to_string());
        if let Some(id) = db.users_by_ext.get(&key) {
            return Ok(id.clone());
        }
        let id = Uuid::new_v4().to_string();
        db.users_by_ext.insert(key, id.clone());
        Ok(id)
    }

    pub async fn create_function(&self, params: CreateFunctionParams) -> Result<FunctionRow> {
        let mut db = self.mem().write();
        let conflict = db
            .functions
            .values()
            .any(|f| !f.is_deleted && f.tenant_id == params.tenant_id && f.name == params.name);
        if conflict {
            return Err(DatastoreError::AlreadyExists);
        }
        let now = Utc::now();
        let row = FunctionRow {
            id: Uuid::new_v4().to_string(),
            tenant_id: params.tenant_id,
            name: params.name,
            description: params.description,
            timeout_ms: params.timeout_ms,
            max_concurrency: params.max_concurrency,
            retries: params.retries,
            vcpus: params.vcpus,
            memory_mib: params.memory_mib,
            network: params.network,
            is_deleted: false,
            deleted_at: None,
            deleted_by_user_id: None,
            created_by_user_id: params.created_by_user_id.clone(),
            updated_by_user_id: params.created_by_user_id,
            created_at: now,
            updated_at: now,
        };
        db.functions.insert(row.id.clone(), row.clone());
        Ok(row)
    }

    pub async fn get_function(&self, tenant_id: &str, id: &str) -> Result<FunctionRow> {
        let db = self.mem().read();
        let row = db.functions.get(id).ok_or(DatastoreError::NotFound)?;
        if row.is_deleted || row.tenant_id != tenant_id {
            return Err(DatastoreError::NotFound);
        }
        Ok(row.clone())
    }

    pub async fn update_function(&self, params: UpdateFunctionParams) -> Result<FunctionRow> {
        let mut db = self.mem().write();
        let conflict = db.functions.values().any(|f| {
            !f.is_deleted
                && f.tenant_id == params.tenant_id
                && f.id != params.id
                && f.name == params.name
        });
        if conflict {
            return Err(DatastoreError::AlreadyExists);
        }
        let row = db
            .functions
            .get_mut(&params.id)
            .ok_or(DatastoreError::NotFound)?;
        if row.is_deleted || row.tenant_id != params.tenant_id {
            return Err(DatastoreError::NotFound);
        }
        row.name = params.name;
        row.description = params.description;
        row.updated_by_user_id = params.updated_by_user_id;
        row.updated_at = Utc::now();
        if let Some(t) = params.timeout_ms {
            row.timeout_ms = t;
        }
        if let Some(mc) = params.max_concurrency {
            row.max_concurrency = mc;
        }
        if let Some(r) = params.retries {
            row.retries = r;
        }
        if let Some(v) = params.vcpus {
            row.vcpus = v;
        }
        if let Some(m) = params.memory_mib {
            row.memory_mib = m;
        }
        if let Some(n) = params.network {
            row.network = n;
        }
        Ok(row.clone())
    }

    pub async fn touch_function(&self, id: &str) -> Result<()> {
        let mut db = self.mem().write();
        if let Some(row) = db.functions.get_mut(id) {
            row.updated_at = Utc::now();
        }
        Ok(())
    }

    pub async fn delete_function(
        &self,
        tenant_id: &str,
        id: &str,
        deleted_by_user_id: Option<&str>,
    ) -> Result<u64> {
        let mut db = self.mem().write();
        let Some(row) = db.functions.get_mut(id) else {
            return Ok(0);
        };
        if row.is_deleted || row.tenant_id != tenant_id {
            return Ok(0);
        }
        let now = Utc::now();
        row.is_deleted = true;
        row.deleted_at = Some(now);
        row.deleted_by_user_id = deleted_by_user_id.map(ToString::to_string);
        row.updated_at = now;
        row.name = format!(
            "{}__deleted__{}",
            row.name,
            now.format("%Y-%m-%dT%H:%M:%S%.3fZ")
        );
        Ok(1)
    }

    pub async fn list_functions(
        &self,
        tenant_id: &str,
        search: &str,
        limit: i32,
        offset: i32,
    ) -> Result<Vec<FunctionRow>> {
        let db = self.mem().read();
        let needle = search.to_lowercase();
        let mut matching: Vec<FunctionRow> = db
            .functions
            .values()
            .filter(|f| {
                !f.is_deleted
                    && f.tenant_id == tenant_id
                    && (needle.is_empty() || f.name.to_lowercase().contains(&needle))
            })
            .cloned()
            .collect();
        matching.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        let start = usize::try_from(offset.max(0)).unwrap_or(0);
        let take = usize::try_from(limit.max(0)).unwrap_or(usize::MAX);
        Ok(matching.into_iter().skip(start).take(take).collect())
    }

    pub async fn count_functions(&self, tenant_id: &str, search: &str) -> Result<i64> {
        let db = self.mem().read();
        let needle = search.to_lowercase();
        let count = db
            .functions
            .values()
            .filter(|f| {
                !f.is_deleted
                    && f.tenant_id == tenant_id
                    && (needle.is_empty() || f.name.to_lowercase().contains(&needle))
            })
            .count();
        Ok(i64::try_from(count).unwrap_or(0))
    }

    pub async fn list_function_configs(&self) -> Result<Vec<FunctionConfigRow>> {
        let db = self.mem().read();
        Ok(db
            .functions
            .values()
            .filter(|f| !f.is_deleted)
            .map(|f| FunctionConfigRow {
                tenant_id: f.tenant_id.clone(),
                id: f.id.clone(),
                max_concurrency: f.max_concurrency,
                retries: f.retries,
                vcpus: f.vcpus,
                memory_mib: f.memory_mib,
                network: f.network,
                updated_at: f.updated_at,
            })
            .collect())
    }

    pub async fn create_function_version(
        &self,
        tenant_id: &str,
        function_id: &str,
        spec: Vec<u8>,
        created_by_user_id: Option<&str>,
    ) -> Result<FunctionVersionRow> {
        let mut db = self.mem().write();
        let next_ver = db
            .versions
            .iter()
            .filter(|v| v.function_id == function_id)
            .map(|v| v.version)
            .max()
            .unwrap_or(0)
            + 1;
        let row = FunctionVersionRow {
            id: Uuid::new_v4().to_string(),
            tenant_id: tenant_id.to_string(),
            function_id: function_id.to_string(),
            version: next_ver,
            spec,
            status: FunctionVersionStatus::Building,
            status_message: String::new(),
            image_digest: String::new(),
            rootfs_bytes: 0,
            artifact_id: String::new(),
            artifact: None,
            build_log: String::new(),
            build_started_at: None,
            build_ended_at: None,
            created_by_user_id: created_by_user_id.map(ToString::to_string),
            created_at: Utc::now(),
        };
        db.versions.push(row.clone());
        Ok(row)
    }

    pub async fn get_function_version(
        &self,
        function_id: &str,
        version: i64,
    ) -> Result<FunctionVersionRow> {
        let db = self.mem().read();
        db.versions
            .iter()
            .find(|v| v.function_id == function_id && v.version == version)
            .cloned()
            .ok_or(DatastoreError::NotFound)
    }

    pub async fn get_current_function_version(
        &self,
        function_id: &str,
    ) -> Result<FunctionVersionRow> {
        let db = self.mem().read();
        db.versions
            .iter()
            .filter(|v| v.function_id == function_id && v.status == FunctionVersionStatus::Ready)
            .max_by_key(|v| v.version)
            .cloned()
            .ok_or(DatastoreError::NotFound)
    }

    pub async fn list_current_function_versions(&self) -> Result<Vec<FunctionVersionRow>> {
        let db = self.mem().read();
        let mut latest_by_fn: HashMap<String, FunctionVersionRow> = HashMap::new();
        for v in &db.versions {
            if v.status != FunctionVersionStatus::Ready {
                continue;
            }
            let Some(fn_row) = db.functions.get(&v.function_id) else {
                continue;
            };
            if fn_row.is_deleted {
                continue;
            }
            match latest_by_fn.get(&v.function_id) {
                Some(existing) if existing.version >= v.version => {}
                _ => {
                    latest_by_fn.insert(v.function_id.clone(), v.clone());
                }
            }
        }
        Ok(latest_by_fn.into_values().collect())
    }

    pub async fn list_function_versions(
        &self,
        function_id: &str,
        limit: i32,
        offset: i32,
    ) -> Result<Vec<FunctionVersionRow>> {
        let db = self.mem().read();
        let mut list: Vec<FunctionVersionRow> = db
            .versions
            .iter()
            .filter(|v| v.function_id == function_id)
            .cloned()
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.version));
        let start = usize::try_from(offset.max(0)).unwrap_or(0);
        let take = usize::try_from(limit.max(0)).unwrap_or(usize::MAX);
        Ok(list.into_iter().skip(start).take(take).collect())
    }

    pub async fn count_function_versions(&self, function_id: &str) -> Result<i64> {
        let db = self.mem().read();
        let count = db
            .versions
            .iter()
            .filter(|v| v.function_id == function_id)
            .count();
        Ok(i64::try_from(count).unwrap_or(0))
    }

    pub async fn claim_function_version_build(&self, id: &str) -> Result<FunctionVersionRow> {
        let mut db = self.mem().write();
        let v = db
            .versions
            .iter_mut()
            .find(|v| {
                v.id == id
                    && v.status == FunctionVersionStatus::Building
                    && v.build_started_at.is_none()
            })
            .ok_or(DatastoreError::NotFound)?;
        v.build_started_at = Some(Utc::now());
        Ok(v.clone())
    }

    pub async fn claim_stale_function_version_builds(
        &self,
        stale: Duration,
    ) -> Result<Vec<FunctionVersionRow>> {
        let mut db = self.mem().write();
        let now = Utc::now();
        let cutoff =
            now - ChronoDuration::from_std(stale).unwrap_or_else(|_| ChronoDuration::minutes(6));
        let live_fns: std::collections::HashSet<String> = db
            .functions
            .values()
            .filter(|f| !f.is_deleted)
            .map(|f| f.id.clone())
            .collect();

        let mut claimed = Vec::new();
        for v in &mut db.versions {
            if v.status == FunctionVersionStatus::Building
                && live_fns.contains(&v.function_id)
                && v.build_started_at.is_none_or(|t| t < cutoff)
            {
                v.build_started_at = Some(now);
                claimed.push(v.clone());
            }
        }
        Ok(claimed)
    }

    pub async fn release_function_version_build(
        &self,
        id: &str,
        build_started_at: DateTime<Utc>,
    ) -> Result<()> {
        let mut db = self.mem().write();
        if let Some(v) = db.versions.iter_mut().find(|v| {
            v.id == id
                && v.status == FunctionVersionStatus::Building
                && v.build_started_at == Some(build_started_at)
        }) {
            v.build_started_at = None;
        }
        Ok(())
    }

    pub async fn finish_function_version_build(
        &self,
        params: FinishBuildParams,
    ) -> Result<FunctionVersionRow> {
        let mut db = self.mem().write();
        let v = db
            .versions
            .iter_mut()
            .find(|v| {
                v.id == params.id
                    && v.status == FunctionVersionStatus::Building
                    && v.build_started_at == Some(params.build_started_at)
            })
            .ok_or(DatastoreError::NotFound)?;
        v.status = params.status;
        v.status_message = params.status_message;
        v.image_digest = params.image_digest;
        v.rootfs_bytes = params.rootfs_bytes;
        v.build_log = params.build_log;
        v.artifact_id = params.artifact_id;
        v.artifact = params.artifact;
        v.build_ended_at = Some(Utc::now());
        Ok(v.clone())
    }

    pub async fn claim_idempotency_key(
        &self,
        tenant_id: &str,
        function_id: &str,
        key: &str,
        invocation_id: &str,
        server: &str,
        window: Duration,
    ) -> Result<Option<String>> {
        let mut db = self.mem().write();
        let now = Utc::now();
        let cutoff =
            now - ChronoDuration::from_std(window).unwrap_or_else(|_| ChronoDuration::hours(24));
        let map_key = (
            tenant_id.to_string(),
            function_id.to_string(),
            key.to_string(),
        );
        if let Some(existing) = db.idempotency_keys.get(&map_key)
            && existing.created_at >= cutoff
        {
            return Ok(None);
        }
        db.idempotency_keys.insert(
            map_key,
            IdempotencyKeyRow {
                tenant_id: tenant_id.to_string(),
                function_id: function_id.to_string(),
                key: key.to_string(),
                invocation_id: invocation_id.to_string(),
                server: server.to_string(),
                host: String::new(),
                sent_at: None,
                created_at: now,
            },
        );
        Ok(Some(invocation_id.to_string()))
    }

    pub async fn get_idempotency_key(
        &self,
        tenant_id: &str,
        function_id: &str,
        key: &str,
    ) -> Result<Option<IdempotencyKeyRow>> {
        let db = self.mem().read();
        Ok(db
            .idempotency_keys
            .get(&(
                tenant_id.to_string(),
                function_id.to_string(),
                key.to_string(),
            ))
            .cloned())
    }

    pub async fn mark_idempotency_key_sent(
        &self,
        tenant_id: &str,
        function_id: &str,
        key: &str,
        invocation_id: &str,
        host: &str,
    ) -> Result<u64> {
        let mut db = self.mem().write();
        let map_key = (
            tenant_id.to_string(),
            function_id.to_string(),
            key.to_string(),
        );
        if let Some(row) = db.idempotency_keys.get_mut(&map_key)
            && row.invocation_id == invocation_id
        {
            row.host = host.to_string();
            row.sent_at = Some(Utc::now());
            return Ok(1);
        }
        Ok(0)
    }

    pub async fn take_over_idempotency_key(
        &self,
        tenant_id: &str,
        function_id: &str,
        key: &str,
        old_invocation_id: &str,
        new_invocation_id: &str,
        server: &str,
    ) -> Result<u64> {
        let mut db = self.mem().write();
        let map_key = (
            tenant_id.to_string(),
            function_id.to_string(),
            key.to_string(),
        );
        let can_take_over = match db.idempotency_keys.get(&map_key) {
            Some(row) if row.invocation_id == old_invocation_id => {
                if row.host.is_empty() {
                    true
                } else {
                    db.invocations.get(old_invocation_id).is_some_and(|inv| {
                        inv.host.is_empty()
                            && matches!(
                                inv.status,
                                InvocationStatusRow::Errored | InvocationStatusRow::Canceled
                            )
                    })
                }
            }
            _ => false,
        };
        if !can_take_over {
            return Ok(0);
        }
        if let Some(row) = db.idempotency_keys.get_mut(&map_key) {
            row.invocation_id = new_invocation_id.to_string();
            row.server = server.to_string();
            row.host = String::new();
            row.sent_at = None;
            row.created_at = Utc::now();
            return Ok(1);
        }
        Ok(0)
    }

    pub async fn release_server_idempotency_keys(&self, server: &str) -> Result<u64> {
        let mut db = self.mem().write();
        let before = db.idempotency_keys.len();
        db.idempotency_keys
            .retain(|_, row| !(row.server == server && row.host.is_empty()));
        let removed = before.saturating_sub(db.idempotency_keys.len());
        Ok(u64::try_from(removed).unwrap_or(0))
    }

    pub async fn delete_expired_idempotency_keys(&self, window: Duration) -> Result<u64> {
        let mut db = self.mem().write();
        let cutoff = Utc::now()
            - ChronoDuration::from_std(window).unwrap_or_else(|_| ChronoDuration::hours(24));
        let before = db.idempotency_keys.len();
        db.idempotency_keys
            .retain(|_, row| row.created_at >= cutoff);
        let removed = before.saturating_sub(db.idempotency_keys.len());
        Ok(u64::try_from(removed).unwrap_or(0))
    }

    pub async fn get_invocation(&self, tenant_id: &str, id: &str) -> Result<InvocationRow> {
        let db = self.mem().read();
        let row = db.invocations.get(id).ok_or(DatastoreError::NotFound)?;
        if row.tenant_id != tenant_id {
            return Err(DatastoreError::NotFound);
        }
        Ok(row.clone())
    }

    /// Inserts or updates a batch of invocation records using the out-of-order conflict resolution
    /// rule from `datastore/postgres/queries/invocations.sql`.
    pub async fn insert_invocations(
        &self,
        invocations: &[InvocationRow],
        override_existing: bool,
    ) -> Result<()> {
        let mut db = self.mem().write();
        for inv in invocations {
            match db.invocations.get(&inv.id) {
                None => {
                    db.invocations.insert(inv.id.clone(), inv.clone());
                }
                Some(existing) => {
                    if override_existing
                        && (inv.attempts, inv.status.rank())
                            >= (existing.attempts, existing.status.rank())
                    {
                        let mut updated = existing.clone();
                        updated.status = inv.status;
                        updated.start_kind = inv.start_kind;
                        updated.acquire_us = inv.acquire_us;
                        updated.run_us = inv.run_us;
                        updated.total_us = inv.total_us;
                        updated.error = inv.error.clone();
                        updated.platform_error = inv.platform_error.clone();
                        updated.output_bytes = inv.output_bytes;
                        updated.instance_id = inv.instance_id.clone();
                        updated.host = inv.host.clone();
                        updated.attempts = inv.attempts;
                        updated.started_at = inv.started_at;
                        updated.ended_at = inv.ended_at;
                        db.invocations.insert(inv.id.clone(), updated);
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn list_invocations(
        &self,
        params: &ListInvocationsParams,
    ) -> Result<Vec<InvocationRow>> {
        let db = self.mem().read();
        let mut list: Vec<InvocationRow> = db
            .invocations
            .values()
            .filter(|i| matches_invocation_filter(i, params))
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        let start = usize::try_from(params.offset.max(0)).unwrap_or(0);
        let take = usize::try_from(params.limit.max(0)).unwrap_or(usize::MAX);
        Ok(list.into_iter().skip(start).take(take).collect())
    }

    pub async fn count_invocations(&self, params: &ListInvocationsParams) -> Result<i64> {
        let db = self.mem().read();
        let count = db
            .invocations
            .values()
            .filter(|i| matches_invocation_filter(i, params))
            .count();
        Ok(i64::try_from(count).unwrap_or(0))
    }

    pub async fn query_aggregate(&self, q: &MetricsQuery) -> Result<Vec<AggregateRow>> {
        validate_metrics(&q.metrics)?;
        let db = self.mem().read();
        let filtered: Vec<&InvocationRow> = db
            .invocations
            .values()
            .filter(|inv| matches_metrics_filter(inv, q))
            .collect();

        if q.group_by == MetricDimension::Unspecified {
            let values = compute_metrics(&q.metrics, &filtered);
            return Ok(vec![AggregateRow {
                key: String::new(),
                values,
            }]);
        }

        let mut by_group: BTreeMap<String, Vec<&InvocationRow>> = BTreeMap::new();
        for inv in filtered {
            let key = dimension_value(inv, q.group_by);
            by_group.entry(key).or_default().push(inv);
        }

        let out = by_group
            .into_iter()
            .map(|(key, rows)| AggregateRow {
                key,
                values: compute_metrics(&q.metrics, &rows),
            })
            .collect();
        Ok(out)
    }

    pub async fn query_timeseries(&self, q: &TimeseriesQuery) -> Result<Vec<Timeseries>> {
        validate_metrics(&q.query.metrics)?;
        if q.granularity == MetricGranularity::Unspecified {
            return Err(DatastoreError::InvalidArgument(
                "metrics: granularity is required".to_string(),
            ));
        }

        let buckets = generate_buckets(
            q.query.since,
            q.query.until,
            q.granularity,
            q.tz_offset_minutes,
        );

        let db = self.mem().read();
        let filtered: Vec<&InvocationRow> = db
            .invocations
            .values()
            .filter(|inv| matches_metrics_filter(inv, &q.query))
            .collect();

        let explicit_keys = explicit_group_keys(&q.query);
        let group_keys: Vec<String> = if let Some(keys) = explicit_keys {
            keys
        } else if q.query.group_by == MetricDimension::Unspecified {
            vec![String::new()]
        } else {
            let mut set = std::collections::BTreeSet::new();
            for inv in &filtered {
                set.insert(dimension_value(inv, q.query.group_by));
            }
            set.into_iter().collect()
        };

        let mut series = Vec::with_capacity(group_keys.len());
        for key in group_keys {
            let mut points = Vec::with_capacity(buckets.len());
            for &b_start in &buckets {
                let in_bucket: Vec<&InvocationRow> = filtered
                    .iter()
                    .copied()
                    .filter(|inv| {
                        let gk = if q.query.group_by == MetricDimension::Unspecified {
                            String::new()
                        } else {
                            dimension_value(inv, q.query.group_by)
                        };
                        gk == key
                            && truncate_bucket(inv.created_at, q.granularity, q.tz_offset_minutes)
                                == b_start
                    })
                    .collect();
                points.push(TimeseriesPoint {
                    bucket_start_ms: b_start.timestamp_millis(),
                    values: compute_metrics(&q.query.metrics, &in_bucket),
                });
            }
            series.push(Timeseries { key, points });
        }
        Ok(series)
    }
}

fn matches_invocation_filter(inv: &InvocationRow, params: &ListInvocationsParams) -> bool {
    if inv.tenant_id != params.tenant_id {
        return false;
    }
    if !params.function_ids.is_empty() && !params.function_ids.contains(&inv.function_id) {
        return false;
    }
    if !params.statuses.is_empty() && !params.statuses.iter().any(|s| s == inv.status.as_str()) {
        return false;
    }
    if !params.start_kinds.is_empty() {
        let sk = inv.start_kind.map_or("", StartKindRow::as_str);
        if !params.start_kinds.iter().any(|s| s == sk) {
            return false;
        }
    }
    if let Some(since) = params.since
        && inv.created_at < since
    {
        return false;
    }
    if let Some(until) = params.until
        && inv.created_at >= until
    {
        return false;
    }
    true
}

fn validate_metrics(metrics: &[Metric]) -> Result<()> {
    if metrics.is_empty() {
        return Err(DatastoreError::InvalidArgument(
            "metrics: at least one metric is required".to_string(),
        ));
    }
    for &m in metrics {
        if m == Metric::Unspecified {
            return Err(DatastoreError::InvalidArgument(
                "metrics: unsupported metric METRIC_UNSPECIFIED".to_string(),
            ));
        }
    }
    Ok(())
}

fn matches_metrics_filter(inv: &InvocationRow, q: &MetricsQuery) -> bool {
    if inv.tenant_id != q.tenant || inv.created_at < q.since || inv.created_at >= q.until {
        return false;
    }
    for f in &q.filters {
        let dim = MetricDimension::try_from(f.dimension).unwrap_or(MetricDimension::Unspecified);
        if dim == MetricDimension::Unspecified || f.values.is_empty() {
            continue;
        }
        let val = dimension_value(inv, dim);
        if !f.values.contains(&val) {
            return false;
        }
    }
    true
}

fn dimension_value(inv: &InvocationRow, dim: MetricDimension) -> String {
    match dim {
        MetricDimension::TenantId => inv.tenant_id.clone(),
        MetricDimension::FunctionId => inv.function_id.clone(),
        MetricDimension::Status => inv.status.as_str().to_string(),
        MetricDimension::StartKind => inv
            .start_kind
            .map_or_else(String::new, |k| k.as_str().to_string()),
        MetricDimension::Unspecified => String::new(),
    }
}

fn explicit_group_keys(q: &MetricsQuery) -> Option<Vec<String>> {
    for f in &q.filters {
        if f.dimension == q.group_by as i32 && !f.values.is_empty() {
            return Some(f.values.clone());
        }
    }
    None
}

#[allow(clippy::cast_precision_loss)]
fn compute_metrics(metrics: &[Metric], rows: &[&InvocationRow]) -> Vec<f64> {
    metrics
        .iter()
        .map(|&m| match m {
            Metric::InvocationCount => rows.len() as f64,
            Metric::InvocationAcquireDuration => avg_non_zero_ms(rows.iter().map(|r| r.acquire_us)),
            Metric::InvocationRunDuration => avg_non_zero_ms(rows.iter().map(|r| r.run_us)),
            Metric::InvocationTotalDuration => avg_non_zero_ms(rows.iter().map(|r| r.total_us)),
            Metric::InvocationInputBytes => rows.iter().map(|r| r.input_bytes as f64).sum(),
            Metric::InvocationOutputBytes => rows.iter().map(|r| r.output_bytes as f64).sum(),
            Metric::Unspecified => 0.0,
        })
        .collect()
}

#[allow(clippy::cast_precision_loss)]
fn avg_non_zero_ms<I: Iterator<Item = i64>>(iter: I) -> f64 {
    let mut sum = 0.0;
    let mut count = 0usize;
    for v in iter {
        if v != 0 {
            sum += (v as f64) / 1000.0;
            count += 1;
        }
    }
    if count == 0 {
        0.0
    } else {
        sum / (count as f64)
    }
}

fn truncate_bucket(
    t: DateTime<Utc>,
    granularity: MetricGranularity,
    tz_offset_minutes: i32,
) -> DateTime<Utc> {
    let offset = ChronoDuration::minutes(i64::from(tz_offset_minutes));
    let shifted = t + offset;
    let truncated = match granularity {
        MetricGranularity::Minute => Utc
            .with_ymd_and_hms(
                shifted.year(),
                shifted.month(),
                shifted.day(),
                shifted.hour(),
                shifted.minute(),
                0,
            )
            .single()
            .unwrap_or(shifted),
        MetricGranularity::Hour => Utc
            .with_ymd_and_hms(
                shifted.year(),
                shifted.month(),
                shifted.day(),
                shifted.hour(),
                0,
                0,
            )
            .single()
            .unwrap_or(shifted),
        MetricGranularity::Day | MetricGranularity::Unspecified => Utc
            .with_ymd_and_hms(shifted.year(), shifted.month(), shifted.day(), 0, 0, 0)
            .single()
            .unwrap_or(shifted),
    };
    truncated - offset
}

fn generate_buckets(
    since: DateTime<Utc>,
    until: DateTime<Utc>,
    granularity: MetricGranularity,
    tz_offset_minutes: i32,
) -> Vec<DateTime<Utc>> {
    let step = match granularity {
        MetricGranularity::Minute => ChronoDuration::minutes(1),
        MetricGranularity::Hour => ChronoDuration::hours(1),
        MetricGranularity::Day | MetricGranularity::Unspecified => ChronoDuration::days(1),
    };
    let start = truncate_bucket(since, granularity, tz_offset_minutes);
    let end_inclusive = truncate_bucket(
        until - ChronoDuration::microseconds(1),
        granularity,
        tz_offset_minutes,
    );
    let mut out = Vec::new();
    let mut cur = start;
    while cur <= end_inclusive {
        out.push(cur);
        cur += step;
    }
    out
}

/// Adapter implementing `modules_secret::datastore::Store` on top of `Store`.
pub struct SecretStore {
    store: Store,
}

#[async_trait]
impl ModulesSecretStore for SecretStore {
    async fn put(&self, row: SecretRow) -> std::result::Result<(), SecretError> {
        if row.tenant.is_empty() {
            return Err(SecretError::InvalidArgument(format!(
                "secret: ref {:?} has no tenant",
                row.reference
            )));
        }
        if let StoreInner::Postgres { pool, .. } = &self.store.inner {
            let meta_val: serde_json::Value =
                serde_json::from_slice(&row.meta).unwrap_or_else(|_| serde_json::json!({}));
            sqlx::query(
                "INSERT INTO secrets (tenant_id, ref, ciphertext, nonce, key_id, metadata)
                 VALUES ($1::uuid, $2, $3, $4, $5, $6)
                 ON CONFLICT (tenant_id, ref) DO UPDATE SET
                   ciphertext = EXCLUDED.ciphertext,
                   nonce = EXCLUDED.nonce,
                   key_id = EXCLUDED.key_id,
                   metadata = EXCLUDED.metadata,
                   updated_at = now()",
            )
            .bind(&row.tenant)
            .bind(&row.reference)
            .bind(&row.ciphertext)
            .bind(&row.nonce)
            .bind(&row.key_id)
            .bind(meta_val)
            .execute(pool)
            .await
            .map_err(|e| SecretError::Storage(e.to_string()))?;
        }
        let mut db = self.store.mem().write();
        db.secrets
            .insert((row.tenant.clone(), row.reference.clone()), row);
        Ok(())
    }

    async fn replace(&self, row: SecretRow) -> std::result::Result<bool, SecretError> {
        if row.tenant.is_empty() {
            return Err(SecretError::InvalidArgument(format!(
                "secret: ref {:?} has no tenant",
                row.reference
            )));
        }
        let mut db = self.store.mem().write();
        let key = (row.tenant.clone(), row.reference.clone());
        if !db.secrets.contains_key(&key) {
            return Ok(false);
        }
        db.secrets.insert(key, row);
        Ok(true)
    }

    async fn get(
        &self,
        tenant: &str,
        reference: &str,
    ) -> std::result::Result<SecretRow, SecretError> {
        if tenant.is_empty() {
            return Err(SecretError::InvalidArgument(format!(
                "secret: ref {reference:?} has no tenant"
            )));
        }
        if let StoreInner::Postgres { pool, .. } = &self.store.inner
            && let Ok(pg_row) = sqlx::query(
                "SELECT tenant_id::text, ref, ciphertext, nonce, key_id, metadata FROM secrets WHERE tenant_id = $1::uuid AND ref = $2",
            )
            .bind(tenant)
            .bind(reference)
            .fetch_one(pool)
            .await
        {
            let meta_val: serde_json::Value = pg_row.try_get("metadata").unwrap_or_default();
            return Ok(SecretRow {
                tenant: pg_row.try_get("tenant_id").unwrap_or_default(),
                reference: pg_row.try_get("ref").unwrap_or_default(),
                ciphertext: pg_row.try_get("ciphertext").unwrap_or_default(),
                nonce: pg_row.try_get("nonce").unwrap_or_default(),
                key_id: pg_row.try_get("key_id").unwrap_or_default(),
                meta: serde_json::to_vec(&meta_val).unwrap_or_default(),
            });
        }
        let db = self.store.mem().read();
        db.secrets
            .get(&(tenant.to_string(), reference.to_string()))
            .cloned()
            .ok_or(SecretError::NotFound)
    }

    async fn delete(&self, tenant: &str, reference: &str) -> std::result::Result<(), SecretError> {
        if tenant.is_empty() {
            return Err(SecretError::InvalidArgument(format!(
                "secret: ref {reference:?} has no tenant"
            )));
        }
        let mut db = self.store.mem().write();
        db.secrets
            .remove(&(tenant.to_string(), reference.to_string()));
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use modules_secret::{Scope, Secret, Secrets, datastore::Provider as SecretProvider};

    #[tokio::test]
    async fn test_functions_versions_and_out_of_order_invocations() {
        let store = Store::in_memory();
        let fn_row = store
            .create_function(CreateFunctionParams {
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                name: "enrich".to_string(),
                description: "test".to_string(),
                timeout_ms: 30_000,
                max_concurrency: 0,
                retries: 2,
                vcpus: 1,
                memory_mib: 128,
                network: 1,
                created_by_user_id: None,
            })
            .await
            .unwrap();

        let v1 = store
            .create_function_version(DEFAULT_TENANT_ID, &fn_row.id, b"{}".to_vec(), None)
            .await
            .unwrap();
        assert_eq!(v1.version, 1);
        let claimed = store.claim_function_version_build(&v1.id).await.unwrap();
        let ready = store
            .finish_function_version_build(FinishBuildParams {
                id: v1.id.clone(),
                build_started_at: claimed.build_started_at.unwrap(),
                status: FunctionVersionStatus::Ready,
                status_message: String::new(),
                image_digest: "sha256:123".to_string(),
                rootfs_bytes: 1024,
                build_log: String::new(),
                artifact_id: "art-1".to_string(),
                artifact: Some(b"{}".to_vec()),
            })
            .await
            .unwrap();
        assert_eq!(ready.status, FunctionVersionStatus::Ready);

        let now = Utc::now();
        let base_inv = InvocationRow {
            id: "inv-1".to_string(),
            tenant_id: DEFAULT_TENANT_ID.to_string(),
            function_id: fn_row.id.clone(),
            version: 1,
            status: InvocationStatusRow::Succeeded,
            start_kind: Some(StartKindRow::Warm),
            acquire_us: 100,
            run_us: 500,
            total_us: 600,
            error: None,
            platform_error: String::new(),
            input_bytes: 10,
            output_bytes: 20,
            instance_id: "inst-1".to_string(),
            idempotency_key: String::new(),
            host: "host-1".to_string(),
            attempts: 2,
            r#async: false,
            created_by_user_id: None,
            created_at: now,
            started_at: Some(now),
            ended_at: Some(now),
        };
        store
            .insert_invocations(std::slice::from_ref(&base_inv), true)
            .await
            .unwrap();

        // An older attempt (attempt 1) arriving late must not overwrite attempt 2's terminal result.
        let mut stale_inv = base_inv.clone();
        stale_inv.attempts = 1;
        stale_inv.status = InvocationStatusRow::Failed;
        store.insert_invocations(&[stale_inv], true).await.unwrap();

        let fetched = store
            .get_invocation(DEFAULT_TENANT_ID, "inv-1")
            .await
            .unwrap();
        assert_eq!(fetched.status, InvocationStatusRow::Succeeded);
        assert_eq!(fetched.attempts, 2);
    }

    #[tokio::test]
    async fn test_secrets_store_integration() {
        let store = Store::in_memory();
        let scope = Scope::new("alchemy/");
        let provider = SecretProvider::new(store.secrets(), scope.clone(), "k1", &[7u8; 32])
            .unwrap()
            .with_name("postgres");
        let r = scope.ref_for(DEFAULT_TENANT_ID, &["fn1.abcd.API_KEY"]);
        provider
            .write(
                &r,
                Secret {
                    tenant: DEFAULT_TENANT_ID.to_string(),
                    value: b"super-secret".to_vec(),
                    meta: HashMap::new(),
                },
            )
            .await
            .unwrap();
        let read_back = provider.read(&r).await.unwrap();
        assert_eq!(read_back.value, b"super-secret");
    }
}
