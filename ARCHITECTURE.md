# Alchemy-RS (`alchemy-rs`) System Architecture

> **Source Repository**: `galaxy-io/alchemy` (Go)
> **Rust Edition / MSRV**: Rust `2024` edition (`rust-version` `1.85`)
> **Architectural Objectives**: Isolated, contract-checked function execution: hosts pull queued invocations, validate JSON Schema or Apache Arrow IPC inputs and outputs, and run them through a `Driver` (`FirecrackerDriver` jail and snapshot bookkeeping, or `MockDriver` for unprivileged execution), with NATS core messaging, an in-process invoke queue, and a PostgreSQL schema plus in-memory function and invocation store.

---

## 1. Go-to-Rust Package & Module Mapping

The Go tree is not in this workspace. The package names below are the `galaxy-io/alchemy` packages this workspace implements; every Rust crate and module in the right-hand column exists in the Cargo workspace.

| Go Package / File (`galaxy-io/alchemy`) | Responsibility in Go | Rust Crate & Module (`alchemy-rs`) |
|---|---|---|
| `protos/{auth,functions,host,metrics,supervisor}/v1/*.proto` | Protobuf schemas and service contracts | `alchemy-proto` (`auth::v1`, `functions::v1`, `host::v1`, `metrics::v1`, `supervisor::v1`) |
| `internal/artifact/` | 32-character SHA-256 artifact IDs, source tar packaging, object bucket | `alchemy-artifact` (`id`, `pack_source`, `unpack_source`, `Bucket`) |
| `internal/contract/` (`contract.go`, `jsonschema.go`, `arrow.go`) | JSON Schema and Apache Arrow IPC I/O boundary | `alchemy-contract` (`Contract`, `compile`, `jsonschema`, `arrow`) |
| `internal/logs/` | Gzipped invocation logs and replayable outputs | `alchemy-logs` (`Writer`, `read`, `key`, `output_key`) |
| `internal/registry/` | OCI credential keychain and registry allowlist | `alchemy-registry` (`Provider`, `Keychain`, `ImageReference`, `registry_allowed`) |
| `internal/runtimes/` + starters | Language runtime catalog and embedded handlers | `alchemy-runtimes` (`Runtime`, `ALL`, `id`, `build_image`, `list`) |
| `templates/` | Built-in function templates | `alchemy-templates` (`list`) |
| `internal/bus/` | NATS subjects, invoke queue, leases, logs, invocation records | `alchemy-bus` (`Bus`, `InvokeQueue`, `Lease`, `Pulled`) |
| `datastore/postgres/` | PostgreSQL schema and invocation/secret persistence | `alchemy-datastore` (`Store`, `SecretStore`, `migrations/00001_initial.sql`) |
| `internal/driver/` + `internal/driver/firecracker/` | `Driver` / `Instance`, Firecracker host driver, mock driver | `alchemy-driver` (`Driver`, `Instance`, `firecracker`, `mock`) |
| `internal/supervisor/` + `cmd/supervisor/` | Guest init and `SupervisorService` | `alchemy-supervisor` (`Service`, `CappedBuffer`, `TailBuffer`, `init_guest`, `alchemy-supervisor` binary) |
| `internal/host/` + `cmd/host/` | Host daemon, queue pullers, warm pool, contract and secret caches | `alchemy-host` (`Host`, `alchemy-host` binary) |
| `internal/server/` + `cmd/server/` + `ui/` | Functions and metrics API, invocation tracking, HTTP routes, SPA | `alchemy-server` (`Service`, `InvocationTracker`, `MetricsService`, `ui`, `router`, `alchemy-server` binary) |
| `cmd/alchemy/` | Operator CLI | `alchemy-cli` (`Cli`, `App`, `style`, `alchemy` binary) |

---

## 2. Rust Architecture & Dependency Graph

### 2.1 Crate Dependency Graph

Edges are `[dependencies]` in each crate's `Cargo.toml`. Dev-dependencies are omitted. `A --> B` means A depends on B.

```mermaid
flowchart TD
    CLI["alchemy-cli\n(alchemy binary)"]
    SRV["alchemy-server\n(Axum HTTP API + SPA)"]
    HOST["alchemy-host\n(Host daemon)"]
    DRV["alchemy-driver\n(FirecrackerDriver + MockDriver)"]
    SUP["alchemy-supervisor\n(Guest supervisor + binary)"]
    BUS["alchemy-bus\n(NATS core + in-memory queue)"]
    DS["alchemy-datastore\n(PostgreSQL migrate + in-memory store)"]
    CON["alchemy-contract\n(JSON Schema + Arrow IPC)"]
    ART["alchemy-artifact\n(Artifact IDs + buckets)"]
    LOGS["alchemy-logs\n(Gzipped logs + outputs)"]
    REG["alchemy-registry\n(OCI keychain + allowlist)"]
    RUN["alchemy-runtimes\n(Language catalog)"]
    TPL["alchemy-templates\n(Embedded templates)"]
    PROTO["alchemy-proto\n(Prost + Tonic + pbjson)"]
    IDENT["modules-identity"]
    SECRET["modules-secret"]

    CLI --> PROTO

    SRV --> ART
    SRV --> BUS
    SRV --> CON
    SRV --> DS
    SRV --> LOGS
    SRV --> PROTO
    SRV --> RUN
    SRV --> TPL
    SRV --> IDENT
    SRV --> SECRET

    HOST --> ART
    HOST --> BUS
    HOST --> CON
    HOST --> DRV
    HOST --> LOGS
    HOST --> PROTO
    HOST --> REG
    HOST --> SUP

    DRV --> PROTO
    DRV --> REG
    DRV --> SUP

    SUP --> PROTO
    BUS --> PROTO
    DS --> PROTO
    DS --> SECRET
    CON --> PROTO
    ART --> PROTO
    LOGS --> ART
    RUN --> PROTO
    TPL --> PROTO
```

`alchemy-registry` has no workspace-crate dependencies. `alchemy-cli` links `alchemy-server`, `alchemy-host`, `alchemy-bus`, `alchemy-datastore`, `alchemy-driver`, and `alchemy-logs` only as dev-dependencies for its in-process test.

### 2.2 Workspace Directory Tree

```text
alchemy-rs/
├── Cargo.toml                              # Workspace: edition 2024, rust-version 1.85, forbid unsafe_code
├── ARCHITECTURE.md
├── README.md
├── LICENSE
├── .github/assets/                         # README wordmark SVGs
├── protos/
│   ├── auth/v1/                            # members, service, service_accounts, session
│   ├── functions/v1/                       # common, functions, host, invocations, pagination, service, templates, version
│   ├── host/v1/host.proto
│   ├── metrics/v1/metrics.proto
│   └── supervisor/v1/                      # service, supervisor
└── crates/
    ├── alchemy-proto/
    │   ├── build.rs                        # prost-build + tonic-build + pbjson-build, vendored protoc
    │   └── src/lib.rs                      # auth, functions, host, metrics, supervisor modules
    ├── alchemy-artifact/src/lib.rs         # id(), pack_source(), Bucket (memory and file)
    ├── alchemy-contract/src/
    │   ├── lib.rs                          # Contract trait, compile()
    │   ├── jsonschema.rs                   # Draft 2020-12, external $ref rejected
    │   └── arrow.rs                        # Arrow IPC schema match, single batch, row alignment
    ├── alchemy-logs/src/lib.rs             # Writer, read(), attempt and output keys
    ├── alchemy-registry/src/lib.rs         # Keychain, AwsProvider, GcpProvider, ImageReference
    ├── alchemy-runtimes/
    │   ├── src/lib.rs                      # python:3.13, node:24, go:1.27, rust:1.99
    │   └── starters/{python,node,go,rust}/
    ├── alchemy-templates/
    │   ├── src/lib.rs
    │   └── templates/                      # call-decision-model, enrich-web-search, generate-embeddings, prompt-llm
    ├── alchemy-bus/src/lib.rs              # Bus, InvokeQueue, subject helpers
    ├── alchemy-datastore/
    │   ├── migrations/00001_initial.sql    # goose up/down
    │   └── src/lib.rs                      # Store, SecretStore
    ├── alchemy-driver/src/
    │   ├── lib.rs                          # Driver, Instance, Artifact, Layer, HostInfo
    │   ├── firecracker.rs                  # UID pool, jail paths, vsock handshake, nftables text
    │   └── mock.rs                         # MockDriver, new_process_driver()
    ├── alchemy-supervisor/
    │   ├── src/lib.rs                      # SupervisorService, CappedBuffer, TailBuffer, init_guest
    │   └── src/bin/alchemy-supervisor.rs
    ├── alchemy-host/
    │   ├── src/lib.rs                      # Host, ContractCache, SecretCache, warm pool
    │   └── src/bin/alchemy-host.rs
    ├── alchemy-server/
    │   ├── src/lib.rs                      # Service, InvocationTracker, router, ui
    │   └── src/bin/alchemy-server.rs
    └── alchemy-cli/
        ├── src/lib.rs                      # clap CLI, YAML contexts, boxed/plain tables
        └── src/bin/alchemy.rs
```

---

## 3. Go-to-Rust Idiom, Memory & Concurrency Mapping

| Go Construct (`galaxy-io/alchemy`) | Rust Idiom (`alchemy-rs`) | Architectural Justification |
|---|---|---|
| Host queue pullers (`MaxConcurrency` goroutines) | `tokio::spawn` of `Host::pull_loop`, one task per `Config::max_concurrency` (default 8), stopped with `tokio::sync::watch` | Each puller calls `InvokeQueue::next` and `Host::take_pulled` until the shutdown watch flips. |
| Invocation result wait | `tokio::sync::oneshot::channel::<HostInvokeResult>()` stored in `Service::waiting` | The server publishes an invoke and awaits that invocation's result on a one-shot channel. |
| Log and supervisor event streams | `tokio::sync::mpsc::channel` (32 for invocation logs, 256 for tail, 64 for supervisor invoke) and `mpsc::unbounded_channel` for guest stderr | Bounded channels carry log chunks into tonic/Axum streams; stderr uses an unbounded channel into `TailBuffer`. |
| Shared host and bus state | `parking_lot::Mutex` and `parking_lot::RwLock` behind `Arc` | `Host` state, `Bus` memory maps, `Bucket`, `Store::MemoryDb`, UID and egress pools, and `CappedBuffer` writers share state across tasks. |
| Tenant and user caches | `dashmap::DashMap` on `AppState` | Concurrent HTTP handlers resolve tenants and users without a single lock. |
| `Driver` / `Instance` interfaces | `#[async_trait]` traits `Driver` and `Instance`, held as `Arc<dyn Instance>` | `FirecrackerDriver` and `MockDriver` satisfy the same acquire/invoke/release contract. |
| Secret store interface | `#[async_trait] impl modules_secret::datastore::Store for SecretStore` | `alchemy-datastore::SecretStore` adapts `Store` to `modules-secret`. |
| Error sentinels | `thiserror` enums (`ContractError`, `DriverError`, `BusError`, `DatastoreError`, `ArtifactError`, `LogsError`, `RegistryError`, `CliError`, `TemplatesError`) | Callers match typed errors (`DatastoreError::NotFound`, `DriverError::ProcessExited`, `BusError::NoResponders`, `BusError::Timeout`) instead of string sentinels. |
| Lease revision counter and mock instance IDs | `AtomicU64` (`MemoryState::next_rev`, `MockDriver::next_id`) with `Ordering::SeqCst` | Lease renew rejects a stale revision; mock instance IDs increment without a mutex. |
| NATS subject wildcards | `subject_matches` (`*` one token, `>` the remainder) | In-memory subscribers use the same token rules as the subject constants `host.*.heartbeat`, `server.*.heartbeat`, `invocation.*`, and `logs.>`. |

Technical notes:

1. **Ownership of a live microVM.** `Driver::acquire` returns `(Arc<dyn Instance>, StartKind)`. The host parks that `Arc` in the warm pool or releases it. `FirecrackerInstance::release` returns the UID to `Uids` and removes the jail directory unless `keep_dir` is set.
2. **Out-of-order invocation rows.** `InvocationStatusRow::rank` is 1 for `starting`/`running`, 2 for `pending`, and 3 for terminal statuses. `Store::insert_invocations` replaces a row only when `override_existing` is set and `(attempts, rank)` is greater than or equal to the stored pair.
3. **Contract cache key.** `ContractCache` keys a compiled `Arc<dyn Contract>` by the SHA-256 of the protobuf `Contract` encoding, so identical version contracts compile once per host process.
4. **Stdout and stderr caps.** `CappedBuffer` keeps the first `max` bytes and sets `overflow`. `TailBuffer` keeps the last `max` bytes. The supervisor uses `MAX_OUTPUT_BYTES` (64 MiB) and `STDERR_TAIL_BYTES` (4 KiB).

---

## 4. Core Rust Trait & Type Signatures

```rust
#[async_trait]
pub trait Driver: Send + Sync {
    async fn build(
        &self,
        spec: &FunctionSpec,
        resources: &Resources,
        layers: Vec<Layer>,
    ) -> Result<Artifact>;
    async fn snapshot(&self, artifact: &Artifact) -> Result<()>;
    async fn acquire(&self, artifact: &Artifact) -> Result<(Arc<dyn Instance>, StartKind)>;
    async fn forget(&self, artifact: &Artifact, keep: &[Artifact]) -> Result<()>;
    async fn info(&self) -> HostInfo;
}

#[async_trait]
pub trait Instance: Send + Sync {
    fn id(&self) -> &str;
    async fn invoke(
        &self,
        req: InvokeRequest,
        on_log: &mut (dyn for<'a> FnMut(&'a [u8]) + Send),
    ) -> Result<InvokeResult>;
    async fn release(&self);
}

pub trait Contract: Send + Sync {
    fn encode_input(&self, input: &[u8]) -> Result<ValidationResult<Input>>;
    fn decode_output(&self, input: &Input, output: &[u8]) -> Result<ValidationResult<Vec<u8>>>;
}

pub trait Provider: Send + Sync {
    fn resolve(&self, registry: &str) -> Option<Credentials>;
}
```

`Contract::compile` returns `ContractError::Required` when the protobuf contract is missing, `JsonSchemaContract` for `ContractKind::JsonSchema`, and `ArrowContract` for `ContractKind::Arrow`.

```rust
pub struct Input {
    pub wire: Vec<u8>,
    pub rows: i64, // record-batch length for Arrow; -1 otherwise
}

pub type ValidationResult<T> = (Option<T>, Vec<ContractViolation>);

pub struct Artifact {
    pub id: String,
    pub image: String,
    pub digest: String,
    pub layers: Vec<String>,
    pub rootfs_bytes: i64,
    pub argv: Vec<String>,
    pub env: HashMap<String, String>,
    pub working_dir: String,
    pub protocol: Protocol,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub egress: bool,
}

pub struct HostInfo {
    pub firecracker_version: String,
    pub kernel: String,
    pub rootfs_cache_bytes: i64,
    pub rootfs_cache_images: i32,
}
```

`alchemy_artifact::id` hashes a canonical, NUL-delimited encoding of the `host.v1.Artifact` and returns the first 16 SHA-256 bytes as 32 lowercase hex characters. Map field order and the artifact's own `id` do not change the digest.

`JsonSchemaContract` compiles both input and output documents, accepts local `#/` `$ref`s, and returns `ContractError::InvalidSchema` for an external `$ref`. Violations carry an RFC 6901 `instance_path` and a `schema_path`.

`ArrowContract` reads one Arrow IPC stream. `encode_input` / `decode_output` reject a schema mismatch, an empty stream, and a stream with more than one record batch. `decode_output` also rejects an output whose row count differs from `Input::rows`. Field equality includes `ARROW:extension:name` and ignores other metadata.

`InvocationTracker` (`put`, `settle`, `drop_id`, `get`, `is_active`, `list`, `forget`) keeps recent invocations in memory for `RECENT_FOR` (10 seconds) after they leave the active set.

`Bus` is either `BusInner::Memory` or `BusInner::Nats { client, mem_fallback }`. `publish`, `request`, `gather`, and `subscribe` use `async_nats::Client` on the NATS variant and the in-memory subscriber list otherwise. `invoke_queue` always returns an `InvokeQueue` backed by `MemoryState` (the NATS client's `mem_fallback` when connected).

```rust
impl InvokeQueue {
    pub async fn publish(&self, req: &InvokeRequest) -> Result<()>;
    pub async fn lease(&self, function_id: &str, seats: i32, ttl: Duration) -> Result<Option<Lease>>;
    // failed / failures / forget_failures track attempt counts in attempts_kv
}

impl Pulled {
    pub async fn done(&self) -> Result<()>;
    pub async fn retry(&self, delay: Duration) -> Result<()>;
    pub const fn redelivered(&self) -> bool;
}
```

Inputs longer than `INLINE_PAYLOAD_BYTES` (8 MiB) move into the in-memory object map and the request keeps `input_object`.

`MockDriver::new_echo` returns the input as output. `MockDriver::new_process_driver` sets `use_supervisor_exec` so `invoke` calls `alchemy_supervisor::Service` in-process. `FirecrackerDriver::new` requires effective root, a writable `/dev/kvm`, and existing `firecracker`, `jailer`, kernel, and supervisor binaries. `FirecrackerDriver::build` writes `ext4-placeholder` rootfs and layer files. `snapshot` writes `vmstate` and `mem` files. `acquire` takes a UID from `[uid_base, uid_base + 65536)`, creates a jail directory, and returns `StartKind::SnapshotRestore` when a snapshot directory exists, otherwise `StartKind::ColdBoot`. `FirecrackerInstance::invoke` returns `DriverError::Runtime("firecracker instance not connected")`. `dial_vsock` writes `CONNECT <port>\n` and reads the `OK <host_port>\n` reply one byte at a time. `host_rules` returns nftables text for the `inet alchemy_egress` table; nothing in the driver applies that text.

`Uids::take` walks a ring of `UID_RANGE` (65536) and refuses a UID already in the in-use set. `Egress` allocates `/30` slots (`SLOT_BITS` = 30) inside the configured prefix. Guest addresses are `172.16.0.2` (`GUEST_IP`) and `172.16.0.1` (`GUEST_GATEWAY`).

`init_guest` returns immediately unless the process PID is 1. As PID 1 it creates `/proc`, `/sys`, `/tmp`, and `/run`, and copies `/proc/net/pnp` to `/etc/resolv.conf` when that file contains `nameserver`. `resume` copies up to 64 bytes from `/dev/hwrng` into `/dev/urandom` when PID is 1.

`secret_scope()` is `modules_secret::SecretScopeType::new("alchemy/")`. Secret rows store `ref` values of the form recorded in `00001_initial.sql` (`alchemy/<tenant>/<name>`).

---

## 5. Wire Compatibility, Protocols & Persistence

1. **Protobuf (`alchemy-proto`).** `build.rs` compiles the seventeen `.proto` files under `protos/` with `prost-build`, `tonic-build` (client and server), and `pbjson-build` for `auth.v1`, `functions.v1`, `host.v1`, `metrics.v1`, and `supervisor.v1`. Well-known types map to `pbjson_types`. Generated services:
   - `functions.v1.FunctionsService` — function and version CRUD, `ListRuntimes`, `ListTemplates`, `GetVersion`, `Invoke`, `InvokeAsync`, `GetInvocation`, `ListInvocations`, streaming `GetInvocationLogs` and `TailInvocations`, `ListInstances`, `ListHosts`, `GetHost`.
   - `metrics.v1.MetricsService` — `QueryTimeseries`, `QueryAggregate`, `GetQueue`.
   - `auth.v1.AuthService` — session, members, and service accounts.
   - `supervisor.v1.SupervisorService` — `Start`, server-streaming `Invoke`.
2. **HTTP (`alchemy-server`).** `router` is an Axum router:
   - `GET /healthz` (204), `GET /version`, `GET /scaling`
   - `POST /functions/{function}/invoke` with `Idempotency-Key`, JSON or `application/vnd.apache.arrow.stream`, and `Prefer: respond-async`
   - `GET /invocations/{id}`
   - `POST /functions.v1.FunctionsService/{method}`, `POST /metrics.v1.MetricsService/{method}`, `POST /auth.v1.AuthService/{method}` — JSON bodies (`serde_json` into the pbjson types), not a tonic gRPC listener
   - `GET` fallback serves the SPA (`ui::SpaHandler`), injecting `<script type="application/json" id="alchemy-runtime-config">`
   Public auth procedures are `GetAuthConfig`, `Login`, `GetToken`, `Logout`, `Register`, and `AcceptInvite`. Other procedures pass headers through `modules_identity::Authenticator` when one is configured.
3. **Supervisor transport.** `alchemy-supervisor` serves `SupervisorServiceServer` with tonic on `unix://` or `vsock://` (default `vsock://1024` when PID is 1, matching `VSOCK_PORT`).
4. **NATS subjects (`alchemy-bus`).** Node names pass through `token`, which replaces `.` with `_`.

   | Helper | Subject |
   |---|---|
   | `DESCRIBE_SUBJECT` | `host.describe` |
   | `INSTANCES_SUBJECT` | `host.instances` |
   | `host_build_subject` | `host.<token>.build` |
   | `host_compile_subject` | `host.<token>.compile` |
   | `heartbeat_subject` | `host.<token>.heartbeat` |
   | `HEARTBEAT_WILDCARD` | `host.*.heartbeat` |
   | `SERVER_INVOCATIONS_SUBJECT` | `server.invocations` |
   | `SERVER_SECRETS_SUBJECT` | `server.secrets` |
   | `HOST_SECRETS_INVALIDATE_SUBJECT` | `host.secrets.invalidate` |
   | `server_state_subject` | `server.<token>.state` |
   | `server_result_subject` | `server.<token>.result` |
   | `server_heartbeat_subject` | `server.<token>.heartbeat` |
   | `invocation_subject` | `invocation.<function_id>` |
   | `invoke_subject` | `invoke.<tenant_id>.<function_id>` |
   | `log_subject` | `logs.<tenant_id>.<invocation_id>` |
   | `attempt_log_subject` | the log subject, or `….<attempt>` when `attempt > 1` |

   Stream and store names are constants on the in-memory queue: `INVOKE`, `INVOKE_PAYLOADS`, `INVOKE_LEASES`, `INVOKE_ATTEMPTS`, `INVOCATIONS` (`invocations.host`, `invocations.server`), and `LOGS` (`logs.>`). `records_msg_id` is the hex SHA-256 of the subject plus each record's id, status, and attempts. `LOG_END_HEADER` is `Alchemy-Log-End`. Core publish, request, and subscribe use the NATS client when `Bus::connect` is given a `nats://` URL. Queue, lease, attempt, object, record, and log state stay in `MemoryState`. `memory://` and an empty URL select `Bus::in_memory`.
5. **PostgreSQL (`alchemy-datastore`).** `Store::migrate` runs the `-- +goose Up` half of `migrations/00001_initial.sql` under `pg_advisory_lock(728391042)` and ignores an "already exists" error. Tables: `tenants` (nil tenant `00000000-0000-0000-0000-000000000000`), `users`, `functions`, `function_versions` (`building` / `ready` / `failed`), `invocations` (`pending`, `starting`, `running`, `succeeded`, `failed`, `errored`, `canceled`, `rejected`; `start_kind` `cold_boot`, `snapshot_restore`, `warm`), `secrets`, `idempotency_keys`. `Store::open` connects a `PgPool` (16 connections) for other DSNs. `memory://`, `sqlite:`, and an empty DSN select `Store::in_memory` with no SQLite pool. Function, version, invocation, idempotency, and metrics methods read and write `MemoryDb` (the Postgres variant's `mem_mirror`). `query_aggregate` and `query_timeseries` bucket those in-memory rows by `MetricGranularity` (`minute`, `hour`, `day`). `SecretStore::put` and `SecretStore::get` also run `INSERT … ON CONFLICT` / `SELECT` against `secrets` when a pool is open.
6. **Object storage.** `Bucket::open` accepts `memory://`, `file://`, and a bare directory. `s3://` and `gs://` open an in-memory bucket. Log keys are `<tenant>/<function>/<YYYY/MM/DD>/<invocation>.log.gz`, with `.<attempt>` inserted before `.log.gz` when the attempt is greater than 1. Output keys use the same prefix and `<invocation>.out`. `Writer` publishes each chunk and gzip-compresses the same bytes for the bucket (`UPLOAD_PART_BYTES` is 5 MiB).
7. **CLI.** `alchemy` (clap) subcommands: `function list|get`, `invoke` (`--data`, `--file`, `--version`, `--async`, `--arrow`), `invocation list|get|logs`, `status`, `context` (`add|list|current|use|rename|delete`, alias `ctx`), `auth login|status|logout`, `version`. Global flags: `--context`, `-i/--interactive`, `--layout boxed|plain` (also `ALCHEMY_LAYOUT`). YAML files under the `alchemy` config directory: `contexts.yaml`, `credentials.yaml`, `settings.yaml` (`0o700` directory, `0o600` files). Default context `local` targets `http://localhost:8780`. The client is `reqwest`.
8. **Host process selection.** `alchemy-host --mock-driver` or `ALCHEMY_DRIVER=mock` installs `MockDriver`. Otherwise the binary constructs `FirecrackerDriver` from `alchemy_registry::{Keychain, aws, gcp}`.

---

## 6. Testing & Verification Strategy

There is no workspace `tests/` tree, no `proptest` dependency, and no `testcontainers` dependency. Every test is `#[cfg(test)]` inside a crate. The workspace contains 39 `#[test]` and `#[tokio::test]` functions:

| Crate file | Tests |
|---|---|
| `crates/alchemy-contract/src/jsonschema.rs` | `test_json_schema_validation_and_external_refs` |
| `crates/alchemy-contract/src/arrow.rs` | `test_match_schema_extensions`, `test_field_type_names_nested_extensions`, `test_arrow_contract_encode_and_decode_row_alignment` |
| `crates/alchemy-driver/src/firecracker.rs` | snapshot `forget` (keep, remove, shared layers), `test_wait_for_socket_and_guest_exit_behavior`, jail release and UID return, `test_egress_slots_rules_and_guest_addrs` |
| `crates/alchemy-bus/src/lib.rs` | `test_records_msg_id`, `test_lease_value_round_trip_and_attempt_log_subject`, `test_invoke_queue_leases_and_attempts` |
| `crates/alchemy-datastore/src/lib.rs` | `test_functions_versions_and_out_of_order_invocations`, `test_secrets_store_integration` |
| `crates/alchemy-server/src/lib.rs` | config, async preference, retries, queue age, attempt state, host codes, `InvocationTracker`, SPA injection, `test_end_to_end_server_and_host_invocation` |
| `crates/alchemy-host/src/lib.rs` | compile-layer retention, resize and running counts, retry backoff and `ended` |
| `crates/alchemy-supervisor/src/lib.rs` | `test_supervisor_start_and_invoke_exec` |
| `crates/alchemy-cli/src/lib.rs` | context and credential files, `boxed`/`plain` tables, `test_cli_against_in_process_server` |
| `crates/alchemy-artifact/src/lib.rs` | artifact id stability and `pack_source` / `unpack_source` |
| `crates/alchemy-logs/src/lib.rs` | attempt and output keys, gzip writer/reader round trip |
| `crates/alchemy-registry/src/lib.rs` | `test_registry_allow_and_image_parse` |
| `crates/alchemy-runtimes/src/lib.rs` | `test_starters_match_catalog` |
| `crates/alchemy-templates/src/lib.rs` | `test_templates_compile` |

`alchemy-proto` has no tests. `alchemy-driver` tests do not boot KVM; they use `FirecrackerDriver::new_unprivileged` and temp directories.

Workspace lints in the root `Cargo.toml`:

```toml
[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
```

Members set `[lints] workspace = true` except `alchemy-proto`, whose `[lints]` table is empty, so it does not inherit those lints. `alchemy-proto` allows `clippy::all`, `clippy::pedantic`, `clippy::nursery`, `clippy::unwrap_used`, and `clippy::expect_used` because the module includes generated code. `alchemy-server`, `alchemy-host`, and `alchemy-supervisor` allow `clippy::result_large_err`. Test modules allow `clippy::unwrap_used` and `clippy::expect_used`. There is no `cfg_attr(not(test))` lint gate.

The repository does not ship a GitHub Actions workflow. `README.md` documents:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps --workspace
```

Binaries produced by the workspace are `alchemy`, `alchemy-server`, `alchemy-host`, and `alchemy-supervisor`.
