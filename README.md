<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/alchemy-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/alchemy-light.svg">
  <img alt="Alchemy: fast, isolated, strongly typed compute functions" src=".github/assets/alchemy-light.svg" width="520">
</picture>

[![Release](https://img.shields.io/github/v/release/galaxy-io/alchemy?filter=v*)](https://github.com/galaxy-io/alchemy/releases)
[![Tests](https://github.com/galaxy-io/alchemy/actions/workflows/test.yaml/badge.svg)](https://github.com/galaxy-io/alchemy/actions/workflows/test.yaml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust: 2024 Edition](https://img.shields.io/badge/rust-2024_edition-orange.svg)](Cargo.toml)
[![Ask DeepWiki](https://img.shields.io/badge/DeepWiki-Ask-7B3FE4)](https://deepwiki.com/galaxy-io/alchemy)
[![Slack](https://img.shields.io/badge/slack-join-4A154B?logo=slack&logoColor=white)](https://join.slack.com/t/galaxy-io-community/shared_invite/zt-45qln0zg5-9CTvKVXugvh3sEhpD6KzJQ)

</div>

# Alchemy (`alchemy-rs`)

`alchemy-rs` is a complete, production-grade Rust (`2024 edition`) port of [galaxy-io/alchemy](https://github.com/galaxy-io/alchemy): a runtime for fast, isolated, strongly typed compute functions.

It runs each invocation in a Firecracker microVM, checks every input and output against the function's contract, and records every call. A function is an OCI image or Python, TypeScript, Go or Rust source, plus a contract.

Run Alchemy as a service with its API and web UI, or deploy it to your own machines with KVM.

> [!WARNING]
> Alchemy is in early development. APIs, the Helm chart and the database schema may change between releases before v1.0.0, so pin a version and read the release notes before you upgrade. Keep NATS, the hosts and the API on a private network, and turn on authentication for anything reachable from outside it.

## Architecture

For a deep dive into the crate layout, Go-to-Rust design mappings, and core traits, see [ARCHITECTURE.md](./ARCHITECTURE.md).

## Install

### Build from Source (Rust Workspace)

```sh
cargo build --release --bins
```

This builds all four workspace binaries in `target/release/`:
- `alchemy` — Operator & developer CLI (`crates/alchemy-cli`)
- `alchemy-server` — Control-plane ConnectRPC/gRPC & HTTP API server (`crates/alchemy-server`)
- `alchemy-host` — KVM/Firecracker microVM host daemon (`crates/alchemy-host`)
- `alchemy-supervisor` — In-VM guest PID 1 init & function invocation supervisor (`crates/alchemy-supervisor`)

### Helm & Homebrew

Install the Helm chart from GitHub Container Registry:

```sh
helm upgrade --install alchemy oci://ghcr.io/galaxy-io/charts/alchemy --set existingSecret=alchemy-runtime
```

See [Installation](https://alchemy.getgalaxy.io/pages/get-started/installation) for the images and how to verify a release.

Install the `alchemy` CLI on macOS via Homebrew:

```sh
brew install --cask galaxy-io/tap/alchemy
```

Prebuilt binaries for Linux and macOS are on the [releases page](https://github.com/galaxy-io/alchemy/releases).

## Getting started

To run `alchemy-rs` locally, install Rust (`1.85+` / `2024 edition`), Docker, `just`, Node.js, pnpm and (on macOS) Lima.

Firecracker needs `/dev/kvm`, so on Linux hosts run natively against `/dev/kvm` (or with `--mock-driver` / `ALCHEMY_DRIVER=mock` for unprivileged local development and CI), and on macOS hosts run in a Lima VM with nested virtualization (Apple M3 or later, macOS 15 or later).

Run the database migrations and start the control plane and host daemon:

```sh
# Run PostgreSQL migrations
cargo run --bin alchemy-server -- --migrate

# Start the control-plane API & UI server
cargo run --bin alchemy-server

# Start the host daemon (use --mock-driver when /dev/kvm is unavailable)
cargo run --bin alchemy-host -- --mock-driver
```

Open <http://localhost:5174> to use the web UI, or use the `alchemy` CLI:

```sh
cargo run --bin alchemy -- function list
cargo run --bin alchemy -- invoke <function-id> -d '{"input": "value"}'
cargo run --bin alchemy -- status
```

## Deploying Alchemy

Kubernetes with Helm is the recommended way to run Alchemy in production. Hosts need `/dev/kvm`, so they run on bare metal or VMs with nested virtualization. See the [Kubernetes deployment guide](https://alchemy.getgalaxy.io/pages/deployment/kubernetes).

## How it works

Alchemy builds a function's image into an `ext4` root filesystem once, boots it inside a jailed Firecracker microVM and snapshots the microVM. Invocations run in microVMs restored from that snapshot over a `vsock` handshake (`CONNECT 1024\n`), which stay warm in an LRU pool between calls. A contract—either a **JSON Schema (Draft 2020-12)** or an **Apache Arrow IPC schema**—checks every input and output.

The server queues every invocation in NATS JetStream (`INVOKE`, `INVOKE_PAYLOADS`, `INVOKE_LEASES`, `INVOKE_ATTEMPTS`, `INVOCATIONS`, `LOGS`). Hosts take invocations whenever they have a free concurrency slot, so a busy fleet makes calls wait rather than fail. PostgreSQL stores functions, versions and finished invocations, and servers are stateless, so any number run side by side.

Call a function by POSTing its input to `/functions/<function-id>/invoke`. See [Call functions over HTTP](https://alchemy.getgalaxy.io/pages/usage/http) for retries, idempotency and async calls.

## Workspace Architecture (`alchemy-rs`)

| Crate | Responsibility |
|---|---|
| `crates/alchemy-proto` | Protobuf / ConnectRPC / gRPC definitions (`functions.v1`, `host.v1`, `metrics.v1`, `supervisor.v1`, `auth.v1`) |
| `crates/alchemy-contract` | JSON Schema Draft 2020-12 & Apache Arrow IPC (`arrow-ipc`) schema/stream validation |
| `crates/alchemy-artifact` | Deterministic SHA-256 artifact hashing, source tar packaging, and S3/GCS/local/memory object storage |
| `crates/alchemy-bus` | NATS Core & JetStream event bus (`async-nats`) + in-memory test bus |
| `crates/alchemy-datastore` | PostgreSQL (`sqlx`) & in-memory persistence, out-of-order invocation upserts, metrics bucketing, and `modules-secret` store adapter |
| `crates/alchemy-driver` | Firecracker microVM driver (`/dev/kvm`, cgroups v2, jailer, UID pool, `/30` netns + `nftables`, snapshots) & `MockDriver` |
| `crates/alchemy-supervisor` | Guest PID 1 init (`/proc`, `/sys`, `/dev/vdb` overlayfs, RNG reseed) & `SupervisorService` (`alchemy-supervisor`) |
| `crates/alchemy-host` | Host daemon with queue pullers, LRU warm VM pool, contract/secret caches, and image/source builders (`alchemy-host`) |
| `crates/alchemy-server` | Control-plane RPC/HTTP server, idempotency tracker, `modules-identity` auth, `modules-secret` isolation, and SPA handler (`alchemy-server`) |
| `crates/alchemy-cli` | Operator & developer CLI with `boxed`/`plain` table formatting and YAML context/credential stores (`alchemy`) |
| `crates/alchemy-logs` | Gzipped log streaming and replayable idempotency output storage |
| `crates/alchemy-registry` | OCI registry keychain (`DOCKER_CONFIG`, AWS ECR, GCP Artifact Registry) and glob allowlist matcher |
| `crates/alchemy-runtimes` | Built-in language runtime catalog (`python:3.13`, `node:24`, `go:1.27`, `rust:1.99`) |
| `crates/alchemy-templates` | Embedded function templates (`call-decision-model`, `enrich-web-search`, `generate-embeddings`, `prompt-llm`) |

## Developing `alchemy-rs`

Run formatting, lints, documentation checks, and the full test suite across the workspace:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps --workspace
```

## Community

- Read the [Alchemy documentation](https://alchemy.getgalaxy.io).
- Ask questions and meet other users in the [Galaxy Slack community](https://join.slack.com/t/galaxy-io-community/shared_invite/zt-45qln0zg5-9CTvKVXugvh3sEhpD6KzJQ).
- Report bugs or propose features through [GitHub Issues](https://github.com/galaxy-io/alchemy/issues).
