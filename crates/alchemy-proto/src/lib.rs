//! Generated Protobuf and gRPC/ConnectRPC definitions for Alchemy (`auth.v1`, `functions.v1`, `host.v1`, `metrics.v1`, `supervisor.v1`).
#![allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::unwrap_used,
    clippy::expect_used
)]

pub mod auth {
    pub mod v1 {
        tonic::include_proto!("auth.v1");
        include!(concat!(env!("OUT_DIR"), "/auth.v1.serde.rs"));
    }
}

pub mod functions {
    pub mod v1 {
        tonic::include_proto!("functions.v1");
        include!(concat!(env!("OUT_DIR"), "/functions.v1.serde.rs"));
    }
}

pub mod host {
    pub mod v1 {
        tonic::include_proto!("host.v1");
        include!(concat!(env!("OUT_DIR"), "/host.v1.serde.rs"));
    }
}

pub mod metrics {
    pub mod v1 {
        tonic::include_proto!("metrics.v1");
        include!(concat!(env!("OUT_DIR"), "/metrics.v1.serde.rs"));
    }
}

pub mod supervisor {
    pub mod v1 {
        tonic::include_proto!("supervisor.v1");
        include!(concat!(env!("OUT_DIR"), "/supervisor.v1.serde.rs"));
    }
}

/// Converts a `serde_json::Map<String, serde_json::Value>` into a Protobuf `pbjson_types::Struct`.
#[must_use]
pub fn json_map_to_proto_struct(
    map: &serde_json::Map<String, serde_json::Value>,
) -> pbjson_types::Struct {
    let value = serde_json::Value::Object(map.clone());
    serde_json::from_value(value).unwrap_or_default()
}

/// Converts a Protobuf `pbjson_types::Struct` into a `serde_json::Map<String, serde_json::Value>`.
#[must_use]
pub fn proto_struct_to_json_map(
    s: Option<&pbjson_types::Struct>,
) -> serde_json::Map<String, serde_json::Value> {
    let Some(s) = s else {
        return serde_json::Map::new();
    };
    match serde_json::to_value(s) {
        Ok(serde_json::Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    }
}
