use std::env;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("../../protos");
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let descriptor_path = out_dir.join("proto_descriptor.bin");

    let proto_files = [
        "auth/v1/members.proto",
        "auth/v1/service_accounts.proto",
        "auth/v1/session.proto",
        "auth/v1/service.proto",
        "functions/v1/common.proto",
        "functions/v1/functions.proto",
        "functions/v1/host.proto",
        "functions/v1/invocations.proto",
        "functions/v1/pagination.proto",
        "functions/v1/service.proto",
        "functions/v1/templates.proto",
        "functions/v1/version.proto",
        "host/v1/host.proto",
        "metrics/v1/metrics.proto",
        "supervisor/v1/service.proto",
        "supervisor/v1/supervisor.proto",
    ];

    let full_paths: Vec<PathBuf> = proto_files.iter().map(|p| proto_root.join(p)).collect();
    for path in &full_paths {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    let mut prost_cfg = prost_build::Config::new();
    prost_cfg.protoc_executable(protoc);
    prost_cfg.file_descriptor_set_path(&descriptor_path);
    prost_cfg.compile_well_known_types();
    prost_cfg.extern_path(".google.protobuf", "::pbjson_types");

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos_with_config(prost_cfg, &full_paths, &[proto_root])?;

    let descriptor_bytes = std::fs::read(&descriptor_path)?;
    pbjson_build::Builder::new()
        .register_descriptors(&descriptor_bytes)?
        .build(&[
            ".auth.v1",
            ".functions.v1",
            ".host.v1",
            ".metrics.v1",
            ".supervisor.v1",
        ])?;

    Ok(())
}
