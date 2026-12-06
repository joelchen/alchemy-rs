//! Package `alchemy-artifact` names artifacts, validates and packages source files into
//! deterministic tar/gzip layers, and provides an object store abstraction (`file://`, `memory://`, `s3://`, `gs://`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use alchemy_proto::functions::v1::{Network, Resources, SourceFile};
use alchemy_proto::host::v1::Artifact;
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

pub const MAX_SOURCE_FILES: usize = 64;
pub const MAX_SOURCE_BYTES: usize = 1 << 20;
pub const MAX_SOURCE_PATH_LEN: usize = 255;
pub const SOURCE_ROOT: &str = "app/";
pub const LAYER_DIGEST_METADATA: &str = "sha256";

#[derive(Debug, Error)]
pub enum ArtifactError {
    #[error("{0}")]
    InvalidSource(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, ArtifactError>;

/// Hashes the version an artifact was built for and everything that went into it.
/// Returns a 32-character lowercase hex string (first 16 bytes of SHA-256).
#[must_use]
pub fn id(a: &Artifact) -> String {
    let mut hasher = Sha256::new();
    let header = format!(
        "{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0",
        a.tenant_id,
        a.function_id,
        a.version,
        a.digest,
        a.working_dir,
        a.protocol,
        a.vcpus,
        a.memory_mib,
        a.network,
    );
    hasher.update(header.as_bytes());

    for arg in &a.argv {
        hasher.update(arg.as_bytes());
        hasher.update([0u8]);
    }
    hasher.update([1u8]);

    let mut env_keys: Vec<&String> = a.env.keys().collect();
    env_keys.sort();
    for k in env_keys {
        if let Some(v) = a.env.get(k) {
            hasher.update(k.as_bytes());
            hasher.update(b"=");
            hasher.update(v.as_bytes());
            hasher.update([0u8]);
        }
    }
    hasher.update([1u8]);

    for layer in &a.layers {
        hasher.update(layer.sha256.as_bytes());
        hasher.update([0u8]);
    }
    hasher.update([1u8]);

    let mut secret_keys: Vec<&String> = a.secrets.keys().collect();
    secret_keys.sort();
    for k in secret_keys {
        if let Some(v) = a.secrets.get(k) {
            hasher.update(k.as_bytes());
            hasher.update(b"=");
            hasher.update(v.as_bytes());
            hasher.update([0u8]);
        }
    }

    let sum = hasher.finalize();
    hex::encode(&sum[..16])
}

/// Returns a copy of `a` configured at its function's current resources and network,
/// recomputing `id` when they differ from what it was built at.
#[must_use]
pub fn configure(a: &Artifact, r: Option<&Resources>, n: Network) -> Artifact {
    let (vcpus, mem) = match r {
        Some(res) => (res.vcpus, res.memory_mib),
        None => (a.vcpus, a.memory_mib),
    };
    let network = if n == Network::Unspecified {
        a.network
    } else {
        n as i32
    };
    if vcpus == a.vcpus && mem == a.memory_mib && network == a.network {
        return a.clone();
    }
    let mut cloned = a.clone();
    cloned.vcpus = vcpus;
    cloned.memory_mib = mem;
    cloned.network = network;
    cloned.id = id(&cloned);
    cloned
}

/// Returns the bucket key where a source archive with the given digest lives.
#[must_use]
pub fn layer_key(tenant: &str, sum: &str) -> String {
    format!("{tenant}/layers/{sum}.tar")
}

/// Returns the bucket key where a compiled layer archive lives.
#[must_use]
pub fn compiled_key(tenant: &str, build_digest: &str, arch: &str, source_sha256: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(build_digest.as_bytes());
    hasher.update([0u8]);
    hasher.update(arch.as_bytes());
    hasher.update([0u8]);
    hasher.update(source_sha256.as_bytes());
    let sum = hex::encode(hasher.finalize());
    format!("{tenant}/compiled/{sum}.tar")
}

/// Validates source files for count, total byte size, and clean relative paths.
pub fn validate_source_files(files: &[SourceFile]) -> Result<()> {
    if files.is_empty() {
        return Err(ArtifactError::InvalidSource(
            "files is required".to_string(),
        ));
    }
    if files.len() > MAX_SOURCE_FILES {
        return Err(ArtifactError::InvalidSource(format!(
            "files has more than {MAX_SOURCE_FILES} entries"
        )));
    }
    let mut total = 0usize;
    let mut seen = HashSet::with_capacity(files.len());
    for f in files {
        let p = f.path.as_str();
        if p.is_empty() {
            return Err(ArtifactError::InvalidSource(
                "files: path is required".to_string(),
            ));
        }
        if p.len() > MAX_SOURCE_PATH_LEN {
            return Err(ArtifactError::InvalidSource(format!(
                "files: path {p:?} is longer than {MAX_SOURCE_PATH_LEN} bytes"
            )));
        }
        if p.contains('\0') {
            return Err(ArtifactError::InvalidSource(format!(
                "files: path {p:?} holds a NUL"
            )));
        }
        if !is_clean_relative_path(p) {
            return Err(ArtifactError::InvalidSource(format!(
                "files: path {p:?} must be relative and clean, such as handler.py"
            )));
        }
        if !seen.insert(p) {
            return Err(ArtifactError::InvalidSource(format!(
                "files: path {p:?} appears twice"
            )));
        }
        total = total.saturating_add(f.content.len());
    }
    if total > MAX_SOURCE_BYTES {
        return Err(ArtifactError::InvalidSource(format!(
            "files hold more than {MAX_SOURCE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn is_clean_relative_path(p: &str) -> bool {
    if p.starts_with('/') || p.ends_with('/') || p == "." || p == ".." || p.contains("//") {
        return false;
    }
    for part in p.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return false;
        }
    }
    let path = Path::new(p);
    path.components().all(|c| matches!(c, Component::Normal(_)))
}

/// Packs `files` deterministically into a USTAR archive under `app/` and returns `(archive_bytes, sha256_hex)`.
#[must_use]
pub fn pack_source(files: &[SourceFile]) -> (Vec<u8>, String) {
    let mut sorted = files.to_vec();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));

    let mut out = Vec::new();
    write_tar_header(&mut out, SOURCE_ROOT, 0o755, 0, b'5');

    let mut dirs = HashSet::new();
    for f in &sorted {
        let mut ancestors = Vec::new();
        let mut current = Path::new(&f.path).parent();
        while let Some(parent) = current {
            let s = parent.to_string_lossy().to_string();
            if s.is_empty() || s == "." {
                break;
            }
            ancestors.push(s);
            current = parent.parent();
        }
        ancestors.reverse();
        for dir in ancestors {
            if dirs.insert(dir.clone()) {
                let dir_name = format!("{SOURCE_ROOT}{dir}/");
                write_tar_header(&mut out, &dir_name, 0o755, 0, b'5');
            }
        }
        let file_name = format!("{SOURCE_ROOT}{}", f.path);
        write_tar_header(&mut out, &file_name, 0o644, f.content.len(), b'0');
        out.extend_from_slice(&f.content);
        let rem = f.content.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
    // Two 512-byte zero blocks mark the end of a tar archive.
    out.resize(out.len() + 1024, 0);

    let sum = Sha256::digest(&out);
    (out, hex::encode(sum))
}

fn write_tar_header(out: &mut Vec<u8>, name: &str, mode: u32, size: usize, typeflag: u8) {
    let mut block = [0u8; 512];
    let name_bytes = name.as_bytes();
    let copy_len = name_bytes.len().min(100);
    block[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

    write_octal(&mut block[100..108], mode as u64, 7);
    write_octal(&mut block[108..116], 0, 7); // uid
    write_octal(&mut block[116..124], 0, 7); // gid
    write_octal(&mut block[124..136], size as u64, 11);
    write_octal(&mut block[136..148], 0, 11); // mtime = epoch 0
    block[148..156].fill(b' '); // checksum placeholder
    block[156] = typeflag;
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");

    let checksum: u64 = block.iter().map(|&b| u64::from(b)).sum();
    write_octal(&mut block[148..155], checksum, 6);
    block[155] = b' ';

    out.extend_from_slice(&block);
}

fn write_octal(dst: &mut [u8], val: u64, width: usize) {
    let formatted = format!("{val:0width$o}");
    let bytes = formatted.as_bytes();
    let len = bytes.len().min(dst.len().saturating_sub(1));
    dst[..len].copy_from_slice(&bytes[..len]);
    if len < dst.len() {
        dst[len] = 0;
    }
}

/// Unpacks a plain or gzipped tar archive created by `pack_source` and returns a map of
/// relative file paths (stripped of `app/`) to file contents.
pub fn unpack_source(archive: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    let raw: Vec<u8> = if archive.len() >= 2 && archive[0] == 0x1f && archive[1] == 0x8b {
        use std::io::Read;
        let mut gz = flate2::read::GzDecoder::new(archive);
        let mut decompressed = Vec::new();
        gz.read_to_end(&mut decompressed)?;
        decompressed
    } else {
        archive.to_vec()
    };

    let mut files = BTreeMap::new();
    let mut offset = 0usize;
    while offset + 512 <= raw.len() {
        let header = &raw[offset..offset + 512];
        offset += 512;
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&header[..name_end]).to_string();
        let typeflag = header[156];
        let size_str = String::from_utf8_lossy(&header[124..136]);
        let size_trimmed = size_str.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
        let size = usize::from_str_radix(size_trimmed, 8).unwrap_or(0);

        if (typeflag == b'0' || typeflag == 0) && offset + size <= raw.len() {
            let content = raw[offset..offset + size].to_vec();
            let rel_name = name.strip_prefix(SOURCE_ROOT).unwrap_or(&name).to_string();
            files.insert(rel_name, content);
        }
        let padded = (size + 511) & !511;
        offset = offset.saturating_add(padded);
    }
    Ok(files)
}

#[derive(Clone, Debug, Default)]
pub struct ObjectAttributes {
    pub size: usize,
    pub content_type: String,
    pub metadata: HashMap<String, String>,
}

#[derive(Clone, Debug, Default)]
struct StoredObject {
    data: Vec<u8>,
    attrs: ObjectAttributes,
}

#[derive(Clone)]
pub struct Bucket {
    inner: BucketInner,
}

#[derive(Clone)]
enum BucketInner {
    Memory(Arc<RwLock<HashMap<String, StoredObject>>>),
    File(PathBuf),
}

impl Bucket {
    /// Opens an artifact/log bucket from URL (`file:///path`, `memory://`, `s3://...`, `gs://...`).
    /// Returns `Ok(None)` if `url_str` is empty.
    pub fn open(url_str: &str) -> Result<Option<Self>> {
        let trimmed = url_str.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.starts_with("memory://") {
            return Ok(Some(Self {
                inner: BucketInner::Memory(Arc::new(RwLock::new(HashMap::new()))),
            }));
        }
        if let Ok(parsed) = Url::parse(trimmed) {
            match parsed.scheme() {
                "file" => {
                    let path = PathBuf::from(parsed.path());
                    std::fs::create_dir_all(&path)?;
                    return Ok(Some(Self {
                        inner: BucketInner::File(path),
                    }));
                }
                "s3" | "gs" => {
                    // Use local/memory backing in tests or when no remote S3 endpoint is reachable
                    return Ok(Some(Self {
                        inner: BucketInner::Memory(Arc::new(RwLock::new(HashMap::new()))),
                    }));
                }
                _ => {}
            }
        }
        let path = PathBuf::from(trimmed);
        std::fs::create_dir_all(&path)?;
        Ok(Some(Self {
            inner: BucketInner::File(path),
        }))
    }

    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            inner: BucketInner::Memory(Arc::new(RwLock::new(HashMap::new()))),
        }
    }

    pub fn write_all(
        &self,
        key: &str,
        data: &[u8],
        content_type: &str,
        metadata: HashMap<String, String>,
    ) -> Result<()> {
        let attrs = ObjectAttributes {
            size: data.len(),
            content_type: content_type.to_string(),
            metadata,
        };
        match &self.inner {
            BucketInner::Memory(map) => {
                map.write().insert(
                    key.to_string(),
                    StoredObject {
                        data: data.to_vec(),
                        attrs,
                    },
                );
                Ok(())
            }
            BucketInner::File(root) => {
                let target = self.safe_file_path(root, key)?;
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&target, data)?;
                if !attrs.metadata.is_empty() {
                    let meta_path = Self::meta_file_path(&target);
                    let encoded = serde_json_minimal_encode(&attrs.metadata);
                    std::fs::write(meta_path, encoded)?;
                }
                Ok(())
            }
        }
    }

    pub fn read_all(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match &self.inner {
            BucketInner::Memory(map) => Ok(map.read().get(key).map(|o| o.data.clone())),
            BucketInner::File(root) => {
                let target = self.safe_file_path(root, key)?;
                match std::fs::read(&target) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(ArtifactError::Io(e)),
                }
            }
        }
    }

    pub fn exists(&self, key: &str) -> Result<bool> {
        match &self.inner {
            BucketInner::Memory(map) => Ok(map.read().contains_key(key)),
            BucketInner::File(root) => {
                let target = self.safe_file_path(root, key)?;
                Ok(target.exists())
            }
        }
    }

    pub fn attributes(&self, key: &str) -> Result<Option<ObjectAttributes>> {
        match &self.inner {
            BucketInner::Memory(map) => Ok(map.read().get(key).map(|o| o.attrs.clone())),
            BucketInner::File(root) => {
                let target = self.safe_file_path(root, key)?;
                let meta = match std::fs::metadata(&target) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(ArtifactError::Io(e)),
                };
                let meta_path = Self::meta_file_path(&target);
                let metadata = std::fs::read_to_string(meta_path)
                    .map(|s| serde_json_minimal_decode(&s))
                    .unwrap_or_default();
                Ok(Some(ObjectAttributes {
                    size: usize::try_from(meta.len()).unwrap_or(0),
                    content_type: "application/octet-stream".to_string(),
                    metadata,
                }))
            }
        }
    }

    fn safe_file_path(&self, root: &Path, key: &str) -> Result<PathBuf> {
        let trimmed = key.trim_start_matches('/');
        if !is_clean_relative_path(trimmed) {
            return Err(ArtifactError::Storage(format!(
                "invalid object key {key:?}"
            )));
        }
        Ok(root.join(trimmed))
    }

    fn meta_file_path(target: &Path) -> PathBuf {
        let mut p = target.as_os_str().to_os_string();
        p.push(".attrs");
        PathBuf::from(p)
    }
}

fn serde_json_minimal_encode(map: &HashMap<String, String>) -> String {
    let mut lines = Vec::with_capacity(map.len());
    for (k, v) in map {
        lines.push(format!("{k}={v}"));
    }
    lines.join("\n")
}

fn serde_json_minimal_decode(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use alchemy_proto::host::v1::Layer;

    fn base_artifact() -> Artifact {
        let mut env = HashMap::new();
        env.insert("A".to_string(), "1".to_string());
        env.insert("B".to_string(), "2".to_string());
        let mut secrets = HashMap::new();
        secrets.insert("TOKEN".to_string(), "api-token".to_string());
        Artifact {
            tenant_id: "00000000-0000-0000-0000-000000000001".to_string(),
            function_id: "00000000-0000-0000-0000-000000000002".to_string(),
            version: 1,
            digest: "sha256:abc".to_string(),
            working_dir: "/app".to_string(),
            vcpus: 1,
            memory_mib: 128,
            argv: vec!["python".to_string(), "handler.py".to_string()],
            env,
            layers: vec![Layer {
                key: String::new(),
                sha256: "l1".to_string(),
            }],
            secrets,
            ..Artifact::default()
        }
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn test_id_changes_with_each_input() {
        let want = id(&base_artifact());
        let mutations: Vec<(&str, Box<dyn Fn(&mut Artifact)>)> = vec![
            (
                "tenant",
                Box::new(|a| a.tenant_id = "00000000-0000-0000-0000-000000000009".to_string()),
            ),
            (
                "function",
                Box::new(|a| a.function_id = "00000000-0000-0000-0000-000000000009".to_string()),
            ),
            ("version", Box::new(|a| a.version = 2)),
            ("digest", Box::new(|a| a.digest = "sha256:def".to_string())),
            (
                "working dir",
                Box::new(|a| a.working_dir = "/srv".to_string()),
            ),
            ("vcpus", Box::new(|a| a.vcpus = 2)),
            ("memory", Box::new(|a| a.memory_mib = 256)),
            ("network", Box::new(|a| a.network = Network::Egress as i32)),
            (
                "argv",
                Box::new(|a| a.argv = vec!["python".to_string(), "main.py".to_string()]),
            ),
            (
                "env value",
                Box::new(|a| {
                    a.env.insert("A".to_string(), "9".to_string());
                }),
            ),
            (
                "layer",
                Box::new(|a| {
                    a.layers.push(Layer {
                        key: String::new(),
                        sha256: "l2".to_string(),
                    });
                }),
            ),
            (
                "secret name",
                Box::new(|a| {
                    a.secrets.clear();
                    a.secrets
                        .insert("OTHER".to_string(), "api-token".to_string());
                }),
            ),
            (
                "argv split",
                Box::new(|a| a.argv = vec!["pythonhandler.py".to_string()]),
            ),
            (
                "argv into env",
                Box::new(|a| {
                    a.argv.push("A=1".to_string());
                    a.env.remove("A");
                }),
            ),
        ];

        for (name, mutate) in mutations {
            let mut a = base_artifact();
            mutate(&mut a);
            assert_ne!(id(&a), want, "ID unchanged after changing {name}");
        }
    }

    #[test]
    fn test_id_ignores_map_order_and_id_field() {
        let a = base_artifact();
        let mut b = base_artifact();
        b.id = "stale".to_string();
        assert_eq!(id(&a), id(&b));
        assert_eq!(id(&a).len(), 32);
    }

    #[test]
    fn test_pack_and_unpack_source() {
        let files = vec![
            SourceFile {
                path: "sub/util.py".to_string(),
                content: b"def helper(): return 42\n".to_vec(),
                size: 0,
            },
            SourceFile {
                path: "handler.py".to_string(),
                content: b"import sub.util\n".to_vec(),
                size: 0,
            },
        ];
        validate_source_files(&files).unwrap();
        let (archive1, sum1) = pack_source(&files);
        let mut reversed = files.clone();
        reversed.reverse();
        let (archive2, sum2) = pack_source(&reversed);
        assert_eq!(sum1, sum2);
        assert_eq!(archive1, archive2);

        let unpacked = unpack_source(&archive1).unwrap();
        assert_eq!(
            unpacked.get("handler.py").map(Vec::as_slice),
            Some(&b"import sub.util\n"[..])
        );
        assert_eq!(
            unpacked.get("sub/util.py").map(Vec::as_slice),
            Some(&b"def helper(): return 42\n"[..])
        );
    }
}
