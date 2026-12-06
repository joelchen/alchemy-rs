//! Package `alchemy-logs` streams function stderr logs to NATS and object storage (gzipped),
//! and stores/retrieves replayable invocation outputs for idempotency keys.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::Arc;

pub use alchemy_artifact::{ArtifactError, Bucket};
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use parking_lot::Mutex;
use thiserror::Error;

pub const UPLOAD_PART_BYTES: usize = 5 << 20;

#[derive(Debug, Error)]
pub enum LogsError {
    #[error("artifact storage: {0}")]
    Storage(#[from] ArtifactError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, LogsError>;

/// Opens the log bucket at `url` (`s3://`, `gs://`, `file://`, `memory://`).
/// An empty URL returns `Ok(None)` (logs kept on NATS only).
pub fn open_bucket(url: &str) -> Result<Option<Bucket>> {
    Ok(Bucket::open(url)?)
}

/// Returns the object key where an invocation's log is stored in the bucket:
/// `<tenant_id>/<function_id>/<YYYY/MM/DD>/<invocation_id>.log.gz`.
#[must_use]
pub fn key(
    tenant_id: &str,
    function_id: &str,
    created: DateTime<Utc>,
    invocation_id: &str,
) -> String {
    format!(
        "{tenant_id}/{function_id}/{}/{invocation_id}.log.gz",
        created.format("%Y/%m/%d")
    )
}

/// Returns the object key for a specific attempt's log. Attempt 0 or 1 uses `key` unchanged.
#[must_use]
pub fn attempt_key(base_key: &str, attempt: i32) -> String {
    if attempt <= 1 {
        return base_key.to_string();
    }
    let prefix = base_key.strip_suffix(".log.gz").unwrap_or(base_key);
    format!("{prefix}.{attempt}.log.gz")
}

/// Returns the object key where an invocation's replayable output is kept in the bucket.
#[must_use]
pub fn output_key(
    tenant_id: &str,
    function_id: &str,
    created: DateTime<Utc>,
    invocation_id: &str,
) -> String {
    let k = key(tenant_id, function_id, created, invocation_id);
    let prefix = k.strip_suffix(".log.gz").unwrap_or(&k);
    format!("{prefix}.out")
}

pub type PublishFn = Box<dyn Fn(&[u8]) + Send + Sync>;

/// `Writer` takes one invocation's log as the function writes it: each piece is passed to
/// `publish`, and all of it is gzipped and uploaded to `bucket` on `close()`.
pub struct Writer {
    publish: PublishFn,
    bucket: Option<Bucket>,
    key: String,
    gz: Mutex<Option<GzEncoder<Vec<u8>>>>,
}

impl Writer {
    pub fn new<F>(bucket: Option<Bucket>, key: impl Into<String>, publish: F) -> Self
    where
        F: Fn(&[u8]) + Send + Sync + 'static,
    {
        let gz = if bucket.is_some() {
            Some(GzEncoder::new(Vec::new(), Compression::default()))
        } else {
            None
        };
        Self {
            publish: Box::new(publish),
            bucket,
            key: key.into(),
            gz: Mutex::new(gz),
        }
    }

    pub fn write_chunk(&self, chunk: &[u8]) {
        (self.publish)(chunk);
        let mut guard = self.gz.lock();
        if let Some(encoder) = guard.as_mut()
            && let Err(e) = encoder.write_all(chunk)
        {
            tracing::warn!(err = %e, "failed to compress log chunk; aborting bucket upload");
            *guard = None;
        }
    }

    pub fn close(&self) -> Result<()> {
        let encoder = self.gz.lock().take();
        let (Some(encoder), Some(bucket)) = (encoder, self.bucket.as_ref()) else {
            return Ok(());
        };
        let compressed = encoder.finish()?;
        bucket.write_all(&self.key, &compressed, "application/gzip", HashMap::new())?;
        Ok(())
    }
}

/// Reads and gunzips the log at `key` from `bucket`, calling `on_chunk` with uncompressed bytes.
/// Returns `Ok(false)` when `bucket` is `None` or the object does not exist.
pub fn read<F>(bucket: Option<&Bucket>, key: &str, mut on_chunk: F) -> Result<bool>
where
    F: FnMut(&[u8]) -> std::result::Result<(), String>,
{
    let Some(bucket) = bucket else {
        return Ok(false);
    };
    let Some(compressed) = bucket.read_all(key)? else {
        return Ok(false);
    };
    let mut gz = GzDecoder::new(compressed.as_slice());
    let mut decompressed = Vec::new();
    gz.read_to_end(&mut decompressed)?;
    on_chunk(&decompressed).map_err(std::io::Error::other)?;
    Ok(true)
}

/// Writes `out` at `key` in `bucket`. Does nothing if `bucket` is `None`.
pub fn write_output(bucket: Option<&Bucket>, key: &str, out: &[u8]) -> Result<()> {
    let Some(bucket) = bucket else {
        return Ok(());
    };
    bucket.write_all(key, out, "application/octet-stream", HashMap::new())?;
    Ok(())
}

/// Reads the replayable output at `key` from `bucket`.
/// Returns `Ok(None)` when `bucket` is `None` or the object is not found.
pub fn read_output(bucket: Option<&Bucket>, key: &str) -> Result<Option<Vec<u8>>> {
    let Some(bucket) = bucket else {
        return Ok(None);
    };
    Ok(bucket.read_all(key)?)
}

/// Convenience shared handle to an optional `Bucket`.
pub type SharedBucket = Option<Arc<Bucket>>;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn test_attempt_key() {
        let test_time = Utc.with_ymd_and_hms(2026, 11, 5, 23, 0, 0).unwrap();
        let base = key("t1", "f1", test_time, "inv-1");
        assert_eq!(base, "t1/f1/2026/11/05/inv-1.log.gz");
        assert_eq!(attempt_key(&base, 0), base);
        assert_eq!(attempt_key(&base, 1), base);
        assert_eq!(attempt_key(&base, 2), "t1/f1/2026/11/05/inv-1.2.log.gz");
        assert_eq!(attempt_key(&base, 11), "t1/f1/2026/11/05/inv-1.11.log.gz");
        assert_eq!(
            output_key("t1", "f1", test_time, "inv-1"),
            "t1/f1/2026/11/05/inv-1.out"
        );
    }

    #[test]
    fn test_log_writer_and_reader_round_trip() {
        let bucket = Bucket::in_memory();
        let published_bytes = Arc::new(AtomicUsize::new(0));
        let pub_clone = Arc::clone(&published_bytes);
        let k = "t1/f1/2026/11/05/inv-1.log.gz";

        let writer = Writer::new(Some(bucket.clone()), k, move |chunk| {
            pub_clone.fetch_add(chunk.len(), Ordering::SeqCst);
        });
        writer.write_chunk(b"hello ");
        writer.write_chunk(b"world\n");
        writer.close().unwrap();

        assert_eq!(published_bytes.load(Ordering::SeqCst), 12);

        let mut collected = Vec::new();
        let found = read(Some(&bucket), k, |chunk| {
            collected.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        assert!(found);
        assert_eq!(collected, b"hello world\n");
    }
}
