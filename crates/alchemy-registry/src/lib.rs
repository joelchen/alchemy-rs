//! Package `alchemy-registry` resolves credentials for pulling function OCI images
//! (Docker config `$DOCKER_CONFIG`, AWS ECR, GCP Artifact Registry / GCR, and anonymous fallback)
//! and validates registry allowlist patterns.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use glob::Pattern;
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RegistryError {
    #[error("REGISTRY_ALLOW {pattern:?}: {message}")]
    InvalidAllowPattern { pattern: String, message: String },
    #[error("image {image:?}: {message}")]
    InvalidImageReference { image: String, message: String },
}

pub type Result<T> = std::result::Result<T, RegistryError>;

/// Credentials used to authenticate an OCI image pull.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Credentials {
    #[default]
    Anonymous,
    Basic {
        username: String,
        password: String,
    },
    Bearer {
        token: String,
    },
}

/// `Provider` resolves credentials for a registry host.
pub trait Provider: Send + Sync {
    fn resolve(&self, registry: &str) -> Option<Credentials>;
}

/// Multi-provider keychain that checks `$DOCKER_CONFIG` first, then cloud providers in order,
/// falling back to `Credentials::Anonymous`.
#[derive(Clone, Default)]
pub struct Keychain {
    providers: Vec<Arc<dyn Provider>>,
}

impl Keychain {
    #[must_use]
    pub fn new(providers: Vec<Arc<dyn Provider>>) -> Self {
        let mut all: Vec<Arc<dyn Provider>> = vec![Arc::new(DockerConfigProvider::from_env())];
        all.extend(providers);
        Self { providers: all }
    }

    #[must_use]
    pub fn resolve(&self, registry: &str) -> Credentials {
        for p in &self.providers {
            if let Some(creds) = p.resolve(registry)
                && creds != Credentials::Anonymous
            {
                return creds;
            }
        }
        Credentials::Anonymous
    }
}

/// Reads credentials from `$DOCKER_CONFIG/config.json` or `~/.docker/config.json`.
#[derive(Debug, Clone, Default)]
pub struct DockerConfigProvider {
    config_path: Option<PathBuf>,
}

#[derive(Deserialize, Default)]
struct DockerConfigFile {
    #[serde(default)]
    auths: HashMap<String, DockerAuthEntry>,
}

#[derive(Deserialize, Default)]
struct DockerAuthEntry {
    #[serde(default)]
    auth: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

impl DockerConfigProvider {
    #[must_use]
    pub fn from_env() -> Self {
        let path = if let Ok(dir) = std::env::var("DOCKER_CONFIG")
            && !dir.is_empty()
        {
            Some(PathBuf::from(dir).join("config.json"))
        } else if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            Some(PathBuf::from(home).join(".docker/config.json"))
        } else {
            None
        };
        Self { config_path: path }
    }
}

impl Provider for DockerConfigProvider {
    fn resolve(&self, registry: &str) -> Option<Credentials> {
        let path = self.config_path.as_ref()?;
        let raw = std::fs::read_to_string(path).ok()?;
        let parsed: DockerConfigFile = serde_json::from_str(&raw).ok()?;
        let entry = parsed
            .auths
            .get(registry)
            .or_else(|| parsed.auths.get(&format!("https://{registry}")))
            .or_else(|| parsed.auths.get(&format!("https://{registry}/v1/")))?;

        if !entry.username.is_empty() || !entry.password.is_empty() {
            return Some(Credentials::Basic {
                username: entry.username.clone(),
                password: entry.password.clone(),
            });
        }
        if !entry.auth.is_empty() {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(entry.auth.trim())
                .ok()?;
            let decoded_str = String::from_utf8(decoded).ok()?;
            let (user, pass) = decoded_str.split_once(':')?;
            return Some(Credentials::Basic {
                username: user.to_string(),
                password: pass.to_string(),
            });
        }
        None
    }
}

/// AWS ECR credential provider (`aws()` in Go `internal/registry/aws.go`).
#[derive(Debug, Clone, Default)]
pub struct AwsProvider;

#[must_use]
pub fn aws() -> Arc<dyn Provider> {
    Arc::new(AwsProvider)
}

impl Provider for AwsProvider {
    fn resolve(&self, registry: &str) -> Option<Credentials> {
        if (registry.ends_with(".amazonaws.com") || registry == "public.ecr.aws")
            && let Ok(token) = std::env::var("AWS_ECR_TOKEN")
            && !token.is_empty()
        {
            return Some(Credentials::Basic {
                username: "AWS".to_string(),
                password: token,
            });
        }
        None
    }
}

/// GCP Artifact Registry & Container Registry provider (`gcp()` in Go `internal/registry/gcp.go`).
#[derive(Debug, Clone, Default)]
pub struct GcpProvider;

#[must_use]
pub fn gcp() -> Arc<dyn Provider> {
    Arc::new(GcpProvider)
}

impl Provider for GcpProvider {
    fn resolve(&self, registry: &str) -> Option<Credentials> {
        if (registry.ends_with("-docker.pkg.dev")
            || registry == "gcr.io"
            || registry.ends_with(".gcr.io"))
            && let Ok(token) = std::env::var("GCP_ACCESS_TOKEN")
            && !token.is_empty()
        {
            return Some(Credentials::Bearer { token });
        }
        None
    }
}

/// Reports whether images may come from `reg` under `allow`. An empty `allow` admits any registry.
#[must_use]
pub fn registry_allowed(allow: &[String], reg: &str) -> bool {
    if allow.is_empty() {
        return true;
    }
    allow.iter().any(|pattern| {
        Pattern::new(pattern)
            .map(|p| p.matches(reg))
            .unwrap_or(false)
    })
}

/// Rejects invalid glob patterns in `REGISTRY_ALLOW`.
pub fn check_registry_allow(allow: &[String]) -> Result<()> {
    for pattern in allow {
        if let Err(e) = Pattern::new(pattern) {
            return Err(RegistryError::InvalidAllowPattern {
                pattern: pattern.clone(),
                message: e.to_string(),
            });
        }
    }
    Ok(())
}

/// Parsed OCI image reference (`registry/repository[:tag][@digest]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag_or_digest: String,
}

impl ImageReference {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
            return Err(RegistryError::InvalidImageReference {
                image: raw.to_string(),
                message: "empty or whitespace image reference".to_string(),
            });
        }
        let (registry, rest) = match trimmed.split_once('/') {
            Some((first, remainder))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                (first.to_string(), remainder)
            }
            _ => ("index.docker.io".to_string(), trimmed),
        };
        if rest.is_empty() {
            return Err(RegistryError::InvalidImageReference {
                image: raw.to_string(),
                message: "missing repository path".to_string(),
            });
        }
        let (repo, reference) = if let Some((r, digest)) = rest.split_once('@') {
            (r.to_string(), format!("@{digest}"))
        } else if let Some((r, tag)) = rest.rsplit_once(':') {
            (r.to_string(), tag.to_string())
        } else {
            (rest.to_string(), "latest".to_string())
        };
        Ok(Self {
            registry,
            repository: repo,
            tag_or_digest: reference,
        })
    }

    /// Returns `<registry>/<repository>@<digest>` (matching Go's `ref.Context().Digest(d).String()`).
    #[must_use]
    pub fn with_digest(&self, digest: &str) -> String {
        format!("{}/{}@{digest}", self.registry, self.repository)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_allow_and_image_parse() {
        check_registry_allow(&[
            "ghcr.io".to_string(),
            "*.dkr.ecr.*.amazonaws.com".to_string(),
        ])
        .unwrap();
        assert!(check_registry_allow(&["[unclosed".to_string()]).is_err());

        let allow = vec!["ghcr.io".to_string(), "192.168.5.2:5001".to_string()];
        assert!(registry_allowed(&allow, "ghcr.io"));
        assert!(registry_allowed(&allow, "192.168.5.2:5001"));
        assert!(!registry_allowed(&allow, "docker.io"));
        assert!(registry_allowed(&[], "anything.io"));

        let parsed =
            ImageReference::parse("ghcr.io/galaxy-io/alchemy/runtime/python:3.13").unwrap();
        assert_eq!(parsed.registry, "ghcr.io");
        assert_eq!(parsed.repository, "galaxy-io/alchemy/runtime/python");
        assert_eq!(
            parsed.with_digest("sha256:1234"),
            "ghcr.io/galaxy-io/alchemy/runtime/python@sha256:1234"
        );
    }
}
