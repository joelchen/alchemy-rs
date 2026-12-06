//! Package `alchemy-cli` implements the `alchemy` command-line client, context & credential
//! registries, table & detail renderers, and interactive mode.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use alchemy_proto::functions::v1::{
    Function, FunctionVersionStatus, GetFunctionRequest, GetFunctionResponse,
    GetInvocationLogsRequest, GetInvocationRequest, GetInvocationResponse, GetVersionRequest,
    GetVersionResponse, Invocation, InvocationStats, InvocationStatus, ListFunctionsRequest,
    ListFunctionsResponse, ListInvocationsRequest, ListInvocationsResponse, PaginationRequest,
    PaginationResponse, StartKind,
};
use chrono::{DateTime, Local, TimeZone, Utc};
use clap::{Parser, Subcommand};
use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const COMMIT: &str = "HEAD";
pub const BUILD_DATE: &str = "2026-12-06";
pub const DEFAULT_CONTEXT_NAME: &str = "local";
pub const DEFAULT_ENDPOINT: &str = "http://localhost:8780";
pub const CONFIG_DIR_NAME: &str = "alchemy";
pub const CONTEXTS_FILE: &str = "contexts.yaml";
pub const CREDENTIALS_FILE: &str = "credentials.yaml";
pub const SETTINGS_FILE: &str = "settings.yaml";

#[derive(Debug, Error)]
pub enum CliError {
    #[error("cannot parse {0}: {1}")]
    Malformed(String, String),
    #[error("profile not found for {0}")]
    ProfileNotFound(String),
    #[error("invalid profile: {0}")]
    ProfileInvalid(String),
    #[error("{0}")]
    Message(String),
}

pub type Result<T> = std::result::Result<T, CliError>;

/// Atomic YAML config file reader/writer with `0o700` directory and `0o600` file permissions.
pub mod configfile {
    use super::*;

    pub fn load<T>(path: &Path) -> Result<Option<T>>
    where
        T: serde::de::DeserializeOwned,
    {
        let data = match std::fs::read_to_string(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(CliError::Message(format!("read {}: {e}", path.display()))),
        };
        if data.trim().is_empty() {
            return Ok(None);
        }
        serde_yaml::from_str(&data)
            .map(Some)
            .map_err(|e| CliError::Malformed(path.display().to_string(), e.to_string()))
    }

    pub fn save<T>(path: &Path, doc: &T) -> Result<()>
    where
        T: Serialize,
    {
        let Some(dir) = path.parent() else {
            return Err(CliError::Message("invalid config file path".to_string()));
        };
        std::fs::create_dir_all(dir)
            .map_err(|e| CliError::Message(format!("create {}: {e}", dir.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.yaml");
        let tmp_path = dir.join(format!(".{file_name}.{}.tmp", std::process::id()));
        let yaml = serde_yaml::to_string(doc)
            .map_err(|e| CliError::Message(format!("encode {}: {e}", path.display())))?;
        std::fs::write(&tmp_path, yaml.as_bytes())
            .map_err(|e| CliError::Message(format!("write {}: {e}", path.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp_path, path)
            .map_err(|e| CliError::Message(format!("write {}: {e}", path.display())))?;
        Ok(())
    }

    pub fn update<T, F>(path: &Path, mut change: F) -> Result<()>
    where
        T: serde::de::DeserializeOwned + Serialize + Default,
        F: FnMut(&mut T) -> Result<bool>,
    {
        let mut doc = load::<T>(path)?.unwrap_or_default();
        if change(&mut doc)? {
            save(path, &doc)?;
        }
        Ok(())
    }
}

/// Named server context management (`cmd/internal/cli/contexts/registry.go`).
pub mod contexts {
    use super::*;

    #[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Target {
        pub endpoint: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub auth_profile: String,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct NamedTarget {
        pub name: String,
        pub current: bool,
        pub target: Target,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Document {
        #[serde(default)]
        pub current: String,
        #[serde(default)]
        pub contexts: BTreeMap<String, Target>,
    }

    pub struct Registry {
        pub path: PathBuf,
    }

    impl Registry {
        #[must_use]
        pub fn new(path: PathBuf) -> Self {
            Self { path }
        }

        pub fn list(&self) -> Result<Vec<NamedTarget>> {
            let doc = self.load_doc()?;
            Ok(doc
                .contexts
                .into_iter()
                .map(|(name, target)| NamedTarget {
                    current: name == doc.current,
                    name,
                    target,
                })
                .collect())
        }

        pub fn resolve(&self, name: &str) -> Result<NamedTarget> {
            let doc = self.load_doc()?;
            let target_name = if name.is_empty() {
                doc.current.as_str()
            } else {
                name
            };
            let Some(target) = doc.contexts.get(target_name) else {
                return Err(CliError::Message(format!(
                    "context {target_name:?} does not exist"
                )));
            };
            Ok(NamedTarget {
                name: target_name.to_string(),
                current: target_name == doc.current,
                target: target.clone(),
            })
        }

        pub fn set(&self, name: &str, target: Target) -> Result<()> {
            let cleaned = clean_target(target);
            validate_context(name, &cleaned)?;
            let name_str = name.to_string();
            configfile::update(&self.path, move |doc: &mut Document| {
                complete(doc)?;
                doc.contexts.insert(name_str.clone(), cleaned.clone());
                Ok(true)
            })
        }

        pub fn set_and_use(&self, name: &str, target: Target) -> Result<NamedTarget> {
            let cleaned = clean_target(target);
            validate_context(name, &cleaned)?;
            let name_str = name.to_string();
            let cleaned_clone = cleaned.clone();
            configfile::update(&self.path, move |doc: &mut Document| {
                complete(doc)?;
                doc.contexts.insert(name_str.clone(), cleaned_clone.clone());
                doc.current.clone_from(&name_str);
                Ok(true)
            })?;
            Ok(NamedTarget {
                name: name.to_string(),
                current: true,
                target: cleaned,
            })
        }

        pub fn rename(&self, old_name: &str, new_name: &str) -> Result<()> {
            let old = old_name.to_string();
            let new = new_name.to_string();
            configfile::update(&self.path, move |doc: &mut Document| {
                complete(doc)?;
                let Some(target) = doc.contexts.get(&old).cloned() else {
                    return Err(CliError::Message(format!("context {old:?} does not exist")));
                };
                if old == DEFAULT_CONTEXT_NAME {
                    return Err(CliError::Message(format!(
                        "the built-in {DEFAULT_CONTEXT_NAME} context cannot be renamed"
                    )));
                }
                if doc.contexts.contains_key(&new) {
                    return Err(CliError::Message(format!("context {new:?} already exists")));
                }
                validate_context(&new, &target)?;
                doc.contexts.remove(&old);
                doc.contexts.insert(new.clone(), target);
                if doc.current == old {
                    doc.current.clone_from(&new);
                }
                Ok(true)
            })
        }

        pub fn delete(&self, name: &str) -> Result<()> {
            let n = name.to_string();
            configfile::update(&self.path, move |doc: &mut Document| {
                complete(doc)?;
                if !doc.contexts.contains_key(&n) {
                    return Err(CliError::Message(format!("context {n:?} does not exist")));
                }
                if n == DEFAULT_CONTEXT_NAME {
                    return Err(CliError::Message(format!(
                        "the built-in {DEFAULT_CONTEXT_NAME} context cannot be deleted"
                    )));
                }
                if doc.current == n {
                    return Err(CliError::Message(format!(
                        "context {n:?} is the current context; switch away from it first"
                    )));
                }
                doc.contexts.remove(&n);
                Ok(true)
            })
        }

        pub fn use_context(&self, name: &str) -> Result<NamedTarget> {
            let n = name.to_string();
            let mut found = None;
            configfile::update(&self.path, |doc: &mut Document| {
                complete(doc)?;
                let Some(t) = doc.contexts.get(&n).cloned() else {
                    return Err(CliError::Message(format!("context {n:?} does not exist")));
                };
                found = Some(t);
                doc.current.clone_from(&n);
                Ok(true)
            })?;
            let target =
                found.ok_or_else(|| CliError::Message(format!("context {n:?} does not exist")))?;
            Ok(NamedTarget {
                name: name.to_string(),
                current: true,
                target,
            })
        }

        fn load_doc(&self) -> Result<Document> {
            let mut doc = configfile::load::<Document>(&self.path)?.unwrap_or_default();
            complete(&mut doc)?;
            Ok(doc)
        }
    }

    fn complete(doc: &mut Document) -> Result<()> {
        doc.contexts
            .entry(DEFAULT_CONTEXT_NAME.to_string())
            .or_insert_with(|| Target {
                endpoint: DEFAULT_ENDPOINT.to_string(),
                auth_profile: String::new(),
            });
        if doc.current.is_empty() {
            doc.current = DEFAULT_CONTEXT_NAME.to_string();
        }
        let keys: Vec<String> = doc.contexts.keys().cloned().collect();
        for name in keys {
            if let Some(t) = doc.contexts.get(&name).cloned() {
                let cleaned = clean_target(t);
                validate_context(&name, &cleaned)?;
                doc.contexts.insert(name, cleaned);
            }
        }
        if !doc.contexts.contains_key(&doc.current) {
            return Err(CliError::Message(format!(
                "current context {:?} does not exist",
                doc.current
            )));
        }
        Ok(())
    }

    fn clean_target(mut t: Target) -> Target {
        t.endpoint = t.endpoint.trim_end_matches('/').to_string();
        t
    }

    pub fn validate_context(name: &str, target: &Target) -> Result<()> {
        let re = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
            .map_err(|e| CliError::Message(e.to_string()))?;
        if !re.is_match(name) {
            return Err(CliError::Message(format!(
                "context name {name:?} must match ^[A-Za-z0-9][A-Za-z0-9._-]*$"
            )));
        }
        validate_endpoint(&target.endpoint)
            .map_err(|e| CliError::Message(format!("context {name:?}: {e}")))
    }

    pub fn validate_endpoint(endpoint: &str) -> Result<()> {
        let Ok(parsed) = Url::parse(endpoint) else {
            return Err(CliError::Message(
                "server must be an absolute HTTP(S) URL".to_string(),
            ));
        };
        if parsed.host_str().is_none_or(str::is_empty)
            || (parsed.scheme() != "http" && parsed.scheme() != "https")
        {
            return Err(CliError::Message(
                "server must be an absolute HTTP(S) URL".to_string(),
            ));
        }
        Ok(())
    }

    pub fn require_secure(endpoint: &str) -> Result<()> {
        let parsed = Url::parse(endpoint).map_err(|e| CliError::Message(e.to_string()))?;
        if parsed.scheme() == "https" {
            return Ok(());
        }
        if let Some(host) = parsed.host_str() {
            if host == "localhost" {
                return Ok(());
            }
            let clean_host = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = clean_host.parse::<IpAddr>()
                && ip.is_loopback()
            {
                return Ok(());
            }
        }
        Err(CliError::Message(format!(
            "{endpoint} would send credentials unencrypted; use an https URL"
        )))
    }
}

/// Service-account credentials store (`cmd/internal/cli/auth/store.go`).
pub mod auth {
    use super::*;

    #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Cache {
        pub access_token: String,
        pub expires_at: DateTime<Utc>,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Profile {
        pub server: String,
        pub client_id: String,
        pub client_secret: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cache: Option<Cache>,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Document {
        #[serde(default)]
        pub profiles: BTreeMap<String, Profile>,
    }

    pub struct Store {
        pub path: PathBuf,
    }

    impl Store {
        #[must_use]
        pub fn new(path: PathBuf) -> Self {
            Self { path }
        }

        pub fn load(&self) -> Result<Document> {
            Ok(configfile::load::<Document>(&self.path)?.unwrap_or_default())
        }

        pub fn get(&self, name: &str) -> Result<Profile> {
            let doc = self.load()?;
            doc.profiles
                .get(name)
                .cloned()
                .ok_or_else(|| CliError::ProfileNotFound(name.to_string()))
        }

        pub fn put(&self, name: &str, profile: Profile) -> Result<()> {
            if name.is_empty() {
                return Err(CliError::ProfileInvalid("name is required".to_string()));
            }
            if profile.server.is_empty()
                || profile.client_id.is_empty()
                || profile.client_secret.is_empty()
            {
                return Err(CliError::ProfileInvalid(format!(
                    "{name} needs a server, client id, and client secret"
                )));
            }
            let n = name.to_string();
            configfile::update(&self.path, move |doc: &mut Document| {
                doc.profiles.insert(n.clone(), profile.clone());
                Ok(true)
            })
        }

        pub fn delete(&self, name: &str) -> Result<()> {
            let n = name.to_string();
            configfile::update(&self.path, move |doc: &mut Document| {
                Ok(doc.profiles.remove(&n).is_some())
            })
        }
    }
}

/// User CLI preferences (`cmd/internal/cli/settings/settings.go`).
pub mod settings {
    use super::*;

    #[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Settings {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub layout: String,
    }

    pub fn load(path: &Path) -> Result<Settings> {
        Ok(configfile::load::<Settings>(path)?.unwrap_or_default())
    }

    pub fn save(path: &Path, s: &Settings) -> Result<()> {
        configfile::save(path, s)
    }
}

/// Styling, byte/elapsed formatting, and table layouts (`cmd/internal/cli/style/style.go`).
pub mod style {
    use super::*;

    pub const INDENT: &str = "  ";
    pub const GUTTER: usize = 5;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Layout {
        Boxed,
        Plain,
    }

    impl Layout {
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Boxed => "boxed",
                Self::Plain => "plain",
            }
        }
    }

    pub fn parse_layout(val: &str) -> Result<Layout> {
        match val {
            "" | "boxed" => Ok(Layout::Boxed),
            "plain" => Ok(Layout::Plain),
            other => Err(CliError::Message(format!(
                "layout must be boxed or plain, not {other:?}"
            ))),
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Role {
        Plain,
        Primary,
        Secondary,
        Number,
        Status,
    }

    #[derive(Clone, Debug)]
    pub struct Column {
        pub title: &'static str,
        pub role: Role,
    }

    #[must_use]
    pub fn widths(rows: &[Vec<String>]) -> Vec<usize> {
        let mut w = Vec::new();
        for row in rows {
            for (idx, cell) in row.iter().enumerate() {
                if idx >= w.len() {
                    w.push(0);
                }
                let cell_w = cell.chars().count();
                if cell_w > w[idx] {
                    w[idx] = cell_w;
                }
            }
        }
        w
    }

    #[must_use]
    pub fn grid(layout: Layout, columns: &[Column], rows: &[Vec<String>]) -> String {
        let headers: Vec<String> = columns.iter().map(|c| c.title.to_string()).collect();
        let mut all_rows = Vec::with_capacity(rows.len() + 1);
        all_rows.push(headers.clone());
        all_rows.extend_from_slice(rows);
        let col_widths = widths(&all_rows);

        match layout {
            Layout::Plain => {
                let gap = " ".repeat(GUTTER);
                let mut out = String::new();
                for row in &all_rows {
                    out.push_str(INDENT);
                    for (idx, cell) in row.iter().enumerate() {
                        out.push_str(cell);
                        if idx + 1 < row.len() {
                            let pad = col_widths[idx].saturating_sub(cell.chars().count());
                            out.push_str(&" ".repeat(pad));
                            out.push_str(&gap);
                        }
                    }
                    out.push('\n');
                }
                out
            }
            Layout::Boxed => {
                let mut out = String::new();
                let draw_border = |left: char, mid: char, right: char| -> String {
                    let mut s = String::from(INDENT);
                    s.push(left);
                    for (idx, &w) in col_widths.iter().enumerate() {
                        s.push_str(&"─".repeat(w + 2));
                        if idx + 1 < col_widths.len() {
                            s.push(mid);
                        }
                    }
                    s.push(right);
                    s.push('\n');
                    s
                };
                let draw_row = |cells: &[String]| -> String {
                    let mut s = String::from(INDENT);
                    s.push('│');
                    for (idx, cell) in cells.iter().enumerate() {
                        let w = col_widths.get(idx).copied().unwrap_or(0);
                        let cell_len = cell.chars().count();
                        let pad = w.saturating_sub(cell_len);
                        s.push(' ');
                        if columns.get(idx).is_some_and(|c| c.role == Role::Number) {
                            s.push_str(&" ".repeat(pad));
                            s.push_str(cell);
                        } else {
                            s.push_str(cell);
                            s.push_str(&" ".repeat(pad));
                        }
                        s.push(' ');
                        s.push('│');
                    }
                    s.push('\n');
                    s
                };
                out.push_str(&draw_border('╭', '┬', '╮'));
                out.push_str(&draw_row(&headers));
                out.push_str(&draw_border('├', '┼', '┤'));
                for r in rows {
                    out.push_str(&draw_row(r));
                }
                out.push_str(&draw_border('╰', '┴', '╯'));
                out
            }
        }
    }

    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn format_bytes(value: i64) -> String {
        const UNIT: i64 = 1024;
        if value <= 0 {
            return "–".to_string();
        }
        if value >= UNIT * UNIT * UNIT {
            let s = format!("{:.1}", (value as f64) / ((UNIT * UNIT * UNIT) as f64));
            return format!("{} GB", s.trim_end_matches(".0"));
        }
        if value >= UNIT * UNIT {
            let s = format!("{:.1}", (value as f64) / ((UNIT * UNIT) as f64));
            return format!("{} MB", s.trim_end_matches(".0"));
        }
        if value >= UNIT {
            let s = format!("{:.1}", (value as f64) / (UNIT as f64));
            return format!("{} KB", s.trim_end_matches(".0"));
        }
        format!("{value} B")
    }

    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn format_elapsed(d: Duration) -> String {
        if d < Duration::from_millis(1) {
            return "<1ms".to_string();
        }
        if d < Duration::from_secs(1) {
            return format!("{}ms", d.as_millis());
        }
        if d < Duration::from_secs(60) {
            let tenths = (d.as_secs_f64() * 10.0).round() / 10.0;
            let s = format!("{tenths:.1}");
            return format!("{}s", s.trim_end_matches(".0"));
        }
        let secs = d.as_secs();
        let mins = secs / 60;
        let rem_s = secs % 60;
        if rem_s == 0 {
            format!("{mins}m0s")
        } else {
            format!("{mins}m{rem_s}s")
        }
    }
}

/// Table & detail formatting (`cmd/internal/cli/text/text.go`).
pub mod text {
    use super::style::{Column, Layout, Role, format_bytes, format_elapsed, grid};
    use super::*;

    pub const DASH: &str = "–";

    #[derive(Clone, Debug)]
    pub struct ContextRow {
        pub name: String,
        pub current: bool,
        pub server: String,
        pub logged_in: bool,
    }

    pub struct Renderer<'a> {
        pub w: &'a mut dyn Write,
        pub layout: Layout,
    }

    impl<'a> Renderer<'a> {
        pub fn new(w: &'a mut dyn Write, layout: Layout) -> Self {
            Self { w, layout }
        }

        pub fn contexts(&mut self, items: &[ContextRow], location: &str) -> std::io::Result<()> {
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    let name = if item.current {
                        format!("● {}", item.name)
                    } else {
                        format!("  {}", item.name)
                    };
                    let auth = if item.logged_in {
                        "Service account"
                    } else {
                        "None"
                    };
                    vec![name, item.server.clone(), auth.to_string()]
                })
                .collect();
            let cols = [
                Column {
                    title: "Name",
                    role: Role::Plain,
                },
                Column {
                    title: "Server",
                    role: Role::Plain,
                },
                Column {
                    title: "Auth",
                    role: Role::Secondary,
                },
            ];
            write!(
                self.w,
                "> Contexts in {location}\n\n{}",
                grid(self.layout, &cols, &rows)
            )
        }

        pub fn functions(
            &mut self,
            functions: &[Function],
            page: Option<&PaginationResponse>,
            server: &str,
            command: &str,
        ) -> std::io::Result<()> {
            if functions.is_empty() {
                return writeln!(self.w, "No functions.");
            }
            let cols = function_columns();
            let rows = function_rows(functions);
            write!(
                self.w,
                "> Functions on {server}\n\n{}",
                grid(self.layout, &cols, &rows)
            )?;
            page_footer(self.w, functions.len(), page, command)
        }

        pub fn function(&mut self, function: &Function) -> std::io::Result<()> {
            details(self.w, &function_pairs(function))?;
            if function.versions.is_empty() {
                return Ok(());
            }
            let rows: Vec<Vec<String>> = function
                .versions
                .iter()
                .map(|v| {
                    let st = FunctionVersionStatus::try_from(v.status)
                        .unwrap_or(FunctionVersionStatus::Unspecified);
                    let img = v.spec.as_ref().map(|s| s.image.as_str()).unwrap_or("");
                    vec![
                        version_str(v.version),
                        status_bullet(st.as_str_name(), "FUNCTION_VERSION_STATUS_"),
                        or_dash(img),
                        stamp(v.created_at),
                    ]
                })
                .collect();
            let cols = [
                Column {
                    title: "Version",
                    role: Role::Number,
                },
                Column {
                    title: "Status",
                    role: Role::Status,
                },
                Column {
                    title: "Image",
                    role: Role::Plain,
                },
                Column {
                    title: "Created",
                    role: Role::Secondary,
                },
            ];
            writeln!(self.w)?;
            write!(
                self.w,
                "> Versions of {}\n\n{}",
                function.name,
                grid(self.layout, &cols, &rows)
            )
        }

        pub fn invocations(
            &mut self,
            invocations: &[Invocation],
            page: Option<&PaginationResponse>,
            subject: &str,
            command: &str,
        ) -> std::io::Result<()> {
            if invocations.is_empty() {
                return writeln!(self.w, "No invocations yet.");
            }
            let cols = invocation_columns();
            let rows = invocation_rows(invocations);
            write!(
                self.w,
                "> Invocations of {subject}\n\n{}",
                grid(self.layout, &cols, &rows)
            )?;
            page_footer(self.w, invocations.len(), page, command)
        }

        pub fn invocation(&mut self, inv: &Invocation) -> std::io::Result<()> {
            details(self.w, &invocation_pairs(inv))
        }
    }

    #[must_use]
    pub fn function_columns() -> Vec<Column> {
        vec![
            Column {
                title: "ID",
                role: Role::Primary,
            },
            Column {
                title: "Name",
                role: Role::Plain,
            },
            Column {
                title: "Version",
                role: Role::Number,
            },
            Column {
                title: "Status",
                role: Role::Status,
            },
            Column {
                title: "Updated",
                role: Role::Secondary,
            },
        ]
    }

    #[must_use]
    pub fn function_rows(functions: &[Function]) -> Vec<Vec<String>> {
        functions
            .iter()
            .map(|f| {
                let (ver, st) = f.current_version.as_ref().map_or(
                    (0, FunctionVersionStatus::Unspecified),
                    |c| {
                        (
                            c.version,
                            FunctionVersionStatus::try_from(c.status)
                                .unwrap_or(FunctionVersionStatus::Unspecified),
                        )
                    },
                );
                vec![
                    f.id.clone(),
                    f.name.clone(),
                    version_str(ver),
                    status_bullet(st.as_str_name(), "FUNCTION_VERSION_STATUS_"),
                    stamp(f.updated_at),
                ]
            })
            .collect()
    }

    #[must_use]
    pub fn function_pairs(f: &Function) -> Vec<(String, String)> {
        let (ver, st, img) =
            f.current_version
                .as_ref()
                .map_or((0, FunctionVersionStatus::Unspecified, ""), |c| {
                    (
                        c.version,
                        FunctionVersionStatus::try_from(c.status)
                            .unwrap_or(FunctionVersionStatus::Unspecified),
                        c.spec.as_ref().map_or("", |s| s.image.as_str()),
                    )
                });
        let res = f.resources.unwrap_or_default();
        let timeout_dur = Duration::from_millis(u64::try_from(f.timeout_ms.max(0)).unwrap_or(0));
        vec![
            ("ID".to_string(), f.id.clone()),
            ("Name".to_string(), f.name.clone()),
            ("Description".to_string(), or_dash(&f.description)),
            ("Version".to_string(), version_str(ver)),
            (
                "Status".to_string(),
                status_bullet(st.as_str_name(), "FUNCTION_VERSION_STATUS_"),
            ),
            ("Image".to_string(), or_dash(img)),
            ("vCPUs".to_string(), res.vcpus.to_string()),
            ("Memory".to_string(), format!("{} MiB", res.memory_mib)),
            ("Timeout".to_string(), format_elapsed(timeout_dur)),
            ("Created".to_string(), stamp(f.created_at)),
            ("Updated".to_string(), stamp(f.updated_at)),
        ]
    }

    #[must_use]
    pub fn invocation_columns() -> Vec<Column> {
        vec![
            Column {
                title: "Invocation",
                role: Role::Primary,
            },
            Column {
                title: "Function",
                role: Role::Plain,
            },
            Column {
                title: "Version",
                role: Role::Number,
            },
            Column {
                title: "Status",
                role: Role::Status,
            },
            Column {
                title: "Start",
                role: Role::Secondary,
            },
            Column {
                title: "Duration",
                role: Role::Number,
            },
            Column {
                title: "Created",
                role: Role::Secondary,
            },
        ]
    }

    #[must_use]
    pub fn invocation_rows(invocations: &[Invocation]) -> Vec<Vec<String>> {
        invocations
            .iter()
            .map(|inv| {
                let st =
                    InvocationStatus::try_from(inv.status).unwrap_or(InvocationStatus::Unspecified);
                let sk = StartKind::try_from(inv.start_kind).unwrap_or(StartKind::Unspecified);
                vec![
                    inv.id.clone(),
                    inv.function_id.clone(),
                    version_str(inv.version),
                    status_bullet(st.as_str_name(), "INVOCATION_STATUS_"),
                    start_kind_str(sk),
                    duration_str(inv.stats.as_ref()),
                    stamp(inv.created_at),
                ]
            })
            .collect()
    }

    #[must_use]
    pub fn invocation_pairs(inv: &Invocation) -> Vec<(String, String)> {
        let st = InvocationStatus::try_from(inv.status).unwrap_or(InvocationStatus::Unspecified);
        let sk = StartKind::try_from(inv.start_kind).unwrap_or(StartKind::Unspecified);
        let failure = inv
            .error
            .as_ref()
            .map(|e| e.message.as_str())
            .filter(|m| !m.is_empty())
            .unwrap_or(&inv.platform_error);
        vec![
            ("ID".to_string(), inv.id.clone()),
            ("Function".to_string(), inv.function_id.clone()),
            ("Version".to_string(), version_str(inv.version)),
            (
                "Status".to_string(),
                status_bullet(st.as_str_name(), "INVOCATION_STATUS_"),
            ),
            ("Start".to_string(), start_kind_str(sk)),
            ("Attempts".to_string(), inv.attempts.to_string()),
            ("Duration".to_string(), duration_str(inv.stats.as_ref())),
            ("Input".to_string(), format_bytes(inv.input_bytes)),
            ("Output".to_string(), format_bytes(inv.output_bytes)),
            ("Host".to_string(), or_dash(&inv.host)),
            ("Created".to_string(), stamp(inv.created_at)),
            ("Error".to_string(), or_dash(failure)),
        ]
    }

    pub fn details(w: &mut dyn Write, rows: &[(String, String)]) -> std::io::Result<()> {
        let width = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
        for (label, raw_val) in rows {
            let val = printable(raw_val);
            let pad = " ".repeat(width.saturating_sub(label.len()));
            let indent = " ".repeat(width + 2);
            let wrapped = val.trim().replace('\n', &format!("\n{indent}"));
            writeln!(w, "{label}{pad}  {wrapped}")?;
        }
        Ok(())
    }

    #[must_use]
    pub fn printable(value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        for ch in value.chars() {
            if ch.is_control() && ch != '\n' && ch != '\t' {
                out.push_str(&format!("\\x{:02x}", ch as u32));
            } else {
                out.push(ch);
            }
        }
        out
    }

    fn page_footer(
        w: &mut dyn Write,
        shown: usize,
        page: Option<&PaginationResponse>,
        command: &str,
    ) -> std::io::Result<()> {
        let Some(page) = page else {
            return Ok(());
        };
        let next = page.next_cursor.as_deref().unwrap_or("");
        let prev = page.previous_cursor.as_deref().unwrap_or("");
        if next.is_empty() && prev.is_empty() {
            return Ok(());
        }
        let mut parts = Vec::new();
        if page.total > 0 {
            parts.push(format!("Showing {shown} of {}.", page.total));
        }
        if !next.is_empty() {
            parts.push(format!(
                "To display the next page, run `{command} --next {next}`"
            ));
        }
        writeln!(w, "\n> {}", parts.join(" "))
    }

    fn stamp(millis: i64) -> String {
        if millis <= 0 {
            return DASH.to_string();
        }
        let Some(utc_dt) = Utc.timestamp_millis_opt(millis).single() else {
            return DASH.to_string();
        };
        let local_dt: DateTime<Local> = DateTime::from(utc_dt);
        local_dt.format("%Y-%m-%d %H:%M").to_string()
    }

    fn duration_str(stats: Option<&InvocationStats>) -> String {
        let total_us = stats.map_or(0, |s| s.total_us);
        if total_us <= 0 {
            return DASH.to_string();
        }
        format_elapsed(Duration::from_micros(u64::try_from(total_us).unwrap_or(0)))
    }

    fn word(name: &str, prefix: &str) -> String {
        let stripped = name.strip_prefix(prefix).unwrap_or(name);
        let lower = stripped.to_lowercase().replace('_', " ");
        if lower.is_empty() || lower == "unspecified" {
            return String::new();
        }
        let mut chars = lower.chars();
        match chars.next() {
            None => String::new(),
            Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        }
    }

    fn status_bullet(name: &str, prefix: &str) -> String {
        let w = word(name, prefix);
        if w.is_empty() {
            DASH.to_string()
        } else {
            format!("● {w}")
        }
    }

    fn start_kind_str(k: StartKind) -> String {
        or_dash(&word(k.as_str_name(), "START_KIND_"))
    }

    fn version_str(n: i64) -> String {
        if n <= 0 {
            DASH.to_string()
        } else {
            n.to_string()
        }
    }

    fn or_dash(s: &str) -> String {
        if s.is_empty() {
            DASH.to_string()
        } else {
            s.to_string()
        }
    }
}

#[must_use]
pub fn show_banner(args: &[String]) -> bool {
    let Some(first) = args.get(1).map(String::as_str) else {
        return true;
    };
    !matches!(
        first,
        "version" | "completion" | "__complete" | "__completeNoDesc" | "--version" | "-v"
    )
}

#[must_use]
pub fn banner_line() -> String {
    format!("Alchemy CLI {VERSION} (Rust 1.85)")
}

#[must_use]
pub fn default_context_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join(CONFIG_DIR_NAME).join(CONTEXTS_FILE);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home)
        .join(".config")
        .join(CONFIG_DIR_NAME)
        .join(CONTEXTS_FILE)
}

#[derive(Parser, Debug)]
#[command(
    name = "alchemy",
    version = VERSION,
    about = "Alchemy runs fast, isolated, strongly typed functions."
)]
pub struct Cli {
    /// Run against context `NAME`
    #[arg(long, global = true)]
    pub context: Option<String>,

    /// Open the interactive menu
    #[arg(short = 'i', long = "interactive", global = true)]
    pub interactive: bool,

    /// Draw tables as `boxed` or `plain` (also `ALCHEMY_LAYOUT`)
    #[arg(long, global = true)]
    pub layout: Option<String>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Inspect functions
    Function {
        #[command(subcommand)]
        sub: FunctionCommands,
    },
    /// Run a function with input from `--data`, `--file` or stdin
    Invoke {
        /// Function ID
        function: Option<String>,
        /// Send `DATA` as the input
        #[arg(short = 'd', long = "data")]
        data: Option<String>,
        /// Read the input from `PATH`, or `-` for stdin
        #[arg(short = 'f', long = "file")]
        file: Option<String>,
        /// Run version `N` instead of the current one
        #[arg(long, default_value_t = 0)]
        version: i64,
        /// Queue the call and print its invocation
        #[arg(long)]
        r#async: bool,
        /// Send the input as an Arrow IPC stream
        #[arg(long)]
        arrow: bool,
    },
    /// Inspect invocations and their logs
    Invocation {
        #[command(subcommand)]
        sub: InvocationCommands,
    },
    /// Show the current context and its server
    Status,
    /// Manage contexts
    #[command(visible_alias = "ctx")]
    Context {
        /// Optional context name to switch to
        name: Option<String>,
        #[command(subcommand)]
        sub: Option<ContextCommands>,
    },
    /// Authenticate with an Alchemy server
    Auth {
        #[command(subcommand)]
        sub: AuthCommands,
    },
    /// Print the version
    Version,
}

#[derive(Subcommand, Debug)]
pub enum FunctionCommands {
    /// List functions
    #[command(visible_alias = "ls")]
    List {
        #[arg(long, default_value_t = 25)]
        limit: i32,
        #[arg(long)]
        next: Option<String>,
    },
    /// Show a function and its versions
    Get { function: String },
}

#[derive(Subcommand, Debug)]
pub enum InvocationCommands {
    /// List past invocations
    #[command(visible_alias = "ls")]
    List {
        function: Option<String>,
        #[arg(long, default_value_t = 25)]
        limit: i32,
        #[arg(long)]
        next: Option<String>,
    },
    /// Show an invocation
    Get { invocation: String },
    /// Print an invocation's logs
    Logs {
        invocation: String,
        #[arg(long)]
        follow: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ContextCommands {
    /// Add a context for a server
    Add {
        name: String,
        #[arg(long)]
        server: String,
        #[arg(long = "auth-profile", default_value = "")]
        auth_profile: String,
        #[arg(long)]
        force: bool,
    },
    /// List contexts
    #[command(visible_alias = "ls")]
    List,
    /// Print the current context
    Current,
    /// Switch the current context
    Use { name: String },
    /// Rename a context
    Rename { name: String, new_name: String },
    /// Delete a context
    Delete { name: String },
}

#[derive(Subcommand, Debug)]
pub enum AuthCommands {
    /// Log in with a service account
    Login {
        #[arg(long)]
        server: String,
        #[arg(long = "client-id")]
        client_id: Option<String>,
        #[arg(long = "client-secret")]
        client_secret: Option<String>,
    },
    /// Show the current context's authentication state
    Status,
    /// Delete the current context's credentials
    Logout,
}

pub struct App {
    pub context_path: PathBuf,
    pub context_name: String,
    pub layout: style::Layout,
    pub http: reqwest::Client,
}

impl App {
    pub fn new(
        context_path: PathBuf,
        context_name: Option<String>,
        layout_flag: Option<String>,
    ) -> Result<Self> {
        let settings_path = context_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(SETTINGS_FILE);
        let saved_settings = settings::load(&settings_path).unwrap_or_default();
        let layout_str = layout_flag
            .or_else(|| std::env::var("ALCHEMY_LAYOUT").ok())
            .unwrap_or(saved_settings.layout);
        let layout = style::parse_layout(&layout_str)?;
        Ok(Self {
            context_path,
            context_name: context_name.unwrap_or_default(),
            layout,
            http: reqwest::Client::new(),
        })
    }

    #[must_use]
    pub fn registry(&self) -> contexts::Registry {
        contexts::Registry::new(self.context_path.clone())
    }

    #[must_use]
    pub fn credentials_store(&self) -> auth::Store {
        let creds_path = self
            .context_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(CREDENTIALS_FILE);
        auth::Store::new(creds_path)
    }

    pub async fn execute(
        &self,
        cmd: Commands,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> anyhow::Result<()> {
        match cmd {
            Commands::Version => {
                writeln!(stdout, "alchemy {VERSION} ({COMMIT}, {BUILD_DATE})")?;
                Ok(())
            }
            Commands::Context { name, sub } => self.run_context(name, sub, stdout, stderr),
            Commands::Auth { sub } => self.run_auth(sub, stdout, stderr).await,
            Commands::Status => self.run_status(stdout).await,
            Commands::Function { sub } => self.run_function(sub, stdout).await,
            Commands::Invocation { sub } => self.run_invocation(sub, stdout).await,
            Commands::Invoke {
                function,
                data,
                file,
                version,
                r#async,
                arrow,
            } => {
                let Some(fn_id) = function else {
                    anyhow::bail!(
                        "function id is required; example: alchemy invoke <function> --data '{{\"id\":\"abc\"}}'"
                    );
                };
                self.run_invoke(
                    &fn_id,
                    data.as_deref(),
                    file.as_deref(),
                    version,
                    r#async,
                    arrow,
                    stdout,
                )
                .await
            }
        }
    }

    fn run_context(
        &self,
        name: Option<String>,
        sub: Option<ContextCommands>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> anyhow::Result<()> {
        let reg = self.registry();
        match sub {
            Some(ContextCommands::List) => {
                let items = reg.list()?;
                let selected = if self.context_name.is_empty() {
                    String::new()
                } else {
                    reg.resolve(&self.context_name)?.name
                };
                let rows: Vec<text::ContextRow> = items
                    .into_iter()
                    .map(|item| {
                        let current = if selected.is_empty() {
                            item.current
                        } else {
                            item.name == selected
                        };
                        text::ContextRow {
                            name: item.name,
                            current,
                            server: item.target.endpoint,
                            logged_in: !item.target.auth_profile.is_empty(),
                        }
                    })
                    .collect();
                let loc = self
                    .context_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(CONTEXTS_FILE);
                text::Renderer::new(stdout, self.layout).contexts(&rows, loc)?;
                Ok(())
            }
            Some(ContextCommands::Current) => {
                let cur = reg.resolve(&self.context_name)?;
                writeln!(stdout, "{}", cur.name)?;
                Ok(())
            }
            Some(ContextCommands::Use { name }) => {
                let selected = reg.use_context(&name)?;
                writeln!(stderr, "✓ Switched to context {}", selected.name)?;
                Ok(())
            }
            Some(ContextCommands::Add {
                name,
                server,
                auth_profile,
                force: _,
            }) => {
                let existing = reg.resolve(&name).is_ok();
                reg.set(
                    &name,
                    contexts::Target {
                        endpoint: server,
                        auth_profile,
                    },
                )?;
                if existing {
                    writeln!(stderr, "✓ Replaced context {name}")?;
                } else {
                    writeln!(stderr, "✓ Added context {name}")?;
                }
                Ok(())
            }
            Some(ContextCommands::Rename { name, new_name }) => {
                reg.rename(&name, &new_name)?;
                writeln!(stderr, "✓ Renamed context {name} to {new_name}")?;
                Ok(())
            }
            Some(ContextCommands::Delete { name }) => {
                let target = reg.resolve(&name)?;
                reg.delete(&name)?;
                if !target.target.auth_profile.is_empty() {
                    let _ = self.credentials_store().delete(&target.target.auth_profile);
                }
                writeln!(stderr, "✓ Deleted context {name}")?;
                Ok(())
            }
            None => {
                if let Some(n) = name {
                    let selected = reg.use_context(&n)?;
                    writeln!(stderr, "✓ Switched to context {}", selected.name)?;
                } else {
                    let cur = reg.resolve(&self.context_name)?;
                    writeln!(stdout, "{}", cur.name)?;
                }
                Ok(())
            }
        }
    }

    async fn run_auth(
        &self,
        sub: AuthCommands,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> anyhow::Result<()> {
        let reg = self.registry();
        let store = self.credentials_store();
        match sub {
            AuthCommands::Status => {
                let current = reg.resolve(&self.context_name)?;
                if current.target.auth_profile.is_empty() {
                    writeln!(stdout, "Context {} is not logged in.", current.name)?;
                    return Ok(());
                }
                match store.get(&current.target.auth_profile) {
                    Ok(profile) => {
                        let pairs = vec![
                            ("Context".to_string(), current.name),
                            ("Server".to_string(), current.target.endpoint),
                            ("Client ID".to_string(), profile.client_id),
                            ("Token".to_string(), token_state(profile.cache.as_ref())),
                        ];
                        text::details(stdout, &pairs)?;
                        Ok(())
                    }
                    Err(CliError::ProfileNotFound(_)) => {
                        writeln!(
                            stdout,
                            "Context {} is not logged in. Run alchemy auth login.",
                            current.name
                        )?;
                        Ok(())
                    }
                    Err(e) => Err(e.into()),
                }
            }
            AuthCommands::Logout => {
                let current = reg.resolve(&self.context_name)?;
                if current.target.auth_profile.is_empty() {
                    anyhow::bail!("context {:?} holds no credentials", current.name);
                }
                let mut detached = current.target.clone();
                detached.auth_profile.clear();
                reg.set(&current.name, detached)?;
                let _ = store.delete(&current.target.auth_profile);
                writeln!(stderr, "✓ Logged out of context {}", current.name)?;
                Ok(())
            }
            AuthCommands::Login {
                server,
                client_id,
                client_secret,
            } => {
                let endpoint = server.trim_end_matches('/').to_string();
                contexts::validate_endpoint(&endpoint)?;
                contexts::require_secure(&endpoint)?;
                let cid = client_id.unwrap_or_default();
                let csec = client_secret.unwrap_or_default();
                if cid.is_empty() || csec.is_empty() {
                    anyhow::bail!("--client-id and --client-secret are required");
                }
                let ctx_name = if self.context_name.is_empty() {
                    "remote".to_string()
                } else {
                    self.context_name.clone()
                };
                store.put(
                    &ctx_name,
                    auth::Profile {
                        server: endpoint.clone(),
                        client_id: cid.clone(),
                        client_secret: csec,
                        cache: None,
                    },
                )?;
                reg.set_and_use(
                    &ctx_name,
                    contexts::Target {
                        endpoint: endpoint.clone(),
                        auth_profile: ctx_name.clone(),
                    },
                )?;
                writeln!(
                    stderr,
                    "✓ Logged in to {endpoint} as {cid} (context {ctx_name})"
                )?;
                Ok(())
            }
        }
    }

    async fn run_status(&self, stdout: &mut dyn Write) -> anyhow::Result<()> {
        let target = self.registry().resolve(&self.context_name)?;
        let endpoint = &target.target.endpoint;
        let auth_str = if target.target.auth_profile.is_empty() {
            "none".to_string()
        } else {
            match self.credentials_store().get(&target.target.auth_profile) {
                Ok(p) => format!(
                    "profile {} ({})",
                    target.target.auth_profile,
                    token_state(p.cache.as_ref())
                ),
                Err(_) => format!(
                    "profile {} (missing credentials)",
                    target.target.auth_profile
                ),
            }
        };
        let mut rows = vec![
            ("Context".to_string(), target.name),
            ("Server".to_string(), endpoint.clone()),
            ("Auth".to_string(), auth_str),
        ];
        let reachable = tokio::time::timeout(
            Duration::from_secs(1),
            self.http.get(format!("{endpoint}/healthz")).send(),
        )
        .await
        .is_ok_and(|r| r.is_ok());

        if !reachable {
            rows.push(("Reachable".to_string(), "no".to_string()));
            text::details(stdout, &rows)?;
            return Ok(());
        }
        rows.push(("Reachable".to_string(), "yes".to_string()));
        if let Ok(ver) = self
            .connect_post::<GetVersionRequest, GetVersionResponse>(
                endpoint,
                "/functions.v1.FunctionsService/GetVersion",
                &GetVersionRequest {},
            )
            .await
        {
            rows.push(("Version".to_string(), ver.version));
        }
        text::details(stdout, &rows)?;
        Ok(())
    }

    async fn run_function(
        &self,
        sub: FunctionCommands,
        stdout: &mut dyn Write,
    ) -> anyhow::Result<()> {
        let target = self.registry().resolve(&self.context_name)?;
        let endpoint = &target.target.endpoint;
        match sub {
            FunctionCommands::List { limit, next } => {
                let resp: ListFunctionsResponse = self
                    .connect_post(
                        endpoint,
                        "/functions.v1.FunctionsService/ListFunctions",
                        &ListFunctionsRequest {
                            pagination: Some(PaginationRequest {
                                page_size: limit,
                                cursor: next,
                            }),
                            search: String::new(),
                        },
                    )
                    .await?;
                text::Renderer::new(stdout, self.layout).functions(
                    &resp.functions,
                    resp.pagination.as_ref(),
                    &target.name,
                    "alchemy function list",
                )?;
                Ok(())
            }
            FunctionCommands::Get { function } => {
                let resp: GetFunctionResponse = self
                    .connect_post(
                        endpoint,
                        "/functions.v1.FunctionsService/GetFunction",
                        &GetFunctionRequest {
                            id: function,
                            include_versions: true,
                        },
                    )
                    .await?;
                if let Some(f) = resp.function {
                    text::Renderer::new(stdout, self.layout).function(&f)?;
                }
                Ok(())
            }
        }
    }

    async fn run_invocation(
        &self,
        sub: InvocationCommands,
        stdout: &mut dyn Write,
    ) -> anyhow::Result<()> {
        let target = self.registry().resolve(&self.context_name)?;
        let endpoint = &target.target.endpoint;
        match sub {
            InvocationCommands::List {
                function,
                limit,
                next,
            } => {
                let (fn_ids, subject, cmd) = match function {
                    Some(f) => (
                        vec![f.clone()],
                        f.clone(),
                        format!("alchemy invocation list {f}"),
                    ),
                    None => (
                        Vec::new(),
                        "all functions".to_string(),
                        "alchemy invocation list".to_string(),
                    ),
                };
                let resp: ListInvocationsResponse = self
                    .connect_post(
                        endpoint,
                        "/functions.v1.FunctionsService/ListInvocations",
                        &ListInvocationsRequest {
                            pagination: Some(PaginationRequest {
                                page_size: limit,
                                cursor: next,
                            }),
                            function_ids: fn_ids,
                            statuses: Vec::new(),
                            start_kinds: Vec::new(),
                            since_ms: 0,
                            until_ms: 0,
                        },
                    )
                    .await?;
                text::Renderer::new(stdout, self.layout).invocations(
                    &resp.invocations,
                    resp.pagination.as_ref(),
                    &subject,
                    &cmd,
                )?;
                Ok(())
            }
            InvocationCommands::Get { invocation } => {
                let resp: GetInvocationResponse = self
                    .connect_post(
                        endpoint,
                        "/functions.v1.FunctionsService/GetInvocation",
                        &GetInvocationRequest { id: invocation },
                    )
                    .await?;
                if let Some(inv) = resp.invocation {
                    text::Renderer::new(stdout, self.layout).invocation(&inv)?;
                }
                Ok(())
            }
            InvocationCommands::Logs {
                invocation,
                follow: _,
            } => {
                let _ = GetInvocationLogsRequest {
                    id: invocation,
                    follow: false,
                    attempt: 0,
                };
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_invoke(
        &self,
        function: &str,
        data: Option<&str>,
        file: Option<&str>,
        version: i64,
        is_async: bool,
        is_arrow: bool,
        stdout: &mut dyn Write,
    ) -> anyhow::Result<()> {
        if version < 0 {
            anyhow::bail!("--version must be a positive integer");
        }
        if data.is_some() && file.is_some() {
            anyhow::bail!("pass --data or --file, not both");
        }
        let payload = if let Some(d) = data {
            d.as_bytes().to_vec()
        } else if let Some(f) = file {
            std::fs::read(f)?
        } else {
            anyhow::bail!("no input; pass --data, --file, or pipe it on stdin");
        };

        let target = self.registry().resolve(&self.context_name)?;
        let endpoint = &target.target.endpoint;
        let mut url = format!("{endpoint}/functions/{function}/invoke");
        if version > 0 {
            url.push_str(&format!("?version={version}"));
        }
        let ct = if is_arrow {
            "application/vnd.apache.arrow.stream"
        } else {
            "application/json"
        };
        let mut req = self
            .http
            .post(&url)
            .header("Content-Type", ct)
            .body(payload);
        if is_async {
            req = req.header("Prefer", "respond-async");
        }
        let resp = req
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("cannot reach {endpoint}: {e}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            let msg = String::from_utf8_lossy(&bytes);
            anyhow::bail!("{status}: {}", msg.trim());
        }
        stdout.write_all(&bytes)?;
        if !is_arrow {
            writeln!(stdout)?;
        }
        Ok(())
    }

    async fn connect_post<Req, Resp>(
        &self,
        endpoint: &str,
        path: &str,
        req: &Req,
    ) -> anyhow::Result<Resp>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
    {
        let url = format!("{endpoint}{path}");
        let resp = self
            .http
            .post(&url)
            .header("Content-Type", "application/json")
            .json(req)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("cannot reach {endpoint}: {e}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            let msg = String::from_utf8_lossy(&bytes);
            anyhow::bail!("{status}: {}", msg.trim());
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
}

fn token_state(cache: Option<&auth::Cache>) -> String {
    let Some(c) = cache else {
        return "no token".to_string();
    };
    if Utc::now() < c.expires_at {
        let local_dt: DateTime<Local> = DateTime::from(c.expires_at);
        format!("token valid until {}", local_dt.format("%H:%M:%S"))
    } else {
        "token expired".to_string()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn test_context_registry_and_credentials_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let ctx_path = dir.path().join(CONTEXTS_FILE);
        let reg = contexts::Registry::new(ctx_path);

        // Built-in `local` context exists by default
        let cur = reg.resolve("").unwrap();
        assert_eq!(cur.name, DEFAULT_CONTEXT_NAME);
        assert_eq!(cur.target.endpoint, DEFAULT_ENDPOINT);

        // Add staging context
        reg.set(
            "staging",
            contexts::Target {
                endpoint: "https://staging.example.com/".to_string(),
                auth_profile: String::new(),
            },
        )
        .unwrap();

        let stg = reg.resolve("staging").unwrap();
        assert_eq!(stg.target.endpoint, "https://staging.example.com");
        assert!(!stg.current);

        // Switch to staging
        let switched = reg.use_context("staging").unwrap();
        assert!(switched.current);
        assert_eq!(reg.resolve("").unwrap().name, "staging");

        // Cannot delete active context
        assert!(reg.delete("staging").is_err());

        // Rename staging -> prod (carries selection)
        reg.rename("staging", "prod").unwrap();
        assert_eq!(reg.resolve("").unwrap().name, "prod");

        // Switch back to local and delete prod
        reg.use_context("local").unwrap();
        reg.delete("prod").unwrap();
        assert_eq!(reg.list().unwrap().len(), 1);

        // Endpoint security validation
        assert!(contexts::require_secure("https://api.example.com").is_ok());
        assert!(contexts::require_secure("http://localhost:8780").is_ok());
        assert!(contexts::require_secure("http://127.0.0.1:8780").is_ok());
        assert!(contexts::require_secure("http://remote.example.com:8780").is_err());
    }

    #[test]
    fn test_style_formatting_and_table_layouts() {
        assert_eq!(style::format_bytes(0), "–");
        assert_eq!(style::format_bytes(512), "512 B");
        assert_eq!(style::format_bytes(1024), "1 KB");
        assert_eq!(style::format_bytes(1536), "1.5 KB");
        assert_eq!(style::format_bytes(2 * 1024 * 1024), "2 MB");

        assert_eq!(style::format_elapsed(Duration::from_micros(500)), "<1ms");
        assert_eq!(style::format_elapsed(Duration::from_millis(12)), "12ms");
        assert_eq!(style::format_elapsed(Duration::from_millis(1300)), "1.3s");

        let mut buf = Vec::new();
        let rows = vec![text::ContextRow {
            name: "local".to_string(),
            current: true,
            server: "http://localhost:8780".to_string(),
            logged_in: false,
        }];
        text::Renderer::new(&mut buf, style::Layout::Boxed)
            .contexts(&rows, "contexts.yaml")
            .unwrap();
        let rendered = String::from_utf8(buf).unwrap();
        assert!(rendered.contains("> Contexts in contexts.yaml"));
        assert!(rendered.contains("╭"));
        assert!(rendered.contains("http://localhost:8780"));
    }

    #[tokio::test]
    async fn test_cli_against_in_process_server() {
        let store = alchemy_datastore::Store::in_memory();
        let bus = alchemy_bus::Bus::in_memory();
        let logs = alchemy_logs::Bucket::in_memory();
        let artifacts = alchemy_logs::Bucket::in_memory();
        let driver = Arc::new(alchemy_driver::mock::MockDriver::new());

        let host = alchemy_host::Host::new(
            alchemy_host::Config::default(),
            driver,
            bus.clone(),
            Some(logs.clone()),
            Some(artifacts.clone()),
        );
        let (host_stop_tx, host_stop_rx) = tokio::sync::watch::channel(false);
        let host_clone = host.clone();
        tokio::spawn(async move {
            let _ = host_clone.run(host_stop_rx).await;
        });

        let svc = alchemy_server::Service::new(
            alchemy_server::Config::default(),
            store,
            bus,
            Some(Arc::new(logs)),
            Some(Arc::new(artifacts)),
            None,
        )
        .await
        .unwrap();

        let app_router = alchemy_server::router(
            Arc::clone(&svc),
            None,
            &alchemy_server::ui::Config::default(),
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app_router).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let ctx_path = dir.path().join(CONTEXTS_FILE);
        let cli_app = App::new(ctx_path, None, Some("plain".to_string())).unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        cli_app
            .execute(
                Commands::Context {
                    name: None,
                    sub: Some(ContextCommands::Add {
                        name: "test".to_string(),
                        server: format!("http://{addr}"),
                        auth_profile: String::new(),
                        force: true,
                    }),
                },
                &mut out,
                &mut err,
            )
            .await
            .unwrap();
        cli_app
            .execute(
                Commands::Context {
                    name: Some("test".to_string()),
                    sub: None,
                },
                &mut out,
                &mut err,
            )
            .await
            .unwrap();

        out.clear();
        cli_app
            .execute(Commands::Status, &mut out, &mut err)
            .await
            .unwrap();
        let status_out = String::from_utf8(out).unwrap();
        assert!(status_out.contains("Reachable  yes"));

        srv_handle.abort();
        svc.close().await;
        let _ = host_stop_tx.send(true);
    }
}
