//! Package `alchemy-runtimes` is the catalog of images a function built from source lands on,
//! one per language, along with embedded starter handlers for JSON Schema and Arrow contracts.

use alchemy_proto::functions::v1::{Runtime as ProtoRuntime, RuntimeStarters};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Runtime {
    pub id: &'static str,
    pub label: &'static str,
    pub tag: &'static str,
    pub build_tag: &'static str,
    pub handler_path: &'static str,
    pub icon: &'static str,
    pub json_schema_starter: &'static str,
    pub arrow_starter: &'static str,
}

pub const ALL: &[Runtime] = &[
    Runtime {
        id: "python",
        label: "Python 3.13",
        tag: "python:3.13",
        build_tag: "",
        handler_path: "handler.py",
        icon: "python",
        json_schema_starter: include_str!("../starters/python/json_schema.py"),
        arrow_starter: include_str!("../starters/python/arrow.py"),
    },
    Runtime {
        id: "node",
        label: "Node 24",
        tag: "node:24",
        build_tag: "",
        handler_path: "handler.ts",
        icon: "typescript",
        json_schema_starter: include_str!("../starters/node/json_schema.ts"),
        arrow_starter: include_str!("../starters/node/arrow.ts"),
    },
    Runtime {
        id: "go",
        label: "Go 1.27",
        tag: "go:1.27",
        build_tag: "go:1.27-build",
        handler_path: "main.go",
        icon: "go",
        json_schema_starter: include_str!("../starters/go/json_schema.go.tmpl"),
        arrow_starter: include_str!("../starters/go/arrow.go.tmpl"),
    },
    Runtime {
        id: "rust",
        label: "Rust 1.99",
        tag: "rust:1.99",
        build_tag: "rust:1.99-build",
        handler_path: "main.rs",
        icon: "rust",
        json_schema_starter: include_str!("../starters/rust/json_schema.rs"),
        arrow_starter: include_str!("../starters/rust/arrow.rs"),
    },
];

/// Returns the ID of the runtime that `image` matches under `image_prefix`, or `""` when none.
#[must_use]
pub fn id(image_prefix: &str, image: &str) -> &'static str {
    let prefix = image_prefix.trim_end_matches('/');
    for r in ALL {
        if image == format!("{prefix}/{}", r.tag) {
            return r.id;
        }
    }
    ""
}

/// Returns the build image that compiles a source landing on `image`, when `image` is a runtime
/// under `image_prefix` that requires compilation, or `None` otherwise.
#[must_use]
pub fn build_image(image_prefix: &str, image: &str) -> Option<String> {
    let prefix = image_prefix.trim_end_matches('/');
    for r in ALL {
        if !r.build_tag.is_empty() && image == format!("{prefix}/{}", r.tag) {
            return Some(format!("{prefix}/{}", r.build_tag));
        }
    }
    None
}

/// Returns the runtime catalog in protobuf wire form.
#[must_use]
pub fn list(image_prefix: &str, icon_base_url: &str) -> Vec<ProtoRuntime> {
    let prefix = image_prefix.trim_end_matches('/');
    let icon_base = icon_base_url.trim_end_matches('/');
    ALL.iter()
        .map(|r| ProtoRuntime {
            id: r.id.to_string(),
            label: r.label.to_string(),
            image: format!("{prefix}/{}", r.tag),
            handler_path: r.handler_path.to_string(),
            dark_icon_url: format!("{icon_base}/source-icon-{}-dark.svg", r.icon),
            light_icon_url: format!("{icon_base}/source-icon-{}-light.svg", r.icon),
            starters: Some(RuntimeStarters {
                json_schema: r.json_schema_starter.to_string(),
                arrow: r.arrow_starter.to_string(),
            }),
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_starters_match_catalog() {
        for r in ALL {
            assert!(
                !r.json_schema_starter.is_empty(),
                "{} json_schema starter is empty",
                r.id
            );
            assert!(
                !r.arrow_starter.is_empty(),
                "{} arrow starter is empty",
                r.id
            );
        }
        let prefix = "ghcr.io/galaxy-io/alchemy/runtime";
        assert_eq!(
            id(prefix, "ghcr.io/galaxy-io/alchemy/runtime/python:3.13"),
            "python"
        );
        assert_eq!(id(prefix, "ghcr.io/galaxy-io/custom:1.0"), "");
        assert_eq!(
            build_image(prefix, "ghcr.io/galaxy-io/alchemy/runtime/go:1.27").as_deref(),
            Some("ghcr.io/galaxy-io/alchemy/runtime/go:1.27-build")
        );
        assert!(build_image(prefix, "ghcr.io/galaxy-io/alchemy/runtime/python:3.13").is_none());
    }
}
