//! Package `alchemy-templates` serves the built-in templates a function can be created from.

use std::collections::HashMap;
use std::sync::Arc;

use alchemy_proto::functions::v1::{
    ArrowContract, Contract, JsonSchemaContract, Network, SourceFile, Template, TemplateSource,
    contract::Kind as ContractKind,
};
use alchemy_proto::json_map_to_proto_struct;
use arrow_ipc::writer::StreamWriter;
use arrow_schema::{DataType, Field, Schema};
use serde::Deserialize;
use serde_json::{Map, Value};
use thiserror::Error;

const RUNTIME: &str = "python";
const HANDLER_PATH: &str = "handler.py";
const RETRIES: i32 = 0;
const LOCKUP_URL: &str = "https://cdn.getgalaxy.io/integrations/integration-lockup-openrouter";

#[derive(Debug, Error)]
pub enum TemplatesError {
    #[error("template {id}: {message}")]
    InvalidTemplate { id: String, message: String },
}

pub type Result<T> = std::result::Result<T, TemplatesError>;

struct EmbeddedTemplate {
    id: &'static str,
    manifest: &'static str,
    json_handler: &'static [u8],
    arrow_handler: &'static [u8],
}

const EMBEDDED: &[EmbeddedTemplate] = &[
    EmbeddedTemplate {
        id: "call-decision-model",
        manifest: include_str!("../templates/call-decision-model/template.json"),
        json_handler: include_bytes!("../templates/call-decision-model/json_schema/handler.py"),
        arrow_handler: include_bytes!("../templates/call-decision-model/arrow/handler.py"),
    },
    EmbeddedTemplate {
        id: "enrich-web-search",
        manifest: include_str!("../templates/enrich-web-search/template.json"),
        json_handler: include_bytes!("../templates/enrich-web-search/json_schema/handler.py"),
        arrow_handler: include_bytes!("../templates/enrich-web-search/arrow/handler.py"),
    },
    EmbeddedTemplate {
        id: "generate-embeddings",
        manifest: include_str!("../templates/generate-embeddings/template.json"),
        json_handler: include_bytes!("../templates/generate-embeddings/json_schema/handler.py"),
        arrow_handler: include_bytes!("../templates/generate-embeddings/arrow/handler.py"),
    },
    EmbeddedTemplate {
        id: "prompt-llm",
        manifest: include_str!("../templates/prompt-llm/template.json"),
        json_handler: include_bytes!("../templates/prompt-llm/json_schema/handler.py"),
        arrow_handler: include_bytes!("../templates/prompt-llm/arrow/handler.py"),
    },
];

#[derive(Deserialize)]
struct Manifest {
    label: String,
    description: String,
    timeout: String,
    #[serde(default)]
    env: HashMap<String, String>,
    #[serde(default)]
    secrets: Vec<String>,
    contract: ManifestContracts,
}

#[derive(Deserialize)]
struct ManifestContracts {
    json_schema: ManifestJsonSchema,
    arrow: ManifestArrow,
}

#[derive(Deserialize)]
struct ManifestJsonSchema {
    input: Map<String, Value>,
    output: Map<String, Value>,
}

#[derive(Deserialize)]
struct ManifestArrow {
    input: Vec<ArrowFieldDef>,
    output: Vec<ArrowFieldDef>,
}

#[derive(Deserialize)]
struct ArrowFieldDef {
    name: String,
    #[serde(rename = "type")]
    field_type: String,
    #[serde(default)]
    nullable: bool,
}

/// Lists all built-in function templates in ID order.
pub fn list() -> Result<Vec<Template>> {
    let mut out = Vec::with_capacity(EMBEDDED.len());
    for entry in EMBEDDED {
        out.push(load(entry)?);
    }
    Ok(out)
}

fn load(entry: &EmbeddedTemplate) -> Result<Template> {
    let err = |msg: String| TemplatesError::InvalidTemplate {
        id: entry.id.to_string(),
        message: msg,
    };
    let m: Manifest = serde_json::from_str(entry.manifest).map_err(|e| err(e.to_string()))?;
    let timeout_ms = parse_duration_ms(&m.timeout).map_err(&err)?;

    let json_contract = Contract {
        kind: Some(ContractKind::JsonSchema(JsonSchemaContract {
            input: Some(json_map_to_proto_struct(&m.contract.json_schema.input)),
            output: Some(json_map_to_proto_struct(&m.contract.json_schema.output)),
        })),
    };
    let json_source = build_source(entry.json_handler, json_contract);

    let arrow_in = arrow_schema_bytes(&m.contract.arrow.input).map_err(&err)?;
    let arrow_out = arrow_schema_bytes(&m.contract.arrow.output).map_err(&err)?;
    let arrow_contract = Contract {
        kind: Some(ContractKind::Arrow(ArrowContract {
            input_schema: arrow_in,
            output_schema: arrow_out,
        })),
    };
    let arrow_source = build_source(entry.arrow_handler, arrow_contract);

    Ok(Template {
        id: entry.id.to_string(),
        label: m.label,
        description: m.description,
        runtime: RUNTIME.to_string(),
        json_schema: Some(json_source),
        arrow: Some(arrow_source),
        env: m.env,
        secrets: m.secrets,
        network: Network::Egress as i32,
        dark_lockup_url: format!("{LOCKUP_URL}-dark.svg"),
        light_lockup_url: format!("{LOCKUP_URL}-light.svg"),
        timeout_ms,
        retries: RETRIES,
    })
}

fn build_source(handler: &[u8], contract: Contract) -> TemplateSource {
    TemplateSource {
        files: vec![SourceFile {
            path: HANDLER_PATH.to_string(),
            content: handler.to_vec(),
            size: i64::try_from(handler.len()).unwrap_or(0),
        }],
        contract: Some(contract),
    }
}

fn arrow_schema_bytes(fields: &[ArrowFieldDef]) -> std::result::Result<Vec<u8>, String> {
    let mut arrow_fields = Vec::with_capacity(fields.len());
    for f in fields {
        let dt = parse_arrow_type(&f.field_type).map_err(|e| format!("field {}: {e}", f.name))?;
        arrow_fields.push(Field::new(&f.name, dt, f.nullable));
    }
    let schema = Schema::new(arrow_fields);
    let mut buf = Vec::new();
    let mut writer = StreamWriter::try_new(&mut buf, &schema).map_err(|e| e.to_string())?;
    writer.finish().map_err(|e| e.to_string())?;
    Ok(buf)
}

fn parse_arrow_type(token: &str) -> std::result::Result<DataType, String> {
    if let Some(inner) = token
        .strip_prefix("list<")
        .and_then(|s| s.strip_suffix('>'))
    {
        let item_dt = parse_arrow_type(inner)?;
        return Ok(DataType::List(Arc::new(Field::new("item", item_dt, true))));
    }
    if let Some(rest) = token.strip_prefix("fixed_size_list<")
        && let Some((inner, size_part)) = rest.rsplit_once(">[")
        && let Some(size_str) = size_part.strip_suffix(']')
    {
        let item_dt = parse_arrow_type(inner)?;
        let size: i32 = size_str
            .parse()
            .map_err(|e| format!("invalid fixed_size_list size {size_str:?}: {e}"))?;
        return Ok(DataType::FixedSizeList(
            Arc::new(Field::new("item", item_dt, true)),
            size,
        ));
    }
    match token {
        "utf8" => Ok(DataType::Utf8),
        "bool" => Ok(DataType::Boolean),
        "int32" => Ok(DataType::Int32),
        "int64" => Ok(DataType::Int64),
        "float32" => Ok(DataType::Float32),
        "float64" => Ok(DataType::Float64),
        other => Err(format!("unsupported arrow type {other:?}")),
    }
}

fn parse_duration_ms(s: &str) -> std::result::Result<i64, String> {
    let trimmed = s.trim();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        return ms.parse::<i64>().map_err(|e| format!("timeout: {e}"));
    }
    if let Some(sec) = trimmed.strip_suffix('s') {
        let v: f64 = sec.parse().map_err(|e| format!("timeout: {e}"))?;
        return Ok((v * 1000.0) as i64);
    }
    if let Some(min) = trimmed.strip_suffix('m') {
        let v: f64 = min.parse().map_err(|e| format!("timeout: {e}"))?;
        return Ok((v * 60_000.0) as i64);
    }
    if let Some(hr) = trimmed.strip_suffix('h') {
        let v: f64 = hr.parse().map_err(|e| format!("timeout: {e}"))?;
        return Ok((v * 3_600_000.0) as i64);
    }
    Err(format!("timeout: unsupported duration {s:?}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_templates_compile() {
        let templates = list().unwrap();
        assert_eq!(templates.len(), 4);
        let known_runtimes: HashSet<&str> = alchemy_runtimes::ALL.iter().map(|r| r.id).collect();

        for tmpl in &templates {
            assert!(
                known_runtimes.contains(tmpl.runtime.as_str()),
                "{}: unknown runtime {}",
                tmpl.id,
                tmpl.runtime
            );
            for source in [tmpl.json_schema.as_ref(), tmpl.arrow.as_ref()] {
                let source = source.expect("template source present");
                assert!(
                    !source.files.is_empty(),
                    "{}: contract kind has no handler",
                    tmpl.id
                );
                alchemy_contract::compile(source.contract.as_ref())
                    .unwrap_or_else(|e| panic!("{}: {e}", tmpl.id));
            }
        }
    }
}
