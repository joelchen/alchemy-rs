//! JSON Schema Draft 2020-12 contract compilation and validation with external `$ref` blocking.

use std::collections::HashSet;

use alchemy_proto::functions::v1::{
    ContractViolation, JsonSchemaContract as ProtoJsonSchemaContract,
};
use alchemy_proto::proto_struct_to_json_map;
use regex::Regex;
use serde_json::{Map, Value};

use crate::{Contract, ContractError, Input, Result, ValidationResult, violation};

#[derive(Debug, Clone)]
pub struct JsonSchemaContract {
    input: CompiledSchema,
    output: CompiledSchema,
}

#[derive(Debug, Clone)]
struct CompiledSchema {
    root: Value,
}

pub fn compile_json_schema(c: &ProtoJsonSchemaContract) -> Result<JsonSchemaContract> {
    let input = compile_schema(c.input.as_ref())
        .map_err(|e| ContractError::InvalidSchema(format!("json_schema.input: {e}")))?;
    let output = compile_schema(c.output.as_ref())
        .map_err(|e| ContractError::InvalidSchema(format!("json_schema.output: {e}")))?;
    Ok(JsonSchemaContract { input, output })
}

fn compile_schema(
    doc: Option<&pbjson_types::Struct>,
) -> std::result::Result<CompiledSchema, String> {
    let Some(doc) = doc else {
        return Err("schema is required".to_string());
    };
    let map = proto_struct_to_json_map(Some(doc));
    let root = Value::Object(map);
    validate_schema_node(&root, &root, "")?;
    Ok(CompiledSchema { root })
}

/// Recursively verifies the schema document is valid Draft 2020-12 and contains no external `$ref`s.
fn validate_schema_node(
    root: &Value,
    node: &Value,
    schema_path: &str,
) -> std::result::Result<(), String> {
    let Value::Object(obj) = node else {
        return Ok(());
    };

    if let Some(r) = obj.get("$ref") {
        let Some(ref_str) = r.as_str() else {
            return Err(format!("{schema_path}/$ref must be a string"));
        };
        if let Some(pointer) = ref_str
            .strip_prefix('#')
            .or_else(|| ref_str.strip_prefix("mem:///schema.json#"))
        {
            if !pointer.is_empty() && !pointer.starts_with('/') {
                return Err(format!("invalid local $ref {ref_str:?}"));
            }
            if root.pointer(pointer).is_none() {
                return Err(format!("unresolved $ref {ref_str:?}"));
            }
        } else {
            return Err(format!("external $ref {ref_str:?} is not allowed"));
        }
    }

    if let Some(t) = obj.get("type") {
        match t {
            Value::String(s) => check_type_name(s)?,
            Value::Array(arr) => {
                if arr.is_empty() {
                    return Err("type array must not be empty".to_string());
                }
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err("type array elements must be strings".to_string());
                    };
                    check_type_name(s)?;
                }
            }
            _ => return Err("type must be a string or array of strings".to_string()),
        }
    }

    if let Some(pat) = obj.get("pattern") {
        let Some(p) = pat.as_str() else {
            return Err("pattern must be a string".to_string());
        };
        Regex::new(p).map_err(|e| format!("invalid pattern {p:?}: {e}"))?;
    }

    if let Some(req) = obj.get("required") {
        let Some(arr) = req.as_array() else {
            return Err("required must be an array".to_string());
        };
        for item in arr {
            if !item.is_string() {
                return Err("required elements must be strings".to_string());
            }
        }
    }

    for map_key in ["properties", "$defs", "definitions", "patternProperties"] {
        if let Some(Value::Object(props)) = obj.get(map_key) {
            for (k, sub) in props {
                let p = format!("{schema_path}/{map_key}/{}", escape_pointer(k));
                validate_schema_node(root, sub, &p)?;
            }
        }
    }

    for single_key in ["items", "additionalProperties", "not", "if", "then", "else"] {
        if let Some(sub) = obj.get(single_key) {
            let p = format!("{schema_path}/{single_key}");
            validate_schema_node(root, sub, &p)?;
        }
    }

    for list_key in ["allOf", "anyOf", "oneOf", "prefixItems"] {
        if let Some(Value::Array(arr)) = obj.get(list_key) {
            for (idx, sub) in arr.iter().enumerate() {
                let p = format!("{schema_path}/{list_key}/{idx}");
                validate_schema_node(root, sub, &p)?;
            }
        }
    }

    Ok(())
}

fn check_type_name(s: &str) -> std::result::Result<(), String> {
    match s {
        "null" | "boolean" | "object" | "array" | "number" | "integer" | "string" => Ok(()),
        other => Err(format!("unknown JSON Schema type {other:?}")),
    }
}

impl Contract for JsonSchemaContract {
    fn encode_input(&self, input: &[u8]) -> Result<ValidationResult<Input>> {
        let v: Value = match serde_json::from_slice(input) {
            Ok(v) => v,
            Err(e) => {
                return Ok((
                    None,
                    vec![violation("", "", format!("input is not a JSON value: {e}"))],
                ));
            }
        };
        let mut violations = Vec::new();
        validate_value(
            &self.input.root,
            &self.input.root,
            &v,
            "",
            "",
            &mut violations,
            0,
        );
        if !violations.is_empty() {
            return Ok((None, violations));
        }
        Ok((
            Some(Input {
                wire: input.to_vec(),
                rows: -1,
            }),
            Vec::new(),
        ))
    }

    fn decode_output(&self, _input: &Input, output: &[u8]) -> Result<ValidationResult<Vec<u8>>> {
        let v: Value = match serde_json::from_slice(output) {
            Ok(v) => v,
            Err(e) => {
                return Ok((
                    None,
                    vec![violation(
                        "",
                        "",
                        format!("output is not a JSON value: {e}"),
                    )],
                ));
            }
        };
        let mut violations = Vec::new();
        validate_value(
            &self.output.root,
            &self.output.root,
            &v,
            "",
            "",
            &mut violations,
            0,
        );
        if !violations.is_empty() {
            return Ok((None, violations));
        }
        Ok((Some(output.to_vec()), Vec::new()))
    }
}

fn validate_value(
    root: &Value,
    schema: &Value,
    instance: &Value,
    instance_path: &str,
    schema_path: &str,
    violations: &mut Vec<ContractViolation>,
    depth: usize,
) {
    if depth > 64 {
        return;
    }
    match schema {
        Value::Bool(true) => {}
        Value::Bool(false) => {
            violations.push(violation(
                instance_path,
                schema_path,
                "false schema rejects all values",
            ));
        }
        Value::Object(obj) => {
            validate_object_schema(
                root,
                obj,
                instance,
                instance_path,
                schema_path,
                violations,
                depth,
            );
        }
        _ => {}
    }
}

fn validate_object_schema(
    root: &Value,
    obj: &Map<String, Value>,
    instance: &Value,
    instance_path: &str,
    schema_path: &str,
    violations: &mut Vec<ContractViolation>,
    depth: usize,
) {
    if let Some(Value::String(ref_str)) = obj.get("$ref")
        && let Some(pointer) = ref_str
            .strip_prefix('#')
            .or_else(|| ref_str.strip_prefix("mem:///schema.json#"))
        && let Some(target) = root.pointer(pointer)
    {
        validate_value(
            root,
            target,
            instance,
            instance_path,
            pointer,
            violations,
            depth + 1,
        );
    }

    if let Some(t) = obj.get("type") {
        let matches = match t {
            Value::String(s) => value_matches_type(instance, s),
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|s| value_matches_type(instance, s)),
            _ => true,
        };
        if !matches {
            violations.push(violation(
                instance_path,
                format!("{schema_path}/type"),
                format!("expected type {t}, got {}", value_type_name(instance)),
            ));
            return;
        }
    }

    if let Some(const_val) = obj.get("const")
        && !values_equal(instance, const_val)
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/const"),
            format!("value must be {const_val}"),
        ));
    }

    if let Some(Value::Array(enum_vals)) = obj.get("enum")
        && !enum_vals.iter().any(|v| values_equal(v, instance))
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/enum"),
            format!("value must be one of {enum_vals:?}"),
        ));
    }

    match instance {
        Value::String(s) => validate_string(obj, s, instance_path, schema_path, violations),
        Value::Number(n) => {
            if let Some(val) = n.as_f64() {
                validate_number(obj, val, instance_path, schema_path, violations);
            }
        }
        Value::Array(arr) => {
            validate_array(
                root,
                obj,
                arr,
                instance_path,
                schema_path,
                violations,
                depth,
            );
        }
        Value::Object(inst_obj) => {
            validate_object(
                root,
                obj,
                inst_obj,
                instance_path,
                schema_path,
                violations,
                depth,
            );
        }
        _ => {}
    }

    if let Some(Value::Array(all_of)) = obj.get("allOf") {
        for (i, sub) in all_of.iter().enumerate() {
            validate_value(
                root,
                sub,
                instance,
                instance_path,
                &format!("{schema_path}/allOf/{i}"),
                violations,
                depth + 1,
            );
        }
    }

    if let Some(Value::Array(any_of)) = obj.get("anyOf") {
        let any_ok = any_of.iter().enumerate().any(|(i, sub)| {
            let mut sub_v = Vec::new();
            validate_value(
                root,
                sub,
                instance,
                instance_path,
                &format!("{schema_path}/anyOf/{i}"),
                &mut sub_v,
                depth + 1,
            );
            sub_v.is_empty()
        });
        if !any_ok {
            violations.push(violation(
                instance_path,
                format!("{schema_path}/anyOf"),
                "value does not match any subschema in anyOf",
            ));
        }
    }

    if let Some(Value::Array(one_of)) = obj.get("oneOf") {
        let count = one_of
            .iter()
            .enumerate()
            .filter(|(i, sub)| {
                let mut sub_v = Vec::new();
                validate_value(
                    root,
                    sub,
                    instance,
                    instance_path,
                    &format!("{schema_path}/oneOf/{i}"),
                    &mut sub_v,
                    depth + 1,
                );
                sub_v.is_empty()
            })
            .count();
        if count != 1 {
            violations.push(violation(
                instance_path,
                format!("{schema_path}/oneOf"),
                format!("value matched {count} subschemas in oneOf, want 1"),
            ));
        }
    }

    if let Some(not_schema) = obj.get("not") {
        let mut sub_v = Vec::new();
        validate_value(
            root,
            not_schema,
            instance,
            instance_path,
            &format!("{schema_path}/not"),
            &mut sub_v,
            depth + 1,
        );
        if sub_v.is_empty() {
            violations.push(violation(
                instance_path,
                format!("{schema_path}/not"),
                "value must not match subschema in not",
            ));
        }
    }
}

fn validate_string(
    obj: &Map<String, Value>,
    s: &str,
    instance_path: &str,
    schema_path: &str,
    violations: &mut Vec<ContractViolation>,
) {
    let char_count = s.chars().count();
    if let Some(min_len) = obj.get("minLength").and_then(as_non_negative_usize)
        && char_count < min_len
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/minLength"),
            format!("length must be >= {min_len}, but got {char_count}"),
        ));
    }
    if let Some(max_len) = obj.get("maxLength").and_then(as_non_negative_usize)
        && char_count > max_len
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/maxLength"),
            format!("length must be <= {max_len}, but got {char_count}"),
        ));
    }
    if let Some(pat_str) = obj.get("pattern").and_then(Value::as_str)
        && let Ok(re) = Regex::new(pat_str)
        && !re.is_match(s)
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/pattern"),
            format!("does not match pattern {pat_str:?}"),
        ));
    }
}

fn validate_number(
    obj: &Map<String, Value>,
    val: f64,
    instance_path: &str,
    schema_path: &str,
    violations: &mut Vec<ContractViolation>,
) {
    if let Some(min_val) = obj.get("minimum").and_then(Value::as_f64)
        && val < min_val
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/minimum"),
            format!("must be >= {min_val} but found {val}"),
        ));
    }
    if let Some(max_val) = obj.get("maximum").and_then(Value::as_f64)
        && val > max_val
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/maximum"),
            format!("must be <= {max_val} but found {val}"),
        ));
    }
    if let Some(ex_min) = obj.get("exclusiveMinimum").and_then(Value::as_f64)
        && val <= ex_min
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/exclusiveMinimum"),
            format!("must be > {ex_min} but found {val}"),
        ));
    }
    if let Some(ex_max) = obj.get("exclusiveMaximum").and_then(Value::as_f64)
        && val >= ex_max
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/exclusiveMaximum"),
            format!("must be < {ex_max} but found {val}"),
        ));
    }
}

fn validate_array(
    root: &Value,
    obj: &Map<String, Value>,
    arr: &[Value],
    instance_path: &str,
    schema_path: &str,
    violations: &mut Vec<ContractViolation>,
    depth: usize,
) {
    if let Some(min_items) = obj.get("minItems").and_then(as_non_negative_usize)
        && arr.len() < min_items
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/minItems"),
            format!(
                "minimum {min_items} items required, but found {}",
                arr.len()
            ),
        ));
    }
    if let Some(max_items) = obj.get("maxItems").and_then(as_non_negative_usize)
        && arr.len() > max_items
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/maxItems"),
            format!("maximum {max_items} items allowed, but found {}", arr.len()),
        ));
    }
    if obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
        for i in 0..arr.len() {
            for j in (i + 1)..arr.len() {
                if arr[i] == arr[j] {
                    violations.push(violation(
                        instance_path,
                        format!("{schema_path}/uniqueItems"),
                        format!("items at index {i} and {j} are equal"),
                    ));
                }
            }
        }
    }
    let mut prefix_len = 0;
    if let Some(Value::Array(prefix_items)) = obj.get("prefixItems") {
        prefix_len = prefix_items.len();
        for (idx, sub) in prefix_items.iter().enumerate() {
            if let Some(item) = arr.get(idx) {
                validate_value(
                    root,
                    sub,
                    item,
                    &format!("{instance_path}/{idx}"),
                    &format!("{schema_path}/prefixItems/{idx}"),
                    violations,
                    depth + 1,
                );
            }
        }
    }
    if let Some(items_schema) = obj.get("items") {
        let start = if obj.contains_key("prefixItems") {
            prefix_len
        } else {
            0
        };
        for (idx, item) in arr.iter().enumerate().skip(start) {
            validate_value(
                root,
                items_schema,
                item,
                &format!("{instance_path}/{idx}"),
                &format!("{schema_path}/items"),
                violations,
                depth + 1,
            );
        }
    }
}

fn validate_object(
    root: &Value,
    obj: &Map<String, Value>,
    inst_obj: &Map<String, Value>,
    instance_path: &str,
    schema_path: &str,
    violations: &mut Vec<ContractViolation>,
    depth: usize,
) {
    if let Some(min_props) = obj.get("minProperties").and_then(as_non_negative_usize)
        && inst_obj.len() < min_props
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/minProperties"),
            format!(
                "minimum {min_props} properties required, but found {}",
                inst_obj.len()
            ),
        ));
    }
    if let Some(max_props) = obj.get("maxProperties").and_then(as_non_negative_usize)
        && inst_obj.len() > max_props
    {
        violations.push(violation(
            instance_path,
            format!("{schema_path}/maxProperties"),
            format!(
                "maximum {max_props} properties allowed, but found {}",
                inst_obj.len()
            ),
        ));
    }

    if let Some(Value::Array(req)) = obj.get("required") {
        let missing: Vec<&str> = req
            .iter()
            .filter_map(Value::as_str)
            .filter(|&k| !inst_obj.contains_key(k))
            .collect();
        if !missing.is_empty() {
            violations.push(violation(
                instance_path,
                format!("{schema_path}/required"),
                format!("missing properties: {missing:?}"),
            ));
        }
    }

    let mut known_props = HashSet::new();
    if let Some(Value::Object(props)) = obj.get("properties") {
        for (prop_name, prop_schema) in props {
            known_props.insert(prop_name.as_str());
            if let Some(prop_val) = inst_obj.get(prop_name) {
                let child_inst = format!("{instance_path}/{}", escape_pointer(prop_name));
                let child_schema =
                    format!("{schema_path}/properties/{}", escape_pointer(prop_name));
                validate_value(
                    root,
                    prop_schema,
                    prop_val,
                    &child_inst,
                    &child_schema,
                    violations,
                    depth + 1,
                );
            }
        }
    }

    if let Some(add_props) = obj.get("additionalProperties") {
        for (k, v) in inst_obj {
            if !known_props.contains(k.as_str()) {
                match add_props {
                    Value::Bool(false) => {
                        violations.push(violation(
                            instance_path,
                            format!("{schema_path}/additionalProperties"),
                            format!("additional property {k:?} not allowed"),
                        ));
                    }
                    Value::Object(_) => {
                        let child_inst = format!("{instance_path}/{}", escape_pointer(k));
                        let child_schema = format!("{schema_path}/additionalProperties");
                        validate_value(
                            root,
                            add_props,
                            v,
                            &child_inst,
                            &child_schema,
                            violations,
                            depth + 1,
                        );
                    }
                    _ => {}
                }
            }
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn as_non_negative_usize(v: &Value) -> Option<usize> {
    if let Some(u) = v.as_u64() {
        return usize::try_from(u).ok();
    }
    if let Some(f) = v.as_f64()
        && f >= 0.0
        && f.fract() == 0.0
    {
        return Some(f as usize);
    }
    None
}

fn values_equal(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    if let (Some(fa), Some(fb)) = (a.as_f64(), b.as_f64()) {
        return (fa - fb).abs() < f64::EPSILON;
    }
    false
}

fn value_matches_type(v: &Value, want: &str) -> bool {
    match want {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => match v {
            Value::Number(n) => {
                n.is_i64()
                    || n.is_u64()
                    || n.as_f64()
                        .is_some_and(|f| f.fract() == 0.0 && f.is_finite())
            }
            _ => false,
        },
        _ => false,
    }
}

const fn value_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn escape_pointer(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use alchemy_proto::json_map_to_proto_struct;
    use serde_json::json;

    fn proto_struct(val: Value) -> pbjson_types::Struct {
        let Value::Object(map) = val else {
            panic!("expected object");
        };
        json_map_to_proto_struct(&map)
    }

    #[test]
    fn test_json_schema_validation_and_external_refs() {
        let schema_in = proto_struct(json!({
            "type": "object",
            "properties": {
                "subject": { "type": "string", "minLength": 1 },
                "count": { "type": ["integer", "null"], "minimum": 0 }
            },
            "required": ["subject"],
            "additionalProperties": false
        }));
        let schema_out = proto_struct(json!({
            "type": "object",
            "$defs": {
                "team": { "enum": ["billing", "support", "sales", null] }
            },
            "properties": {
                "urgent": { "type": "boolean" },
                "team": { "$ref": "#/$defs/team" }
            },
            "required": ["urgent", "team"]
        }));

        let contract = compile_json_schema(&ProtoJsonSchemaContract {
            input: Some(schema_in.clone()),
            output: Some(schema_out),
        })
        .unwrap();

        let (ok_in, violations) = contract
            .encode_input(br#"{"subject": "Hello", "count": 3}"#)
            .unwrap();
        assert!(violations.is_empty());
        let ok_in = ok_in.unwrap();
        assert_eq!(ok_in.rows, -1);

        let (bad_in, violations) = contract
            .encode_input(br#"{"subject": "", "extra": 1}"#)
            .unwrap();
        assert!(bad_in.is_none());
        assert_eq!(violations.len(), 2);
        assert_eq!(violations[0].instance_path, "/subject");
        assert_eq!(violations[0].schema_path, "/properties/subject/minLength");

        let (ok_out, violations) = contract
            .decode_output(&ok_in, br#"{"urgent": true, "team": "support"}"#)
            .unwrap();
        assert!(violations.is_empty());
        assert!(ok_out.is_some());

        let (bad_out, violations) = contract
            .decode_output(&ok_in, br#"{"urgent": true, "team": "unknown"}"#)
            .unwrap();
        assert!(bad_out.is_none());
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].instance_path, "/team");

        let ext_ref = proto_struct(json!({
            "$ref": "https://example.com/schema.json"
        }));
        let err = compile_json_schema(&ProtoJsonSchemaContract {
            input: Some(ext_ref),
            output: Some(schema_in),
        })
        .unwrap_err();
        assert!(err.to_string().contains("external $ref"));
    }
}
