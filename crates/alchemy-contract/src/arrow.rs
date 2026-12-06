//! Apache Arrow IPC stream contract compilation and enforcement.

use std::io::Cursor;
use std::sync::Arc;

use alchemy_proto::functions::v1::{ArrowContract as ProtoArrowContract, ContractViolation};
use arrow_ipc::reader::StreamReader;
use arrow_schema::{DataType, Field, Schema};

use crate::{Contract, ContractError, Input, Result, ValidationResult, violation};

pub const EXTENSION_NAME_KEY: &str = "ARROW:extension:name";

#[derive(Debug, Clone)]
pub struct ArrowContract {
    input: Arc<Schema>,
    output: Arc<Schema>,
}

pub fn compile_arrow(c: &ProtoArrowContract) -> Result<ArrowContract> {
    let input = parse_schema(&c.input_schema)
        .map_err(|e| ContractError::InvalidSchema(format!("arrow.input_schema: {e}")))?;
    let output = parse_schema(&c.output_schema)
        .map_err(|e| ContractError::InvalidSchema(format!("arrow.output_schema: {e}")))?;
    Ok(ArrowContract { input, output })
}

fn parse_schema(raw: &[u8]) -> std::result::Result<Arc<Schema>, String> {
    if raw.is_empty() {
        return Err("schema is required".to_string());
    }
    let reader = StreamReader::try_new(Cursor::new(raw), None)
        .map_err(|e| format!("not an Arrow IPC schema: {e}"))?;
    let schema = reader.schema();
    if schema.fields().is_empty() {
        return Err("schema has no fields".to_string());
    }
    Ok(schema)
}

impl Contract for ArrowContract {
    fn encode_input(&self, input: &[u8]) -> Result<ValidationResult<Input>> {
        match read_batch(input, &self.input, "input") {
            Ok(rows) => Ok((
                Some(Input {
                    wire: input.to_vec(),
                    rows,
                }),
                Vec::new(),
            )),
            Err(violations) => Ok((None, violations)),
        }
    }

    fn decode_output(&self, input: &Input, output: &[u8]) -> Result<ValidationResult<Vec<u8>>> {
        let rows = match read_batch(output, &self.output, "output") {
            Ok(r) => r,
            Err(violations) => return Ok((None, violations)),
        };
        if rows != input.rows {
            return Ok((
                None,
                vec![violation(
                    "",
                    "rows",
                    format!(
                        "output has {rows} rows; the input had {} and the output must be row-aligned",
                        input.rows
                    ),
                )],
            ));
        }
        Ok((Some(output.to_vec()), Vec::new()))
    }
}

fn read_batch(
    raw: &[u8],
    want: &Schema,
    side: &str,
) -> std::result::Result<i64, Vec<ContractViolation>> {
    let mut reader = StreamReader::try_new(Cursor::new(raw), None).map_err(|e| {
        vec![violation(
            "",
            "",
            format!("{side} is not an Arrow IPC stream: {e}"),
        )]
    })?;

    let got_schema = reader.schema();
    let violations = match_schema(&got_schema, want);
    if !violations.is_empty() {
        return Err(violations);
    }

    let first = match reader.next() {
        Some(Ok(batch)) => batch,
        Some(Err(e)) => return Err(vec![violation("", "", format!("{side}: {e}"))]),
        None => {
            return Err(vec![violation(
                "",
                "",
                format!("{side} stream holds no record batch"),
            )]);
        }
    };
    let rows = i64::try_from(first.num_rows()).unwrap_or(0);

    match reader.next() {
        Some(Ok(_)) => {
            return Err(vec![violation(
                "",
                "",
                format!("{side} stream holds more than one record batch"),
            )]);
        }
        Some(Err(e)) => return Err(vec![violation("", "", format!("{side}: {e}"))]),
        None => {}
    }

    Ok(rows)
}

/// Compares `got` against `want` field by field: names and types must match,
/// and a nullable column is only allowed where the contract allows nulls.
/// Metadata is ignored except canonical extension type names (`ARROW:extension:name`).
#[must_use]
pub fn match_schema(got: &Schema, want: &Schema) -> Vec<ContractViolation> {
    let mut violations = Vec::new();
    let got_fields = got.fields();
    let want_fields = want.fields();
    if got_fields.len() != want_fields.len() {
        violations.push(violation(
            "",
            "fields",
            format!(
                "schema has {} fields, want {}",
                got_fields.len(),
                want_fields.len()
            ),
        ));
    }
    let common = got_fields.len().min(want_fields.len());
    for i in 0..common {
        let g = &got_fields[i];
        let w = &want_fields[i];
        let path = format!("/{}", w.name());
        if g.name() != w.name() {
            violations.push(violation(
                path,
                "name",
                format!("field {i} is named {:?}, want {:?}", g.name(), w.name()),
            ));
        } else if !field_type_equal(g, w) {
            violations.push(violation(
                path,
                "type",
                format!(
                    "field {:?} has type {}, want {}",
                    w.name(),
                    field_type(g),
                    field_type(w)
                ),
            ));
        } else if g.is_nullable() && !w.is_nullable() {
            violations.push(violation(
                path,
                "nullable",
                format!(
                    "field {:?} is nullable, but the contract does not allow nulls",
                    w.name()
                ),
            ));
        }
    }
    violations
}

#[must_use]
pub fn extension_name(f: &Field) -> &str {
    f.metadata()
        .get(EXTENSION_NAME_KEY)
        .map(String::as_str)
        .unwrap_or("")
}

/// Formats `f`'s type (matching Go Arrow's type string conventions), or its extension type when present.
#[must_use]
pub fn field_type(f: &Field) -> String {
    let ext = extension_name(f);
    if !ext.is_empty() {
        return format!("{ext}<{}>", data_type_name(f.data_type()));
    }
    match f.data_type() {
        DataType::FixedSizeList(elem, len) => {
            format!("fixed_size_list<{}>[{len}]", field_type(elem))
        }
        DataType::List(elem) => format!("list<{}>", field_type(elem)),
        DataType::LargeList(elem) => format!("large_list<{}>", field_type(elem)),
        other => data_type_name(other),
    }
}

fn data_type_name(dt: &DataType) -> String {
    match dt {
        DataType::Utf8 => "utf8".to_string(),
        DataType::LargeUtf8 => "large_utf8".to_string(),
        DataType::Boolean => "bool".to_string(),
        DataType::Int8 => "int8".to_string(),
        DataType::Int16 => "int16".to_string(),
        DataType::Int32 => "int32".to_string(),
        DataType::Int64 => "int64".to_string(),
        DataType::UInt8 => "uint8".to_string(),
        DataType::UInt16 => "uint16".to_string(),
        DataType::UInt32 => "uint32".to_string(),
        DataType::UInt64 => "uint64".to_string(),
        DataType::Float16 => "float16".to_string(),
        DataType::Float32 => "float32".to_string(),
        DataType::Float64 => "float64".to_string(),
        DataType::Binary => "binary".to_string(),
        DataType::FixedSizeBinary(w) => format!("fixed_size_binary[{w}]"),
        other => other.to_string(),
    }
}

/// Compares field types structurally, extension names included.
/// For list-like types, child field names and child nullability are ignored.
#[must_use]
pub fn field_type_equal(a: &Field, b: &Field) -> bool {
    if extension_name(a) != extension_name(b) {
        return false;
    }
    match (a.data_type(), b.data_type()) {
        (DataType::FixedSizeList(elem_a, len_a), DataType::FixedSizeList(elem_b, len_b)) => {
            len_a == len_b && field_type_equal(elem_a, elem_b)
        }
        (DataType::List(elem_a), DataType::List(elem_b))
        | (DataType::LargeList(elem_a), DataType::LargeList(elem_b)) => {
            field_type_equal(elem_a, elem_b)
        }
        (dt_a, dt_b) => dt_a == dt_b,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use arrow_array::{Int64Array, RecordBatch, StringArray};
    use arrow_ipc::writer::StreamWriter;
    use std::collections::HashMap;

    fn extension_field(name: &str, dt: DataType, extension: &str) -> Field {
        let mut f = Field::new(name, dt, false);
        if !extension.is_empty() {
            let mut meta = HashMap::new();
            meta.insert(EXTENSION_NAME_KEY.to_string(), extension.to_string());
            f.set_metadata(meta);
        }
        f
    }

    #[test]
    fn test_match_schema_extensions() {
        let uuid_dt = DataType::FixedSizeBinary(16);
        let json_list =
            |ext: &str| DataType::List(Arc::new(extension_field("item", DataType::Utf8, ext)));

        let cases = [
            (
                "json matches json",
                extension_field("a", DataType::Utf8, "arrow.json"),
                extension_field("a", DataType::Utf8, "arrow.json"),
                true,
            ),
            (
                "utf8 is not json",
                extension_field("a", DataType::Utf8, ""),
                extension_field("a", DataType::Utf8, "arrow.json"),
                false,
            ),
            (
                "json is not utf8",
                extension_field("a", DataType::Utf8, "arrow.json"),
                extension_field("a", DataType::Utf8, ""),
                false,
            ),
            (
                "uuid matches uuid",
                extension_field("a", uuid_dt.clone(), "arrow.uuid"),
                extension_field("a", uuid_dt.clone(), "arrow.uuid"),
                true,
            ),
            (
                "binary is not uuid",
                extension_field("a", uuid_dt.clone(), ""),
                extension_field("a", uuid_dt, "arrow.uuid"),
                false,
            ),
            (
                "list of json matches",
                extension_field("a", json_list("arrow.json"), ""),
                extension_field("a", json_list("arrow.json"), ""),
                true,
            ),
            (
                "list of utf8 is not list of json",
                extension_field("a", json_list(""), ""),
                extension_field("a", json_list("arrow.json"), ""),
                false,
            ),
        ];

        for (name, got, want, expected_ok) in cases {
            let got_schema = Schema::new(vec![got]);
            let want_schema = Schema::new(vec![want]);
            let violations = match_schema(&got_schema, &want_schema);
            assert_eq!(
                violations.is_empty(),
                expected_ok,
                "case {name}: violations = {violations:?}"
            );
        }
    }

    #[test]
    fn test_field_type_names_nested_extensions() {
        let f = Field::new(
            "tags",
            DataType::List(Arc::new(extension_field(
                "item",
                DataType::Utf8,
                "arrow.json",
            ))),
            false,
        );
        assert_eq!(field_type(&f), "list<arrow.json<utf8>>");
    }

    fn serialize_schema(schema: &Schema) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut writer = StreamWriter::try_new(&mut buf, schema).unwrap();
        writer.finish().unwrap();
        buf
    }

    fn serialize_batch(batch: &RecordBatch) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut writer = StreamWriter::try_new(&mut buf, batch.schema_ref()).unwrap();
        writer.write(batch).unwrap();
        writer.finish().unwrap();
        buf
    }

    #[test]
    fn test_arrow_contract_encode_and_decode_row_alignment() {
        let in_schema = Arc::new(Schema::new(vec![Field::new("text", DataType::Utf8, false)]));
        let out_schema = Arc::new(Schema::new(vec![Field::new("len", DataType::Int64, false)]));

        let contract = compile_arrow(&ProtoArrowContract {
            input_schema: serialize_schema(&in_schema),
            output_schema: serialize_schema(&out_schema),
        })
        .unwrap();

        let in_batch = RecordBatch::try_new(
            in_schema,
            vec![Arc::new(StringArray::from(vec!["hello", "world"]))],
        )
        .unwrap();
        let in_bytes = serialize_batch(&in_batch);

        let (checked_in, violations) = contract.encode_input(&in_bytes).unwrap();
        assert!(violations.is_empty());
        let checked_in = checked_in.unwrap();
        assert_eq!(checked_in.rows, 2);

        let out_ok = RecordBatch::try_new(
            out_schema.clone(),
            vec![Arc::new(Int64Array::from(vec![5, 5]))],
        )
        .unwrap();
        let (decoded, violations) = contract
            .decode_output(&checked_in, &serialize_batch(&out_ok))
            .unwrap();
        assert!(violations.is_empty());
        assert!(decoded.is_some());

        let out_misaligned =
            RecordBatch::try_new(out_schema, vec![Arc::new(Int64Array::from(vec![5]))]).unwrap();
        let (decoded, violations) = contract
            .decode_output(&checked_in, &serialize_batch(&out_misaligned))
            .unwrap();
        assert!(decoded.is_none());
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].schema_path, "rows");
    }
}
