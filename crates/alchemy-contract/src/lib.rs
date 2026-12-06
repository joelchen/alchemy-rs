//! Package `alchemy-contract` compiles and enforces a function version's I/O boundary
//! (JSON Schema Draft 2020-12 or Apache Arrow IPC stream).

pub mod arrow;
pub mod jsonschema;

use std::sync::Arc;

use alchemy_proto::functions::v1::{
    Contract as ProtoContract, ContractViolation, contract::Kind as ContractKind,
};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContractError {
    #[error("contract is required")]
    Required,
    #[error("{0}")]
    InvalidSchema(String),
    #[error("{0}")]
    Platform(String),
}

pub type Result<T> = std::result::Result<T, ContractError>;

/// Checked input ready for the function process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// Wire bytes sent to the function's stdin.
    pub wire: Vec<u8>,
    /// Row count of the record batch for Arrow contracts, `-1` otherwise.
    pub rows: i64,
}

/// Outcome of `encode_input` or `decode_output`: either a valid payload or contract violations.
pub type ValidationResult<T> = (Option<T>, Vec<ContractViolation>);

/// `Contract` enforces one function version's I/O boundary.
pub trait Contract: Send + Sync {
    /// Checks a caller's input and returns what the function receives, or contract violations.
    fn encode_input(&self, input: &[u8]) -> Result<ValidationResult<Input>>;

    /// Checks what the function wrote to stdout, given the input it was handed,
    /// and returns the bytes to send back to the caller, or contract violations.
    fn decode_output(&self, input: &Input, output: &[u8]) -> Result<ValidationResult<Vec<u8>>>;
}

/// Validates and compiles a protobuf `Contract`.
pub fn compile(c: Option<&ProtoContract>) -> Result<Arc<dyn Contract>> {
    let Some(c) = c else {
        return Err(ContractError::Required);
    };
    match &c.kind {
        Some(ContractKind::JsonSchema(js)) => {
            let compiled = jsonschema::compile_json_schema(js)?;
            Ok(Arc::new(compiled))
        }
        Some(ContractKind::Arrow(ar)) => {
            let compiled = arrow::compile_arrow(ar)?;
            Ok(Arc::new(compiled))
        }
        None => Err(ContractError::Required),
    }
}

pub(crate) fn violation(
    instance_path: impl Into<String>,
    schema_path: impl Into<String>,
    message: impl Into<String>,
) -> ContractViolation {
    ContractViolation {
        instance_path: instance_path.into(),
        schema_path: schema_path.into(),
        message: message.into(),
    }
}
