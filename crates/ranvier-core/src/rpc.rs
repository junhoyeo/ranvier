//! JSON-RPC envelope handling for the execution worker.
//!
//! The worker speaks newline delimited JSON-RPC 2.0 over stdin and stdout. Each
//! request is answered with exactly one response carrying the same id, so a
//! caller can pipeline batches and match them without a session identifier.

use crate::executor::{ExecError, Mode, ReferenceExecutor};
use crate::json::{self, Json, JsonError};
use crate::models::InputManifest;
use std::collections::BTreeMap;

pub const PROTOCOL_VERSION: i64 = 1;

pub const ERROR_PARSE: i64 = -32700;
pub const ERROR_INVALID_REQUEST: i64 = -32600;
pub const ERROR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERROR_INVALID_PARAMS: i64 = -32602;
pub const ERROR_EXECUTION: i64 = -32000;

#[derive(Debug, Clone)]
pub struct Request {
    pub id: Json,
    pub method: String,
    pub params: Json,
}

fn object(pairs: Vec<(&str, Json)>) -> Json {
    let mut map = BTreeMap::new();
    for (key, value) in pairs {
        map.insert(key.to_string(), value);
    }
    Json::Object(map)
}

pub fn error_response(id: Json, code: i64, message: &str, detail: &str) -> Json {
    let mut error = BTreeMap::new();
    error.insert("code".to_string(), Json::Int(code));
    error.insert("message".to_string(), Json::Str(message.to_string()));
    if !detail.is_empty() {
        error.insert("data".to_string(), Json::Str(detail.to_string()));
    }
    object(vec![
        ("jsonrpc", Json::Str("2.0".to_string())),
        ("id", id),
        ("error", Json::Object(error)),
    ])
}

pub fn success_response(id: Json, result: Json) -> Json {
    object(vec![
        ("jsonrpc", Json::Str("2.0".to_string())),
        ("id", id),
        ("result", result),
    ])
}

pub fn parse_request(line: &str) -> Result<Request, String> {
    let value: Json = json::parse(line).map_err(|error: JsonError| error.to_string())?;
    let object = value
        .as_object()
        .ok_or_else(|| "request: expected an object".to_string())?;
    if object.get("jsonrpc").and_then(Json::as_str) != Some("2.0") {
        return Err("request: missing the jsonrpc 2.0 marker".to_string());
    }
    let id = object.get("id").cloned().unwrap_or(Json::Null);
    let method = object
        .get("method")
        .and_then(Json::as_str)
        .ok_or_else(|| "request: method must be a string".to_string())?
        .to_string();
    let params = object.get("params").cloned().unwrap_or_else(Json::object);
    Ok(Request { id, method, params })
}

pub struct Worker {
    pub executor: ReferenceExecutor,
    pub worker_version: String,
}

impl Worker {
    pub fn new(executor: ReferenceExecutor) -> Self {
        let worker_version = env!("CARGO_PKG_VERSION").to_string();
        Self {
            executor,
            worker_version,
        }
    }

    /// Returns `None` when the loop should stop.
    pub fn handle(&mut self, request: &Request) -> Option<Json> {
        match request.method.as_str() {
            "shutdown" => None,
            "ping" => Some(success_response(
                request.id.clone(),
                object(vec![
                    ("status", Json::Str("ok".to_string())),
                    ("worker", Json::Str("ranvier-worker".to_string())),
                    ("version", Json::Str(self.worker_version.clone())),
                    ("protocol", Json::Int(PROTOCOL_VERSION)),
                    ("backend", Json::Str(self.executor.name.clone())),
                    ("backend_version", Json::Str(self.executor.version.clone())),
                ]),
            )),
            "execute" => Some(self.handle_execute(request)),
            other => Some(error_response(
                request.id.clone(),
                ERROR_METHOD_NOT_FOUND,
                "method not found",
                other,
            )),
        }
    }

    fn handle_execute(&mut self, request: &Request) -> Json {
        let manifest_value = match request.params.get("manifest") {
            Some(value) => value,
            None => {
                return error_response(
                    request.id.clone(),
                    ERROR_INVALID_PARAMS,
                    "invalid params",
                    "missing manifest",
                )
            }
        };
        let manifest = match InputManifest::from_json(manifest_value) {
            Ok(manifest) => manifest,
            Err(error) => return invalid_params(&request.id, &error.to_string()),
        };
        let state = match request.params.get("state") {
            Some(value) => value.clone(),
            None => {
                return error_response(
                    request.id.clone(),
                    ERROR_INVALID_PARAMS,
                    "invalid params",
                    "missing state snapshot",
                )
            }
        };
        let mode = request
            .params
            .get("mode")
            .and_then(Json::as_str)
            .unwrap_or("sequential_only");
        let mode = match Mode::parse(mode) {
            Some(mode) => mode,
            None => return invalid_params(&request.id, "unknown execution mode"),
        };

        match self.executor.execute(&manifest, &state, mode) {
            Ok(outcome) => success_response(
                request.id.clone(),
                object(vec![
                    ("receipt", outcome.receipt.to_json()),
                    ("input_digest", Json::Str(manifest.digest())),
                    ("output_digest", Json::Str(outcome.receipt.digest())),
                    ("mode", Json::Str(mode.as_str().to_string())),
                ]),
            ),
            Err(error) => execution_error(&request.id, &error),
        }
    }
}

fn invalid_params(id: &Json, detail: &str) -> Json {
    error_response(id.clone(), ERROR_INVALID_PARAMS, "invalid params", detail)
}

fn execution_error(id: &Json, error: &ExecError) -> Json {
    error_response(
        id.clone(),
        ERROR_EXECUTION,
        "execution failed",
        &error.message,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn worker() -> Worker {
        Worker::new(ReferenceExecutor::default())
    }

    #[test]
    fn ping_distinguishes_worker_version_from_configured_backend_version() {
        let request = parse_request(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
        let mut worker = Worker::new(ReferenceExecutor::new(
            "custom-reference",
            "test-vm-revision",
        ));
        let response = worker.handle(&request).unwrap();
        let result = response.get("result").unwrap();
        assert_eq!(result.get("protocol").and_then(Json::as_i64), Some(1));
        assert_eq!(
            result.get("version").and_then(Json::as_str),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            result.get("backend").and_then(Json::as_str),
            Some("custom-reference")
        );
        assert_eq!(
            result.get("backend_version").and_then(Json::as_str),
            Some("test-vm-revision")
        );
    }

    #[test]
    fn shutdown_stops_the_loop() {
        let request = parse_request(r#"{"jsonrpc":"2.0","id":9,"method":"shutdown"}"#).unwrap();
        assert!(worker().handle(&request).is_none());
    }

    #[test]
    fn unknown_method_returns_an_error() {
        let request = parse_request(r#"{"jsonrpc":"2.0","id":2,"method":"nope"}"#).unwrap();
        let response = worker().handle(&request).unwrap();
        assert_eq!(
            response.get("error").unwrap().get("code").unwrap().as_i64(),
            Some(ERROR_METHOD_NOT_FOUND)
        );
    }

    #[test]
    fn malformed_requests_are_rejected() {
        assert!(parse_request("{}").is_err());
        assert!(parse_request(r#"{"jsonrpc":"1.0","method":"ping","id":1}"#).is_err());
        assert!(parse_request(r#"{"jsonrpc":"2.0","id":1}"#).is_err());
    }

    #[test]
    fn execute_requires_a_manifest() {
        let request =
            parse_request(r#"{"jsonrpc":"2.0","id":3,"method":"execute","params":{}}"#).unwrap();
        let response = worker().handle(&request).unwrap();
        assert_eq!(
            response.get("error").unwrap().get("code").unwrap().as_i64(),
            Some(ERROR_INVALID_PARAMS)
        );
    }

    #[test]
    fn execute_returns_receipt_and_digests() {
        let state_text = r#"{
            "accounts": {"alice": {"balance": 100}, "bob": {"balance": 0}},
            "capabilities": {},
            "objects": {},
            "sequences": {"alice": 0, "bob": 0}
        }"#;
        let state = parse(state_text).unwrap();
        let root = crate::state::state_root(&state);
        let manifest_text = format!(
            r#"{{"version":1,"network_domain":"test","epoch":0,"round":0,
                "parent_state_root":"{}",
                "gas_parameters":{{"max_gas_per_tx":100,"gas_unit_price":1}},
                "vm":{{"name":"local-reference","version":"test-revision"}},
                "policy_module":{{"address":"0xranvier","module":"payment_vault","version":1}},
                "block_context":{{"height":1,"hash":"{}","timestamp_secs":10}},
                "transactions":[{{"index":0,"sender":"alice","sequence_number":0,
                    "payload":{{"kind":"transfer","to":"bob","amount":10}}}}]}}"#,
            root,
            "ab".repeat(32)
        );
        let request = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"execute","params":{{"manifest":{},"state":{},"mode":"both_comparison"}}}}"#,
            manifest_text, state_text
        );
        let request = parse_request(&request).unwrap();
        let mut server = Worker::new(ReferenceExecutor::new("local-reference", "test-revision"));
        let ping = parse_request(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
        let health = server.handle(&ping).unwrap();
        let health = health.get("result").unwrap();
        let response = server.handle(&request).unwrap();
        let result = response.get("result").unwrap();
        assert_eq!(
            result.get("mode").unwrap().as_str(),
            Some("both_comparison")
        );
        let receipt =
            crate::models::ResultReceipt::from_json(result.get("receipt").unwrap()).unwrap();
        assert_eq!(
            health.get("backend").and_then(Json::as_str),
            Some(receipt.worker_name.as_str())
        );
        assert_eq!(
            health.get("backend_version").and_then(Json::as_str),
            Some(receipt.worker_version.as_str())
        );
        assert_eq!(
            result.get("output_digest").unwrap().as_str().unwrap(),
            receipt.digest()
        );
    }
}
