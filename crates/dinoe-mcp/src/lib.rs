//! Dual-era Model Context Protocol (MCP) stdio server for Dinoe.
//!
//! Supports legacy handshake clients (`initialize` / `notifications/initialized`,
//! protocol versions `2025-11-25` and `2025-06-18`) and the stateless modern
//! revision (`2026-07-28`: per-request `_meta`, `server/discover`, `resultType`,
//! `ttlMs`/`cacheScope`, `serverInfo`). The server is a thin adapter over
//! [`dinoe_control::SandboxStore`]; tools never accept host filesystem paths.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use dinoe_control::{ExecOptions, IdentityOverrides, SandboxIdentity, SandboxInfo, SandboxStore};
use dinoe_core::{
    DEFAULT_SEED, DEFAULT_STEP_LIMIT, FaultKind, FilesystemImage, Limits, RunResult, RunStatus,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use thiserror::Error;

/// Maximum bytes accepted for one JSON-RPC message line.
pub const MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
/// Modern protocol revision implemented by this server.
pub const MODERN_VERSION: &str = "2026-07-28";
/// Supported legacy protocol revisions (latest first).
pub const LEGACY_VERSIONS: [&str; 2] = ["2025-11-25", "2025-06-18"];
/// Legacy version returned when a client requests an unsupported version.
pub const LEGACY_LATEST: &str = "2025-11-25";
const SERVER_NAME: &str = "dinoe";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const SUPPORTED_VERSIONS: [&str; 1] = [MODERN_VERSION];
const TOOL_NAMES: [&str; 6] = [
    "sandbox_create",
    "sandbox_exec",
    "sandbox_fork",
    "sandbox_ls",
    "sandbox_rm",
    "sandbox_snap",
];
/// Hard ceiling on model-supplied `maxSteps` in `sandbox_exec`.
pub const MAX_TOOL_STEPS: u64 = 10_000_000;
/// Hard ceiling on model-supplied `maxOutputBytes` in `sandbox_exec`.
pub const MAX_TOOL_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
const CACHE_TTL_MS: u64 = 60_000;
const CACHE_SCOPE: &str = "public";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;
const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

/// I/O failure while running the stdio loop.
#[derive(Debug, Error)]
pub enum McpError {
    /// stdin/stdout I/O failed.
    #[error("MCP stdio I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug)]
struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    fn with_data(code: i64, message: impl Into<String>, data: Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }
}

fn invalid_params(message: impl Into<String>) -> RpcError {
    RpcError::new(INVALID_PARAMS, message)
}

fn server_info() -> Value {
    json!({"name": SERVER_NAME, "version": SERVER_VERSION})
}

fn response_ok(id: Value, result: Value) -> String {
    serde_json::to_string(&json!({"jsonrpc": "2.0", "id": id, "result": result}))
        .unwrap_or_else(|_| internal_error_response(Value::Null))
}

fn response_err(id: Value, error: RpcError) -> String {
    let mut err = Map::new();
    err.insert("code".to_string(), json!(error.code));
    err.insert("message".to_string(), json!(error.message));
    if let Some(data) = error.data {
        err.insert("data".to_string(), data);
    }
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": Value::Object(err),
    }))
    .unwrap_or_else(|_| internal_error_response(Value::Null))
}

fn internal_error_response(id: Value) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{INTERNAL_ERROR},\"message\":\"internal error\"}}}}"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Era {
    Legacy,
    Modern,
}

/// MCP JSON-RPC handler bound to one sandbox store. The struct stores only
/// legacy handshake state; modern requests are handled independently.
pub struct McpServer {
    store: SandboxStore,
    legacy_initialized: bool,
}

impl McpServer {
    /// Create a server over `store`.
    #[must_use]
    pub fn new(store: SandboxStore) -> Self {
        Self {
            store,
            legacy_initialized: false,
        }
    }

    /// Handle one newline-delimited message (without the trailing newline).
    /// Returns a JSON-RPC response string, or `None` for notifications/blank
    /// lines.
    #[must_use]
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let value: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(err) => {
                return Some(response_err(
                    Value::Null,
                    RpcError::new(PARSE_ERROR, format!("Parse error: {err}")),
                ));
            }
        };
        self.handle_value(value)
    }

    fn handle_message_bytes(&mut self, bytes: &[u8]) -> Option<String> {
        match std::str::from_utf8(bytes) {
            Ok(line) => self.handle_line(line),
            Err(_) => Some(response_err(
                Value::Null,
                RpcError::new(PARSE_ERROR, "Parse error: invalid UTF-8"),
            )),
        }
    }

    fn handle_value(&mut self, value: Value) -> Option<String> {
        let Value::Object(obj) = value else {
            return Some(response_err(
                Value::Null,
                RpcError::new(INVALID_REQUEST, "Invalid Request: expected object"),
            ));
        };
        let raw_id = obj.get("id");
        let has_id = raw_id.is_some();
        let id = match raw_id {
            None => None,
            Some(Value::String(text)) => Some(Value::String(text.clone())),
            Some(Value::Number(number)) if number.is_i64() || number.is_u64() => {
                Some(Value::Number(number.clone()))
            }
            Some(_) => {
                return Some(response_err(
                    Value::Null,
                    RpcError::new(
                        INVALID_REQUEST,
                        "Invalid Request: id must be string or integer",
                    ),
                ));
            }
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(response_err(
                id.unwrap_or(Value::Null),
                RpcError::new(INVALID_REQUEST, "Invalid Request: jsonrpc must be \"2.0\""),
            ));
        }
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(response_err(
                id.unwrap_or(Value::Null),
                RpcError::new(INVALID_REQUEST, "Invalid Request: method must be a string"),
            ));
        };
        if !has_id {
            if method == "notifications/initialized" {
                self.legacy_initialized = true;
            }
            return None;
        }
        let id = id.unwrap_or(Value::Null);
        let params_value = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        let Value::Object(params) = params_value else {
            return Some(response_err(
                id,
                invalid_params("Invalid params: expected an object"),
            ));
        };
        match self.dispatch(method, &params) {
            Ok(result) => Some(response_ok(id, result)),
            Err(error) => Some(response_err(id, error)),
        }
    }

    fn dispatch(&mut self, method: &str, params: &Map<String, Value>) -> Result<Value, RpcError> {
        if method == "initialize" {
            return self.handle_initialize(params);
        }
        if method == "ping"
            && self.legacy_initialized
            && !params.get("_meta").is_some_and(has_modern_meta_keys)
        {
            return Ok(json!({}));
        }
        let meta = params.get("_meta");
        let era = if method == "server/discover" {
            let Some(meta) = meta else {
                return Err(invalid_params(
                    "missing required _meta field io.modelcontextprotocol/protocolVersion",
                ));
            };
            validate_modern_meta(meta)?;
            Era::Modern
        } else if meta.is_some_and(has_modern_meta_keys) {
            validate_modern_meta(meta.expect("has_modern_meta_keys implies Some"))?;
            Era::Modern
        } else if self.legacy_initialized {
            if let Some(meta) = meta {
                if !meta.is_object() {
                    return Err(invalid_params("Invalid params: _meta must be an object"));
                }
            }
            Era::Legacy
        } else {
            return Err(invalid_params(
                "missing required _meta field io.modelcontextprotocol/protocolVersion",
            ));
        };
        match method {
            "server/discover" => Ok(discover_result()),
            "ping" if era == Era::Legacy => Ok(json!({})),
            "tools/list" => Ok(tools_list_result(era)),
            "tools/call" => self.tools_call(params, era),
            _ => Err(RpcError::new(
                METHOD_NOT_FOUND,
                format!("Method not found: {method}"),
            )),
        }
    }

    fn handle_initialize(&mut self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        let Some(protocol) = params.get("protocolVersion").and_then(Value::as_str) else {
            return Err(invalid_params(
                "initialize requires string params.protocolVersion",
            ));
        };
        if !params.get("capabilities").is_some_and(Value::is_object) {
            return Err(invalid_params(
                "initialize requires object params.capabilities",
            ));
        }
        if !params.get("clientInfo").is_some_and(Value::is_object) {
            return Err(invalid_params(
                "initialize requires object params.clientInfo",
            ));
        }
        let version = if LEGACY_VERSIONS.contains(&protocol) {
            protocol
        } else {
            LEGACY_LATEST
        };
        self.legacy_initialized = false;
        Ok(json!({
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": server_info(),
            "instructions": "Dinoe named sandbox control plane: create, execute, snapshot, fork, list and remove sandboxes. Paths passed to tools are guest paths, never host paths."
        }))
    }

    fn tools_call(&mut self, params: &Map<String, Value>, era: Era) -> Result<Value, RpcError> {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return Err(invalid_params("tools/call requires string params.name"));
        };
        let args_value = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !args_value.is_object() {
            return Err(invalid_params(
                "Invalid params: arguments must be an object",
            ));
        }
        let result = match name {
            "sandbox_create" => self.tool_sandbox_create(&args_value),
            "sandbox_exec" => self.tool_sandbox_exec(&args_value),
            "sandbox_fork" => self.tool_sandbox_fork(&args_value),
            "sandbox_ls" => self.tool_sandbox_ls(&args_value),
            "sandbox_rm" => self.tool_sandbox_rm(&args_value),
            "sandbox_snap" => self.tool_sandbox_snap(&args_value),
            other => {
                return Err(RpcError::new(
                    INVALID_PARAMS,
                    format!("Unknown tool: {other}"),
                ));
            }
        };
        match result {
            Ok(value) => {
                let text = serde_json::to_string(&value).map_err(|err| {
                    RpcError::new(INTERNAL_ERROR, format!("serialize result: {err}"))
                })?;
                let mut result = json!({
                    "content": [{"type": "text", "text": text}],
                    "structuredContent": value,
                    "isError": false,
                });
                add_modern_result_fields(&mut result, era);
                Ok(result)
            }
            Err(message) => {
                let mut result = json!({
                    "content": [{"type": "text", "text": message}],
                    "isError": true,
                });
                add_modern_result_fields(&mut result, era);
                Ok(result)
            }
        }
    }

    fn tool_sandbox_create(&self, args: &Value) -> Result<Value, String> {
        let args: CreateArgs = parse_tool_args(args)?;
        let limits = Limits::default();
        let decoded_files = preflight_create_files(&args, &limits)?;
        let mut image = FilesystemImage::new();
        for dir in &args.dirs {
            image.add_dir(dir).map_err(|err| err.to_string())?;
        }
        for (file, data) in args.files.iter().zip(decoded_files.iter()) {
            image
                .add_file(&file.path, data)
                .map_err(|err| err.to_string())?;
        }
        for link in &args.symlinks {
            image
                .add_symlink(&link.path, &link.target)
                .map_err(|err| err.to_string())?;
        }
        let seed = match &args.seed {
            Some(seed) => seed.parse()?,
            None => DEFAULT_SEED,
        };
        let identity = SandboxIdentity {
            uid: args.uid.unwrap_or(dinoe_core::GUEST_UID as u32),
            gid: args.gid.unwrap_or(dinoe_core::GUEST_GID as u32),
            groups: args.groups.unwrap_or_default(),
        };
        identity.validate().map_err(|err| err.to_string())?;
        let info = self
            .store
            .create_with_identity(&args.name, image, seed, &identity)
            .map_err(|err| tool_control_error(&err))?;
        to_tool_value(&info)
    }

    fn tool_sandbox_exec(&self, args: &Value) -> Result<Value, String> {
        let args: ExecArgs = parse_tool_args(args)?;
        if let Some(max_steps) = args.max_steps {
            if max_steps > MAX_TOOL_STEPS {
                return Err(format!("maxSteps must be <= {MAX_TOOL_STEPS}"));
            }
        }
        if let Some(limit) = args.max_output_bytes {
            if limit > MAX_TOOL_OUTPUT_BYTES {
                return Err(format!("maxOutputBytes must be <= {MAX_TOOL_OUTPUT_BYTES}"));
            }
        }
        let seed = match &args.seed {
            Some(seed) => Some(seed.parse()?),
            None => None,
        };
        let max_output_bytes = match args.max_output_bytes {
            Some(limit) => Some(
                usize::try_from(limit).map_err(|_| "maxOutputBytes is out of range".to_string())?,
            ),
            None => None,
        };
        let options = ExecOptions {
            args: args.args,
            env: args.env.into_iter().collect(),
            stdin: args.stdin.map(String::into_bytes).unwrap_or_default(),
            seed,
            max_steps: args.max_steps.unwrap_or(DEFAULT_STEP_LIMIT),
            max_output_bytes,
        };
        let overrides = IdentityOverrides {
            uid: args.uid,
            gid: args.gid,
            groups: args.groups,
        };
        let result = self
            .store
            .exec_with_identity(&args.name, &args.program, &options, &overrides)
            .map_err(|err| tool_control_error(&err))?;
        Ok(run_result_to_value(&args.name, &result))
    }

    fn tool_sandbox_fork(&self, args: &Value) -> Result<Value, String> {
        let args: ForkArgs = parse_tool_args(args)?;
        let info = self
            .store
            .fork(&args.name, &args.into, args.snapshot.as_deref())
            .map_err(|err| tool_control_error(&err))?;
        to_tool_value(&info)
    }

    fn tool_sandbox_ls(&self, args: &Value) -> Result<Value, String> {
        let _: EmptyArgs = parse_tool_args(args)?;
        let infos = self.store.ls().map_err(|err| tool_control_error(&err))?;
        Ok(json!({"sandboxes": infos}))
    }

    fn tool_sandbox_rm(&self, args: &Value) -> Result<Value, String> {
        let args: RmArgs = parse_tool_args(args)?;
        self.store
            .rm(&args.name)
            .map_err(|err| tool_control_error(&err))?;
        Ok(json!({"name": args.name, "removed": true}))
    }

    fn tool_sandbox_snap(&self, args: &Value) -> Result<Value, String> {
        let args: SnapArgs = parse_tool_args(args)?;
        let info = self
            .store
            .snap(&args.name, &args.snapshot)
            .map_err(|err| tool_control_error(&err))?;
        to_tool_value(&info)
    }
}

/// Convert a store/control error into a model-facing tool error without
/// exposing absolute host store paths. Errors that may embed host paths are
/// reduced to category messages; guest-facing validation errors are preserved.
fn tool_control_error(err: &dinoe_control::ControlError) -> String {
    match err {
        dinoe_control::ControlError::StoreIo { .. } => "sandbox store I/O error".to_string(),
        dinoe_control::ControlError::CorruptStore(_) => "sandbox store is corrupt".to_string(),
        dinoe_control::ControlError::HostIo { .. }
        | dinoe_control::ControlError::HostEntry { .. } => "host filesystem error".to_string(),
        other => other.to_string(),
    }
}

fn to_tool_value(info: &SandboxInfo) -> Result<Value, String> {
    serde_json::to_value(info).map_err(|err| format!("serialize sandbox info: {err}"))
}

fn add_modern_result_fields(result: &mut Value, era: Era) {
    if era != Era::Modern {
        return;
    }
    if let Some(obj) = result.as_object_mut() {
        obj.insert("resultType".to_string(), json!("complete"));
        obj.insert(
            "_meta".to_string(),
            json!({"io.modelcontextprotocol/serverInfo": server_info()}),
        );
    }
}

fn has_modern_meta_keys(meta: &Value) -> bool {
    meta.as_object().is_some_and(|obj| {
        obj.keys()
            .any(|key| key.starts_with("io.modelcontextprotocol/"))
    })
}

fn validate_modern_meta(meta: &Value) -> Result<(), RpcError> {
    let Some(obj) = meta.as_object() else {
        return Err(invalid_params("Invalid params: _meta must be an object"));
    };
    let Some(version_value) = obj.get("io.modelcontextprotocol/protocolVersion") else {
        return Err(invalid_params(
            "missing required _meta field io.modelcontextprotocol/protocolVersion",
        ));
    };
    let Some(version) = version_value.as_str() else {
        return Err(invalid_params(
            "_meta.io.modelcontextprotocol/protocolVersion must be a string",
        ));
    };
    if version != MODERN_VERSION {
        return Err(RpcError::with_data(
            UNSUPPORTED_PROTOCOL_VERSION,
            "Unsupported protocol version",
            json!({"supported": SUPPORTED_VERSIONS, "requested": version}),
        ));
    }
    if !obj
        .get("io.modelcontextprotocol/clientCapabilities")
        .is_some_and(Value::is_object)
    {
        return Err(invalid_params(
            "missing required _meta field io.modelcontextprotocol/clientCapabilities",
        ));
    }
    if let Some(info) = obj.get("io.modelcontextprotocol/clientInfo") {
        if !info.is_object() {
            return Err(invalid_params(
                "_meta.io.modelcontextprotocol/clientInfo must be an object",
            ));
        }
    }
    Ok(())
}

fn discover_result() -> Value {
    let mut result = json!({
        "supportedVersions": SUPPORTED_VERSIONS,
        "capabilities": {"tools": {}},
        "instructions": "Dinoe named sandbox control plane: create, execute, snapshot, fork, list and remove sandboxes. Paths passed to tools are guest paths, never host paths.",
        "ttlMs": CACHE_TTL_MS,
        "cacheScope": CACHE_SCOPE,
    });
    add_modern_result_fields(&mut result, Era::Modern);
    result
}

fn tools_list_result(era: Era) -> Value {
    let mut result = json!({"tools": tool_definitions()});
    if era == Era::Modern {
        if let Some(obj) = result.as_object_mut() {
            obj.insert("ttlMs".to_string(), json!(CACHE_TTL_MS));
            obj.insert("cacheScope".to_string(), json!(CACHE_SCOPE));
        }
    }
    add_modern_result_fields(&mut result, era);
    result
}

fn tool_definitions() -> Vec<Value> {
    let seed_schema = json!({
        "oneOf": [
            {"type": "string", "description": "Decimal or 0x-prefixed u64 string"},
            {"type": "integer", "minimum": 0}
        ]
    });
    let mut tools = Vec::new();
    tools.push(json!({
        "name": "sandbox_create",
        "description": "Create a named persistent sandbox from inline files, directories and symlinks (no host paths).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Sandbox name (lowercase ASCII letters, digits, '-' or '_', max 64)."},
                "seed": seed_schema,
                "uid": {"type": "integer", "minimum": 0, "maximum": 4294967295u32, "description": "Initial guest user ID (default 1000)."},
                "gid": {"type": "integer", "minimum": 0, "maximum": 4294967295u32, "description": "Initial guest group ID (default 1000)."},
                "groups": {"type": "array", "maxItems": 64, "items": {"type": "integer", "minimum": 0, "maximum": 4294967294u32}, "description": "Initial supplementary group IDs."},
                "files": {
                    "type": "array",
                    "maxItems": 4096,
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "Guest path"},
                            "content": {"type": "string", "description": "UTF-8 text or base64 content"},
                            "encoding": {"type": "string", "enum": ["utf8", "base64"], "default": "utf8"}
                        },
                        "required": ["path", "content"],
                        "additionalProperties": false
                    }
                },
                "dirs": {"type": "array", "maxItems": 4096, "items": {"type": "string"}},
                "symlinks": {
                    "type": "array",
                    "maxItems": 4096,
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "target": {"type": "string"}
                        },
                        "required": ["path", "target"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["name"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_exec",
        "description": "Run a guest ELF program inside a named sandbox and persist resulting guest filesystem writes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "program": {"type": "string", "description": "Guest path inside the sandbox filesystem"},
                "args": {"type": "array", "items": {"type": "string"}},
                "env": {"type": "object", "additionalProperties": {"type": "string"}},
                "stdin": {"type": "string"},
                "seed": seed_schema,
                "uid": {"type": "integer", "minimum": 0, "maximum": 4294967295u32, "description": "Per-call guest user ID override."},
                "gid": {"type": "integer", "minimum": 0, "maximum": 4294967295u32, "description": "Per-call guest group ID override."},
                "groups": {"type": "array", "maxItems": 64, "items": {"type": "integer", "minimum": 0, "maximum": 4294967294u32}, "description": "Per-call replacement supplementary group IDs."},
                "maxSteps": {"type": "integer", "minimum": 0, "maximum": MAX_TOOL_STEPS},
                "maxOutputBytes": {"type": "integer", "minimum": 0, "maximum": MAX_TOOL_OUTPUT_BYTES}
            },
            "required": ["name", "program"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_fork",
        "description": "Create a new named sandbox from another sandbox's current state or a named snapshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Source sandbox name"},
                "into": {"type": "string", "description": "New sandbox name"},
                "snapshot": {"type": "string", "description": "Optional snapshot name"}
            },
            "required": ["name", "into"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_ls",
        "description": "List named sandboxes with their stored seed and snapshot names.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_rm",
        "description": "Remove a named sandbox and all its snapshots.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"}
            },
            "required": ["name"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_snap",
        "description": "Create an immutable filesystem snapshot of a named sandbox.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "snapshot": {"type": "string"}
            },
            "required": ["name", "snapshot"],
            "additionalProperties": false
        }
    }));
    debug_assert_eq!(tools.len(), TOOL_NAMES.len());
    tools
}

fn run_result_to_value(sandbox: &str, result: &RunResult) -> Value {
    let (status, exit_code, fault) = match &result.status {
        RunStatus::Exited(code) => ("exited", Some(*code), Value::Null),
        RunStatus::StepLimit => ("step_limit", None, Value::Null),
        RunStatus::Deadlock => ("deadlock", None, Value::Null),
        RunStatus::NetworkWait => ("network_wait", None, Value::Null),
        RunStatus::Fault(fault) => (
            "fault",
            None,
            json!({
                "kind": fault_kind_name(fault.kind),
                "pc": fault.pc,
                "address": fault.address,
                "signal": fault.signal,
            }),
        ),
    };
    json!({
        "sandbox": sandbox,
        "status": status,
        "exitCode": exit_code,
        "steps": result.steps,
        "stdout": BASE64.encode(&result.stdout),
        "stderr": BASE64.encode(&result.stderr),
        "unsupportedSyscalls": result.unsupported_syscalls,
        "fault": fault,
    })
}

fn fault_kind_name(kind: FaultKind) -> &'static str {
    match kind {
        FaultKind::IllegalInstruction => "illegal_instruction",
        FaultKind::UnalignedPc => "unaligned_pc",
        FaultKind::InstructionFetch => "instruction_fetch",
        FaultKind::MemoryAccess => "memory_access",
        FaultKind::Breakpoint => "breakpoint",
    }
}

fn parse_tool_args<T: DeserializeOwned>(args: &Value) -> Result<T, String> {
    serde_json::from_value(args.clone()).map_err(|err| format!("invalid arguments: {err}"))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum SeedInput {
    String(String),
    Int(u64),
}

impl SeedInput {
    fn parse(&self) -> Result<u64, String> {
        match self {
            Self::Int(value) => Ok(*value),
            Self::String(raw) => parse_u64_text(raw),
        }
    }
}

fn parse_u64_text(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|err| format!("invalid seed {raw:?}: {err}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|err| format!("invalid seed {raw:?}: {err}"))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct InlineFile {
    path: String,
    content: String,
    #[serde(default)]
    encoding: Option<String>,
}

fn preflight_create_files(args: &CreateArgs, limits: &Limits) -> Result<Vec<Vec<u8>>, String> {
    let total_entries = args
        .dirs
        .len()
        .checked_add(args.files.len())
        .and_then(|count| count.checked_add(args.symlinks.len()))
        .ok_or_else(|| "limit exceeded: too many entries".to_string())?;
    if total_entries > limits.max_files {
        return Err(format!(
            "limit exceeded: sandbox would exceed max_files {}",
            limits.max_files
        ));
    }
    let mut decoded = Vec::with_capacity(args.files.len());
    let mut total_bytes = 0u64;
    for file in &args.files {
        let data = decode_inline_file(file, limits.max_file_bytes)?;
        total_bytes = total_bytes
            .checked_add(data.len() as u64)
            .ok_or_else(|| "limit exceeded: total file bytes overflow".to_string())?;
        if total_bytes > limits.max_fs_bytes {
            return Err(format!(
                "limit exceeded: preloaded files exceed max_fs_bytes {}",
                limits.max_fs_bytes
            ));
        }
        decoded.push(data);
    }
    Ok(decoded)
}

fn decode_inline_file(file: &InlineFile, max_file_bytes: u64) -> Result<Vec<u8>, String> {
    let max = usize::try_from(max_file_bytes).unwrap_or(usize::MAX);
    let data = match file.encoding.as_deref().unwrap_or("utf8") {
        "utf8" => {
            let bytes = file.content.as_bytes();
            if bytes.len() > max {
                return Err(format!(
                    "limit exceeded: file {} exceeds max_file_bytes {max_file_bytes}",
                    file.path
                ));
            }
            bytes.to_vec()
        }
        "base64" => {
            let max_encoded = max.saturating_add(2) / 3;
            let max_encoded = max_encoded.saturating_mul(4);
            if file.content.len() > max_encoded {
                return Err(format!(
                    "limit exceeded: file {} exceeds max_file_bytes {max_file_bytes}",
                    file.path
                ));
            }
            let bytes = BASE64
                .decode(&file.content)
                .map_err(|err| format!("invalid base64 content for {}: {err}", file.path))?;
            if bytes.len() > max {
                return Err(format!(
                    "limit exceeded: file {} exceeds max_file_bytes {max_file_bytes}",
                    file.path
                ));
            }
            bytes
        }
        other => {
            return Err(format!(
                "invalid encoding {other:?} for {}: expected utf8 or base64",
                file.path
            ));
        }
    };
    Ok(data)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct InlineSymlink {
    path: String,
    target: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateArgs {
    name: String,
    #[serde(default)]
    seed: Option<SeedInput>,
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    gid: Option<u32>,
    #[serde(default)]
    groups: Option<Vec<u32>>,
    #[serde(default)]
    files: Vec<InlineFile>,
    #[serde(default)]
    dirs: Vec<String>,
    #[serde(default)]
    symlinks: Vec<InlineSymlink>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ExecArgs {
    name: String,
    program: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    stdin: Option<String>,
    #[serde(default)]
    seed: Option<SeedInput>,
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    gid: Option<u32>,
    #[serde(default)]
    groups: Option<Vec<u32>>,
    #[serde(default)]
    max_steps: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForkArgs {
    name: String,
    into: String,
    #[serde(default)]
    snapshot: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapArgs {
    name: String,
    snapshot: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RmArgs {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug)]
enum LineReadError {
    Io(std::io::Error),
    TooLarge,
}

fn read_limited_line<R: BufRead>(
    reader: &mut R,
    max: usize,
) -> Result<Option<Vec<u8>>, LineReadError> {
    let mut out = Vec::new();
    loop {
        let (consume, newline, overflow) = {
            let buf = reader.fill_buf().map_err(LineReadError::Io)?;
            if buf.is_empty() {
                return if out.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(out))
                };
            }
            match buf.iter().position(|&byte| byte == b'\n') {
                Some(pos) => {
                    let overflow = out.len().saturating_add(pos) > max;
                    if !overflow {
                        out.extend_from_slice(&buf[..pos]);
                    }
                    (pos + 1, true, overflow)
                }
                None => {
                    let len = buf.len();
                    let overflow = out.len().saturating_add(len) > max;
                    if !overflow {
                        out.extend_from_slice(buf);
                    }
                    (len, false, overflow)
                }
            }
        };
        reader.consume(consume);
        if overflow {
            if !newline {
                loop {
                    let (consume, newline) = {
                        let buf = reader.fill_buf().map_err(LineReadError::Io)?;
                        if buf.is_empty() {
                            return Err(LineReadError::TooLarge);
                        }
                        match buf.iter().position(|&byte| byte == b'\n') {
                            Some(pos) => (pos + 1, true),
                            None => (buf.len(), false),
                        }
                    };
                    reader.consume(consume);
                    if newline {
                        break;
                    }
                }
            }
            return Err(LineReadError::TooLarge);
        }
        if newline {
            return Ok(Some(out));
        }
    }
}

/// Run the stdio MCP loop until EOF on `input`. Writes only newline-delimited
/// JSON-RPC messages to `output`.
///
/// # Errors
///
/// Returns [`McpError::Io`] on stdin/stdout I/O failure.
pub fn serve_stdio<R: BufRead, W: Write>(
    store: SandboxStore,
    input: R,
    output: W,
) -> Result<(), McpError> {
    serve_stdio_with_limit(store, input, output, MAX_MESSAGE_BYTES)
}

fn serve_stdio_with_limit<R: BufRead, W: Write>(
    store: SandboxStore,
    mut input: R,
    mut output: W,
    max_message_bytes: usize,
) -> Result<(), McpError> {
    let mut server = McpServer::new(store);
    loop {
        match read_limited_line(&mut input, max_message_bytes) {
            Ok(None) => break,
            Ok(Some(bytes)) => {
                if let Some(response) = server.handle_message_bytes(&bytes) {
                    output.write_all(response.as_bytes())?;
                    output.write_all(b"\n")?;
                    output.flush()?;
                }
            }
            Err(LineReadError::TooLarge) => {
                let response = response_err(
                    Value::Null,
                    RpcError::new(
                        PARSE_ERROR,
                        format!("message exceeds maximum size of {max_message_bytes} bytes"),
                    ),
                );
                output.write_all(response.as_bytes())?;
                output.write_all(b"\n")?;
                output.flush()?;
            }
            Err(LineReadError::Io(err)) => return Err(McpError::Io(err)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn limited_line_reader_handles_eof_newline_and_oversize() {
        let mut reader = Cursor::new(b"abc\ndef\n".to_vec());
        assert_eq!(
            read_limited_line(&mut reader, 10).unwrap(),
            Some(b"abc".to_vec())
        );
        assert_eq!(
            read_limited_line(&mut reader, 10).unwrap(),
            Some(b"def".to_vec())
        );
        assert!(read_limited_line(&mut reader, 10).unwrap().is_none());

        let mut reader = Cursor::new(b"abcdefghij\nnext\n".to_vec());
        assert!(matches!(
            read_limited_line(&mut reader, 4),
            Err(LineReadError::TooLarge)
        ));
        // The oversize line was consumed through its newline; next line works.
        assert_eq!(
            read_limited_line(&mut reader, 10).unwrap(),
            Some(b"next".to_vec())
        );

        let mut reader = Cursor::new(b"abc".to_vec());
        assert_eq!(
            read_limited_line(&mut reader, 10).unwrap(),
            Some(b"abc".to_vec())
        );
        let mut reader = Cursor::new(b"12345".to_vec());
        assert!(matches!(
            read_limited_line(&mut reader, 3),
            Err(LineReadError::TooLarge)
        ));
    }

    #[test]
    fn create_preflight_bounds_entries_files_and_total_bytes() {
        let limits = Limits {
            max_files: 2,
            max_file_bytes: 4,
            max_fs_bytes: 5,
            ..Limits::default()
        };
        let base = CreateArgs {
            name: "x".to_string(),
            seed: None,
            uid: None,
            gid: None,
            groups: None,
            files: Vec::new(),
            dirs: Vec::new(),
            symlinks: Vec::new(),
        };
        let mut too_many_dirs = base.clone();
        too_many_dirs.dirs = vec!["/a".to_string(), "/b".to_string(), "/c".to_string()];
        assert!(
            preflight_create_files(&too_many_dirs, &limits)
                .unwrap_err()
                .contains("max_files")
        );
        let mut big_file = base.clone();
        big_file.files = vec![InlineFile {
            path: "/big".to_string(),
            content: "12345".to_string(),
            encoding: None,
        }];
        assert!(
            preflight_create_files(&big_file, &limits)
                .unwrap_err()
                .contains("max_file_bytes")
        );
        let mut total_too_big = base.clone();
        total_too_big.files = vec![
            InlineFile {
                path: "/a".to_string(),
                content: "123".to_string(),
                encoding: None,
            },
            InlineFile {
                path: "/b".to_string(),
                content: "456".to_string(),
                encoding: None,
            },
        ];
        assert!(
            preflight_create_files(&total_too_big, &limits)
                .unwrap_err()
                .contains("max_fs_bytes")
        );
        let ok = CreateArgs {
            name: "ok".to_string(),
            seed: None,
            uid: None,
            gid: None,
            groups: None,
            files: vec![InlineFile {
                path: "/a".to_string(),
                content: "abcd".to_string(),
                encoding: None,
            }],
            dirs: vec!["/d".to_string()],
            symlinks: Vec::new(),
        };
        assert_eq!(
            preflight_create_files(&ok, &limits).unwrap(),
            vec![b"abcd".to_vec()]
        );
    }

    #[test]
    fn serve_stdio_oversize_line_reports_parse_error_and_continues() {
        let store = SandboxStore::new(std::env::temp_dir().join("dinoe-mcp-oversize-test"));
        let input =
            b"1234567890123456789012345678901234567890123456789012345678901234567890\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"
                .to_vec();
        let mut output = Vec::new();
        serve_stdio_with_limit(store, Cursor::new(input), &mut output, 64).unwrap();
        let text = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["error"]["code"], -32700);
        assert!(
            first["error"]["message"]
                .as_str()
                .unwrap()
                .contains("exceeds maximum size of 64 bytes")
        );
        let second: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["error"]["code"], -32602);
    }
}
