//! Dual-era Model Context Protocol (MCP) stdio server for Dinoe.
//!
//! Supports legacy handshake clients (`initialize` / `notifications/initialized`,
//! protocol versions `2025-11-25` and `2025-06-18`) and the stateless modern
//! revision (`2026-07-28`: per-request `_meta`, `server/discover`, `resultType`,
//! `ttlMs`/`cacheScope`, `serverInfo`). The server is a thin adapter over
//! [`dinoe_control::SandboxStore`]; tools never accept host filesystem paths.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, Write};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use dinoe_artifact::{ARTIFACT_FORMAT_VERSION, MAX_ARTIFACT_BYTES, encode, restore};
use dinoe_control::{
    ExecOptions, IdentityOverrides, ImageStore, SandboxIdentity, SandboxInfo, SandboxStore,
    apply_image_extras_with_devices,
};
use dinoe_core::{
    DEFAULT_SEED, FaultKind, FilesystemImage, Limits, RunResult, RunStatus, SNAPSHOT_VERSION,
    Sandbox,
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
const TOOL_NAMES: [&str; 17] = [
    "sandbox_create",
    "sandbox_exec",
    "sandbox_fork",
    "sandbox_ls",
    "sandbox_rm",
    "sandbox_snap",
    "sandbox_session_start",
    "sandbox_session_send",
    "sandbox_session_resize",
    "sandbox_session_close",
    "sandbox_session_snapshot_start",
    "sandbox_snapshot_export_read",
    "sandbox_snapshot_import_start",
    "sandbox_snapshot_import_write",
    "sandbox_snapshot_import_finish",
    "sandbox_snapshot_transfer_abort",
    "image_ls",
];
/// Hard ceiling on model-supplied `maxSteps` in `sandbox_exec`.
pub const MAX_TOOL_STEPS: u64 = dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT;
/// Hard ceiling on model-supplied `maxOutputBytes` in `sandbox_exec`.
pub const MAX_TOOL_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum output bytes returned by one session tool call.
pub const MAX_SESSION_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum decoded input bytes accepted by one session `send` call.
pub const MAX_SESSION_INPUT_BYTES: usize = 1024 * 1024;
/// Maximum queued terminal input bytes retained by one live session.
pub const MAX_SESSION_PENDING_INPUT_BYTES: usize = MAX_SESSION_INPUT_BYTES;
/// Maximum `args` entries accepted by `sandbox_session_start`.
pub const MAX_SESSION_ARGS: usize = 256;
/// Maximum concurrent in-memory PTY sessions per MCP server.
pub const MAX_TOOL_SESSIONS: usize = 4;
/// Maximum decoded bytes in one snapshot transfer chunk (512 KiB).
pub const MAX_TRANSFER_CHUNK_BYTES: usize = 512 * 1024;
/// Maximum concurrent in-memory snapshot transfers per MCP server.
pub const MAX_TOOL_TRANSFERS: usize = 4;
const MAX_TRANSFER_RESERVED_BYTES: usize = dinoe_artifact::MAX_ARTIFACT_BYTES;
const SESSION_RUN_SLICE_STEPS: u64 = 100_000;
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
    sessions: BTreeMap<String, McpSession>,
    next_session_id: u64,
    transfers: BTreeMap<String, Transfer>,
    next_transfer_id: u64,
}

impl McpServer {
    /// Create a server over `store`.
    #[must_use]
    pub fn new(store: SandboxStore) -> Self {
        Self {
            store,
            legacy_initialized: false,
            sessions: BTreeMap::new(),
            next_session_id: 1,
            transfers: BTreeMap::new(),
            next_transfer_id: 1,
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
            "sandbox_session_start" => self.tool_sandbox_session_start(&args_value),
            "sandbox_session_send" => self.tool_sandbox_session_send(&args_value),
            "sandbox_session_resize" => self.tool_sandbox_session_resize(&args_value),
            "sandbox_session_close" => self.tool_sandbox_session_close(&args_value),
            "sandbox_session_snapshot_start" => {
                self.tool_sandbox_session_snapshot_start(&args_value)
            }
            "sandbox_snapshot_export_read" => self.tool_sandbox_snapshot_export_read(&args_value),
            "sandbox_snapshot_import_start" => self.tool_sandbox_snapshot_import_start(&args_value),
            "sandbox_snapshot_import_write" => self.tool_sandbox_snapshot_import_write(&args_value),
            "sandbox_snapshot_import_finish" => {
                self.tool_sandbox_snapshot_import_finish(&args_value)
            }
            "sandbox_snapshot_transfer_abort" => {
                self.tool_sandbox_snapshot_transfer_abort(&args_value)
            }
            "image_ls" => self.tool_image_ls(&args_value),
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
        let image = if let Some(reference) = &args.image {
            if reference.is_empty() {
                return Err("image must not be empty".to_string());
            }
            let mut image = ImageStore::new(self.store.root())
                .get(reference)
                .map_err(|err| tool_control_error(&err))?
                .image;
            let files: Vec<(String, Vec<u8>, u32)> = args
                .files
                .iter()
                .zip(decoded_files.iter())
                .map(|(file, data)| (file.path.clone(), data.clone(), 0o644))
                .collect();
            let dirs: Vec<(String, Option<u32>)> =
                args.dirs.iter().map(|dir| (dir.clone(), None)).collect();
            let symlinks: Vec<(String, String)> = args
                .symlinks
                .iter()
                .map(|link| (link.path.clone(), link.target.clone()))
                .collect();
            apply_image_extras_with_devices(&mut image, &files, &dirs, &[], &symlinks, &limits)
                .map_err(|err| tool_control_error(&err))?;
            image
        } else {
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
            image
        };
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

    fn live_session_for(&self, name: &str) -> Option<&str> {
        self.sessions
            .values()
            .find(|session| session.sandbox_name.as_deref() == Some(name))
            .map(|session| session.id.as_str())
    }

    fn reserved_transfer_bytes(&self) -> usize {
        self.transfers
            .values()
            .map(Transfer::total_bytes)
            .fold(0usize, |total, bytes| total.saturating_add(bytes))
    }

    fn next_transfer_id(&mut self) -> String {
        let id = format!("t{}", self.next_transfer_id);
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
        id
    }

    fn take_transfer(&mut self, transfer_id: &str) -> Result<Transfer, String> {
        self.transfers
            .remove(transfer_id)
            .ok_or_else(|| format!("unknown transfer {transfer_id:?}"))
    }

    fn tool_sandbox_exec(&self, args: &Value) -> Result<Value, String> {
        let args: ExecArgs = parse_tool_args(args)?;
        if let Some(session) = self.live_session_for(&args.name) {
            return Err(format!(
                "sandbox {} has a live session {session}; close it first",
                args.name
            ));
        }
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
            max_steps: args.max_steps.unwrap_or(MAX_TOOL_STEPS),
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

    fn tool_sandbox_session_start(&mut self, args: &Value) -> Result<Value, String> {
        let args: SessionStartArgs = parse_tool_args(args)?;
        if args.program.is_empty() {
            return Err("program must not be empty".to_string());
        }
        if args.args.len() > MAX_SESSION_ARGS {
            return Err(format!(
                "args must contain at most {MAX_SESSION_ARGS} items"
            ));
        }
        let max_steps = args.max_steps.unwrap_or(MAX_TOOL_STEPS);
        if max_steps > MAX_TOOL_STEPS {
            return Err(format!("maxSteps must be <= {MAX_TOOL_STEPS}"));
        }
        if self.sessions.len() >= MAX_TOOL_SESSIONS {
            return Err(format!(
                "at most {MAX_TOOL_SESSIONS} live sessions are allowed; close one first"
            ));
        }
        if let Some(session) = self.live_session_for(&args.name) {
            return Err(format!(
                "sandbox {} already has live session {session}; close it first",
                args.name
            ));
        }
        let rows = args.rows.unwrap_or(24);
        let cols = args.cols.unwrap_or(80);
        let env: Vec<(String, String)> = args.env.into_iter().collect();
        let sandbox = self
            .store
            .build_session_with_identity(
                &args.name,
                &args.program,
                &args.args,
                &env,
                rows,
                cols,
                &IdentityOverrides::default(),
                None,
            )
            .map_err(|err| tool_control_error(&err))?;
        let id = format!("s{}", self.next_session_id);
        self.next_session_id = self.next_session_id.wrapping_add(1).max(1);
        let mut session = McpSession {
            id: id.clone(),
            sandbox_name: Some(args.name.clone()),
            sandbox,
            pending_input: VecDeque::new(),
        };
        let outcome = run_session(&mut session, max_steps)?;
        let value = session_result_value(&id, Some(&args.name), &session, &outcome);
        if outcome.status.is_terminal() {
            if let Some(name) = session.sandbox_name.as_deref() {
                self.store
                    .finish_session(name, &session.sandbox)
                    .map_err(|err| tool_control_error(&err))?;
            }
        } else {
            self.sessions.insert(id, session);
        }
        Ok(value)
    }

    fn tool_sandbox_session_send(&mut self, args: &Value) -> Result<Value, String> {
        let args: SessionSendArgs = parse_tool_args(args)?;
        let steps = args.steps.unwrap_or(MAX_TOOL_STEPS);
        if steps > MAX_TOOL_STEPS {
            return Err(format!("steps must be <= {MAX_TOOL_STEPS}"));
        }
        let input = decode_session_input(args.input.as_deref(), args.encoding.as_deref())?;
        let Some(mut session) = self.sessions.remove(&args.session_id) else {
            return Err(format!("unknown session {:?}", args.session_id));
        };
        if session.pending_input.len().saturating_add(input.len()) > MAX_SESSION_PENDING_INPUT_BYTES
        {
            self.sessions.insert(args.session_id, session);
            return Err(format!(
                "pending session input exceeds {MAX_SESSION_PENDING_INPUT_BYTES} bytes; wait for the guest to consume queued input"
            ));
        }
        session.pending_input.extend(input);
        let outcome = match run_session(&mut session, steps) {
            Ok(outcome) => outcome,
            Err(err) => {
                self.sessions.insert(args.session_id, session);
                return Err(err);
            }
        };
        let value = session_result_value(
            &session.id,
            session.sandbox_name.as_deref(),
            &session,
            &outcome,
        );
        if outcome.status.is_terminal() {
            if let Some(name) = session.sandbox_name.clone() {
                if let Err(err) = self.store.finish_session(&name, &session.sandbox) {
                    self.sessions.insert(args.session_id, session);
                    return Err(tool_control_error(&err));
                }
            }
            // Unbound restored sessions are discarded on terminal outcomes.
        } else {
            self.sessions.insert(args.session_id, session);
        }
        Ok(value)
    }

    fn tool_sandbox_session_resize(&mut self, args: &Value) -> Result<Value, String> {
        let args: SessionResizeArgs = parse_tool_args(args)?;
        let Some(session) = self.sessions.get_mut(&args.session_id) else {
            return Err(format!("unknown session {:?}", args.session_id));
        };
        session
            .sandbox
            .resize_tty(args.rows, args.cols)
            .map_err(|err| format!("terminal resize failed: {err}"))?;
        Ok(json!({
            "sessionId": args.session_id,
            "rows": args.rows,
            "cols": args.cols,
            "resized": true,
        }))
    }

    fn tool_sandbox_session_close(&mut self, args: &Value) -> Result<Value, String> {
        let args: SessionCloseArgs = parse_tool_args(args)?;
        let Some(session) = self.sessions.remove(&args.session_id) else {
            return Err(format!("unknown session {:?}", args.session_id));
        };
        let saved = args.save.unwrap_or(false);
        if saved {
            let Some(name) = session.sandbox_name.clone() else {
                let message = format!(
                    "cannot save restored ephemeral session {:?}: it is not bound to a sandbox; use save:false to close",
                    args.session_id
                );
                self.sessions.insert(args.session_id, session);
                return Err(message);
            };
            if let Err(err) = self.store.finish_session(&name, &session.sandbox) {
                self.sessions.insert(args.session_id, session);
                return Err(tool_control_error(&err));
            }
        }
        Ok(json!({
            "sessionId": session.id,
            "sandbox": session.sandbox_name,
            "closed": true,
            "saved": saved,
        }))
    }

    fn tool_sandbox_session_snapshot_start(&mut self, args: &Value) -> Result<Value, String> {
        let args: SessionSnapshotStartArgs = parse_tool_args(args)?;
        let Some(session) = self.sessions.get(&args.session_id) else {
            return Err(format!("unknown session {:?}", args.session_id));
        };
        if !session.pending_input.is_empty() {
            return Err(format!(
                "session {:?} has {} bytes of pending queued input; drain pending input with sandbox_session_send before exporting a snapshot",
                args.session_id,
                session.pending_input.len()
            ));
        }
        let bytes =
            encode(&session.sandbox).map_err(|err| format!("snapshot encode failed: {err}"))?;
        if self.transfers.len() >= MAX_TOOL_TRANSFERS {
            return Err(format!(
                "at most {MAX_TOOL_TRANSFERS} active transfers are allowed; abort one first"
            ));
        }
        let reserved = self.reserved_transfer_bytes();
        if reserved.saturating_add(bytes.len()) > MAX_TRANSFER_RESERVED_BYTES {
            return Err(format!(
                "reserved transfer bytes would exceed limit of {MAX_TRANSFER_RESERVED_BYTES}; abort a transfer first"
            ));
        }
        let total_bytes = bytes.len();
        let transfer_id = self.next_transfer_id();
        self.transfers
            .insert(transfer_id.clone(), Transfer::Export { bytes });
        Ok(json!({
            "transferId": transfer_id,
            "totalBytes": total_bytes,
            "chunkBytes": MAX_TRANSFER_CHUNK_BYTES,
            "formatVersion": ARTIFACT_FORMAT_VERSION,
            "snapshotVersion": SNAPSHOT_VERSION,
        }))
    }

    fn tool_sandbox_snapshot_export_read(&mut self, args: &Value) -> Result<Value, String> {
        let args: ExportReadArgs = parse_tool_args(args)?;
        let max_bytes = match args.max_bytes {
            None => MAX_TRANSFER_CHUNK_BYTES,
            Some(value) => {
                if value == 0 || value > MAX_TRANSFER_CHUNK_BYTES as u64 {
                    return Err(format!(
                        "maxBytes must be between 1 and {MAX_TRANSFER_CHUNK_BYTES} inclusive"
                    ));
                }
                usize::try_from(value)
                    .map_err(|_| format!("maxBytes exceeds {MAX_TRANSFER_CHUNK_BYTES}"))?
            }
        };
        let Some(transfer) = self.transfers.get(&args.transfer_id) else {
            return Err(format!("unknown transfer {:?}", args.transfer_id));
        };
        let Transfer::Export { bytes } = transfer else {
            return Err(format!(
                "transfer {:?} is not an export transfer",
                args.transfer_id
            ));
        };
        let total_bytes = bytes.len();
        let offset = usize::try_from(args.offset).map_err(|_| {
            format!(
                "offset {} is out of bounds for export transfer of {total_bytes} bytes",
                args.offset
            )
        })?;
        if offset >= total_bytes {
            return Err(format!(
                "offset {offset} is out of bounds for export transfer of {total_bytes} bytes (must be < totalBytes)"
            ));
        }
        let len = max_bytes.min(total_bytes - offset);
        let next_offset = offset + len;
        let data = BASE64.encode(&bytes[offset..next_offset]);
        let done = next_offset == total_bytes;
        if done {
            self.transfers.remove(&args.transfer_id);
        }
        Ok(json!({
            "transferId": args.transfer_id,
            "offset": offset,
            "bytes": len,
            "nextOffset": next_offset,
            "totalBytes": total_bytes,
            "data": data,
            "done": done,
        }))
    }

    fn tool_sandbox_snapshot_import_start(&mut self, args: &Value) -> Result<Value, String> {
        let args: ImportStartArgs = parse_tool_args(args)?;
        let total_bytes = usize::try_from(args.total_bytes).map_err(|_| {
            format!(
                "totalBytes must be between 1 and {MAX_ARTIFACT_BYTES} inclusive for a transfer"
            )
        })?;
        if total_bytes == 0 || total_bytes > MAX_ARTIFACT_BYTES {
            return Err(format!(
                "totalBytes must be between 1 and {MAX_ARTIFACT_BYTES} inclusive for a transfer"
            ));
        }
        if self.transfers.len() >= MAX_TOOL_TRANSFERS {
            return Err(format!(
                "at most {MAX_TOOL_TRANSFERS} active transfers are allowed; abort one first"
            ));
        }
        let reserved = self.reserved_transfer_bytes();
        if reserved.saturating_add(total_bytes) > MAX_TRANSFER_RESERVED_BYTES {
            return Err(format!(
                "reserved transfer bytes would exceed limit of {MAX_TRANSFER_RESERVED_BYTES}; abort a transfer first"
            ));
        }
        let transfer_id = self.next_transfer_id();
        self.transfers.insert(
            transfer_id.clone(),
            Transfer::Import {
                total_bytes,
                received: Vec::new(),
            },
        );
        Ok(json!({
            "transferId": transfer_id,
            "totalBytes": total_bytes,
            "chunkBytes": MAX_TRANSFER_CHUNK_BYTES,
        }))
    }

    fn tool_sandbox_snapshot_import_write(&mut self, args: &Value) -> Result<Value, String> {
        let args: ImportWriteArgs = parse_tool_args(args)?;
        let Some(transfer) = self.transfers.get_mut(&args.transfer_id) else {
            return Err(format!("unknown transfer {:?}", args.transfer_id));
        };
        let Transfer::Import {
            total_bytes,
            received,
        } = transfer
        else {
            return Err(format!(
                "transfer {:?} is not an import transfer",
                args.transfer_id
            ));
        };
        let offset = usize::try_from(args.offset).map_err(|_| {
            format!(
                "offset {} does not match expected transfer offset {}",
                args.offset,
                received.len()
            )
        })?;
        if offset != received.len() {
            return Err(format!(
                "offset mismatch for import transfer: expected {}, got {offset}",
                received.len()
            ));
        }
        let chunk = decode_transfer_chunk(&args.data)?;
        let new_len = received
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| format!("import transfer exceeds declared totalBytes {total_bytes}"))?;
        if new_len > *total_bytes {
            return Err(format!(
                "import transfer chunk exceeds declared totalBytes {} (received {} + {} bytes)",
                *total_bytes,
                received.len(),
                chunk.len()
            ));
        }
        received.extend_from_slice(&chunk);
        Ok(json!({
            "transferId": args.transfer_id,
            "receivedBytes": received.len(),
            "totalBytes": *total_bytes,
        }))
    }

    fn tool_sandbox_snapshot_import_finish(&mut self, args: &Value) -> Result<Value, String> {
        let args: ImportFinishArgs = parse_tool_args(args)?;
        let (total_bytes, received_bytes) = match self.transfers.get(&args.transfer_id) {
            None => return Err(format!("unknown transfer {:?}", args.transfer_id)),
            Some(Transfer::Export { .. }) => {
                return Err(format!(
                    "transfer {:?} is not an import transfer",
                    args.transfer_id
                ));
            }
            Some(Transfer::Import {
                total_bytes,
                received,
            }) => (*total_bytes, received.len()),
        };
        if received_bytes != total_bytes {
            return Err(format!(
                "import transfer {:?} is incomplete: received {received_bytes} of {total_bytes} totalBytes",
                args.transfer_id
            ));
        }
        if self.sessions.len() >= MAX_TOOL_SESSIONS {
            return Err(format!(
                "at most {MAX_TOOL_SESSIONS} live sessions are allowed; close one first"
            ));
        }
        let transfer = self.take_transfer(&args.transfer_id)?;
        let Transfer::Import { received, .. } = transfer else {
            return Err(format!(
                "transfer {:?} is not an import transfer",
                args.transfer_id
            ));
        };
        let sandbox =
            restore(&received).map_err(|err| format!("invalid snapshot artifact: {err}"))?;
        if !sandbox.has_tty() {
            return Err(
                "invalid snapshot artifact: artifact has no host-attached terminal; restored MCP sessions require a tty-attached artifact; use `dinoe snapshot restore` for a non-tty snapshot"
                    .to_string(),
            );
        }
        let id = format!("s{}", self.next_session_id);
        self.next_session_id = self.next_session_id.wrapping_add(1).max(1);
        self.sessions.insert(
            id.clone(),
            McpSession {
                id: id.clone(),
                sandbox_name: None,
                sandbox,
                pending_input: VecDeque::new(),
            },
        );
        Ok(json!({
            "sessionId": id,
            "sandbox": Value::Null,
            "formatVersion": ARTIFACT_FORMAT_VERSION,
            "snapshotVersion": SNAPSHOT_VERSION,
        }))
    }

    fn tool_sandbox_snapshot_transfer_abort(&mut self, args: &Value) -> Result<Value, String> {
        let args: TransferAbortArgs = parse_tool_args(args)?;
        let _ = self.take_transfer(&args.transfer_id)?;
        Ok(json!({"transferId": args.transfer_id, "aborted": true}))
    }

    fn tool_sandbox_fork(&self, args: &Value) -> Result<Value, String> {
        let args: ForkArgs = parse_tool_args(args)?;
        if let Some(session) = self.live_session_for(&args.name) {
            return Err(format!(
                "sandbox {} has a live session {session}; close it first",
                args.name
            ));
        }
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

    fn tool_image_ls(&self, args: &Value) -> Result<Value, String> {
        let _: EmptyArgs = parse_tool_args(args)?;
        let infos = ImageStore::new(self.store.root())
            .ls()
            .map_err(|err| tool_control_error(&err))?;
        Ok(json!({"images": infos}))
    }

    fn tool_sandbox_rm(&mut self, args: &Value) -> Result<Value, String> {
        let args: RmArgs = parse_tool_args(args)?;
        self.store
            .rm(&args.name)
            .map_err(|err| tool_control_error(&err))?;
        self.sessions
            .retain(|_, session| session.sandbox_name.as_deref() != Some(args.name.as_str()));
        Ok(json!({"name": args.name, "removed": true}))
    }

    fn tool_sandbox_snap(&self, args: &Value) -> Result<Value, String> {
        let args: SnapArgs = parse_tool_args(args)?;
        if let Some(session) = self.live_session_for(&args.name) {
            return Err(format!(
                "sandbox {} has a live session {session}; close it first",
                args.name
            ));
        }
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
        dinoe_control::ControlError::ImageNotFound(reference) => format!(
            "image {reference:?} not found in cache; list cached images with `image_ls` or pull host-side with `dinoe pull {reference}`"
        ),
        dinoe_control::ControlError::CorruptImageStore(_) => "image cache is corrupt".to_string(),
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
        "description": "Create a named persistent sandbox from a cached image (local cache only, never pulls; list with image_ls) or inline files, directories and symlinks (no host paths).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Sandbox name (lowercase ASCII letters, digits, '-' or '_', max 64)."},
                "image": {"type": "string", "description": "Cached image reference from image_ls; local cache only, never pulls; no host paths"},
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
    tools.push(json!({
        "name": "sandbox_session_start",
        "description": "Start an in-memory host-attached PTY session for a named sandbox (bounded polling transport; deterministic, no host paths).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "program": {"type": "string", "description": "Guest ELF path inside the sandbox"},
                "args": {"type": "array", "items": {"type": "string"}, "maxItems": MAX_SESSION_ARGS},
                "env": {"type": "object", "additionalProperties": {"type": "string"}},
                "rows": {"type": "integer", "minimum": 0, "maximum": 65535},
                "cols": {"type": "integer", "minimum": 0, "maximum": 65535},
                "maxSteps": {"type": "integer", "minimum": 0, "maximum": MAX_TOOL_STEPS}
            },
            "required": ["name", "program"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_session_send",
        "description": "Send bounded terminal input to a live session, run guest slices and return drained base64 output/status (status may be pty_wait, step_limit or output_limit to resume).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sessionId": {"type": "string"},
                "input": {"type": "string", "description": "UTF-8 text or base64 bytes (see encoding); may be empty or omitted to resume/drain"},
                "encoding": {"type": "string", "enum": ["utf8", "base64"], "description": "Input encoding (default utf8)"},
                "steps": {"type": "integer", "minimum": 0, "maximum": MAX_TOOL_STEPS}
            },
            "required": ["sessionId"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_session_resize",
        "description": "Resize a live session terminal; raises SIGWINCH when dimensions change.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sessionId": {"type": "string"},
                "rows": {"type": "integer", "minimum": 0, "maximum": 65535},
                "cols": {"type": "integer", "minimum": 0, "maximum": 65535}
            },
            "required": ["sessionId", "rows", "cols"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_session_close",
        "description": "Close an in-memory session; save=true first persists the current guest filesystem image to the named sandbox (live process state is discarded). Restored ephemeral sessions reject save:true and only close with save:false or omitted.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sessionId": {"type": "string"},
                "save": {"type": "boolean"}
            },
            "required": ["sessionId"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_session_snapshot_start",
        "description": "Encode a live in-memory session as a versioned .dinoesnap artifact and open a bounded chunked export transfer; requires zero pending queued input.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sessionId": {"type": "string", "description": "Live session id"}
            },
            "required": ["sessionId"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_snapshot_export_read",
        "description": "Read the next base64 chunk of an export transfer at offset; removes the transfer when the final byte is returned.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "transferId": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_ARTIFACT_BYTES},
                "maxBytes": {"type": "integer", "minimum": 1, "maximum": MAX_TRANSFER_CHUNK_BYTES, "description": "Maximum decoded bytes to return (default 512 KiB)."}
            },
            "required": ["transferId", "offset"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_snapshot_import_start",
        "description": "Open a bounded chunked import transfer reserving totalBytes without preallocating storage.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "totalBytes": {"type": "integer", "minimum": 1, "maximum": MAX_ARTIFACT_BYTES}
            },
            "required": ["totalBytes"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_snapshot_import_write",
        "description": "Append one canonical standard-base64 chunk (at most 512 KiB decoded) to an import transfer at the exact received offset.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "transferId": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_ARTIFACT_BYTES},
                "data": {"type": "string", "description": "Canonical standard base64 chunk (1..=512 KiB decoded)"}
            },
            "required": ["transferId", "offset", "data"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_snapshot_import_finish",
        "description": "Validate and restore a completed tty-attached import transfer into an ephemeral unbound session (sandbox:null); non-tty artifacts are rejected and consume the transfer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "transferId": {"type": "string"}
            },
            "required": ["transferId"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "sandbox_snapshot_transfer_abort",
        "description": "Abort and remove an export or import snapshot transfer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "transferId": {"type": "string"}
            },
            "required": ["transferId"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "image_ls",
        "description": "List cached images from the local content-addressed image cache for sandbox_create image references (read-only; no host paths, no network, never pulls).",
        "inputSchema": {
            "type": "object",
            "properties": {},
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
        RunStatus::PtyWait => ("pty_wait", None, Value::Null),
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

struct McpSession {
    id: String,
    sandbox_name: Option<String>,
    sandbox: Sandbox,
    pending_input: VecDeque<u8>,
}

enum Transfer {
    Export {
        bytes: Vec<u8>,
    },
    Import {
        total_bytes: usize,
        received: Vec<u8>,
    },
}

impl Transfer {
    fn total_bytes(&self) -> usize {
        match self {
            Self::Export { bytes } => bytes.len(),
            Self::Import { total_bytes, .. } => *total_bytes,
        }
    }
}

enum SessionStatus {
    Exited(i32),
    StepLimit,
    Fault(dinoe_core::Fault),
    Deadlock,
    NetworkWait,
    PtyWait,
    OutputLimit,
}

impl SessionStatus {
    fn name(&self) -> &'static str {
        match self {
            Self::Exited(_) => "exited",
            Self::StepLimit => "step_limit",
            Self::Fault(_) => "fault",
            Self::Deadlock => "deadlock",
            Self::NetworkWait => "network_wait",
            Self::PtyWait => "pty_wait",
            Self::OutputLimit => "output_limit",
        }
    }

    fn exit_code(&self) -> Option<i32> {
        match self {
            Self::Exited(code) => Some(*code),
            _ => None,
        }
    }

    fn fault_value(&self) -> Value {
        match self {
            Self::Fault(fault) => json!({
                "kind": fault_kind_name(fault.kind),
                "pc": fault.pc,
                "address": fault.address,
                "signal": fault.signal,
            }),
            _ => Value::Null,
        }
    }

    fn is_terminal(&self) -> bool {
        matches!(self, Self::Exited(_) | Self::Fault(_) | Self::Deadlock)
    }
}

struct SessionOutcome {
    status: SessionStatus,
    steps: u64,
    output: Vec<u8>,
    truncated: bool,
}

fn run_session(session: &mut McpSession, max_steps: u64) -> Result<SessionOutcome, String> {
    let mut steps = 0u64;
    let mut output: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut may_feed = true;
    loop {
        if steps >= max_steps {
            return Ok(SessionOutcome {
                status: SessionStatus::StepLimit,
                steps,
                output,
                truncated,
            });
        }
        if output.len() >= MAX_SESSION_OUTPUT_BYTES {
            return Ok(SessionOutcome {
                status: SessionStatus::OutputLimit,
                steps,
                output,
                truncated,
            });
        }
        let feed_was_full = if may_feed && !session.pending_input.is_empty() {
            let first = *session
                .pending_input
                .front()
                .expect("nonempty pending input");
            let take = if first < 0x20 && first != b'\n' && first != b'\r' && first != b'\t' {
                1
            } else if let Some(pos) = session.pending_input.iter().position(|byte| *byte == b'\n') {
                (pos + 1).min(64 * 1024)
            } else {
                session.pending_input.len().min(64 * 1024)
            };
            let bytes: Vec<u8> = session.pending_input.iter().take(take).copied().collect();
            let accepted = session
                .sandbox
                .write_tty(&bytes)
                .map_err(|err| format!("terminal write failed: {err}"))?;
            let drain = accepted.min(session.pending_input.len());
            session.pending_input.drain(..drain);
            may_feed = false;
            accepted == 0
        } else {
            false
        };
        let slice = (max_steps - steps).min(SESSION_RUN_SLICE_STEPS);
        let result = session.sandbox.run_steps(slice);
        steps = steps.saturating_add(result.steps);
        let output_before = output.len();
        let remaining_cap = MAX_SESSION_OUTPUT_BYTES.saturating_sub(output.len());
        if remaining_cap > 0 {
            let chunk = session.sandbox.read_tty_output(remaining_cap);
            output.extend_from_slice(&chunk);
        }
        let drained_output = output.len() > output_before;
        let pending_output = session.sandbox.tty_output_pending();
        let terminal = match &result.status {
            RunStatus::Exited(code) => Some(SessionStatus::Exited(*code)),
            RunStatus::Fault(fault) => Some(SessionStatus::Fault(fault.clone())),
            RunStatus::Deadlock => Some(SessionStatus::Deadlock),
            _ => None,
        };
        if let Some(status) = terminal {
            let mut extra = session.sandbox.drain_tty_output();
            let remaining_cap = MAX_SESSION_OUTPUT_BYTES.saturating_sub(output.len());
            if extra.len() > remaining_cap {
                truncated = true;
                extra.truncate(remaining_cap);
            }
            output.extend_from_slice(&extra);
            return Ok(SessionOutcome {
                status,
                steps,
                output,
                truncated,
            });
        }
        match &result.status {
            RunStatus::Exited(_) | RunStatus::Fault(_) | RunStatus::Deadlock => unreachable!(),
            RunStatus::NetworkWait => {
                return Ok(SessionOutcome {
                    status: SessionStatus::NetworkWait,
                    steps,
                    output,
                    truncated,
                });
            }
            RunStatus::StepLimit => {
                if steps >= max_steps {
                    return Ok(SessionOutcome {
                        status: SessionStatus::StepLimit,
                        steps,
                        output,
                        truncated,
                    });
                }
                if output.len() >= MAX_SESSION_OUTPUT_BYTES {
                    return Ok(SessionOutcome {
                        status: SessionStatus::OutputLimit,
                        steps,
                        output,
                        truncated,
                    });
                }
                // Continue running; do not inject the next input stage until
                // the guest reaches a terminal/pty wait or exhausts the budget.
                if session.pending_input.is_empty() {
                    may_feed = true;
                }
            }
            RunStatus::PtyWait => {
                if output.len() >= MAX_SESSION_OUTPUT_BYTES && pending_output > 0 {
                    return Ok(SessionOutcome {
                        status: SessionStatus::OutputLimit,
                        steps,
                        output,
                        truncated,
                    });
                }
                if !session.pending_input.is_empty() {
                    if feed_was_full && result.steps == 0 {
                        if drained_output {
                            // Draining host output may free guest write/progress;
                            // retry staging before declaring the input stuck.
                            may_feed = true;
                            continue;
                        }
                        // A complete canonical line cannot fit in the bounded
                        // 64 KiB input buffer. Close host input so the kernel
                        // flushes the partial line and EOF, then discard the
                        // remaining pending bytes: the session stays usable
                        // for output/close instead of wedging permanently.
                        session.pending_input.clear();
                        session
                            .sandbox
                            .close_tty_input()
                            .map_err(|err| format!("terminal close-input failed: {err}"))?;
                        return Err(
                            "terminal input buffer is full (canonical line exceeds 64 KiB); host input was closed"
                                .to_string(),
                        );
                    }
                    may_feed = true;
                    continue;
                }
                if drained_output {
                    // Draining terminal output may unblock guest writers; keep
                    // making progress until the session is idle or hits the
                    // per-call output cap.
                    continue;
                }
                return Ok(SessionOutcome {
                    status: SessionStatus::PtyWait,
                    steps,
                    output,
                    truncated,
                });
            }
        }
    }
}

fn session_result_value(
    id: &str,
    sandbox: Option<&str>,
    session: &McpSession,
    outcome: &SessionOutcome,
) -> Value {
    json!({
        "sessionId": id,
        "sandbox": sandbox,
        "status": outcome.status.name(),
        "exitCode": outcome.status.exit_code(),
        "steps": outcome.steps,
        "output": BASE64.encode(&outcome.output),
        "outputTruncated": outcome.truncated,
        "pendingInputBytes": session.pending_input.len(),
        "fault": outcome.status.fault_value(),
    })
}

fn decode_session_input(input: Option<&str>, encoding: Option<&str>) -> Result<Vec<u8>, String> {
    let Some(input) = input else {
        if encoding.is_some() {
            return Err("encoding requires an input string".to_string());
        }
        return Ok(Vec::new());
    };
    match encoding.unwrap_or("utf8") {
        "utf8" => {
            let bytes = input.as_bytes();
            if bytes.len() > MAX_SESSION_INPUT_BYTES {
                return Err(format!("input exceeds {MAX_SESSION_INPUT_BYTES} bytes"));
            }
            Ok(bytes.to_vec())
        }
        "base64" => {
            let max_encoded = MAX_SESSION_INPUT_BYTES.div_ceil(3).saturating_mul(4);
            if input.len() > max_encoded {
                return Err(format!(
                    "base64 input exceeds {MAX_SESSION_INPUT_BYTES} decoded bytes"
                ));
            }
            let bytes = BASE64
                .decode(input)
                .map_err(|err| format!("invalid base64 input: {err}"))?;
            if bytes.len() > MAX_SESSION_INPUT_BYTES {
                return Err(format!("input exceeds {MAX_SESSION_INPUT_BYTES} bytes"));
            }
            Ok(bytes)
        }
        other => Err(format!(
            "unsupported input encoding {other:?}; expected \"utf8\" or \"base64\""
        )),
    }
}

fn decode_transfer_chunk(data: &str) -> Result<Vec<u8>, String> {
    let max_encoded = MAX_TRANSFER_CHUNK_BYTES.div_ceil(3).saturating_mul(4);
    if data.is_empty() {
        return Err("base64 transfer chunk must not be empty".to_string());
    }
    if data.len() > max_encoded {
        return Err(format!(
            "base64 transfer chunk exceeds {MAX_TRANSFER_CHUNK_BYTES} decoded bytes"
        ));
    }
    let bytes = BASE64
        .decode(data)
        .map_err(|err| format!("invalid base64 transfer chunk: {err}"))?;
    if bytes.is_empty() {
        return Err("base64 transfer chunk must not be empty".to_string());
    }
    if bytes.len() > MAX_TRANSFER_CHUNK_BYTES {
        return Err(format!(
            "base64 transfer chunk exceeds {MAX_TRANSFER_CHUNK_BYTES} decoded bytes"
        ));
    }
    if BASE64.encode(&bytes) != data {
        return Err("invalid base64 transfer chunk: must be canonical standard base64".to_string());
    }
    Ok(bytes)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SessionSnapshotStartArgs {
    session_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ExportReadArgs {
    transfer_id: String,
    offset: u64,
    #[serde(default)]
    max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ImportStartArgs {
    total_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ImportWriteArgs {
    transfer_id: String,
    offset: u64,
    data: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ImportFinishArgs {
    transfer_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TransferAbortArgs {
    transfer_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SessionStartArgs {
    name: String,
    program: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    rows: Option<u16>,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    max_steps: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SessionSendArgs {
    session_id: String,
    #[serde(default)]
    input: Option<String>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    steps: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SessionResizeArgs {
    session_id: String,
    rows: u16,
    cols: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SessionCloseArgs {
    session_id: String,
    #[serde(default)]
    save: Option<bool>,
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
    image: Option<String>,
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
            image: None,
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
            image: None,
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
