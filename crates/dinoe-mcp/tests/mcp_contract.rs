use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use dinoe_control::SandboxStore;
use dinoe_core::FilesystemImage;
use dinoe_mcp::{McpServer, serve_stdio};
use serde_json::{Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-mcp-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(format!("{name}.elf"));
    fs::read(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

fn test_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image.add_dir("/bin").unwrap();
    image.add_file("/bin/echo", &fixture("echo")).unwrap();
    image.add_file("/bin/persist", &fixture("persist")).unwrap();
    image.add_file("/bin/abi", &fixture("abi")).unwrap();
    image.add_file("/bin/fail", &fixture("exit_code")).unwrap();
    image.add_file("/bin/meta", &fixture("meta")).unwrap();
    image.add_file("/etc/motd", b"host-motd\n").unwrap();
    image.add_symlink("/bin/echo-link", "echo").unwrap();
    image
}

fn setup() -> (TempDir, SandboxStore, McpServer) {
    let temp = TempDir::new("contract");
    let store = SandboxStore::new(temp.path.join("store"));
    store.create("dev", test_image(), 7).unwrap();
    let server = McpServer::new(store.clone());
    (temp, store, server)
}

fn send(server: &mut McpServer, message: Value) -> Option<Value> {
    let line = serde_json::to_string(&message).unwrap();
    let response = server.handle_line(&line)?;
    assert!(!response.contains('\n'), "response must be one line");
    Some(serde_json::from_str(&response).unwrap())
}

fn request(server: &mut McpServer, id: u64, method: &str, params: Value) -> Value {
    let mut message = json!({"jsonrpc": "2.0", "id": id, "method": method});
    if !params.is_null() {
        message["params"] = params;
    }
    send(server, message).unwrap_or_else(|| panic!("expected response for {method}"))
}

fn legacy_initialize(server: &mut McpServer, version: &str) -> Value {
    let response = request(
        server,
        1,
        "initialize",
        json!({
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1.0"}
        }),
    );
    // Notifications produce no response.
    assert!(
        send(
            server,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .is_none()
    );
    response
}

fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1.0"}
    })
}

fn modern_params(mut params: Value) -> Value {
    params["_meta"] = modern_meta();
    params
}

fn modern_request(server: &mut McpServer, id: u64, method: &str, params: Value) -> Value {
    request(server, id, method, modern_params(params))
}

fn tool_result_structured(response: &Value) -> Value {
    assert_eq!(response["result"]["isError"], false, "response: {response}");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(response["result"]["structuredContent"], parsed);
    parsed
}

#[test]
fn legacy_handshake_tools_errors_and_notifications() {
    let (_temp, _store, mut server) = setup();

    // Requests before initialization require modern _meta (and fail clearly).
    let before = request(&mut server, 1, "tools/list", json!({}));
    assert_eq!(before["error"]["code"], -32602);

    // Legacy requests with the wrong handshake shape are rejected.
    let bad_init = request(
        &mut server,
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    );
    assert_eq!(bad_init["error"]["code"], -32602);

    let init = legacy_initialize(&mut server, "2025-06-18");
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["capabilities"]["tools"], json!({}));
    assert_eq!(init["result"]["serverInfo"]["name"], "dinoe");
    assert_eq!(init["result"]["serverInfo"]["version"], "0.21.0");
    assert!(init["result"].get("resultType").is_none());

    // The previous initialize failed, then succeeded; tools now work.
    let list = request(&mut server, 2, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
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
            "image_ls"
        ]
    );
    for tool in tools {
        assert!(tool["description"].as_str().is_some_and(|d| !d.is_empty()));
        assert_eq!(tool["inputSchema"]["type"], "object");
    }
    assert!(list["result"].get("resultType").is_none());
    assert!(list["result"].get("ttlMs").is_none());

    let ls = request(
        &mut server,
        3,
        "tools/call",
        json!({"name": "sandbox_ls", "arguments": {}}),
    );
    let ls_value = tool_result_structured(&ls);
    assert_eq!(ls_value["sandboxes"][0]["name"], "dev");
    assert_eq!(ls_value["sandboxes"][0]["seed"], "7");
    assert!(ls["result"].get("resultType").is_none());

    let exec = request(
        &mut server,
        4,
        "tools/call",
        json!({
            "name": "sandbox_exec",
            "arguments": {"name": "dev", "program": "/bin/echo", "stdin": "mcp\n"}
        }),
    );
    let value = tool_result_structured(&exec);
    assert_eq!(value["sandbox"], "dev");
    assert_eq!(value["status"], "exited");
    assert_eq!(value["exitCode"], 0);
    assert_eq!(
        BASE64.decode(value["stdout"].as_str().unwrap()).unwrap(),
        b"echo:mcp\n"
    );
    assert_eq!(value["stderr"], "");
    assert_eq!(value["fault"], Value::Null);

    let fault = request(
        &mut server,
        5,
        "tools/call",
        json!({
            "name": "sandbox_exec",
            "arguments": {"name": "dev", "program": "/bin/fail", "args": ["300"]}
        }),
    );
    let value = tool_result_structured(&fault);
    assert_eq!(value["status"], "exited");
    assert_eq!(value["exitCode"], 44);
    assert_eq!(
        BASE64.decode(value["stderr"].as_str().unwrap()).unwrap(),
        b"err\n"
    );

    // Ping and notifications.
    let ping = request(&mut server, 6, "ping", json!({}));
    assert_eq!(ping["result"], json!({}));
    assert!(
        send(
            &mut server,
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}})
        )
        .is_none()
    );
    assert!(
        send(
            &mut server,
            json!({"jsonrpc": "2.0", "method": "notifications/unknown"})
        )
        .is_none()
    );

    // Protocol errors vs tool execution errors.
    let unknown_method = request(&mut server, 7, "resources/list", modern_params(json!({})));
    assert_eq!(unknown_method["error"]["code"], -32601);
    let unknown_tool = request(
        &mut server,
        8,
        "tools/call",
        modern_params(json!({"name": "nope", "arguments": {}})),
    );
    assert_eq!(unknown_tool["error"]["code"], -32602);
    assert_eq!(unknown_tool["error"]["message"], "Unknown tool: nope");
    let invalid_args = request(
        &mut server,
        9,
        "tools/call",
        json!({"name": "sandbox_exec", "arguments": {"name": "dev"}}),
    );
    assert_eq!(invalid_args["result"]["isError"], true);
    assert!(
        invalid_args["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("invalid arguments")
    );
    assert!(invalid_args["result"].get("structuredContent").is_none());
    let missing_name = request(&mut server, 10, "tools/call", json!({"arguments": {}}));
    assert_eq!(missing_name["error"]["code"], -32602);
    let bad_args_type = request(
        &mut server,
        11,
        "tools/call",
        json!({"name": "sandbox_ls", "arguments": []}),
    );
    assert_eq!(bad_args_type["error"]["code"], -32602);

    // Parse/invalid request handling and legacy version negotiation.
    let parse = server.handle_line("not json").unwrap();
    let parse: Value = serde_json::from_str(&parse).unwrap();
    assert_eq!(parse["error"]["code"], -32700);
    assert_eq!(parse["id"], Value::Null);
    let invalid = send(&mut server, json!({"id": 12, "method": "ping"})).unwrap();
    assert_eq!(invalid["error"]["code"], -32600);

    let mut fresh = McpServer::new(_store.clone());
    let init_newer = legacy_initialize(&mut fresh, "2025-11-25");
    assert_eq!(init_newer["result"]["protocolVersion"], "2025-11-25");
    let mut fresh2 = McpServer::new(_store.clone());
    let init_other = legacy_initialize(&mut fresh2, "1999-01-01");
    assert_eq!(init_other["result"]["protocolVersion"], "2025-11-25");
}

#[test]
fn modern_discover_tools_lifecycle_and_validation() {
    let (_temp, _store, mut server) = setup();

    // Modern works without any legacy initialize handshake.
    let discover = modern_request(&mut server, 1, "server/discover", json!({}));
    assert_eq!(discover["result"]["resultType"], "complete");
    assert_eq!(
        discover["result"]["supportedVersions"],
        json!(["2026-07-28"])
    );
    assert_eq!(discover["result"]["capabilities"]["tools"], json!({}));
    assert_eq!(
        discover["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "dinoe"
    );
    assert_eq!(discover["result"]["ttlMs"], 60000);
    assert_eq!(discover["result"]["cacheScope"], "public");

    let list = modern_request(&mut server, 2, "tools/list", json!({}));
    assert_eq!(list["result"]["resultType"], "complete");
    assert_eq!(list["result"]["ttlMs"], 60000);
    assert_eq!(list["result"]["cacheScope"], "public");
    assert_eq!(
        list["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["version"],
        "0.21.0"
    );
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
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
            "image_ls"
        ]
    );
    // Deterministic list order across repeated calls.
    let list_again = modern_request(&mut server, 3, "tools/list", json!({}));
    assert_eq!(list["result"]["tools"], list_again["result"]["tools"]);

    // Create a sandbox using only inline files (base64 ELF + UTF-8 text), dirs and symlinks.
    let create = modern_request(
        &mut server,
        4,
        "tools/call",
        json!({
            "name": "sandbox_create",
            "arguments": {
                "name": "agent",
                "seed": "42",
                "dirs": ["/var/empty"],
                "files": [
                    {"path": "/bin/echo", "content": BASE64.encode(fixture("echo")), "encoding": "base64"},
                    {"path": "/bin/persist", "content": BASE64.encode(fixture("persist")), "encoding": "base64"},
                    {"path": "/etc/msg", "content": "hello"}
                ],
                "symlinks": [{"path": "/bin/e", "target": "echo"}]
            }
        }),
    );
    let created = tool_result_structured(&create);
    assert_eq!(create["result"]["resultType"], "complete");
    assert_eq!(
        create["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "dinoe"
    );
    assert_eq!(created["name"], "agent");
    assert_eq!(created["seed"], "42");
    assert_eq!(created["snapshots"], json!([]));

    let exec = modern_request(
        &mut server,
        5,
        "tools/call",
        json!({
            "name": "sandbox_exec",
            "arguments": {"name": "agent", "program": "/bin/e", "stdin": "agent\n"}
        }),
    );
    let value = tool_result_structured(&exec);
    assert_eq!(
        BASE64.decode(value["stdout"].as_str().unwrap()).unwrap(),
        b"echo:agent\n"
    );

    let p0 = modern_request(
        &mut server,
        6,
        "tools/call",
        json!({"name": "sandbox_exec", "arguments": {"name": "agent", "program": "/bin/persist"}}),
    );
    assert_eq!(
        BASE64
            .decode(tool_result_structured(&p0)["stdout"].as_str().unwrap())
            .unwrap(),
        b"count=0\n"
    );
    let p1 = modern_request(
        &mut server,
        7,
        "tools/call",
        json!({"name": "sandbox_exec", "arguments": {"name": "agent", "program": "/bin/persist"}}),
    );
    assert_eq!(
        BASE64
            .decode(tool_result_structured(&p1)["stdout"].as_str().unwrap())
            .unwrap(),
        b"count=1\n"
    );

    let snap = modern_request(
        &mut server,
        8,
        "tools/call",
        json!({"name": "sandbox_snap", "arguments": {"name": "agent", "snapshot": "base"}}),
    );
    let snap_value = tool_result_structured(&snap);
    assert_eq!(snap_value["snapshots"], json!(["base"]));

    let fork = modern_request(
        &mut server,
        9,
        "tools/call",
        json!({"name": "sandbox_fork", "arguments": {"name": "agent", "into": "copy", "snapshot": "base"}}),
    );
    let fork_value = tool_result_structured(&fork);
    assert_eq!(fork_value["name"], "copy");
    assert_eq!(fork_value["seed"], "42");
    assert_eq!(fork_value["snapshots"], json!([]));

    let p2 = modern_request(
        &mut server,
        10,
        "tools/call",
        json!({"name": "sandbox_exec", "arguments": {"name": "agent", "program": "/bin/persist"}}),
    );
    assert_eq!(
        BASE64
            .decode(tool_result_structured(&p2)["stdout"].as_str().unwrap())
            .unwrap(),
        b"count=2\n"
    );
    let copy_first = modern_request(
        &mut server,
        11,
        "tools/call",
        json!({"name": "sandbox_exec", "arguments": {"name": "copy", "program": "/bin/persist"}}),
    );
    assert_eq!(
        BASE64
            .decode(
                tool_result_structured(&copy_first)["stdout"]
                    .as_str()
                    .unwrap()
            )
            .unwrap(),
        b"count=2\n"
    );

    let ls = modern_request(
        &mut server,
        12,
        "tools/call",
        json!({"name": "sandbox_ls", "arguments": {}}),
    );
    let ls_value = tool_result_structured(&ls);
    assert_eq!(ls_value["sandboxes"].as_array().unwrap().len(), 3);
    assert_eq!(ls_value["sandboxes"][0]["name"], "agent");
    assert_eq!(ls_value["sandboxes"][0]["snapshots"], json!(["base"]));
    assert_eq!(ls_value["sandboxes"][1]["name"], "copy");
    assert_eq!(ls_value["sandboxes"][2]["name"], "dev");

    let rm = modern_request(
        &mut server,
        13,
        "tools/call",
        json!({"name": "sandbox_rm", "arguments": {"name": "copy"}}),
    );
    assert_eq!(
        tool_result_structured(&rm),
        json!({"name": "copy", "removed": true})
    );
    let rm_again = modern_request(
        &mut server,
        14,
        "tools/call",
        json!({"name": "sandbox_rm", "arguments": {"name": "copy"}}),
    );
    assert_eq!(rm_again["result"]["isError"], true);
    assert!(
        rm_again["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not found")
    );

    // Tool input errors: bad base64/encoding, duplicate, invalid arguments.
    let bad_base64 = modern_request(
        &mut server,
        15,
        "tools/call",
        json!({
            "name": "sandbox_create",
            "arguments": {"name": "bad64", "files": [{"path": "/x", "content": "!!not-base64!!", "encoding": "base64"}]}
        }),
    );
    assert_eq!(bad_base64["result"]["isError"], true);
    assert!(
        bad_base64["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("invalid base64")
    );
    let bad_encoding = modern_request(
        &mut server,
        16,
        "tools/call",
        json!({
            "name": "sandbox_create",
            "arguments": {"name": "badenc", "files": [{"path": "/x", "content": "x", "encoding": "hex"}]}
        }),
    );
    assert_eq!(bad_encoding["result"]["isError"], true);
    let duplicate = modern_request(
        &mut server,
        17,
        "tools/call",
        json!({"name": "sandbox_create", "arguments": {"name": "agent"}}),
    );
    assert_eq!(duplicate["result"]["isError"], true);
    assert!(
        duplicate["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("already exists")
    );

    // Modern protocol validation errors.
    let missing_meta = request(&mut server, 18, "tools/list", json!({}));
    assert_eq!(missing_meta["error"]["code"], -32602);
    let missing_caps = request(
        &mut server,
        19,
        "tools/list",
        json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}),
    );
    assert_eq!(missing_caps["error"]["code"], -32602);
    let bad_version = request(
        &mut server,
        20,
        "tools/list",
        json!({"_meta": {
            "io.modelcontextprotocol/protocolVersion": "1900-01-01",
            "io.modelcontextprotocol/clientCapabilities": {}
        }}),
    );
    assert_eq!(bad_version["error"]["code"], -32022);
    assert_eq!(
        bad_version["error"]["data"]["supported"],
        json!(["2026-07-28"])
    );
    assert_eq!(bad_version["error"]["data"]["requested"], "1900-01-01");
    let non_string_version = request(
        &mut server,
        21,
        "tools/list",
        json!({"_meta": {
            "io.modelcontextprotocol/protocolVersion": 20260728,
            "io.modelcontextprotocol/clientCapabilities": {}
        }}),
    );
    assert_eq!(non_string_version["error"]["code"], -32602);
    let bad_meta = request(&mut server, 22, "tools/list", json!({"_meta": "nope"}));
    assert_eq!(bad_meta["error"]["code"], -32602);
    let bad_params = request(&mut server, 23, "tools/list", json!(["nope"]));
    assert_eq!(bad_params["error"]["code"], -32602);
    let bad_arguments = modern_request(
        &mut server,
        24,
        "tools/call",
        json!({"name": "sandbox_ls", "arguments": "nope"}),
    );
    assert_eq!(bad_arguments["error"]["code"], -32602);
    let unknown_modern_tool = modern_request(
        &mut server,
        25,
        "tools/call",
        json!({"name": "nope", "arguments": {}}),
    );
    assert_eq!(unknown_modern_tool["error"]["code"], -32602);
    let discover_bad_version = request(
        &mut server,
        26,
        "server/discover",
        json!({"_meta": {
            "io.modelcontextprotocol/protocolVersion": "1900-01-01",
            "io.modelcontextprotocol/clientCapabilities": {}
        }}),
    );
    assert_eq!(discover_bad_version["error"]["code"], -32022);
}

#[test]
fn dual_era_server_can_serve_both_legacy_and_modern_clients() {
    let (_temp, _store, mut server) = setup();
    legacy_initialize(&mut server, "2025-06-18");
    let legacy_list = request(&mut server, 2, "tools/list", json!({}));
    assert!(legacy_list["result"].get("resultType").is_none());
    assert_eq!(legacy_list["result"]["tools"].as_array().unwrap().len(), 17);
    let modern_list = modern_request(&mut server, 3, "tools/list", json!({}));
    assert_eq!(modern_list["result"]["resultType"], "complete");
    assert_eq!(modern_list["result"]["ttlMs"], 60000);
}

#[test]
fn serve_stdio_writes_only_newline_delimited_messages_and_exits_on_eof() {
    let temp = TempDir::new("stdio");
    let store = SandboxStore::new(temp.path.join("store"));
    store.create("dev", test_image(), 7).unwrap();

    let mut input = String::new();
    input.push_str(
        &serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "stdio", "version": "1"}
            }
        }))
        .unwrap(),
    );
    input.push('\n');
    input.push_str(
        &serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .unwrap(),
    );
    input.push('\n');
    input.push_str(
        &serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "sandbox_ls", "arguments": {}}
        }))
        .unwrap(),
    );
    input.push('\n');
    input.push_str("not json\n");
    input.push_str(
        &serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list",
            "params": {"_meta": modern_meta()}
        }))
        .unwrap(),
    );
    input.push('\n');

    let mut output = Vec::new();
    serve_stdio(store, Cursor::new(input.into_bytes()), &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "notification produces no line: {text}");
    for line in &lines {
        assert!(!line.is_empty());
        let value: Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["jsonrpc"], "2.0");
    }
    assert_eq!(lines.iter().filter(|l| l.contains("\"error\"")).count(), 1);
    let parse_error: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(parse_error["error"]["code"], -32700);
    let modern_list: Value = serde_json::from_str(lines[3]).unwrap();
    assert_eq!(modern_list["result"]["resultType"], "complete");
}

#[test]
fn legacy_requests_with_meta_are_served_as_legacy() {
    let (_temp, _store, mut server) = setup();
    legacy_initialize(&mut server, "2025-06-18");

    let list = request(
        &mut server,
        2,
        "tools/list",
        json!({"_meta": {"progressToken": "p1", "custom/key": 1}}),
    );
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 17);
    assert!(list["result"].get("resultType").is_none());

    let ping = request(
        &mut server,
        3,
        "ping",
        json!({"_meta": {"progressToken": "p2"}}),
    );
    assert_eq!(ping["result"], json!({}));

    let call = request(
        &mut server,
        4,
        "tools/call",
        json!({
            "name": "sandbox_ls",
            "arguments": {},
            "_meta": {"progressToken": "p3", "io.example.com/note": "legacy"}
        }),
    );
    let value = tool_result_structured(&call);
    assert_eq!(value["sandboxes"][0]["name"], "dev");
    assert!(call["result"].get("resultType").is_none());

    // Non-object _meta is still invalid after a legacy handshake.
    let bad_meta = request(
        &mut server,
        5,
        "tools/list",
        json!({"_meta": "not-an-object"}),
    );
    assert_eq!(bad_meta["error"]["code"], -32602);

    // Modern reserved keys still switch era classification.
    let modern = request(
        &mut server,
        6,
        "tools/list",
        json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}),
    );
    assert_eq!(modern["error"]["code"], -32602);
    assert!(
        modern["error"]["message"]
            .as_str()
            .unwrap()
            .contains("clientCapabilities")
    );
}

#[test]
fn tool_exec_budgets_and_create_sizes_are_hard_bounded() {
    let (_temp, _store, mut server) = setup();

    let too_many_steps = request(
        &mut server,
        2,
        "tools/call",
        modern_params(json!({
            "name": "sandbox_exec",
            "arguments": {
                "name": "dev",
                "program": "/bin/echo",
                "maxSteps": dinoe_mcp::MAX_TOOL_STEPS + 1
            }
        })),
    );
    assert_eq!(too_many_steps["result"]["isError"], true);
    assert!(
        too_many_steps["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("maxSteps must be <=")
    );

    let too_many_bytes = request(
        &mut server,
        3,
        "tools/call",
        modern_params(json!({
            "name": "sandbox_exec",
            "arguments": {
                "name": "dev",
                "program": "/bin/echo",
                "maxOutputBytes": dinoe_mcp::MAX_TOOL_OUTPUT_BYTES + 1
            }
        })),
    );
    assert_eq!(too_many_bytes["result"]["isError"], true);
    assert!(
        too_many_bytes["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("maxOutputBytes must be <=")
    );

    // Over-count inline entries are rejected before any image is built.
    let dirs = vec!["/d"; dinoe_core::Limits::default().max_files + 1];
    let create = request(
        &mut server,
        4,
        "tools/call",
        modern_params(json!({
            "name": "sandbox_create",
            "arguments": {"name": "huge", "dirs": dirs}
        })),
    );
    assert_eq!(create["result"]["isError"], true);
    assert!(
        create["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("max_files")
    );
    let ls = request(
        &mut server,
        5,
        "tools/call",
        modern_params(json!({"name": "sandbox_ls", "arguments": {}})),
    );
    assert_eq!(
        tool_result_structured(&ls)["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn tool_exec_persists_metadata_and_hardlinks() {
    let (_temp, _store, mut server) = setup();
    let first = request(
        &mut server,
        2,
        "tools/call",
        modern_params(json!({
            "name": "sandbox_exec",
            "arguments": {"name": "dev", "program": "/bin/meta"}
        })),
    );
    let value = tool_result_structured(&first);
    assert_eq!(value["status"], "exited");
    assert_eq!(value["exitCode"], 0);
    let out = String::from_utf8(BASE64.decode(value["stdout"].as_str().unwrap()).unwrap()).unwrap();
    assert!(out.contains("symlink-link-ok=1 lstat-mode=120777"), "{out}");
    assert!(
        out.contains("mkdir mode=040755 nlink=2 uid=1000 gid=1000 size=0"),
        "{out}"
    );

    let verify = request(
        &mut server,
        3,
        "tools/call",
        modern_params(json!({
            "name": "sandbox_exec",
            "arguments": {"name": "dev", "program": "/bin/meta", "args": ["verify"]}
        })),
    );
    let value = tool_result_structured(&verify);
    assert_eq!(value["status"], "exited");
    assert_eq!(value["exitCode"], 0);
    assert_eq!(
        BASE64.decode(value["stdout"].as_str().unwrap()).unwrap(),
        b"verify-ok=1\n"
    );

    let snap = request(
        &mut server,
        4,
        "tools/call",
        modern_params(json!({
            "name": "sandbox_snap",
            "arguments": {"name": "dev", "snapshot": "meta-snap"}
        })),
    );
    let value = tool_result_structured(&snap);
    assert_eq!(value["snapshots"], json!(["meta-snap"]));
    let fork = request(
        &mut server,
        5,
        "tools/call",
        modern_params(json!({
            "name": "sandbox_fork",
            "arguments": {"name": "dev", "into": "copy", "snapshot": "meta-snap"}
        })),
    );
    assert_eq!(tool_result_structured(&fork)["name"], "copy");
    let verify_copy = request(
        &mut server,
        6,
        "tools/call",
        modern_params(json!({
            "name": "sandbox_exec",
            "arguments": {"name": "copy", "program": "/bin/meta", "args": ["verify"]}
        })),
    );
    let value = tool_result_structured(&verify_copy);
    assert_eq!(
        BASE64.decode(value["stdout"].as_str().unwrap()).unwrap(),
        b"verify-ok=1\n"
    );
}

#[test]
fn tool_identity_arguments_persist_override_and_validate() {
    let (temp, _store, mut server) = setup();
    let cred_b64 = BASE64.encode(fixture("cred"));
    let create = modern_request(
        &mut server,
        2,
        "tools/call",
        json!({
            "name": "sandbox_create",
            "arguments": {
                "name": "ident",
                "seed": "11",
                "uid": 1234,
                "gid": 2345,
                "groups": [7, 8],
                "files": [
                    {"path": "/bin/cred", "content": cred_b64, "encoding": "base64"}
                ]
            }
        }),
    );
    let created = tool_result_structured(&create);
    assert_eq!(created["name"], "ident");
    assert_eq!(
        fs::read(temp.path.join("store/sandboxes/ident/meta.json")).unwrap(),
        b"{\"format\":2,\"name\":\"ident\",\"seed\":\"11\",\"uid\":1234,\"gid\":2345,\"groups\":[7,8]}"
    );

    let exec = modern_request(
        &mut server,
        3,
        "tools/call",
        json!({
            "name": "sandbox_exec",
            "arguments": {"name": "ident", "program": "/bin/cred"}
        }),
    );
    let value = tool_result_structured(&exec);
    assert_eq!(
        BASE64.decode(value["stdout"].as_str().unwrap()).unwrap(),
        b"uid=1234 euid=1234 gid=2345 egid=2345\n\
resuid=1234.1234.1234 resgid=2345.2345.2345\n\
groups=2 list=7,8\n\
auxv=1234.1234.2345.2345.0\n"
    );

    let override_exec = modern_request(
        &mut server,
        4,
        "tools/call",
        json!({
            "name": "sandbox_exec",
            "arguments": {
                "name": "ident",
                "program": "/bin/cred",
                "uid": 0,
                "gid": 0,
                "groups": [9]
            }
        }),
    );
    let value = tool_result_structured(&override_exec);
    assert_eq!(
        BASE64.decode(value["stdout"].as_str().unwrap()).unwrap(),
        b"uid=0 euid=0 gid=0 egid=0\n\
resuid=0.0.0 resgid=0.0.0\n\
groups=1 list=9\n\
auxv=0.0.0.0.0\n"
    );
    assert_eq!(
        fs::read(temp.path.join("store/sandboxes/ident/meta.json")).unwrap(),
        b"{\"format\":2,\"name\":\"ident\",\"seed\":\"11\",\"uid\":1234,\"gid\":2345,\"groups\":[7,8]}"
    );

    // Invalid group counts are tool errors and create no state.
    let too_many: Vec<u32> = vec![1; 65];
    let bad_create = modern_request(
        &mut server,
        5,
        "tools/call",
        json!({
            "name": "sandbox_create",
            "arguments": {"name": "bad", "groups": too_many}
        }),
    );
    assert_eq!(bad_create["result"]["isError"], true);
    assert!(
        bad_create["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("supplementary group")
    );
    assert!(!temp.path.join("store/sandboxes/bad").exists());
    let bad_exec = modern_request(
        &mut server,
        6,
        "tools/call",
        json!({
            "name": "sandbox_exec",
            "arguments": {"name": "ident", "program": "/bin/cred", "groups": too_many}
        }),
    );
    assert_eq!(bad_exec["result"]["isError"], true);
    assert!(
        bad_exec["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("supplementary group")
    );
    let bad_type = modern_request(
        &mut server,
        7,
        "tools/call",
        json!({
            "name": "sandbox_create",
            "arguments": {"name": "bad2", "uid": -1}
        }),
    );
    assert_eq!(bad_type["result"]["isError"], true);
    assert!(!temp.path.join("store/sandboxes/bad2").exists());
    let bad_gid = modern_request(
        &mut server,
        9,
        "tools/call",
        json!({
            "name": "sandbox_create",
            "arguments": {"name": "bad3", "groups": [4294967295u32]}
        }),
    );
    assert_eq!(bad_gid["result"]["isError"], true);
    assert!(
        bad_gid["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("supplementary group IDs")
    );
    assert!(!temp.path.join("store/sandboxes/bad3").exists());

    // Schema exposes the new optional fields with correct bounds.
    let list = modern_request(&mut server, 8, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    let create_tool = tools
        .iter()
        .find(|tool| tool["name"] == "sandbox_create")
        .unwrap();
    let create_props = &create_tool["inputSchema"]["properties"];
    assert_eq!(create_props["uid"]["maximum"], json!(4_294_967_295u32));
    assert_eq!(create_props["gid"]["maximum"], json!(4_294_967_295u32));
    assert_eq!(create_props["groups"]["maxItems"], json!(64));
    assert_eq!(
        create_props["groups"]["items"]["maximum"],
        json!(4_294_967_294u32)
    );
    let exec_tool = tools
        .iter()
        .find(|tool| tool["name"] == "sandbox_exec")
        .unwrap();
    let exec_props = &exec_tool["inputSchema"]["properties"];
    assert_eq!(exec_props["uid"]["maximum"], json!(4_294_967_295u32));
    assert_eq!(exec_props["groups"]["maxItems"], json!(64));
}

#[test]
fn tool_errors_do_not_expose_host_store_paths() {
    let (temp, _store, mut server) = setup();
    let _ = legacy_initialize(&mut server, "2025-11-25");
    // Replace the store's sandboxes directory with a regular file to trigger
    // a corrupt-store error that internally contains the absolute store path.
    let sandboxes = temp.path.join("store").join("sandboxes");
    fs::remove_dir_all(&sandboxes).unwrap();
    fs::write(&sandboxes, b"not a directory").unwrap();
    let response = request(
        &mut server,
        90,
        "tools/call",
        json!({"name": "sandbox_ls", "arguments": {}}),
    );
    assert_eq!(response["result"]["isError"], true);
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let root = temp.path.to_string_lossy();
    assert!(
        !text.contains(root.as_ref()),
        "tool error leaked host store path: {text}"
    );
    assert!(
        !text.contains("store/sandboxes"),
        "tool error leaked store-relative path: {text}"
    );
    assert_eq!(text, "sandbox store is corrupt");
}

fn session_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image.add_file("/bin/ptytool", &fixture("ptytool")).unwrap();
    image.add_file("/bin/persist", &fixture("persist")).unwrap();
    image.add_file("/bin/ttyout", &fixture("ttyout")).unwrap();
    image
}

fn session_setup() -> (TempDir, SandboxStore, McpServer) {
    let temp = TempDir::new("session");
    let store = SandboxStore::new(temp.path.join("store"));
    store.create("pty", session_image(), 7).unwrap();
    let server = McpServer::new(store.clone());
    (temp, store, server)
}

fn session_call(server: &mut McpServer, id: u64, name: &str, arguments: Value) -> Value {
    modern_request(
        server,
        id,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
}

fn session_error_text(response: &Value) -> String {
    assert_eq!(response["result"]["isError"], true, "response: {response}");
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn tool_session_pty_roundtrip_streams_output_resize_signals_and_persists() {
    let (_temp, _store, mut server) = session_setup();
    let start = session_call(
        &mut server,
        2,
        "sandbox_session_start",
        json!({
            "name": "pty",
            "program": "/bin/ptytool",
            "args": ["host"],
            "rows": 30,
            "cols": 90
        }),
    );
    let started = tool_result_structured(&start);
    assert_eq!(started["sessionId"], "s1");
    assert_eq!(started["sandbox"], "pty");
    assert_eq!(started["status"], "pty_wait");
    assert_eq!(started["exitCode"], Value::Null);
    assert_eq!(started["fault"], Value::Null);
    assert_eq!(started["pendingInputBytes"], 0);
    assert!(started["steps"].as_u64().unwrap() > 0);
    assert_eq!(
        BASE64.decode(started["output"].as_str().unwrap()).unwrap(),
        b"ready tty=1 rows=30 cols=90\r\n> "
    );

    // Live sessions block conflicting mutating tools on the same sandbox.
    let blocked_exec = session_call(
        &mut server,
        3,
        "sandbox_exec",
        json!({"name": "pty", "program": "/bin/ptytool", "args": ["host"]}),
    );
    assert!(session_error_text(&blocked_exec).contains("live session"));
    let blocked_snap = session_call(
        &mut server,
        4,
        "sandbox_snap",
        json!({"name": "pty", "snapshot": "s"}),
    );
    assert!(session_error_text(&blocked_snap).contains("live session"));
    let blocked_fork = session_call(
        &mut server,
        5,
        "sandbox_fork",
        json!({"name": "pty", "into": "copy"}),
    );
    assert!(session_error_text(&blocked_fork).contains("live session"));
    let duplicate = session_call(
        &mut server,
        6,
        "sandbox_session_start",
        json!({"name": "pty", "program": "/bin/ptytool", "args": ["host"]}),
    );
    assert!(session_error_text(&duplicate).contains("already has live session"));

    // UTF-8 input produces echo + guest output.
    let send = session_call(
        &mut server,
        7,
        "sandbox_session_send",
        json!({"sessionId": "s1", "input": "hello\n"}),
    );
    let sent = tool_result_structured(&send);
    assert_eq!(sent["status"], "pty_wait");
    assert_eq!(
        BASE64.decode(sent["output"].as_str().unwrap()).unwrap(),
        b"hello\r\nline:hello\r\n> "
    );

    // Tiny step budget returns step_limit with a resumable session; an empty
    // send resumes and drains the guest output.
    let limited = session_call(
        &mut server,
        8,
        "sandbox_session_send",
        json!({"sessionId": "s1", "input": "slow\n", "steps": 1}),
    );
    let limited = tool_result_structured(&limited);
    assert_eq!(limited["status"], "step_limit");
    let resume = session_call(
        &mut server,
        9,
        "sandbox_session_send",
        json!({"sessionId": "s1", "steps": 1000000}),
    );
    let resumed = tool_result_structured(&resume);
    assert_eq!(resumed["status"], "pty_wait");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&BASE64.decode(limited["output"].as_str().unwrap()).unwrap()),
        String::from_utf8_lossy(&BASE64.decode(resumed["output"].as_str().unwrap()).unwrap())
    );
    assert!(combined.contains("line:slow\r\n"), "{combined:?}");

    let resize = session_call(
        &mut server,
        10,
        "sandbox_session_resize",
        json!({"sessionId": "s1", "rows": 40, "cols": 100}),
    );
    let resized = tool_result_structured(&resize);
    assert_eq!(resized["resized"], true);
    let winch = session_call(
        &mut server,
        11,
        "sandbox_session_send",
        json!({"sessionId": "s1", "steps": 1000000}),
    );
    let winch = tool_result_structured(&winch);
    let winch_bytes = BASE64.decode(winch["output"].as_str().unwrap()).unwrap();
    let winch_out = String::from_utf8_lossy(&winch_bytes);
    assert!(
        winch_out.contains("winch rows=40 cols=100\r\n"),
        "{winch_out:?}"
    );

    // Base64 input can send control bytes (Ctrl-C -> SIGINT handler).
    let ctrl_c = session_call(
        &mut server,
        12,
        "sandbox_session_send",
        json!({"sessionId": "s1", "input": "Aw==", "encoding": "base64"}),
    );
    let ctrl_c = tool_result_structured(&ctrl_c);
    let ctrl_bytes = BASE64.decode(ctrl_c["output"].as_str().unwrap()).unwrap();
    let ctrl_out = String::from_utf8_lossy(&ctrl_bytes);
    assert!(ctrl_out.contains("^C\r\n"), "{ctrl_out:?}");
    assert!(ctrl_out.contains("sigint\r\n"), "{ctrl_out:?}");

    // Guest exit commits the filesystem and retires the session id.
    let exit = session_call(
        &mut server,
        13,
        "sandbox_session_send",
        json!({"sessionId": "s1", "input": "exit\n"}),
    );
    let exited = tool_result_structured(&exit);
    assert_eq!(exited["status"], "exited");
    assert_eq!(exited["exitCode"], 0);
    assert_eq!(
        BASE64.decode(exited["output"].as_str().unwrap()).unwrap(),
        b"exit\r\n"
    );
    let after = session_call(
        &mut server,
        14,
        "sandbox_session_send",
        json!({"sessionId": "s1", "input": "x"}),
    );
    assert!(session_error_text(&after).contains("unknown session"));
    // Sandbox is usable again after the session exits.
    let list = session_call(&mut server, 15, "sandbox_ls", json!({}));
    assert_eq!(
        tool_result_structured(&list)["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn tool_session_close_save_discard_and_input_errors_are_bounded() {
    let (_temp, _store, mut server) = session_setup();
    let start = session_call(
        &mut server,
        2,
        "sandbox_session_start",
        json!({"name": "pty", "program": "/bin/ptytool", "args": ["host"]}),
    );
    let id = tool_result_structured(&start)["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(id, "s1");

    // Invalid input encodings/schema/step bounds fail as model-facing errors.
    let too_big = session_call(
        &mut server,
        3,
        "sandbox_session_send",
        json!({"sessionId": id, "steps": dinoe_mcp::MAX_TOOL_STEPS + 1}),
    );
    assert!(session_error_text(&too_big).contains("steps must be <="));
    let bad_b64 = session_call(
        &mut server,
        4,
        "sandbox_session_send",
        json!({"sessionId": id, "input": "***", "encoding": "base64"}),
    );
    assert!(session_error_text(&bad_b64).contains("invalid base64"));
    let bad_enc = session_call(
        &mut server,
        5,
        "sandbox_session_send",
        json!({"sessionId": id, "input": "x", "encoding": "hex"}),
    );
    assert!(session_error_text(&bad_enc).contains("unsupported input encoding"));
    let unknown_field = session_call(
        &mut server,
        6,
        "sandbox_session_send",
        json!({"sessionId": id, "bogus": true}),
    );
    assert!(session_error_text(&unknown_field).contains("invalid arguments"));
    let unknown = session_call(
        &mut server,
        7,
        "sandbox_session_resize",
        json!({"sessionId": "nope", "rows": 30, "cols": 90}),
    );
    assert!(session_error_text(&unknown).contains("unknown session"));
    let bad_rows = session_call(
        &mut server,
        8,
        "sandbox_session_resize",
        json!({"sessionId": id, "rows": 70000, "cols": 90}),
    );
    assert!(session_error_text(&bad_rows).contains("invalid arguments"));

    // close without save discards live guest state and leaves the sandbox FS.
    let close = session_call(
        &mut server,
        9,
        "sandbox_session_close",
        json!({"sessionId": id}),
    );
    let closed = tool_result_structured(&close);
    assert_eq!(closed["closed"], true);
    assert_eq!(closed["saved"], false);
    let after = session_call(
        &mut server,
        10,
        "sandbox_session_close",
        json!({"sessionId": id}),
    );
    assert!(session_error_text(&after).contains("unknown session"));

    // A new session gets a fresh deterministic id and can be closed with save.
    let second = session_call(
        &mut server,
        11,
        "sandbox_session_start",
        json!({"name": "pty", "program": "/bin/ptytool", "args": ["host"]}),
    );
    let second = tool_result_structured(&second);
    assert_eq!(second["sessionId"], "s2");
    let close_save = session_call(
        &mut server,
        12,
        "sandbox_session_close",
        json!({"sessionId": "s2", "save": true}),
    );
    let closed_save = tool_result_structured(&close_save);
    assert_eq!(closed_save["saved"], true);
    // rm succeeds with no live session and removes sandbox state.
    let rm = session_call(&mut server, 13, "sandbox_rm", json!({"name": "pty"}));
    assert_eq!(tool_result_structured(&rm)["removed"], true);
}

#[test]
fn tool_session_input_queue_is_bounded_and_overlong_line_recovers() {
    let (_temp, _store, mut server) = session_setup();
    let start = session_call(
        &mut server,
        1,
        "sandbox_session_start",
        json!({"name": "pty", "program": "/bin/ptytool", "args": ["host"]}),
    );
    let id = tool_result_structured(&start)["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    let cap = dinoe_mcp::MAX_SESSION_INPUT_BYTES;
    // Exactly one MiB can be queued with steps=0; it stays pending without
    // executing or being silently truncated.
    let full = "x".repeat(cap);
    let queued = session_call(
        &mut server,
        2,
        "sandbox_session_send",
        json!({"sessionId": id, "input": full, "steps": 0}),
    );
    let queued = tool_result_structured(&queued);
    assert_eq!(queued["status"], "step_limit");
    assert_eq!(queued["pendingInputBytes"], cap);
    // Adding any more bytes is rejected before mutation; the session and its
    // bounded queue remain intact.
    let overflow = session_call(
        &mut server,
        3,
        "sandbox_session_send",
        json!({"sessionId": id, "input": "y", "steps": 0}),
    );
    assert!(session_error_text(&overflow).contains("pending session input exceeds"));
    let resume = session_call(
        &mut server,
        4,
        "sandbox_session_send",
        json!({"sessionId": id, "steps": 0}),
    );
    assert_eq!(tool_result_structured(&resume)["pendingInputBytes"], cap);
    let close = session_call(
        &mut server,
        5,
        "sandbox_session_close",
        json!({"sessionId": id}),
    );
    assert_eq!(tool_result_structured(&close)["closed"], true);

    // A canonical line over 64 KiB closes host input and clears the queue so
    // the session can still drain the flushed line/EOF and retire cleanly.
    let start = session_call(
        &mut server,
        6,
        "sandbox_session_start",
        json!({"name": "pty", "program": "/bin/ptytool", "args": ["host"]}),
    );
    let id = tool_result_structured(&start)["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    let line = format!("{}\n", "x".repeat(70_000));
    let too_long = session_call(
        &mut server,
        7,
        "sandbox_session_send",
        json!({"sessionId": id, "input": line}),
    );
    let message = session_error_text(&too_long);
    assert!(
        message.contains("canonical line exceeds 64 KiB"),
        "{message}"
    );
    assert!(message.contains("host input was closed"), "{message}");
    // The session was re-inserted in a recoverable state: repeated empty
    // sends drain the flushed 64 KiB line + EOF until the guest exits.
    let mut attempt = 0u64;
    loop {
        let drain = session_call(
            &mut server,
            8 + attempt,
            "sandbox_session_send",
            json!({"sessionId": id}),
        );
        assert_eq!(drain["result"]["isError"], false, "{drain}");
        let drained = &drain["result"]["structuredContent"];
        assert_eq!(drained["pendingInputBytes"], 0);
        let status = drained["status"].as_str().unwrap();
        if status == "exited" {
            assert_eq!(drained["exitCode"], 0);
            break;
        }
        assert_eq!(status, "pty_wait", "unexpected status: {drained:?}");
        attempt += 1;
        assert!(attempt < 32, "session did not drain to exit: {drained:?}");
    }
}

#[test]
fn tool_session_args_slots_output_limit_and_close_save_persistence() {
    let (_temp, store, mut server) = session_setup();
    // 256 args are accepted; the 257th is rejected before starting.
    let mut ok_args = vec!["a"; dinoe_mcp::MAX_SESSION_ARGS];
    ok_args[0] = "host";
    let too_many = vec!["a"; dinoe_mcp::MAX_SESSION_ARGS + 1];
    let bad_args = session_call(
        &mut server,
        1,
        "sandbox_session_start",
        json!({"name": "pty", "program": "/bin/ptytool", "args": too_many}),
    );
    assert!(session_error_text(&bad_args).contains("args must contain at most 256 items"));

    // Four live sessions are allowed; a fifth is rejected.
    for name in ["p2", "p3", "p4", "p5"] {
        store.create(name, session_image(), 7).unwrap();
    }
    let live = session_call(
        &mut server,
        2,
        "sandbox_session_start",
        json!({"name": "pty", "program": "/bin/ptytool", "args": ["host"]}),
    );
    let first_id = tool_result_structured(&live)["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    let mut ids = vec![first_id];
    for (i, name) in ["p2", "p3", "p4"].into_iter().enumerate() {
        let started = session_call(
            &mut server,
            3 + i as u64,
            "sandbox_session_start",
            json!({"name": name, "program": "/bin/ptytool", "args": ["host"]}),
        );
        ids.push(
            tool_result_structured(&started)["sessionId"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    assert_eq!(ids, ["s1", "s2", "s3", "s4"]);
    let fifth = session_call(
        &mut server,
        7,
        "sandbox_session_start",
        json!({"name": "p5", "program": "/bin/ptytool", "args": ["host"]}),
    );
    assert!(session_error_text(&fifth).contains("at most 4 live sessions"));
    // Closing a session frees its slot and lets p5 start.
    let closed = session_call(
        &mut server,
        8,
        "sandbox_session_close",
        json!({"sessionId": "s4"}),
    );
    assert_eq!(tool_result_structured(&closed)["closed"], true);
    let fifth = session_call(
        &mut server,
        9,
        "sandbox_session_start",
        json!({"name": "p5", "program": "/bin/ptytool", "args": ["host"]}),
    );
    let fifth_id = tool_result_structured(&fifth)["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fifth_id, "s5");
    // Close remaining live sessions (save=false) so pty is reusable.
    for id in ["s1", "s2", "s3", "s5"] {
        let close = session_call(
            &mut server,
            10,
            "sandbox_session_close",
            json!({"sessionId": id}),
        );
        assert_eq!(tool_result_structured(&close)["closed"], true);
    }

    // close {save:true} persists a live guest's filesystem writes.
    let persist_session = session_call(
        &mut server,
        11,
        "sandbox_session_start",
        json!({
            "name": "pty",
            "program": "/bin/persist",
            "args": ["spin"],
            "maxSteps": 200_000
        }),
    );
    let persist = tool_result_structured(&persist_session);
    assert_eq!(persist["status"], "step_limit");
    let persist_id = persist["sessionId"].as_str().unwrap().to_string();
    let output = BASE64.decode(persist["output"].as_str().unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&output).contains("count=0"));
    let save_close = session_call(
        &mut server,
        12,
        "sandbox_session_close",
        json!({"sessionId": persist_id, "save": true}),
    );
    assert_eq!(tool_result_structured(&save_close)["saved"], true);
    let exec = session_call(
        &mut server,
        13,
        "sandbox_exec",
        json!({"name": "pty", "program": "/bin/persist"}),
    );
    let exec = &exec["result"]["structuredContent"];
    let exec_output = BASE64.decode(exec["stdout"].as_str().unwrap()).unwrap();
    assert!(
        String::from_utf8_lossy(&exec_output).contains("count=1"),
        "{exec:?}"
    );

    // Session output is capped at 16 MiB per call; output_limit is resumable.
    let output_session = session_call(
        &mut server,
        14,
        "sandbox_session_start",
        json!({"name": "p5", "program": "/bin/ttyout"}),
    );
    assert_eq!(output_session["result"]["isError"], false);
    let first = &output_session["result"]["structuredContent"];
    assert_eq!(first["status"], "output_limit");
    assert_eq!(
        BASE64
            .decode(first["output"].as_str().unwrap())
            .unwrap()
            .len(),
        dinoe_mcp::MAX_SESSION_OUTPUT_BYTES
    );
    let id = output_session["result"]["structuredContent"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    let tail = session_call(
        &mut server,
        15,
        "sandbox_session_send",
        json!({"sessionId": id}),
    );
    let tail = &tail["result"]["structuredContent"];
    assert_eq!(tail["status"], "exited");
    assert_eq!(tail["exitCode"], 0);
    let tail_bytes = BASE64.decode(tail["output"].as_str().unwrap()).unwrap();
    assert_eq!(
        tail_bytes.len(),
        17_000_000 - dinoe_mcp::MAX_SESSION_OUTPUT_BYTES
    );

    // Exactly MAX_SESSION_ARGS entries are accepted (first is ptytool's mode).
    let accepted_session = session_call(
        &mut server,
        16,
        "sandbox_session_start",
        json!({"name": "p5", "program": "/bin/ptytool", "args": ok_args}),
    );
    let accepted = tool_result_structured(&accepted_session);
    assert_eq!(accepted["status"], "pty_wait");
    let accepted_id = accepted["sessionId"].as_str().unwrap().to_string();
    let close = session_call(
        &mut server,
        17,
        "sandbox_session_close",
        json!({"sessionId": accepted_id}),
    );
    assert_eq!(tool_result_structured(&close)["closed"], true);
}

#[test]
fn tool_session_save_and_rm_failures_keep_live_sessions_for_retry() {
    let (_temp, store, mut server) = session_setup();
    // close {save:true} failure keeps the live session so close without save
    // can still succeed afterwards.
    let start = session_call(
        &mut server,
        1,
        "sandbox_session_start",
        json!({"name": "pty", "program": "/bin/ptytool", "args": ["host"]}),
    );
    let id = tool_result_structured(&start)["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    store.rm("pty").unwrap();
    let failed_save = session_call(
        &mut server,
        2,
        "sandbox_session_close",
        json!({"sessionId": id, "save": true}),
    );
    assert_eq!(failed_save["result"]["isError"], true);
    let discard = session_call(
        &mut server,
        3,
        "sandbox_session_close",
        json!({"sessionId": id}),
    );
    assert_eq!(tool_result_structured(&discard)["closed"], true);

    // sandbox_rm failure (sandbox already removed externally) must not drop a
    // tracked live session before the store removal succeeds.
    store.create("pty", session_image(), 7).unwrap();
    let start = session_call(
        &mut server,
        4,
        "sandbox_session_start",
        json!({"name": "pty", "program": "/bin/ptytool", "args": ["host"]}),
    );
    let id = tool_result_structured(&start)["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    store.rm("pty").unwrap();
    let failed_rm = session_call(&mut server, 5, "sandbox_rm", json!({"name": "pty"}));
    assert_eq!(failed_rm["result"]["isError"], true);
    let still_live = session_call(
        &mut server,
        6,
        "sandbox_session_close",
        json!({"sessionId": id}),
    );
    assert_eq!(tool_result_structured(&still_live)["closed"], true);
}
