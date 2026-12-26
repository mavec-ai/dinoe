use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use dinoe_control::SandboxStore;
use dinoe_core::{FilesystemImage, RunStatus, Sandbox};
use dinoe_mcp::{MAX_TOOL_TRANSFERS, MAX_TRANSFER_CHUNK_BYTES, McpServer};
use serde_json::{Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-mcp-snapshot-{tag}-{}-{}",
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

fn pty_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image
        .add_file_with_mode("/bin/sh", &fixture("ptytool"), 0o755)
        .unwrap();
    image
}

fn setup() -> (TempDir, SandboxStore, McpServer) {
    let temp = TempDir::new("contract");
    let store = SandboxStore::new(temp.path.join("store"));
    store.create("pty", pty_image(), 7).unwrap();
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

fn legacy_initialize(server: &mut McpServer) {
    let response = request(
        server,
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1.0"}
        }),
    );
    assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
    assert!(
        send(
            server,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .is_none()
    );
}

fn call_tool(server: &mut McpServer, name: &str, arguments: Value) -> Value {
    request(
        server,
        1,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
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

fn tool_error_text(response: &Value) -> String {
    assert_eq!(response["result"]["isError"], true, "response: {response}");
    response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text")
        .to_string()
}

fn start_session(server: &mut McpServer) -> String {
    let started = tool_result_structured(&call_tool(
        server,
        "sandbox_session_start",
        json!({
            "name": "pty",
            "program": "/bin/sh",
            "args": ["-i"],
            "rows": 24,
            "cols": 80
        }),
    ));
    assert_eq!(started["sandbox"], "pty");
    assert_eq!(started["status"], "pty_wait");
    assert_eq!(started["pendingInputBytes"], 0);
    started["sessionId"].as_str().unwrap().to_string()
}

fn read_export_chunks(server: &mut McpServer, transfer_id: &str, total_bytes: usize) -> Vec<u8> {
    let sizes = [1usize, 7, MAX_TRANSFER_CHUNK_BYTES];
    let mut out = Vec::new();
    let mut size_index = 0usize;
    loop {
        let max_bytes = sizes[size_index % sizes.len()];
        let value = tool_result_structured(&call_tool(
            server,
            "sandbox_snapshot_export_read",
            json!({
                "transferId": transfer_id,
                "offset": out.len(),
                "maxBytes": max_bytes,
            }),
        ));
        assert_eq!(value["transferId"], transfer_id);
        assert_eq!(value["offset"], json!(out.len()));
        assert_eq!(value["totalBytes"], json!(total_bytes));
        let chunk = BASE64
            .decode(value["data"].as_str().expect("base64 data"))
            .unwrap();
        assert!(!chunk.is_empty());
        assert!(chunk.len() <= max_bytes);
        assert_eq!(value["bytes"], json!(chunk.len()));
        let next = out.len() + chunk.len();
        assert_eq!(value["nextOffset"], json!(next));
        let done = next == total_bytes;
        assert_eq!(value["done"], json!(done));
        out.extend_from_slice(&chunk);
        if done {
            break;
        }
        size_index += 1;
    }
    out
}

fn write_import_chunks(
    server: &mut McpServer,
    transfer_id: &str,
    bytes: &[u8],
    start_offset: usize,
) {
    let sizes = [1usize, 7, MAX_TRANSFER_CHUNK_BYTES];
    let mut offset = start_offset;
    let mut size_index = 0usize;
    while offset < bytes.len() {
        let size = sizes[size_index % sizes.len()];
        let end = (offset + size).min(bytes.len());
        let value = tool_result_structured(&call_tool(
            server,
            "sandbox_snapshot_import_write",
            json!({
                "transferId": transfer_id,
                "offset": offset,
                "data": BASE64.encode(&bytes[offset..end]),
            }),
        ));
        assert_eq!(value["transferId"], transfer_id);
        assert_eq!(value["receivedBytes"], json!(end));
        assert_eq!(value["totalBytes"], json!(bytes.len()));
        offset = end;
        size_index += 1;
    }
}

fn start_import(server: &mut McpServer, total_bytes: usize) -> String {
    let value = tool_result_structured(&call_tool(
        server,
        "sandbox_snapshot_import_start",
        json!({"totalBytes": total_bytes}),
    ));
    assert_eq!(value["totalBytes"], json!(total_bytes));
    assert_eq!(value["chunkBytes"], json!(MAX_TRANSFER_CHUNK_BYTES));
    value["transferId"].as_str().unwrap().to_string()
}

fn finish_import(server: &mut McpServer, transfer_id: &str) -> String {
    let value = tool_result_structured(&call_tool(
        server,
        "sandbox_snapshot_import_finish",
        json!({"transferId": transfer_id}),
    ));
    assert_eq!(value["sandbox"], Value::Null);
    assert_eq!(value["formatVersion"], 1);
    assert_eq!(value["snapshotVersion"], 17);
    value["sessionId"].as_str().unwrap().to_string()
}

fn import_artifact(server: &mut McpServer, artifact: &[u8]) -> String {
    let transfer_id = start_import(server, artifact.len());
    write_import_chunks(server, &transfer_id, artifact, 0);
    finish_import(server, &transfer_id)
}

fn non_tty_artifact() -> Vec<u8> {
    let echo = Sandbox::builder()
        .program(fixture("echo"))
        .stdin(b"hello\n".to_vec())
        .build()
        .unwrap();
    dinoe_artifact::encode(&echo).unwrap()
}

fn small_valid_artifact() -> Vec<u8> {
    let mut sandbox = Sandbox::builder()
        .program(fixture("ptytool"))
        .program_name("/bin/sh")
        .arg("-i")
        .env("PATH", "/bin")
        .env("HOME", "/tmp")
        .attach_tty(24, 80)
        .max_steps(100_000_000)
        .build()
        .unwrap();
    assert_eq!(sandbox.run_steps(200_000).status, RunStatus::PtyWait);
    assert_eq!(sandbox.write_tty(b"hi\n").unwrap(), 3);
    assert_eq!(sandbox.run_steps(200_000).status, RunStatus::PtyWait);
    dinoe_artifact::encode(&sandbox).unwrap()
}

#[test]
fn chunked_snapshot_roundtrip_pending_input_and_ephemeral_lifecycle() {
    let (_temp, _store, mut server) = setup();
    legacy_initialize(&mut server);

    let session_id = start_session(&mut server);
    assert_eq!(session_id, "s1");

    // Drain the initial prompt before queueing input.
    let drained = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_send",
        json!({"sessionId": session_id, "steps": 1_000_000}),
    ));
    assert_eq!(drained["status"], "pty_wait");
    assert_eq!(drained["pendingInputBytes"], 0);

    // Queued host input blocks snapshot export until drained.
    let queued = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_send",
        json!({"sessionId": session_id, "input": "queued\n", "steps": 0}),
    ));
    assert_eq!(queued["pendingInputBytes"], json!("queued\n".len()));
    let blocked = call_tool(
        &mut server,
        "sandbox_session_snapshot_start",
        json!({"sessionId": session_id}),
    );
    let message = tool_error_text(&blocked);
    assert!(message.contains("pending"), "{message}");

    let drained = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_send",
        json!({"sessionId": session_id, "steps": 1_000_000}),
    ));
    assert_eq!(drained["status"], "pty_wait");
    assert_eq!(drained["pendingInputBytes"], 0);
    let drained_out = BASE64.decode(drained["output"].as_str().unwrap()).unwrap();
    assert!(
        String::from_utf8_lossy(&drained_out).contains("line:queued"),
        "{drained_out:?}"
    );

    let snapshot = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_snapshot_start",
        json!({"sessionId": session_id}),
    ));
    assert_eq!(snapshot["transferId"], "t1");
    assert_eq!(snapshot["chunkBytes"], json!(MAX_TRANSFER_CHUNK_BYTES));
    assert_eq!(snapshot["formatVersion"], 1);
    assert_eq!(snapshot["snapshotVersion"], 17);
    let export_id = snapshot["transferId"].as_str().unwrap().to_string();
    let total_bytes = snapshot["totalBytes"].as_u64().unwrap() as usize;
    assert!(total_bytes > 64);

    // Out-of-bounds reads and invalid maxBytes fail without consuming the transfer.
    let bad_offset = call_tool(
        &mut server,
        "sandbox_snapshot_export_read",
        json!({"transferId": export_id, "offset": total_bytes}),
    );
    assert!(tool_error_text(&bad_offset).contains("offset"));
    let beyond = call_tool(
        &mut server,
        "sandbox_snapshot_export_read",
        json!({"transferId": export_id, "offset": total_bytes + 5}),
    );
    assert!(tool_error_text(&beyond).contains("offset"));
    let zero_max = call_tool(
        &mut server,
        "sandbox_snapshot_export_read",
        json!({"transferId": export_id, "offset": 0, "maxBytes": 0}),
    );
    assert!(tool_error_text(&zero_max).contains("maxBytes"));
    let huge_max = call_tool(
        &mut server,
        "sandbox_snapshot_export_read",
        json!({
            "transferId": export_id,
            "offset": 0,
            "maxBytes": MAX_TRANSFER_CHUNK_BYTES + 1
        }),
    );
    assert!(tool_error_text(&huge_max).contains("maxBytes"));

    let artifact = read_export_chunks(&mut server, &export_id, total_bytes);
    assert_eq!(artifact.len(), total_bytes);
    assert!(artifact.starts_with(b"DINOSNAP"));

    // The completed export transfer was released.
    let after_done = call_tool(
        &mut server,
        "sandbox_snapshot_export_read",
        json!({"transferId": export_id, "offset": 0}),
    );
    assert!(tool_error_text(&after_done).contains("transfer"));
    let abort_done = call_tool(
        &mut server,
        "sandbox_snapshot_transfer_abort",
        json!({"transferId": export_id}),
    );
    assert!(tool_error_text(&abort_done).contains("transfer"));

    // Import validates offsets and base64 before appending exact chunks.
    let import_id = start_import(&mut server, artifact.len());
    assert_eq!(import_id, "t2");
    let wrong_offset = call_tool(
        &mut server,
        "sandbox_snapshot_import_write",
        json!({
            "transferId": import_id,
            "offset": 1,
            "data": BASE64.encode(&artifact[..1])
        }),
    );
    assert!(tool_error_text(&wrong_offset).contains("offset"));
    let out_of_order = call_tool(
        &mut server,
        "sandbox_snapshot_import_write",
        json!({
            "transferId": import_id,
            "offset": 17,
            "data": BASE64.encode(&artifact[17..20])
        }),
    );
    assert!(tool_error_text(&out_of_order).contains("offset"));
    let bad_base64 = call_tool(
        &mut server,
        "sandbox_snapshot_import_write",
        json!({"transferId": import_id, "offset": 0, "data": "***"}),
    );
    assert!(tool_error_text(&bad_base64).contains("base64"));
    let empty_chunk = call_tool(
        &mut server,
        "sandbox_snapshot_import_write",
        json!({"transferId": import_id, "offset": 0, "data": ""}),
    );
    assert!(tool_error_text(&empty_chunk).contains("base64"));
    let noncanonical = call_tool(
        &mut server,
        "sandbox_snapshot_import_write",
        json!({"transferId": import_id, "offset": 0, "data": "YQ"}),
    );
    assert!(tool_error_text(&noncanonical).contains("base64"));

    write_import_chunks(&mut server, &import_id, &artifact, 0);
    let restored_id = finish_import(&mut server, &import_id);
    assert_eq!(restored_id, "s2");

    // A restored ephemeral session is unbound (sandbox:null) and runnable.
    let restored_send = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_send",
        json!({"sessionId": restored_id, "input": "ts\nexit\n"}),
    ));
    assert_eq!(restored_send["sandbox"], Value::Null);
    assert_eq!(restored_send["status"], "exited");
    assert_eq!(restored_send["exitCode"], 0);
    let output = BASE64
        .decode(restored_send["output"].as_str().unwrap())
        .unwrap();
    assert!(
        String::from_utf8_lossy(&output).contains("line:ts"),
        "{output:?}"
    );

    // Terminal outcomes of unbound sessions discard them.
    let gone = call_tool(
        &mut server,
        "sandbox_session_send",
        json!({"sessionId": restored_id, "input": "x"}),
    );
    assert!(tool_error_text(&gone).contains("unknown session"));

    // Import again, resize, reject save:true, then close with save:false.
    let fresh_id = import_artifact(&mut server, &artifact);
    assert_eq!(fresh_id, "s3");
    let resized = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_resize",
        json!({"sessionId": fresh_id, "rows": 30, "cols": 100}),
    ));
    assert_eq!(resized["resized"], true);
    let save_rejected = call_tool(
        &mut server,
        "sandbox_session_close",
        json!({"sessionId": fresh_id, "save": true}),
    );
    let message = tool_error_text(&save_rejected);
    assert!(message.contains("save"), "{message}");
    assert!(message.contains("restored"), "{message}");
    // The failed close reinserts the session so save:false can close it.
    let closed = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_close",
        json!({"sessionId": fresh_id, "save": false}),
    ));
    assert_eq!(closed["sessionId"], fresh_id);
    assert_eq!(closed["sandbox"], Value::Null);
    assert_eq!(closed["closed"], true);
    assert_eq!(closed["saved"], false);

    let closed_bound = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_close",
        json!({"sessionId": session_id, "save": false}),
    ));
    assert_eq!(closed_bound["sandbox"], "pty");
    assert_eq!(closed_bound["closed"], true);
}

#[test]
fn snapshot_import_rejects_non_tty_artifacts_and_consumes_transfer() {
    let (_temp, _store, mut server) = setup();
    legacy_initialize(&mut server);

    let existing_session = start_session(&mut server);
    assert_eq!(existing_session, "s1");

    let non_tty = non_tty_artifact();
    let transfer_id = start_import(&mut server, non_tty.len());
    write_import_chunks(&mut server, &transfer_id, &non_tty, 0);
    let rejected = call_tool(
        &mut server,
        "sandbox_snapshot_import_finish",
        json!({"transferId": transfer_id}),
    );
    let message = tool_error_text(&rejected);
    assert!(message.contains("terminal"), "{message}");
    assert!(message.contains("tty-attached"), "{message}");
    assert!(message.contains("snapshot restore"), "{message}");

    // The rejected non-tty transfer was consumed: neither abort nor retry finds it.
    let abort = call_tool(
        &mut server,
        "sandbox_snapshot_transfer_abort",
        json!({"transferId": transfer_id}),
    );
    assert!(tool_error_text(&abort).contains("transfer"));
    let retry = call_tool(
        &mut server,
        "sandbox_snapshot_import_finish",
        json!({"transferId": transfer_id}),
    );
    assert!(tool_error_text(&retry).contains("transfer"));

    // The existing tty session is still live and usable.
    let existing_send = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_send",
        json!({"sessionId": existing_session, "input": "still\n", "steps": 1_000_000}),
    ));
    assert_eq!(existing_send["sandbox"], "pty");
    let output = BASE64
        .decode(existing_send["output"].as_str().unwrap())
        .unwrap();
    assert!(
        String::from_utf8_lossy(&output).contains("line:still"),
        "{output:?}"
    );

    // No failed-import session was inserted and no session id was consumed:
    // the next valid tty import is still s2.
    let valid = small_valid_artifact();
    let imported = import_artifact(&mut server, &valid);
    assert_eq!(imported, "s2");
}

#[test]
fn snapshot_transfer_bounds_invalid_artifacts_and_session_limit() {
    let (_temp, _store, mut server) = setup();
    legacy_initialize(&mut server);

    // Import totals must be within 1..=MAX_ARTIFACT_BYTES.
    let zero_total = call_tool(
        &mut server,
        "sandbox_snapshot_import_start",
        json!({"totalBytes": 0}),
    );
    assert!(tool_error_text(&zero_total).contains("totalBytes"));
    let too_large = call_tool(
        &mut server,
        "sandbox_snapshot_import_start",
        json!({"totalBytes": dinoe_artifact::MAX_ARTIFACT_BYTES + 1}),
    );
    assert!(tool_error_text(&too_large).contains("totalBytes"));

    // Unknown args fail schema validation before touching transfer state.
    let unknown_arg = call_tool(
        &mut server,
        "sandbox_snapshot_import_start",
        json!({"totalBytes": 1, "bogus": true}),
    );
    assert!(tool_error_text(&unknown_arg).contains("invalid arguments"));

    // A truncated-but-complete-length artifact is rejected and its transfer
    // is consumed.
    let bad_id = start_import(&mut server, 3);
    assert_eq!(bad_id, "t1");
    let wrong_kind = call_tool(
        &mut server,
        "sandbox_snapshot_export_read",
        json!({"transferId": bad_id, "offset": 0}),
    );
    assert!(tool_error_text(&wrong_kind).contains("transfer"));
    let written = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_snapshot_import_write",
        json!({
            "transferId": bad_id,
            "offset": 0,
            "data": BASE64.encode(b"bad"),
        }),
    ));
    assert_eq!(written["receivedBytes"], 3);
    assert_eq!(written["totalBytes"], 3);
    let over_total = call_tool(
        &mut server,
        "sandbox_snapshot_import_write",
        json!({
            "transferId": bad_id,
            "offset": 3,
            "data": BASE64.encode(b"x"),
        }),
    );
    assert!(tool_error_text(&over_total).contains("transfer"));
    let invalid_finish = call_tool(
        &mut server,
        "sandbox_snapshot_import_finish",
        json!({"transferId": bad_id}),
    );
    let message = tool_error_text(&invalid_finish);
    assert!(message.contains("artifact"), "{message}");
    let abort_consumed = call_tool(
        &mut server,
        "sandbox_snapshot_transfer_abort",
        json!({"transferId": bad_id}),
    );
    assert!(tool_error_text(&abort_consumed).contains("transfer"));

    // At most MAX_TOOL_TRANSFERS active transfers are allowed.
    let mut tiny_ids = Vec::new();
    for _ in 0..MAX_TOOL_TRANSFERS {
        tiny_ids.push(start_import(&mut server, 1));
    }
    assert_eq!(tiny_ids, ["t2", "t3", "t4", "t5"]);
    let fifth = call_tool(
        &mut server,
        "sandbox_snapshot_import_start",
        json!({"totalBytes": 1}),
    );
    let message = tool_error_text(&fifth);
    assert!(message.contains("at most 4"), "{message}");
    assert!(message.contains("transfer"), "{message}");

    let aborted = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_snapshot_transfer_abort",
        json!({"transferId": tiny_ids[0]}),
    ));
    assert_eq!(aborted, json!({"transferId": tiny_ids[0], "aborted": true}));
    let aborted_again = call_tool(
        &mut server,
        "sandbox_snapshot_transfer_abort",
        json!({"transferId": tiny_ids[0]}),
    );
    assert!(tool_error_text(&aborted_again).contains("transfer"));
    let replacement_id = start_import(&mut server, 1);
    assert_eq!(replacement_id, "t6");
    for id in tiny_ids
        .iter()
        .skip(1)
        .chain(std::iter::once(&replacement_id))
    {
        let aborted = tool_result_structured(&call_tool(
            &mut server,
            "sandbox_snapshot_transfer_abort",
            json!({"transferId": id}),
        ));
        assert_eq!(aborted["aborted"], true);
    }

    // Reserved transfer bytes cover declared import totals without allocating.
    let big_id = start_import(&mut server, dinoe_artifact::MAX_ARTIFACT_BYTES);
    let reserved = call_tool(
        &mut server,
        "sandbox_snapshot_import_start",
        json!({"totalBytes": 1}),
    );
    let message = tool_error_text(&reserved);
    assert!(message.contains("transfer"), "{message}");
    assert!(message.contains("reserved"), "{message}");
    let aborted = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_snapshot_transfer_abort",
        json!({"transferId": big_id}),
    ));
    assert_eq!(aborted["aborted"], true);

    let artifact = small_valid_artifact();
    assert!(artifact.len() > 10);

    // Incomplete finish keeps the transfer so the remaining bytes can arrive.
    let partial_id = start_import(&mut server, artifact.len());
    let first_byte = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_snapshot_import_write",
        json!({
            "transferId": partial_id,
            "offset": 0,
            "data": BASE64.encode(&artifact[..1]),
        }),
    ));
    assert_eq!(first_byte["receivedBytes"], 1);
    let incomplete = call_tool(
        &mut server,
        "sandbox_snapshot_import_finish",
        json!({"transferId": partial_id}),
    );
    let message = tool_error_text(&incomplete);
    assert!(message.contains("incomplete"), "{message}");
    write_import_chunks(&mut server, &partial_id, &artifact, 1);
    let first_session = finish_import(&mut server, &partial_id);
    assert_eq!(first_session, "s1");

    // Fill the four live-session slots with restored ephemeral sessions.
    let second = import_artifact(&mut server, &artifact);
    let third = import_artifact(&mut server, &artifact);
    let fourth = import_artifact(&mut server, &artifact);
    assert_eq!(
        [second.as_str(), third.as_str(), fourth.as_str()],
        ["s2", "s3", "s4"]
    );

    let pending_finish_id = start_import(&mut server, artifact.len());
    write_import_chunks(&mut server, &pending_finish_id, &artifact, 0);
    let limit_error = call_tool(
        &mut server,
        "sandbox_snapshot_import_finish",
        json!({"transferId": pending_finish_id}),
    );
    let message = tool_error_text(&limit_error);
    assert!(message.contains("live sessions"), "{message}");

    // The retained transfer can finish once a slot is freed.
    let closed = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_session_close",
        json!({"sessionId": first_session, "save": false}),
    ));
    assert_eq!(closed["closed"], true);
    assert_eq!(closed["saved"], false);
    assert_eq!(closed["sandbox"], Value::Null);
    let fifth_session = finish_import(&mut server, &pending_finish_id);
    assert_eq!(fifth_session, "s5");

    // All 17 tools are exposed with strict schemas and explicit maxima.
    let list = request(&mut server, 9, "tools/list", json!({}));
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
            "image_ls",
        ]
    );
    assert_eq!(tools.len(), 17);
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(
            tool["inputSchema"]["additionalProperties"],
            json!(false),
            "tool {}",
            tool["name"]
        );
    }
    let import_start = tools
        .iter()
        .find(|tool| tool["name"] == "sandbox_snapshot_import_start")
        .unwrap();
    assert_eq!(
        import_start["inputSchema"]["properties"]["totalBytes"]["minimum"],
        json!(1)
    );
    assert_eq!(
        import_start["inputSchema"]["properties"]["totalBytes"]["maximum"],
        json!(dinoe_artifact::MAX_ARTIFACT_BYTES)
    );
    let export_read = tools
        .iter()
        .find(|tool| tool["name"] == "sandbox_snapshot_export_read")
        .unwrap();
    assert_eq!(
        export_read["inputSchema"]["properties"]["maxBytes"]["minimum"],
        json!(1)
    );
    assert_eq!(
        export_read["inputSchema"]["properties"]["maxBytes"]["maximum"],
        json!(MAX_TRANSFER_CHUNK_BYTES)
    );
}
