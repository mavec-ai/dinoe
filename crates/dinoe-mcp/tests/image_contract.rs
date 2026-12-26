use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use dinoe_control::{
    ImageInfo, ImageProvenance, ImageSource, ImageStore, SandboxStore,
    apply_image_extras_with_devices,
};
use dinoe_core::{DEFAULT_SEED, FilesystemImage, Limits};
use dinoe_mcp::{MAX_TOOL_STEPS, McpServer};
use serde_json::{Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-mcp-image-{tag}-{}-{}",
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

fn cached_image() -> FilesystemImage {
    let mut image = FilesystemImage::new();
    image.add_dir("/bin").unwrap();
    image.add_file("/bin/echo", &fixture("echo")).unwrap();
    image.add_file("/etc/motd", b"cached-motd\n").unwrap();
    image.add_symlink("/bin/echo-link", "echo").unwrap();
    image
}

fn rootfs_provenance() -> ImageProvenance {
    ImageProvenance {
        source: ImageSource::Rootfs,
        reference: None,
        license: None,
    }
}

fn manifest_path(images_dir: &Path, digest: &str) -> PathBuf {
    images_dir
        .join("manifests/sha256")
        .join(format!("{}.json", digest.strip_prefix("sha256:").unwrap()))
}

fn blob_path(images_dir: &Path, digest: &str) -> PathBuf {
    images_dir
        .join("blobs/sha256")
        .join(digest.strip_prefix("sha256:").unwrap())
}

fn read_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap())
            .collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                walk(base, &path, out);
            } else {
                assert!(meta.is_file(), "unexpected non-file cache entry {rel}");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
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
            "clientInfo": {"name": "image-test", "version": "1.0"}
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
        2,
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

fn assert_no_store_path(text: &str, temp: &TempDir, store: &SandboxStore) {
    let temp_root = temp.path.to_string_lossy();
    let store_root = store.root().to_string_lossy();
    assert!(
        !text.contains(temp_root.as_ref()),
        "tool error leaked temp path: {text}"
    );
    assert!(
        !text.contains(store_root.as_ref()),
        "tool error leaked store path: {text}"
    );
    assert!(
        !text.contains("images/"),
        "tool error leaked cache-relative path: {text}"
    );
}

fn seeded_store(tag: &str) -> (TempDir, SandboxStore, McpServer, ImageInfo) {
    let temp = TempDir::new(tag);
    let store = SandboxStore::new(temp.path.join("store"));
    let mut server = McpServer::new(store.clone());
    legacy_initialize(&mut server);
    let info = ImageStore::new(store.root())
        .put("demo", cached_image(), rootfs_provenance())
        .unwrap();
    (temp, store, server, info)
}

fn assert_corrupt_cache_errors(server: &mut McpServer, store: &SandboxStore, temp: &TempDir) {
    let ls = call_tool(server, "image_ls", json!({}));
    let ls_text = tool_error_text(&ls);
    assert_eq!(ls_text, "image cache is corrupt");
    assert_no_store_path(&ls_text, temp, store);

    let create = call_tool(
        server,
        "sandbox_create",
        json!({"name": "tampered", "image": "demo"}),
    );
    let create_text = tool_error_text(&create);
    assert_eq!(create_text, "image cache is corrupt");
    assert_no_store_path(&create_text, temp, store);
    assert!(!store.root().join("sandboxes/tampered").exists());
}

#[test]
fn image_ls_and_sandbox_create_from_cache_are_byte_identical() {
    let temp = TempDir::new("create");
    let store = SandboxStore::new(temp.path.join("store"));
    let mut server = McpServer::new(store.clone());
    legacy_initialize(&mut server);

    // Reading an empty cache is read-only and reports an empty list.
    let empty_ls = call_tool(&mut server, "image_ls", json!({}));
    assert_eq!(tool_result_structured(&empty_ls), json!({"images": []}));
    assert!(!store.root().join("images").exists());

    let image_store = ImageStore::new(store.root());
    let demo_image = cached_image();
    let demo_info = image_store
        .put("demo", demo_image.clone(), rootfs_provenance())
        .unwrap();
    assert_eq!(demo_info.reference, "docker.io/library/demo:latest");

    let ls = call_tool(&mut server, "image_ls", json!({}));
    assert_eq!(
        tool_result_structured(&ls),
        json!({"images": [serde_json::to_value(&demo_info).unwrap()]})
    );

    let mut other_image = cached_image();
    other_image.add_file("/etc/other", b"other\n").unwrap();
    let other_info = image_store
        .put("other", other_image, rootfs_provenance())
        .unwrap();
    assert_eq!(other_info.reference, "docker.io/library/other:latest");

    let ls = call_tool(&mut server, "image_ls", json!({}));
    let listed = tool_result_structured(&ls);
    assert_eq!(
        listed,
        json!({
            "images": [
                serde_json::to_value(&demo_info).unwrap(),
                serde_json::to_value(&other_info).unwrap()
            ]
        })
    );
    let listed_refs: Vec<&str> = listed["images"]
        .as_array()
        .unwrap()
        .iter()
        .map(|info| info["reference"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed_refs,
        [
            "docker.io/library/demo:latest",
            "docker.io/library/other:latest"
        ]
    );

    let images_dir = store.root().join("images");
    let refs_path = images_dir.join("refs.json");
    let manifest_file = manifest_path(&images_dir, &demo_info.manifest_digest);
    let blob_file = blob_path(&images_dir, &demo_info.rootfs_digest);
    let refs_before = fs::read(&refs_path).unwrap();
    let manifest_before = fs::read(&manifest_file).unwrap();
    let blob_before = fs::read(&blob_file).unwrap();
    let cache_before = read_tree(&images_dir);

    let created = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_create",
        json!({"name": "base", "image": "demo"}),
    ));
    assert_eq!(
        created,
        json!({"name": "base", "seed": DEFAULT_SEED.to_string(), "snapshots": []})
    );

    let base_bytes = fs::read(store.root().join("sandboxes/base/fs.dinoefs")).unwrap();
    assert_eq!(base_bytes, blob_before);
    assert_eq!(base_bytes, demo_image.encode().unwrap());
    let cached_blob = fs::read(&blob_file).unwrap();
    assert_eq!(cached_blob, blob_before);

    let exec = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_exec",
        json!({
            "name": "base",
            "program": "/bin/echo-link",
            "stdin": "from-cache\n"
        }),
    ));
    assert_eq!(exec["status"], "exited");
    assert_eq!(exec["exitCode"], 0);
    assert_eq!(
        BASE64.decode(exec["stdout"].as_str().unwrap()).unwrap(),
        b"echo:from-cache\n"
    );

    let overlay = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_create",
        json!({
            "name": "ov",
            "image": "demo",
            "dirs": ["/opt/x"],
            "files": [{"path": "/etc/extra", "content": "extra\n"}],
            "symlinks": [{"path": "/opt/link", "target": "/etc/extra"}]
        }),
    ));
    assert_eq!(
        overlay,
        json!({"name": "ov", "seed": DEFAULT_SEED.to_string(), "snapshots": []})
    );

    let mut expected = demo_image.clone();
    apply_image_extras_with_devices(
        &mut expected,
        &[("/etc/extra".to_string(), b"extra\n".to_vec(), 0o644)],
        &[("/opt/x".to_string(), None)],
        &[],
        &[("/opt/link".to_string(), "/etc/extra".to_string())],
        &Limits::default(),
    )
    .unwrap();
    let overlay_bytes = fs::read(store.root().join("sandboxes/ov/fs.dinoefs")).unwrap();
    assert_eq!(overlay_bytes, expected.encode().unwrap());
    assert_ne!(overlay_bytes, base_bytes);

    // Non-image creation keeps the existing inline filesystem behavior.
    let inline = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_create",
        json!({
            "name": "inline",
            "dirs": ["/d"],
            "files": [{"path": "/f", "content": "inline\n"}],
            "symlinks": [{"path": "/l", "target": "/f"}]
        }),
    ));
    assert_eq!(
        inline,
        json!({"name": "inline", "seed": DEFAULT_SEED.to_string(), "snapshots": []})
    );
    let mut expected_inline = FilesystemImage::new();
    expected_inline.add_dir("/d").unwrap();
    expected_inline.add_file("/f", b"inline\n").unwrap();
    expected_inline.add_symlink("/l", "/f").unwrap();
    assert_eq!(
        fs::read(store.root().join("sandboxes/inline/fs.dinoefs")).unwrap(),
        expected_inline.encode().unwrap()
    );

    // Cache files stay byte-identical and no entries are added or pruned.
    assert_eq!(fs::read(&refs_path).unwrap(), refs_before);
    assert_eq!(fs::read(&manifest_file).unwrap(), manifest_before);
    assert_eq!(fs::read(&blob_file).unwrap(), blob_before);
    assert_eq!(read_tree(&images_dir), cache_before);
}

#[test]
fn image_errors_are_safe_and_template_budget_is_500m() {
    assert_eq!(MAX_TOOL_STEPS, 500_000_000);
    assert_eq!(MAX_TOOL_STEPS, dinoe_control::TEMPLATE_DEFAULT_STEP_LIMIT);

    let temp = TempDir::new("errors");
    let store = SandboxStore::new(temp.path.join("store"));
    let mut server = McpServer::new(store.clone());
    legacy_initialize(&mut server);

    let list = request(&mut server, 3, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 17);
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

    let image_ls = tools
        .iter()
        .find(|tool| tool["name"] == "image_ls")
        .unwrap();
    assert_eq!(
        image_ls["inputSchema"],
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    );
    let image_ls_description = image_ls["description"].as_str().unwrap();
    for needle in ["read-only", "no host paths", "no network", "pulls"] {
        assert!(
            image_ls_description.contains(needle),
            "image_ls description missing {needle:?}: {image_ls_description}"
        );
    }

    let create = tools
        .iter()
        .find(|tool| tool["name"] == "sandbox_create")
        .unwrap();
    let create_description = create["description"].as_str().unwrap();
    for needle in [
        "cached image",
        "local cache",
        "never pulls",
        "image_ls",
        "no host paths",
    ] {
        assert!(
            create_description.contains(needle),
            "create description missing {needle:?}: {create_description}"
        );
    }
    let create_props = &create["inputSchema"]["properties"];
    assert_eq!(create_props["image"]["type"], "string");
    let image_description = create_props["image"]["description"].as_str().unwrap();
    for needle in ["image_ls", "local cache", "never pulls", "no host paths"] {
        assert!(
            image_description.contains(needle),
            "create image description missing {needle:?}: {image_description}"
        );
    }
    assert_eq!(create["inputSchema"]["required"], json!(["name"]));

    for (tool_name, prop) in [
        ("sandbox_exec", "maxSteps"),
        ("sandbox_session_start", "maxSteps"),
        ("sandbox_session_send", "steps"),
    ] {
        let tool = tools.iter().find(|tool| tool["name"] == tool_name).unwrap();
        assert_eq!(
            tool["inputSchema"]["properties"][prop]["maximum"],
            json!(500_000_000u64),
            "{tool_name}.{prop}"
        );
    }

    // Missing image gives a typed, actionable error with no host paths.
    let missing = call_tool(
        &mut server,
        "sandbox_create",
        json!({"name": "missing", "image": "missing"}),
    );
    let missing_text = tool_error_text(&missing);
    assert!(
        missing_text.contains("not found in cache"),
        "{missing_text}"
    );
    assert!(missing_text.contains("image_ls"), "{missing_text}");
    assert!(missing_text.contains("dinoe pull"), "{missing_text}");
    assert!(
        missing_text.contains("docker.io/library/missing:latest"),
        "{missing_text}"
    );
    assert_no_store_path(&missing_text, &temp, &store);
    assert!(!store.root().join("sandboxes/missing").exists());
    assert!(!store.root().join("images").exists());

    // Invalid, empty and non-string image fields fail before any store writes.
    let invalid_ref = tool_error_text(&call_tool(
        &mut server,
        "sandbox_create",
        json!({"name": "badref", "image": "Not A Valid Ref!!"}),
    ));
    assert!(
        invalid_ref.contains("invalid image reference"),
        "{invalid_ref}"
    );
    assert_no_store_path(&invalid_ref, &temp, &store);
    assert!(!store.root().join("sandboxes/badref").exists());

    let empty = tool_error_text(&call_tool(
        &mut server,
        "sandbox_create",
        json!({"name": "empty", "image": ""}),
    ));
    assert!(
        empty.contains("image") && empty.contains("empty"),
        "{empty}"
    );
    assert_no_store_path(&empty, &temp, &store);
    assert!(!store.root().join("sandboxes/empty").exists());

    let wrong_type = tool_error_text(&call_tool(
        &mut server,
        "sandbox_create",
        json!({"name": "wrong", "image": 7}),
    ));
    assert!(wrong_type.contains("invalid arguments"), "{wrong_type}");
    assert_no_store_path(&wrong_type, &temp, &store);
    assert!(!store.root().join("sandboxes/wrong").exists());
    assert!(!store.root().join("images").exists());

    let extra_ls_arg = tool_error_text(&call_tool(
        &mut server,
        "image_ls",
        json!({"unexpected": true}),
    ));
    assert!(extra_ls_arg.contains("invalid arguments"), "{extra_ls_arg}");
    assert!(!store.root().join("images").exists());

    // Seed a real cached image and verify the 500M step budget enforcement.
    ImageStore::new(store.root())
        .put("demo", cached_image(), rootfs_provenance())
        .unwrap();
    let created = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_create",
        json!({"name": "base", "image": "demo"}),
    ));
    assert_eq!(created["name"], "base");

    let too_many_steps = tool_error_text(&call_tool(
        &mut server,
        "sandbox_exec",
        json!({
            "name": "base",
            "program": "/bin/echo",
            "maxSteps": MAX_TOOL_STEPS + 1
        }),
    ));
    assert!(
        too_many_steps.contains("maxSteps must be <= 500000000"),
        "{too_many_steps}"
    );
    assert_no_store_path(&too_many_steps, &temp, &store);

    let too_many_session_steps = tool_error_text(&call_tool(
        &mut server,
        "sandbox_session_start",
        json!({
            "name": "base",
            "program": "/bin/echo",
            "maxSteps": MAX_TOOL_STEPS + 1
        }),
    ));
    assert!(
        too_many_session_steps.contains("maxSteps must be <= 500000000"),
        "{too_many_session_steps}"
    );
    let too_many_send_steps = tool_error_text(&call_tool(
        &mut server,
        "sandbox_session_send",
        json!({"sessionId": "s1", "steps": MAX_TOOL_STEPS + 1}),
    ));
    assert!(
        too_many_send_steps.contains("steps must be <= 500000000"),
        "{too_many_send_steps}"
    );

    let limited = tool_result_structured(&call_tool(
        &mut server,
        "sandbox_exec",
        json!({
            "name": "base",
            "program": "/bin/echo",
            "stdin": "budget\n",
            "maxSteps": 1
        }),
    ));
    assert_eq!(limited["status"], "step_limit");

    // Tampered manifest, refs index, and missing/corrupt blobs map to a safe
    // typed error for both listing and creation.
    {
        let (temp, store, mut server, info) = seeded_store("tamper-manifest");
        let manifest = manifest_path(&store.root().join("images"), &info.manifest_digest);
        fs::write(&manifest, b"{}").unwrap();
        assert!(manifest.exists());
        assert_corrupt_cache_errors(&mut server, &store, &temp);
    }
    {
        let (temp, store, mut server, _info) = seeded_store("tamper-refs");
        fs::write(store.root().join("images/refs.json"), b"{not-json").unwrap();
        assert_corrupt_cache_errors(&mut server, &store, &temp);
    }
    {
        let (temp, store, mut server, info) = seeded_store("tamper-blob-missing");
        let blob = blob_path(&store.root().join("images"), &info.rootfs_digest);
        fs::remove_file(&blob).unwrap();
        assert_corrupt_cache_errors(&mut server, &store, &temp);
    }
    {
        let (temp, store, mut server, info) = seeded_store("tamper-blob-content");
        let blob = blob_path(&store.root().join("images"), &info.rootfs_digest);
        fs::write(&blob, b"corrupt-blob").unwrap();
        let create = call_tool(
            &mut server,
            "sandbox_create",
            json!({"name": "tampered", "image": "demo"}),
        );
        let text = tool_error_text(&create);
        assert_eq!(text, "image cache is corrupt");
        assert_no_store_path(&text, &temp, &store);
        assert!(!store.root().join("sandboxes/tampered").exists());
    }
}
