use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use dinoe_oci::model::{MEDIA_TYPE_CONFIG, MEDIA_TYPE_MANIFEST, sha256_hex};
use serde_json::{Value, json};
use tar::{Builder, EntryType, Header};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-cli-registry-{tag}-{}-{}",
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

#[derive(Clone)]
struct ResponseSpec {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn response(status: u16, headers: Vec<(&str, &str)>, body: Vec<u8>) -> ResponseSpec {
    ResponseSpec {
        status,
        headers: headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body,
    }
}

struct TestRegistry {
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestRegistry {
    fn start(
        listener: TcpListener,
        handler: impl Fn(&str, &BTreeMap<String, String>) -> ResponseSpec + Send + 'static,
    ) -> Self {
        let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        listener.set_nonblocking(true).unwrap();
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        handle_connection(&mut stream, &handler, &thread_requests)
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let _ = addr;
        Self {
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn request_lines(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for TestRegistry {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(
    stream: &mut TcpStream,
    handler: &impl Fn(&str, &BTreeMap<String, String>) -> ResponseSpec,
    requests: &Mutex<Vec<String>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.len() > 64 * 1024 {
                    break;
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    requests.lock().unwrap().push(text.clone());
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let spec = handler(&path, &headers);
    let reason = match spec.status {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        302 | 307 => "Found",
        _ => "Error",
    };
    let mut out = format!("HTTP/1.1 {} {reason}\r\n", spec.status);
    for (name, value) in &spec.headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        spec.body.len()
    ));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&spec.body);
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

fn fixture(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guest/fixtures")
            .join(format!("{name}.elf")),
    )
    .unwrap()
}

fn dinoe(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(args)
        .output()
        .expect("failed to spawn dinoe")
}

fn dinoe_with_store(store: &Path, args: &[&str]) -> Output {
    let store = store.to_str().unwrap();
    let mut full = vec!["--store", store];
    full.extend_from_slice(args);
    dinoe(&full)
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn sha_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

fn desc(media_type: &str, digest: &str, size: u64) -> Value {
    json!({"mediaType": media_type, "digest": digest, "size": size})
}

#[derive(Clone)]
struct ImageFixture {
    layer: Vec<u8>,
    config: Vec<u8>,
    manifest: Vec<u8>,
    manifest_digest: String,
    config_digest: String,
    layer_digest: String,
}

fn make_fixture() -> ImageFixture {
    let echo = fixture("echo");
    let mut builder = Builder::new(Vec::new());
    let mut root = Header::new_gnu();
    root.set_entry_type(EntryType::Directory);
    root.set_mode(0o755);
    root.set_uid(0);
    root.set_gid(0);
    root.set_mtime(0);
    root.set_size(0);
    builder.append_data(&mut root, "./", &[][..]).unwrap();
    let mut bin = Header::new_gnu();
    bin.set_entry_type(EntryType::Directory);
    bin.set_mode(0o755);
    bin.set_uid(0);
    bin.set_gid(0);
    bin.set_mtime(1);
    bin.set_size(0);
    builder.append_data(&mut bin, "bin/", &[][..]).unwrap();
    let mut echo_header = Header::new_gnu();
    echo_header.set_entry_type(EntryType::Regular);
    echo_header.set_mode(0o755);
    echo_header.set_uid(0);
    echo_header.set_gid(0);
    echo_header.set_mtime(2);
    echo_header.set_size(echo.len() as u64);
    builder
        .append_data(&mut echo_header, "bin/echo", &echo[..])
        .unwrap();
    let layer = builder.into_inner().unwrap();
    let config = serde_json::to_vec(&json!({
        "architecture": "arm64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [sha_digest(&layer)]}
    }))
    .unwrap();
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_MANIFEST,
        "config": desc(MEDIA_TYPE_CONFIG, &sha_digest(&config), config.len() as u64),
        "layers": [desc(
            "application/vnd.oci.image.layer.v1.tar",
            &sha_digest(&layer),
            layer.len() as u64
        )]
    }))
    .unwrap();
    ImageFixture {
        manifest_digest: sha_digest(&manifest),
        config_digest: sha_digest(&config),
        layer_digest: sha_digest(&layer),
        layer,
        config,
        manifest,
    }
}

fn write_layout(root: &Path, fixture: &ImageFixture) {
    fs::create_dir_all(root.join("blobs/sha256")).unwrap();
    fs::write(
        root.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    for (digest, bytes) in [
        (&fixture.manifest_digest, &fixture.manifest),
        (&fixture.config_digest, &fixture.config),
        (&fixture.layer_digest, &fixture.layer),
    ] {
        fs::write(
            root.join("blobs/sha256")
                .join(digest.trim_start_matches("sha256:")),
            bytes,
        )
        .unwrap();
    }
    let index = json!({
        "schemaVersion": 2,
        "manifests": [desc(
            MEDIA_TYPE_MANIFEST,
            &fixture.manifest_digest,
            fixture.manifest.len() as u64
        )]
    });
    fs::write(root.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
}

#[test]
fn create_oci_image_with_loopback_registry_auth_and_extras() {
    let temp = TempDir::new("auth");
    let fixture = make_fixture();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let config_path = format!("/v2/testimg/blobs/{}", fixture.config_digest);
    let layer_path = format!("/v2/testimg/blobs/{}", fixture.layer_digest);
    let fixture_for_server = fixture.clone();
    let addr_for_server = addr.clone();
    let registry = TestRegistry::start(listener, move |path, headers| {
        if path.starts_with("/token?") {
            assert!(path.contains("service=reg"), "{path}");
            assert!(path.contains("scope=repository%3Atestimg%3Apull"), "{path}");
            return response(
                200,
                vec![("Content-Type", "application/json")],
                br#"{"token":"tok1","expires_in":300}"#.to_vec(),
            );
        }
        if path == "/v2/testimg/manifests/1" {
            if headers.get("authorization").map(String::as_str) != Some("Bearer tok1") {
                let challenge = format!(
                    r#"Bearer realm="http://{addr_for_server}/token",service="reg",scope="repository:testimg:pull""#
                );
                return response(
                    401,
                    vec![("WWW-Authenticate", challenge.as_str())],
                    br#"{"errors":[{"code":"UNAUTHORIZED"}]}"#.to_vec(),
                );
            }
            return response(
                200,
                vec![
                    ("Content-Type", MEDIA_TYPE_MANIFEST),
                    (
                        "Docker-Content-Digest",
                        fixture_for_server.manifest_digest.as_str(),
                    ),
                ],
                fixture_for_server.manifest.clone(),
            );
        }
        if path
            == format!(
                "/v2/testimg/manifests/{}",
                fixture_for_server.manifest_digest
            )
        {
            return response(
                200,
                vec![
                    ("Content-Type", MEDIA_TYPE_MANIFEST),
                    (
                        "Docker-Content-Digest",
                        fixture_for_server.manifest_digest.as_str(),
                    ),
                ],
                fixture_for_server.manifest.clone(),
            );
        }
        if path == config_path {
            return response(
                200,
                vec![
                    ("Content-Type", "application/octet-stream"),
                    (
                        "Docker-Content-Digest",
                        fixture_for_server.config_digest.as_str(),
                    ),
                ],
                fixture_for_server.config.clone(),
            );
        }
        if path == layer_path {
            return response(
                200,
                vec![
                    ("Content-Type", "application/octet-stream"),
                    (
                        "Docker-Content-Digest",
                        fixture_for_server.layer_digest.as_str(),
                    ),
                ],
                fixture_for_server.layer.clone(),
            );
        }
        response(
            404,
            vec![],
            br#"{"errors":[{"code":"NAME_UNKNOWN"}]}"#.to_vec(),
        )
    });

    let host_file = temp.path.join("host-extra.txt");
    fs::write(&host_file, b"extra\n").unwrap();
    let store = temp.path.join("store");
    let pulled = dinoe_with_store(
        &store,
        &[
            "create",
            "pulled",
            "--oci-image",
            &format!("{addr}/testimg:1"),
            "--registry-allow",
            &addr,
            "--registry-allow-insecure-loopback-http",
            "--registry-loopback-http-endpoint",
            "--file",
            &format!("/extra={}", host_file.display()),
            "--dir",
            "/extra-dir",
            "--seed",
            "7",
            "--json",
        ],
    );
    assert!(pulled.status.success(), "stderr: {}", stderr(&pulled));
    assert_eq!(stderr(&pulled), "");
    let info: Value = serde_json::from_slice(&pulled.stdout).unwrap();
    assert_eq!(info["name"], "pulled");
    assert_eq!(info["seed"], "7");

    let layout = temp.path.join("layout");
    write_layout(&layout, &fixture);
    let local = dinoe_with_store(
        &store,
        &[
            "create",
            "local",
            "--oci",
            layout.to_str().unwrap(),
            "--file",
            &format!("/extra={}", host_file.display()),
            "--dir",
            "/extra-dir",
            "--seed",
            "7",
        ],
    );
    assert!(local.status.success(), "stderr: {}", stderr(&local));
    assert_eq!(
        fs::read(store.join("sandboxes/pulled/fs.dinoefs")).unwrap(),
        fs::read(store.join("sandboxes/local/fs.dinoefs")).unwrap()
    );
    let pulled_meta: Value =
        serde_json::from_slice(&fs::read(store.join("sandboxes/pulled/meta.json")).unwrap())
            .unwrap();
    let local_meta: Value =
        serde_json::from_slice(&fs::read(store.join("sandboxes/local/meta.json")).unwrap())
            .unwrap();
    assert_eq!(pulled_meta["format"], local_meta["format"]);
    assert_eq!(pulled_meta["seed"], local_meta["seed"]);
    assert_eq!(pulled_meta["uid"], local_meta["uid"]);
    assert_eq!(pulled_meta["gid"], local_meta["gid"]);
    assert_eq!(pulled_meta["groups"], local_meta["groups"]);

    let exec = dinoe_with_store(
        &store,
        &["exec", "pulled", "/bin/echo", "--stdin", "hello\n"],
    );
    assert!(exec.status.success(), "stderr: {}", stderr(&exec));
    assert_eq!(stdout(&exec), "echo:hello\n");

    let recorded = registry.request_lines();
    assert!(
        recorded
            .iter()
            .any(|request| request.starts_with("GET /token?")),
        "{recorded:?}"
    );
    let authorized_manifest = recorded.iter().any(|request| {
        request.starts_with("GET /v2/testimg/manifests/1 ")
            && request
                .lines()
                .any(|line| line.eq_ignore_ascii_case("authorization: Bearer tok1"))
    });
    assert!(authorized_manifest, "{recorded:?}");
    // The no-auth first attempt is followed by the authorized retry.
    assert_eq!(
        recorded
            .iter()
            .filter(|request| request.starts_with("GET /v2/testimg/manifests/1 "))
            .count(),
        2,
        "{recorded:?}"
    );
}

#[test]
fn create_oci_image_errors_usage_conflicts_and_no_partial_state() {
    let temp = TempDir::new("errors");
    let fixture = make_fixture();
    let layout = temp.path.join("layout");
    write_layout(&layout, &fixture);
    let rootfs = temp.path.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();
    let store = temp.path.join("store");
    let addr = "127.0.0.1:1";

    // Policy flags require --oci-image.
    let out = dinoe_with_store(&store, &["create", "x", "--registry-allow", addr]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("--oci-image"), "{}", stderr(&out));
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "x",
            "--oci-image",
            "alpine:3.22",
            "--registry-allow",
            addr,
            "--registry-loopback-http-endpoint",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("--registry-allow-insecure-loopback-http"),
        "{}",
        stderr(&out)
    );

    // --oci-image conflicts with --oci, --oci-ref, and --rootfs.
    for extra in [
        vec!["--oci", layout.to_str().unwrap()],
        vec!["--oci", layout.to_str().unwrap(), "--oci-ref", "x"],
        vec!["--rootfs", rootfs.to_str().unwrap()],
    ] {
        let mut args = vec!["create", "conflict", "--oci-image", "alpine:3.22"];
        args.extend(extra);
        let out = dinoe_with_store(&store, &args);
        assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
        assert!(!store.join("sandboxes/conflict").exists());
    }

    // Missing allowlist denies before any outbound request.
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "denied",
            "--oci-image",
            &format!("{addr}/testimg:1"),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not allowed"), "{}", stderr(&out));
    assert!(!store.join("sandboxes/denied").exists());

    // require_digest rejects a tag reference before network.
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "tagged",
            "--oci-image",
            &format!("{addr}/testimg:1"),
            "--registry-allow",
            addr,
            "--registry-allow-insecure-loopback-http",
            "--registry-require-digest",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("require_digest"), "{}", stderr(&out));
    assert!(!store.join("sandboxes/tagged").exists());

    // Invalid reference fails cleanly.
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "badref",
            "--oci-image",
            "bad ref",
            "--registry-allow",
            addr,
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("invalid OCI image reference"),
        "{}",
        stderr(&out)
    );
    assert!(!store.join("sandboxes/badref").exists());

    // Unreachable allowed registry fails without creating a sandbox.
    let out = dinoe_with_store(
        &store,
        &[
            "create",
            "unreachable",
            "--oci-image",
            &format!("{addr}/testimg:1"),
            "--registry-allow",
            addr,
            "--registry-allow-insecure-loopback-http",
            "--registry-loopback-http-endpoint",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(!store.join("sandboxes/unreachable").exists());
}

#[test]
fn pull_registry_image_runs_and_digest_pin_is_enforced() {
    use dinoe_oci::ImageReference;

    let temp = TempDir::new("pull");
    let fixture = make_fixture();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let config_path = format!("/v2/testimg/blobs/{}", fixture.config_digest);
    let layer_path = format!("/v2/testimg/blobs/{}", fixture.layer_digest);
    let fixture_for_server = fixture.clone();
    let registry = TestRegistry::start(listener, move |path, _headers| {
        if path == "/v2/testimg/manifests/1"
            || path
                == format!(
                    "/v2/testimg/manifests/{}",
                    fixture_for_server.manifest_digest
                )
        {
            return response(
                200,
                vec![
                    ("Content-Type", MEDIA_TYPE_MANIFEST),
                    (
                        "Docker-Content-Digest",
                        fixture_for_server.manifest_digest.as_str(),
                    ),
                ],
                fixture_for_server.manifest.clone(),
            );
        }
        if path == config_path {
            return response(
                200,
                vec![
                    ("Content-Type", "application/octet-stream"),
                    (
                        "Docker-Content-Digest",
                        fixture_for_server.config_digest.as_str(),
                    ),
                ],
                fixture_for_server.config.clone(),
            );
        }
        if path == layer_path {
            return response(
                200,
                vec![
                    ("Content-Type", "application/octet-stream"),
                    (
                        "Docker-Content-Digest",
                        fixture_for_server.layer_digest.as_str(),
                    ),
                ],
                fixture_for_server.layer.clone(),
            );
        }
        response(
            404,
            vec![],
            br#"{"errors":[{"code":"NAME_UNKNOWN"}]}"#.to_vec(),
        )
    });

    let store = temp.path.join("store");
    let tag_ref = format!("{addr}/testimg:1");
    let tag_canonical = ImageReference::parse(&tag_ref).unwrap().canonical();

    // Missing host allowlist fails closed without touching the cache.
    let out = dinoe_with_store(
        &store,
        &[
            "pull",
            &tag_ref,
            "--registry-allow-insecure-loopback-http",
            "--registry-loopback-http-endpoint",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("OCI registry policy"),
        "{}",
        stderr(&out)
    );
    assert!(!store.join("images").exists());

    let out = dinoe_with_store(
        &store,
        &[
            "pull",
            &tag_ref,
            "--registry-allow",
            &addr,
            "--registry-allow-insecure-loopback-http",
            "--registry-loopback-http-endpoint",
            "--json",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(info["reference"], tag_canonical);
    assert_eq!(info["architecture"], "linux/arm64");
    assert_eq!(
        info["provenance"],
        json!({"source": "oci-registry", "reference": tag_canonical})
    );
    assert_eq!(
        fs::read_to_string(store.join("images/refs.json"))
            .unwrap()
            .matches(&tag_canonical)
            .count(),
        1
    );

    let out = dinoe_with_store(&store, &["run", &tag_ref, "--stdin", "hi\n", "--", "echo"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "echo:hi\n");

    let pinned_ref = format!("{addr}/testimg@{}", fixture.manifest_digest);
    let pinned_canonical = ImageReference::parse(&pinned_ref).unwrap().canonical();
    let out = dinoe_with_store(
        &store,
        &[
            "pull",
            &pinned_ref,
            "--registry-allow",
            &addr,
            "--registry-allow-insecure-loopback-http",
            "--registry-loopback-http-endpoint",
            "--registry-require-digest",
            "--json",
        ],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let pinned: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pinned["reference"], pinned_canonical);
    assert_eq!(
        pinned["provenance"],
        json!({"source": "oci-registry", "reference": pinned_canonical})
    );
    let out = dinoe_with_store(
        &store,
        &["run", &pinned_ref, "--stdin", "pin\n", "--", "echo"],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "echo:pin\n");

    let recorded = registry.request_lines();
    assert!(
        recorded.iter().any(|request| {
            request.starts_with(&format!(
                "GET /v2/testimg/manifests/{} ",
                fixture.manifest_digest
            ))
        }),
        "{recorded:?}"
    );
}
