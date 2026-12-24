#![cfg(feature = "registry")]

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dinoe_core::Limits;
use dinoe_oci::model::{MEDIA_TYPE_CONFIG, MEDIA_TYPE_INDEX, MEDIA_TYPE_MANIFEST, sha256_hex};
use dinoe_oci::registry::{
    MAX_REGISTRY_CHALLENGE_BYTES, MAX_REGISTRY_TOKEN_BYTES, MAX_REGISTRY_TOKEN_RESPONSE_BYTES,
    RegistryPolicy, RegistryRequest, RegistryResponse, RegistryTransport, RegistryTransportError,
};
use dinoe_oci::{
    LayoutOptions, MAX_OCI_INDEX_DEPTH, OciError, import_layout_empty, import_registry,
    import_registry_empty,
};
use serde_json::{Value, json};
use tar::{Builder, EntryType, Header};

const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const REGISTRY: &str = "https://registry-1.docker.io";
const TOKEN_URL: &str = "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Falpine%3Apull";

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dinoe-oci-registry-{tag}-{}-{}",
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
struct Fixture {
    layer: Vec<u8>,
    config: Vec<u8>,
    manifest: Vec<u8>,
    index: Vec<u8>,
    manifest_digest: String,
    config_digest: String,
    layer_digest: String,
    index_digest: String,
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

fn desc(media_type: &str, digest: &str, size: u64) -> Value {
    json!({"mediaType": media_type, "digest": digest, "size": size})
}

fn make_fixture() -> Fixture {
    let mut builder = Builder::new(Vec::new());
    let mut dir = Header::new_gnu();
    dir.set_entry_type(EntryType::Directory);
    dir.set_mode(0o755);
    dir.set_uid(0);
    dir.set_gid(0);
    dir.set_mtime(0);
    dir.set_size(0);
    builder.append_data(&mut dir, "./", &[][..]).unwrap();
    let data = b"hello from registry\n";
    let mut file = Header::new_gnu();
    file.set_entry_type(EntryType::Regular);
    file.set_mode(0o644);
    file.set_uid(0);
    file.set_gid(0);
    file.set_mtime(0);
    file.set_size(data.len() as u64);
    builder
        .append_data(&mut file, "etc/msg", &data[..])
        .unwrap();
    let tar = builder.into_inner().unwrap();
    let layer = gzip(&tar);
    let config = serde_json::to_vec(&json!({
        "architecture": "arm64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [digest(&tar)]},
        "unknownField": {"nested": [1, 2]}
    }))
    .unwrap();
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_MANIFEST,
        "config": desc(MEDIA_TYPE_CONFIG, &digest(&config), config.len() as u64),
        "layers": [desc(GZIP, &digest(&layer), layer.len() as u64)]
    }))
    .unwrap();
    let mut arm = desc(
        MEDIA_TYPE_MANIFEST,
        &digest(&manifest),
        manifest.len() as u64,
    );
    arm["platform"] = json!({"architecture": "arm64", "os": "linux", "variant": "v8"});
    let index = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_INDEX,
        "manifests": [
            {"mediaType": "application/vnd.unknown.v1+json", "digest": format!("sha256:{}", "1".repeat(64)), "size": 1},
            arm
        ]
    }))
    .unwrap();
    Fixture {
        manifest_digest: digest(&manifest),
        config_digest: digest(&config),
        layer_digest: digest(&layer),
        index_digest: digest(&index),
        layer,
        config,
        manifest,
        index,
    }
}

fn write_local_layout(root: &Path, fixture: &Fixture) {
    fs::create_dir_all(root.join("blobs/sha256")).unwrap();
    fs::write(
        root.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    for (digest, bytes) in [
        (&fixture.index_digest, &fixture.index),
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
        "manifests": [desc(MEDIA_TYPE_INDEX, &fixture.index_digest, fixture.index.len() as u64)]
    });
    fs::write(root.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
}

fn headers(media_type: Option<&str>, digest: Option<&str>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(media) = media_type {
        out.push(("Content-Type".to_string(), media.to_string()));
    }
    if let Some(digest) = digest {
        out.push(("Docker-Content-Digest".to_string(), digest.to_string()));
    }
    out
}

fn resp(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> RegistryResponse {
    RegistryResponse {
        status,
        headers,
        body,
    }
}

fn manifest_ok(fixture: &Fixture) -> Vec<(String, String)> {
    headers(Some(MEDIA_TYPE_MANIFEST), Some(&fixture.manifest_digest))
}

fn blob_ok(digest: &str) -> Vec<(String, String)> {
    headers(Some("application/octet-stream"), Some(digest))
}

fn root_url() -> String {
    format!("{REGISTRY}/v2/library/alpine/manifests/3.22")
}

fn manifest_url(fixture: &Fixture) -> String {
    format!(
        "{REGISTRY}/v2/library/alpine/manifests/{}",
        fixture.manifest_digest
    )
}

fn config_url(fixture: &Fixture) -> String {
    format!(
        "{REGISTRY}/v2/library/alpine/blobs/{}",
        fixture.config_digest
    )
}

fn layer_url(fixture: &Fixture) -> String {
    format!(
        "{REGISTRY}/v2/library/alpine/blobs/{}",
        fixture.layer_digest
    )
}

fn add_fixture_routes(routes: &mut FakeRoutes, fixture: &Fixture) {
    routes.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_INDEX), Some(&fixture.index_digest)),
            fixture.index.clone(),
        ),
    );
    routes.add(
        &manifest_url(fixture),
        resp(200, manifest_ok(fixture), fixture.manifest.clone()),
    );
    routes.add(
        &config_url(fixture),
        resp(200, blob_ok(&fixture.config_digest), fixture.config.clone()),
    );
    routes.add(
        &layer_url(fixture),
        resp(200, blob_ok(&fixture.layer_digest), fixture.layer.clone()),
    );
}

#[derive(Default)]
struct FakeRoutes {
    responses: BTreeMap<String, VecDeque<Result<RegistryResponse, RegistryTransportError>>>,
}

impl FakeRoutes {
    fn add(&mut self, url: &str, response: RegistryResponse) {
        self.responses
            .entry(url.to_string())
            .or_default()
            .push_back(Ok(response));
    }

    fn add_err(&mut self, url: &str, error: RegistryTransportError) {
        self.responses
            .entry(url.to_string())
            .or_default()
            .push_back(Err(error));
    }
}

#[derive(Default)]
struct FakeTransport {
    routes: FakeRoutes,
    requests: Vec<RegistryRequest>,
}

impl FakeTransport {
    fn add(&mut self, url: &str, response: RegistryResponse) {
        self.routes.add(url, response);
    }

    fn add_err(&mut self, url: &str, error: RegistryTransportError) {
        self.routes.add_err(url, error);
    }

    fn add_fixture(&mut self, fixture: &Fixture) {
        add_fixture_routes(&mut self.routes, fixture);
    }

    fn request_header<'a>(&'a self, index: usize, name: &str) -> Option<&'a str> {
        self.requests[index]
            .headers
            .iter()
            .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.as_str()))
    }
}

impl RegistryTransport for FakeTransport {
    fn get(
        &mut self,
        request: &RegistryRequest,
    ) -> Result<RegistryResponse, RegistryTransportError> {
        self.requests.push(request.clone());
        let Some(queue) = self.routes.responses.get_mut(&request.url) else {
            return Err(RegistryTransportError::Other(format!(
                "unexpected request {}",
                request.url
            )));
        };
        queue.pop_front().unwrap_or_else(|| {
            Err(RegistryTransportError::Other(format!(
                "no queued response for {}",
                request.url
            )))
        })
    }
}

fn default_policy() -> RegistryPolicy {
    RegistryPolicy::new()
        .allow_host("registry-1.docker.io")
        .unwrap()
        .allow_host("auth.docker.io")
        .unwrap()
}

fn challenge(scope: bool) -> Vec<(String, String)> {
    let value = if scope {
        r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#
    } else {
        r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io""#
    };
    vec![("WWW-Authenticate".to_string(), value.to_string())]
}

fn token_resp(token: &str) -> RegistryResponse {
    resp(
        200,
        headers(Some("application/json"), None),
        serde_json::to_vec(&json!({"token": token, "access_token": token, "expires_in": 300}))
            .unwrap(),
    )
}

#[test]
fn pulls_index_or_manifest_and_matches_local_layout_bytes() {
    let fixture = make_fixture();
    let mut transport = FakeTransport::default();
    transport.add_fixture(&fixture);
    let policy = default_policy();
    let limits = Limits::default();
    let image = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap();
    assert_eq!(transport.requests.len(), 4);
    assert_eq!(transport.requests[0].url, root_url());
    let accept = transport.request_header(0, "Accept").unwrap();
    assert!(accept.contains(MEDIA_TYPE_INDEX), "{accept}");
    assert!(accept.contains(MEDIA_TYPE_MANIFEST), "{accept}");
    assert!(
        transport.requests[0]
            .headers
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
    );
    assert!(transport.requests[0].max_body > 0);

    let temp = TempDir::new("compare");
    write_local_layout(&temp.path, &fixture);
    let local = import_layout_empty(&temp.path, &LayoutOptions::default(), &limits).unwrap();
    assert_eq!(image.encode().unwrap(), local.encode().unwrap());

    transport.add_fixture(&fixture);
    let with_defaults = import_registry("alpine:3.22", &policy, &mut transport, &limits).unwrap();
    assert!(with_defaults.device_id("/dev/null").is_some());
}

fn index_response(fixture: &Fixture) -> RegistryResponse {
    resp(
        200,
        headers(Some(MEDIA_TYPE_INDEX), Some(&fixture.index_digest)),
        fixture.index.clone(),
    )
}

fn manifest_response(fixture: &Fixture) -> RegistryResponse {
    resp(
        200,
        headers(Some(MEDIA_TYPE_MANIFEST), Some(&fixture.manifest_digest)),
        fixture.manifest.clone(),
    )
}

fn config_response(fixture: &Fixture) -> RegistryResponse {
    resp(200, blob_ok(&fixture.config_digest), fixture.config.clone())
}

fn layer_response(fixture: &Fixture) -> RegistryResponse {
    resp(200, blob_ok(&fixture.layer_digest), fixture.layer.clone())
}

fn unlock_error(err: OciError) -> String {
    err.to_string()
}

fn status_401(body: &[u8]) -> RegistryResponse {
    resp(401, challenge(true), body.to_vec())
}

#[test]
fn bearer_challenge_token_cache_and_refresh() {
    let fixture = make_fixture();
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            401,
            vec![(
                "WWW-Authenticate".into(),
                r#"Basic realm="registry", Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#.into(),
            )],
            b"{}".to_vec(),
        ),
    );
    transport.add(&root_url(), index_response(&fixture));
    transport.add(&manifest_url(&fixture), status_401(b"{}"));
    transport.add(&manifest_url(&fixture), manifest_response(&fixture));
    transport.add(TOKEN_URL, token_resp("tok1"));
    transport.add(TOKEN_URL, token_resp("tok2"));
    transport.add(&config_url(&fixture), config_response(&fixture));
    transport.add(&layer_url(&fixture), layer_response(&fixture));

    let policy = default_policy();
    let image =
        import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default()).unwrap();
    assert_eq!(
        image.read_file("/etc/msg"),
        Some(b"hello from registry\n".to_vec())
    );
    assert_eq!(transport.requests.len(), 8);
    assert_eq!(transport.requests[0].url, root_url());
    assert!(transport.request_header(0, "Authorization").is_none());
    assert_eq!(transport.requests[1].url, TOKEN_URL);
    assert!(transport.request_header(1, "Authorization").is_none());
    assert_eq!(transport.requests[2].url, root_url());
    assert_eq!(
        transport.request_header(2, "Authorization"),
        Some("Bearer tok1")
    );
    assert_eq!(
        transport.request_header(3, "Authorization"),
        Some("Bearer tok1")
    );
    assert_eq!(transport.requests[4].url, TOKEN_URL);
    assert!(transport.request_header(4, "Authorization").is_none());
    assert_eq!(
        transport.request_header(5, "Authorization"),
        Some("Bearer tok2")
    );
    assert_eq!(
        transport.request_header(5, "Authorization"),
        Some("Bearer tok2")
    );

    // access_token-only responses are accepted.
    let mut transport = FakeTransport::default();
    transport.add(&root_url(), status_401(b"{}"));
    transport.add(&root_url(), index_response(&fixture));
    transport.add(
        TOKEN_URL,
        resp(
            200,
            headers(None, None),
            br#"{"access_token":"access-tok"}"#.to_vec(),
        ),
    );
    transport.add(&manifest_url(&fixture), manifest_response(&fixture));
    transport.add(&config_url(&fixture), config_response(&fixture));
    transport.add(&layer_url(&fixture), layer_response(&fixture));
    import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default()).unwrap();
    assert_eq!(
        transport.request_header(2, "Authorization"),
        Some("Bearer access-tok")
    );
}

#[test]
fn auth_attempt_cap_and_challenge_token_failures() {
    let fixture = make_fixture();
    let policy = default_policy();

    // Three 401s exceed the two-acquisition cap.
    let mut transport = FakeTransport::default();
    transport.add(&root_url(), status_401(b"{}"));
    transport.add(&root_url(), status_401(b"{}"));
    transport.add(&root_url(), status_401(b"{}"));
    transport.add(TOKEN_URL, token_resp("tok1"));
    transport.add(TOKEN_URL, token_resp("tok2"));
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default())
        .unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("authentication failed after 2")),
        "{err:?}"
    );
    assert_eq!(transport.requests.len(), 5);

    // Basic-only and malformed challenges fail without contacting a token endpoint.
    for (header, needle) in [
        (r#"Basic realm="registry""#, "authentication challenge"),
        (r#"Bearer service="registry.docker.io""#, "missing realm"),
        (r#"Bearer realm="#, "realm"),
        (
            r#"Bearer realm="https://auth.docker.io/token",scope="unterminated"#,
            "unterminated",
        ),
    ] {
        let mut transport = FakeTransport::default();
        transport.add(
            &root_url(),
            resp(
                401,
                vec![("WWW-Authenticate".into(), header.into())],
                Vec::new(),
            ),
        );
        let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default())
            .unwrap_err();
        assert!(
            matches!(&err, OciError::Registry(msg) if msg.contains(needle)),
            "header={header:?} err={err:?} expected={needle:?}"
        );
        assert_eq!(transport.requests.len(), 1);
    }

    // Oversized challenge is rejected before parsing token params.
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            401,
            vec![(
                "WWW-Authenticate".into(),
                format!(
                    r#"Bearer realm="https://auth.docker.io/token",x="{}""#,
                    "a".repeat(MAX_REGISTRY_CHALLENGE_BYTES)
                ),
            )],
            Vec::new(),
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default())
        .unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("challenge exceeds")),
        "{err:?}"
    );
    assert_eq!(transport.requests.len(), 1);

    // Malformed/oversized token responses and non-200 token endpoints.
    for (token_body, expected) in [
        (br#"{}"#.to_vec(), "missing token"),
        (br#"{"token":""}"#.to_vec(), "invalid bearer token"),
        (br#"{"token":"bad token"}"#.to_vec(), "invalid bearer token"),
        (br#"{"token":5}"#.to_vec(), "must be a string"),
        (
            format!(
                r#"{{"token":"{}"}}"#,
                "a".repeat(MAX_REGISTRY_TOKEN_BYTES + 1)
            )
            .into_bytes(),
            "bearer token exceeds",
        ),
        (
            format!(
                r#"{{"token":"{}"}}"#,
                "a".repeat(MAX_REGISTRY_TOKEN_RESPONSE_BYTES + 1)
            )
            .into_bytes(),
            "token response body exceeds",
        ),
    ] {
        let mut transport = FakeTransport::default();
        transport.add(&root_url(), status_401(b"{}"));
        transport.add(TOKEN_URL, resp(200, headers(None, None), token_body));
        let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default())
            .unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains(expected),
            "expected {expected:?} got {message}"
        );
        assert_eq!(transport.requests.len(), 2);
    }

    let mut transport = FakeTransport::default();
    transport.add(&root_url(), status_401(b"{}"));
    transport.add(
        TOKEN_URL,
        resp(
            404,
            headers(None, None),
            br#"{"error":"invalid_client","error_description":"no\nclient"}"#.to_vec(),
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default())
        .unwrap_err();
    let message = err.to_string();
    assert!(
        message.contains("token endpoint returned HTTP 404"),
        "{message}"
    );
    assert!(!message.contains('\n'), "{message}");
    let _ = fixture;
}

#[test]
fn redirects_policy_auth_stripping_and_same_origin_retention() {
    let fixture = make_fixture();
    let policy = default_policy().allow_host("cdn.example").unwrap();

    // Cross-origin redirect strips Authorization; config/layer reuse cached token.
    let mut transport = FakeTransport::default();
    transport.add(&root_url(), status_401(b"{}"));
    transport.add(
        &root_url(),
        resp(
            307,
            vec![("Location".into(), "https://cdn.example/manifest".into())],
            Vec::new(),
        ),
    );
    transport.add(TOKEN_URL, token_resp("tok1"));
    transport.add("https://cdn.example/manifest", manifest_response(&fixture));
    transport.add(&config_url(&fixture), config_response(&fixture));
    transport.add(&layer_url(&fixture), layer_response(&fixture));
    import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default()).unwrap();
    assert_eq!(transport.request_header(0, "Authorization"), None);
    assert_eq!(
        transport.request_header(2, "Authorization"),
        Some("Bearer tok1")
    );
    let cdn = transport
        .requests
        .iter()
        .position(|request| request.url == "https://cdn.example/manifest")
        .unwrap();
    assert!(transport.request_header(cdn, "Authorization").is_none());
    let config = transport
        .requests
        .iter()
        .position(|request| request.url == config_url(&fixture))
        .unwrap();
    assert_eq!(
        transport.request_header(config, "Authorization"),
        Some("Bearer tok1")
    );

    // Same-origin redirect keeps Authorization.
    let mut transport = FakeTransport::default();
    let same_origin = format!("{REGISTRY}/v2/library/alpine/manifests/real");
    transport.add(&root_url(), status_401(b"{}"));
    transport.add(TOKEN_URL, token_resp("tok1"));
    transport.add(
        &root_url(),
        resp(
            307,
            vec![(
                "Location".into(),
                "/v2/library/alpine/manifests/real".into(),
            )],
            Vec::new(),
        ),
    );
    transport.add(&same_origin, manifest_response(&fixture));
    transport.add(&config_url(&fixture), config_response(&fixture));
    transport.add(&layer_url(&fixture), layer_response(&fixture));
    import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default()).unwrap();
    assert_eq!(
        transport.request_header(3, "Authorization"),
        Some("Bearer tok1")
    );

    // Cross-origin redirect back does not re-add Authorization.
    let mut transport = FakeTransport::default();
    transport.add(&root_url(), status_401(b"{}"));
    transport.add(TOKEN_URL, token_resp("tok1"));
    transport.add(
        &root_url(),
        resp(
            307,
            vec![("Location".into(), "https://cdn.example/back".into())],
            Vec::new(),
        ),
    );
    transport.add(
        "https://cdn.example/back",
        resp(307, vec![("Location".into(), root_url())], Vec::new()),
    );
    transport.add(&root_url(), manifest_response(&fixture));
    transport.add(&config_url(&fixture), config_response(&fixture));
    transport.add(&layer_url(&fixture), layer_response(&fixture));
    import_registry_empty("alpine:3.22", &policy, &mut transport, &Limits::default()).unwrap();
    let back = transport
        .requests
        .iter()
        .rposition(|request| request.url == root_url())
        .unwrap();
    assert!(transport.request_header(back, "Authorization").is_none());

    // Disallowed redirect target is rejected before calling the transport for it.
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            307,
            vec![("Location".into(), "https://evil.example/m".into())],
            Vec::new(),
        ),
    );
    let err = import_registry_empty(
        "alpine:3.22",
        &default_policy(),
        &mut transport,
        &Limits::default(),
    )
    .unwrap_err();
    assert!(
        matches!(&err, OciError::Policy(msg) if msg.contains("evil.example")),
        "{err:?}"
    );
    assert_eq!(transport.requests.len(), 1);

    // Redirect loop below the limit then over the limit.
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(307, vec![("Location".into(), "/v2/r1".into())], Vec::new()),
    );
    for i in 1..=5 {
        transport.add(
            &format!("{REGISTRY}/v2/r{i}"),
            resp(
                307,
                vec![("Location".into(), format!("/v2/r{}", i + 1))],
                Vec::new(),
            ),
        );
    }
    let err = import_registry_empty(
        "alpine:3.22",
        &default_policy(),
        &mut transport,
        &Limits::default(),
    )
    .unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("too many redirects")),
        "{err:?}"
    );
    assert_eq!(transport.requests.len(), 6);

    // Invalid redirect locations are explicit errors.
    let bad_locations = vec![
        "http://bad\r\n/x".to_string(),
        "relative/no-slash".to_string(),
        "/ok#frag".to_string(),
        "https://user@cdn.example/x".to_string(),
        format!("/{}", "a".repeat(3000)),
    ];
    for location in bad_locations {
        let mut transport = FakeTransport::default();
        transport.add(
            &root_url(),
            resp(307, vec![("Location".into(), location.clone())], Vec::new()),
        );
        let err = import_registry_empty(
            "alpine:3.22",
            &default_policy(),
            &mut transport,
            &Limits::default(),
        )
        .unwrap_err();
        assert!(
            matches!(&err, OciError::Registry(_)),
            "{location:?}: {err:?}"
        );
    }
}

#[test]
fn host_policy_loopback_http_digest_pin_and_reference_errors() {
    let fixture = make_fixture();
    let limits = Limits::default();

    // Default deny and malformed reference reject before transport.
    let mut transport = FakeTransport::default();
    let err = import_registry_empty(
        "alpine:3.22",
        &RegistryPolicy::new(),
        &mut transport,
        &limits,
    )
    .unwrap_err();
    assert!(matches!(&err, OciError::Policy(_)), "{err:?}");
    assert!(transport.requests.is_empty());

    let err = import_registry_empty(
        "library/Repo:tag",
        &default_policy(),
        &mut transport,
        &limits,
    )
    .unwrap_err();
    assert!(matches!(err, OciError::Reference(_)));
    assert!(transport.requests.is_empty());

    // require_digest rejects tags before network; pinned refs pull.
    let pinned = RegistryPolicy::new()
        .allow_host("registry-1.docker.io")
        .unwrap()
        .allow_host("auth.docker.io")
        .unwrap()
        .require_digest(true);
    let err = import_registry_empty("alpine:3.22", &pinned, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::Policy(msg) if msg.contains("require_digest")),
        "{err:?}"
    );
    assert!(transport.requests.is_empty());

    let digest_ref = format!("alpine@{}", fixture.index_digest);
    let pinned_manifest_url = format!(
        "{REGISTRY}/v2/library/alpine/manifests/{}",
        fixture.index_digest
    );
    let mut transport = FakeTransport::default();
    transport.add(&pinned_manifest_url, index_response(&fixture));
    transport.add(&manifest_url(&fixture), manifest_response(&fixture));
    transport.add(&config_url(&fixture), config_response(&fixture));
    transport.add(&layer_url(&fixture), layer_response(&fixture));
    import_registry_empty(&digest_ref, &pinned, &mut transport, &limits).unwrap();

    // Policy allow_host validation and entry cap.
    assert!(matches!(
        RegistryPolicy::new().allow_host(""),
        Err(OciError::Policy(_))
    ));
    assert!(matches!(
        RegistryPolicy::new().allow_host("https://registry.example"),
        Err(OciError::Policy(_))
    ));
    let mut capped = RegistryPolicy::new();
    for index in 0..64u16 {
        capped = capped.allow_host(&format!("host{index}.example")).unwrap();
    }
    assert!(matches!(
        capped.allow_host("overflow.example"),
        Err(OciError::Policy(msg)) if msg.contains("exceeds 64")
    ));

    // Port must match explicitly when included in the allowlist entry.
    let mut policy = RegistryPolicy::new()
        .allow_host("registry.example:5000")
        .unwrap();
    policy = policy.allow_insecure_loopback_http(false);
    assert!(policy.clone().allow_host("registry.example:5000").is_ok());
    let mut transport = FakeTransport::default();
    let err = import_registry_empty("registry.example/app:t", &policy, &mut transport, &limits)
        .unwrap_err();
    assert!(matches!(&err, OciError::Policy(_)), "{err:?}");
    assert!(transport.requests.is_empty());

    // Loopback HTTP requires the explicit policy flag and loopback literal.
    let mut transport = FakeTransport::default();
    let base = "http://127.0.0.1:5001";
    transport.add(
        &format!("{base}/v2/repo/manifests/t"),
        manifest_response(&fixture),
    );
    transport.add(
        &format!("{base}/v2/repo/blobs/{}", fixture.config_digest),
        config_response(&fixture),
    );
    transport.add(
        &format!("{base}/v2/repo/blobs/{}", fixture.layer_digest),
        layer_response(&fixture),
    );
    let no_http = RegistryPolicy::new().allow_host("127.0.0.1:5001").unwrap();
    let mut tls_transport = FakeTransport::default();
    let err = import_registry_empty(
        "127.0.0.1:5001/repo:t",
        &no_http,
        &mut tls_transport,
        &limits,
    )
    .unwrap_err();
    assert!(matches!(&err, OciError::Registry(_)), "{err:?}");
    assert_eq!(
        tls_transport.requests[0].url,
        "https://127.0.0.1:5001/v2/repo/manifests/t"
    );
    let with_http = no_http
        .clone()
        .allow_insecure_loopback_http(true)
        .loopback_http_endpoint(true);
    import_registry_empty("127.0.0.1:5001/repo:t", &with_http, &mut transport, &limits).unwrap();
    assert_eq!(
        transport.requests[0].url,
        format!("{base}/v2/repo/manifests/t")
    );

    // Endpoint HTTP selection without permission is rejected before transport.
    let mut forbidden_endpoint_transport = FakeTransport::default();
    let forbidden_endpoint = no_http.clone().loopback_http_endpoint(true);
    let err = import_registry_empty(
        "127.0.0.1:5001/repo:t",
        &forbidden_endpoint,
        &mut forbidden_endpoint_transport,
        &limits,
    )
    .unwrap_err();
    assert!(matches!(&err, OciError::Policy(_)), "{err:?}");
    assert!(forbidden_endpoint_transport.requests.is_empty());

    // Permit HTTP loopback token realms/redirects while keeping the initial
    // registry endpoint on HTTPS.
    let decoupled = RegistryPolicy::new()
        .allow_host("127.0.0.1:5001")
        .unwrap()
        .allow_insecure_loopback_http(true);
    let manifest_https = "https://127.0.0.1:5001/v2/repo/manifests/t";
    let mut decoupled_transport = FakeTransport::default();
    decoupled_transport.add(
        manifest_https,
        resp(
            401,
            vec![(
                "WWW-Authenticate".into(),
                r#"Bearer realm="http://127.0.0.1:5001/token""#.into(),
            )],
            b"{}".to_vec(),
        ),
    );
    decoupled_transport.add("http://127.0.0.1:5001/token", token_resp("tok-loop"));
    decoupled_transport.add(manifest_https, manifest_response(&fixture));
    decoupled_transport.add(
        &format!(
            "https://127.0.0.1:5001/v2/repo/blobs/{}",
            fixture.config_digest
        ),
        config_response(&fixture),
    );
    decoupled_transport.add(
        &format!(
            "https://127.0.0.1:5001/v2/repo/blobs/{}",
            fixture.layer_digest
        ),
        layer_response(&fixture),
    );
    import_registry_empty(
        "127.0.0.1:5001/repo:t",
        &decoupled,
        &mut decoupled_transport,
        &limits,
    )
    .unwrap();
    assert_eq!(decoupled_transport.requests[0].url, manifest_https);
    assert_eq!(
        decoupled_transport.requests[1].url,
        "http://127.0.0.1:5001/token"
    );
    assert_eq!(
        decoupled_transport.request_header(2, "Authorization"),
        Some("Bearer tok-loop")
    );
    assert!(decoupled_transport.requests[2].url.starts_with("https://"));

    // Non-loopback HTTP redirect is denied even with the loopback flag enabled.
    let mut transport = FakeTransport::default();
    let policy = RegistryPolicy::new()
        .allow_host("registry-1.docker.io")
        .unwrap()
        .allow_host("example.com")
        .unwrap()
        .allow_insecure_loopback_http(true);
    transport.add(
        &root_url(),
        resp(
            307,
            vec![("Location".into(), "http://example.com/m".into())],
            Vec::new(),
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(matches!(&err, OciError::Policy(_)), "{err:?}");
    assert_eq!(transport.requests.len(), 1);

    // Loopback HTTP redirect is also denied when the explicit flag is off.
    let mut transport = FakeTransport::default();
    let no_loopback_http = RegistryPolicy::new()
        .allow_host("registry-1.docker.io")
        .unwrap()
        .allow_host("localhost:5001")
        .unwrap();
    transport.add(
        &root_url(),
        resp(
            307,
            vec![("Location".into(), "http://localhost:5001/manifest".into())],
            Vec::new(),
        ),
    );
    let err = import_registry_empty("alpine:3.22", &no_loopback_http, &mut transport, &limits)
        .unwrap_err();
    assert!(matches!(&err, OciError::Policy(_)), "{err:?}");
    assert_eq!(transport.requests.len(), 1);
}

#[test]
fn content_type_digest_size_and_limit_verification() {
    let fixture = make_fixture();
    let limits = Limits::default();
    let policy = default_policy();

    // Content-Type parameters are ignored and accepted.
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(
                Some("application/vnd.oci.image.index.v1+json; charset=utf-8"),
                Some(&fixture.index_digest),
            ),
            fixture.index.clone(),
        ),
    );
    transport.add(&manifest_url(&fixture), manifest_response(&fixture));
    transport.add(&config_url(&fixture), config_response(&fixture));
    transport.add(&layer_url(&fixture), layer_response(&fixture));
    import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap();

    // Missing/wrong Content-Type.
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(200, headers(None, None), fixture.index.clone()),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("missing Content-Type")),
        "{err:?}"
    );

    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some("text/plain"), None),
            fixture.index.clone(),
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(err, OciError::UnsupportedMediaType(ref media) if media == "text/plain"),
        "{err:?}"
    );

    // Docker-Content-Digest header mismatch/invalid.
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(
                Some(MEDIA_TYPE_INDEX),
                Some(&format!("sha256:{}", "0".repeat(64))),
            ),
            fixture.index.clone(),
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("Docker-Content-Digest mismatch")),
        "{err:?}"
    );

    // Pinned digest mismatch.
    let other_hex = "0".repeat(64);
    let mut transport = FakeTransport::default();
    transport.add(&root_url(), index_response(&fixture));
    transport.add(
        &format!("{REGISTRY}/v2/library/alpine/manifests/sha256:{other_hex}"),
        index_response(&fixture),
    );
    let err = import_registry_empty(
        &format!("alpine@sha256:{other_hex}"),
        &policy,
        &mut transport,
        &limits,
    )
    .unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("manifest digest mismatch")),
        "{err:?}"
    );

    // Nested manifest digest mismatch.
    let mut bad_manifest = fixture.manifest.clone();
    bad_manifest.push(b' ');
    let mut transport = FakeTransport::default();
    transport.add(&root_url(), index_response(&fixture));
    transport.add(
        &manifest_url(&fixture),
        resp(200, headers(Some(MEDIA_TYPE_MANIFEST), None), bad_manifest),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("digest mismatch")),
        "{err:?}"
    );

    // Nested manifest size mismatch when descriptor.size disagrees.
    let mut index_value: Value = serde_json::from_slice(&fixture.index).unwrap();
    index_value["manifests"][1]["size"] = json!(fixture.manifest.len() as u64 + 1);
    let bad_index = serde_json::to_vec(&index_value).unwrap();
    let bad_index_digest = digest(&bad_index);
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_INDEX), Some(&bad_index_digest)),
            bad_index,
        ),
    );
    transport.add(&manifest_url(&fixture), manifest_response(&fixture));
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("size mismatch")),
        "{err:?}"
    );

    // Descriptor size above metadata JSON bound fails before fetching the child.
    let mut index_value: Value = serde_json::from_slice(&fixture.index).unwrap();
    index_value["manifests"][1]["size"] = json!(4 * 1024 * 1024 + 1);
    let big_index = serde_json::to_vec(&index_value).unwrap();
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_INDEX), Some(&digest(&big_index))),
            big_index,
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(matches!(&err, OciError::LimitExceeded(_)), "{err:?}");
    assert_eq!(transport.requests.len(), 1);

    // Layer descriptor size above blob bound fails before fetching that layer.
    let mut manifest_value: Value = serde_json::from_slice(&fixture.manifest).unwrap();
    manifest_value["layers"][0]["size"] = json!(64 * 1024 * 1024 + 1);
    let big_manifest = serde_json::to_vec(&manifest_value).unwrap();
    let big_manifest_digest = digest(&big_manifest);
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_MANIFEST), Some(&big_manifest_digest)),
            big_manifest,
        ),
    );
    transport.add(&config_url(&fixture), config_response(&fixture));
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(matches!(&err, OciError::LimitExceeded(_)), "{err:?}");
    assert_eq!(transport.requests.len(), 2);
    assert!(
        !transport
            .requests
            .iter()
            .any(|r| r.url == layer_url(&fixture))
    );

    // Manifest layer-count and cumulative declared blob-size caps fail before
    // fetching config/layers.
    let many_layers = vec![desc(GZIP, &fixture.layer_digest, fixture.layer.len() as u64); 257];
    let too_many_layers = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_MANIFEST,
        "config": desc(MEDIA_TYPE_CONFIG, &fixture.config_digest, fixture.config.len() as u64),
        "layers": many_layers,
    }))
    .unwrap();
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_MANIFEST), Some(&digest(&too_many_layers))),
            too_many_layers,
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::LimitExceeded(msg) if msg.contains("layers")),
        "{err:?}"
    );
    assert_eq!(transport.requests.len(), 1);

    let oversized_total_layers = vec![desc(GZIP, &fixture.layer_digest, 60 * 1024 * 1024); 5];
    let total_too_large = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_MANIFEST,
        "config": desc(MEDIA_TYPE_CONFIG, &fixture.config_digest, fixture.config.len() as u64),
        "layers": oversized_total_layers,
    }))
    .unwrap();
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_MANIFEST), Some(&digest(&total_too_large))),
            total_too_large,
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::LimitExceeded(msg) if msg.contains("total layer blob size")),
        "{err:?}"
    );
    assert_eq!(transport.requests.len(), 1);

    // Blob digest and size mismatch.
    let mut transport = FakeTransport::default();
    transport.add(&root_url(), index_response(&fixture));
    transport.add(&manifest_url(&fixture), manifest_response(&fixture));
    transport.add(
        &config_url(&fixture),
        resp(
            200,
            headers(Some("application/octet-stream"), None),
            b"{}".to_vec(),
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("size mismatch") || msg.contains("digest mismatch")),
        "{err:?}"
    );

    // Transport body-limit errors map to LimitExceeded.
    let mut transport = FakeTransport::default();
    transport.add(&root_url(), index_response(&fixture));
    transport.add(&manifest_url(&fixture), manifest_response(&fixture));
    transport.add_err(
        &config_url(&fixture),
        RegistryTransportError::ResponseTooLarge,
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::LimitExceeded(msg) if msg.contains("exceeds")),
        "{err:?}"
    );

    // Oversized root body even if the transport did not enforce max_body.
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_INDEX), None),
            vec![b' '; 4 * 1024 * 1024 + 1],
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(matches!(&err, OciError::LimitExceeded(_)), "{err:?}");

    // Index with no arm64 platform match.
    let mut index_value: Value = serde_json::from_slice(&fixture.index).unwrap();
    index_value["manifests"][1]["platform"] = json!({"architecture": "amd64", "os": "linux"});
    let no_match = serde_json::to_vec(&index_value).unwrap();
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_INDEX), Some(&digest(&no_match))),
            no_match,
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::Registry(msg) if msg.contains("no manifest compatible")),
        "{err:?}"
    );

    // Descriptor scan cap.
    let mut manifests = Vec::new();
    for _ in 0..=4096 {
        manifests.push(json!({
            "mediaType": "application/example.unknown",
            "digest": format!("sha256:{}", "a".repeat(64)),
            "size": 1
        }));
    }
    let many = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_INDEX,
        "manifests": manifests
    }))
    .unwrap();
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_INDEX), Some(&digest(&many))),
            many,
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::LimitExceeded(msg) if msg.contains("descriptors")),
        "{err:?}"
    );

    let _ = unlock_error;
}

#[test]
fn nested_indexes_unknown_media_and_status_error_sanitization() {
    let fixture = make_fixture();
    let limits = Limits::default();
    let policy = default_policy();

    // Nested index chain with amd64 first and arm64 (no variant) second.
    let mut nested_manifest = desc(
        MEDIA_TYPE_MANIFEST,
        &fixture.manifest_digest,
        fixture.manifest.len() as u64,
    );
    nested_manifest["platform"] = json!({"architecture": "arm64", "os": "linux"});
    let nested_index = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_INDEX,
        "manifests": [
            {"mediaType": "application/example.unknown", "digest": format!("sha256:{}", "2".repeat(64)), "size": 1},
            {"mediaType": MEDIA_TYPE_MANIFEST, "digest": fixture.manifest_digest, "size": fixture.manifest.len() as u64, "platform": {"architecture": "amd64", "os": "linux"}},
            nested_manifest
        ]
    }))
    .unwrap();
    let nested_index_digest = digest(&nested_index);
    let root_index = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_INDEX,
        "manifests": [desc(MEDIA_TYPE_INDEX, &nested_index_digest, nested_index.len() as u64)]
    }))
    .unwrap();
    let root_index_digest = digest(&root_index);
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_INDEX), Some(&root_index_digest)),
            root_index,
        ),
    );
    transport.add(
        &format!("{REGISTRY}/v2/library/alpine/manifests/{nested_index_digest}"),
        resp(
            200,
            headers(Some(MEDIA_TYPE_INDEX), Some(&nested_index_digest)),
            nested_index,
        ),
    );
    transport.add(&manifest_url(&fixture), manifest_response(&fixture));
    transport.add(&config_url(&fixture), config_response(&fixture));
    transport.add(&layer_url(&fixture), layer_response(&fixture));
    import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap();

    // Nested index depth cap (9 nested child indexes).
    let mut child_bytes = fixture.index.clone();
    let mut child_digest = fixture.index_digest.clone();
    let _ = &mut child_bytes;
    let mut routes: Vec<(String, RegistryResponse)> = Vec::new();
    for _ in 0..=MAX_OCI_INDEX_DEPTH {
        let deeper = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_TYPE_INDEX,
            "manifests": [desc(MEDIA_TYPE_INDEX, &child_digest, child_bytes.len() as u64)]
        }))
        .unwrap();
        let deeper_digest = digest(&deeper);
        routes.push((
            format!("{REGISTRY}/v2/library/alpine/manifests/{deeper_digest}"),
            resp(
                200,
                headers(Some(MEDIA_TYPE_INDEX), Some(&deeper_digest)),
                deeper,
            ),
        ));
        child_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_TYPE_INDEX,
            "manifests": [desc(MEDIA_TYPE_INDEX, &child_digest, child_bytes.len() as u64)]
        }))
        .unwrap();
        child_digest = digest(&child_bytes);
    }
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            200,
            headers(Some(MEDIA_TYPE_INDEX), Some(&child_digest)),
            child_bytes,
        ),
    );
    for (url, response) in routes {
        transport.add(&url, response);
    }
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(
        matches!(&err, OciError::LimitExceeded(msg) if msg.contains("depth")),
        "{err:?}"
    );

    // Sanitized OCI/OAuth error bodies and bounded non-JSON bodies.
    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            404,
            headers(Some("application/json"), None),
            br#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"bad\nthing"}]}"#.to_vec(),
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    let message = err.to_string();
    assert!(message.contains("HTTP 404"), "{message}");
    assert!(message.contains("MANIFEST_UNKNOWN"), "{message}");
    assert!(message.contains("bad thing"), "{message}");
    assert!(!message.contains('\n'), "{message}");

    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(500, headers(None, None), vec![b'X'; 1024 * 1024]),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    let message = err.to_string();
    assert!(message.contains("HTTP 500"), "{message}");
    assert!(!message.contains("XXXX"), "{message}");
}

#[test]
fn local_http_redirect_and_token_realm_policy() {
    let fixture = make_fixture();
    let limits = Limits::default();

    // Token realm host must be allowed; HTTP realm on non-loopback is denied.
    let mut transport = FakeTransport::default();
    let policy = default_policy().allow_host("evil.example").unwrap();
    transport.add(
        &root_url(),
        resp(
            401,
            vec![(
                "WWW-Authenticate".into(),
                r#"Bearer realm="https://evil.example/token",service="x""#.into(),
            )],
            Vec::new(),
        ),
    );
    let policy_unlisted = RegistryPolicy::new()
        .allow_host("registry-1.docker.io")
        .unwrap();
    let err = import_registry_empty("alpine:3.22", &policy_unlisted, &mut transport, &limits)
        .unwrap_err();
    assert!(
        matches!(&err, OciError::Policy(msg) if msg.contains("evil.example")),
        "{err:?}"
    );
    assert_eq!(transport.requests.len(), 1);
    let _ = policy;

    let mut transport = FakeTransport::default();
    transport.add(
        &root_url(),
        resp(
            401,
            vec![(
                "WWW-Authenticate".into(),
                r#"Bearer realm="http://evil.example/token""#.into(),
            )],
            Vec::new(),
        ),
    );
    let err = import_registry_empty("alpine:3.22", &policy, &mut transport, &limits).unwrap_err();
    assert!(matches!(&err, OciError::Policy(_)), "{err:?}");
    assert_eq!(transport.requests.len(), 1);
    let _ = fixture;
}
