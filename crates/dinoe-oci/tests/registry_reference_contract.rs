#![cfg(feature = "registry")]

use dinoe_oci::{ImageReference, OciError};

const HEX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEX_B: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn parses_and_normalizes_valid_references() {
    struct Case {
        input: &'static str,
        canonical: &'static str,
        registry: &'static str,
        host: &'static str,
        port: Option<u16>,
        repo: &'static str,
        tag: Option<&'static str>,
        digest: Option<&'static str>,
        target: &'static str,
        loopback: bool,
    }
    let cases = [
        Case {
            input: "alpine",
            canonical: "docker.io/library/alpine:latest",
            registry: "docker.io",
            host: "registry-1.docker.io",
            port: None,
            repo: "library/alpine",
            tag: Some("latest"),
            digest: None,
            target: "latest",
            loopback: false,
        },
        Case {
            input: "library/alpine:3.22",
            canonical: "docker.io/library/alpine:3.22",
            registry: "docker.io",
            host: "registry-1.docker.io",
            port: None,
            repo: "library/alpine",
            tag: Some("3.22"),
            digest: None,
            target: "3.22",
            loopback: false,
        },
        Case {
            input: "myorg/app",
            canonical: "docker.io/myorg/app:latest",
            registry: "docker.io",
            host: "registry-1.docker.io",
            port: None,
            repo: "myorg/app",
            tag: Some("latest"),
            digest: None,
            target: "latest",
            loopback: false,
        },
        Case {
            input: "docker.io/alpine",
            canonical: "docker.io/library/alpine:latest",
            registry: "docker.io",
            host: "registry-1.docker.io",
            port: None,
            repo: "library/alpine",
            tag: Some("latest"),
            digest: None,
            target: "latest",
            loopback: false,
        },
        Case {
            input: "index.docker.io/ns/app:tag",
            canonical: "docker.io/ns/app:tag",
            registry: "docker.io",
            host: "registry-1.docker.io",
            port: None,
            repo: "ns/app",
            tag: Some("tag"),
            digest: None,
            target: "tag",
            loopback: false,
        },
        Case {
            input: "registry-1.docker.io/library/alpine",
            canonical: "registry-1.docker.io/library/alpine:latest",
            registry: "registry-1.docker.io",
            host: "registry-1.docker.io",
            port: None,
            repo: "library/alpine",
            tag: Some("latest"),
            digest: None,
            target: "latest",
            loopback: false,
        },
        Case {
            input: "GHCR.io/owner/repo",
            canonical: "ghcr.io/owner/repo:latest",
            registry: "ghcr.io",
            host: "ghcr.io",
            port: None,
            repo: "owner/repo",
            tag: Some("latest"),
            digest: None,
            target: "latest",
            loopback: false,
        },
        Case {
            input: "localhost:5001/repo",
            canonical: "localhost:5001/repo:latest",
            registry: "localhost:5001",
            host: "localhost",
            port: Some(5001),
            repo: "repo",
            tag: Some("latest"),
            digest: None,
            target: "latest",
            loopback: true,
        },
        Case {
            input: "127.0.0.1:5001/ns/repo:tag",
            canonical: "127.0.0.1:5001/ns/repo:tag",
            registry: "127.0.0.1:5001",
            host: "127.0.0.1",
            port: Some(5001),
            repo: "ns/repo",
            tag: Some("tag"),
            digest: None,
            target: "tag",
            loopback: true,
        },
        Case {
            input: "[::1]:5001/repo",
            canonical: "[::1]:5001/repo:latest",
            registry: "[::1]:5001",
            host: "::1",
            port: Some(5001),
            repo: "repo",
            tag: Some("latest"),
            digest: None,
            target: "latest",
            loopback: true,
        },
        Case {
            input: "registry.example:5000/ns/app:Tag-1.0",
            canonical: "registry.example:5000/ns/app:Tag-1.0",
            registry: "registry.example:5000",
            host: "registry.example",
            port: Some(5000),
            repo: "ns/app",
            tag: Some("Tag-1.0"),
            digest: None,
            target: "Tag-1.0",
            loopback: false,
        },
    ];
    for case in cases {
        let reference =
            ImageReference::parse(case.input).unwrap_or_else(|e| panic!("{}: {e}", case.input));
        assert_eq!(reference.canonical(), case.canonical, "{}", case.input);
        assert_eq!(reference.to_string(), case.canonical, "{}", case.input);
        assert_eq!(reference.registry(), case.registry, "{}", case.input);
        assert_eq!(reference.endpoint_host(), case.host, "{}", case.input);
        assert_eq!(reference.endpoint_port(), case.port, "{}", case.input);
        assert_eq!(reference.repository(), case.repo, "{}", case.input);
        assert_eq!(reference.tag(), case.tag, "{}", case.input);
        assert_eq!(reference.digest(), case.digest, "{}", case.input);
        assert_eq!(reference.manifest_target(), case.target, "{}", case.input);
        assert_eq!(reference.is_loopback(), case.loopback, "{}", case.input);
    }

    let bind = format!("registry.example:5000/ns/app:Tag-1.0@sha256:{HEX_A}");
    let reference = ImageReference::parse(&bind).unwrap();
    assert_eq!(reference.canonical(), bind);
    assert_eq!(reference.tag(), Some("Tag-1.0"));
    assert_eq!(reference.digest(), Some(format!("sha256:{HEX_A}").as_str()));
    assert_eq!(reference.manifest_target(), format!("sha256:{HEX_A}"));

    let digest_only = format!("alpine@sha256:{HEX_B}");
    let reference = ImageReference::parse(&digest_only).unwrap();
    assert_eq!(
        reference.canonical(),
        format!("docker.io/library/alpine@sha256:{HEX_B}")
    );
    assert_eq!(reference.tag(), None);
    assert_eq!(reference.digest(), Some(format!("sha256:{HEX_B}").as_str()));
    assert_eq!(reference.manifest_target(), format!("sha256:{HEX_B}"));
    assert_eq!(reference.repository(), "library/alpine");

    for tag in ["a", "_", "A", "0", "a.b-c_d", &"x".repeat(128)] {
        let input = format!("repo:{tag}");
        assert!(ImageReference::parse(&input).is_ok(), "{input}");
    }
    for repo in ["a", "a.b", "a_b", "a__b", "a-b", "a--b", "a/b.c/d_e"] {
        let input = format!("{repo}:t");
        assert!(ImageReference::parse(&input).is_ok(), "{input}");
    }
}

#[test]
fn rejects_invalid_references() {
    let over_ref = format!("registry.example/{}", "a".repeat(1020));
    let over_repo = format!("{}:t", "a".repeat(256));
    let over_tag = format!("repo:{}", "a".repeat(129));
    let cases: Vec<(String, &str)> = vec![
        (String::new(), "must not be empty"),
        (over_ref, "exceeds 1024 bytes"),
        ("repo:tag:extra".to_string(), "invalid tag"),
        ("repo:".to_string(), "invalid tag"),
        (":tag".to_string(), "invalid reference"),
        ("repo:-bad".to_string(), "invalid tag"),
        ("repo:.bad".to_string(), "invalid tag"),
        (over_tag, "tag"),
        ("Repo".to_string(), "repository"),
        ("ns/Repo".to_string(), "repository"),
        ("ns//repo".to_string(), "repository"),
        ("ns/repo/".to_string(), "repository"),
        ("/repo".to_string(), "repository"),
        ("ns/repo:".to_string(), "invalid tag"),
        (over_repo, "repository"),
        ("repo@".to_string(), "digest"),
        ("repo@sha512:abc".to_string(), "digest"),
        (
            "repo@md5:0123456789abcdef0123456789abcdef".to_string(),
            "digest",
        ),
        (
            format!("repo@sha256:{}", HEX_A.to_ascii_uppercase()),
            "digest",
        ),
        (format!("repo@sha256:{}", &HEX_A[..63]), "digest"),
        (format!("repo@@sha256:{HEX_A}"), "reference"),
        ("repo name".to_string(), "whitespace"),
        ("repo\tname".to_string(), "control"),
        ("repo\nname".to_string(), "control"),
        ("repo\\name".to_string(), "backslash"),
        ("repo?x=1".to_string(), "query"),
        ("repo#frag".to_string(), "fragment"),
        ("http://registry/repo".to_string(), "reference"),
        ("user@host/repo".to_string(), "reference"),
        ("host:/repo".to_string(), "reference"),
        ("host:0/repo".to_string(), "port"),
        ("host:65536/repo".to_string(), "port"),
        ("host:12a/repo".to_string(), "port"),
        ("-bad.example/repo".to_string(), "host"),
        ("bad-.example/repo".to_string(), "host"),
        ("bad..example/repo".to_string(), "host"),
        ("127.0.0.999/repo".to_string(), "host"),
        ("127.000.0.1/repo".to_string(), "host"),
        ("::1/repo".to_string(), "reference"),
        ("[::1/repo".to_string(), "host"),
        ("[not-ipv6]:5000/repo".to_string(), "host"),
        ("[::1]x/repo".to_string(), "host"),
        ("\u{00e9}/repo".to_string(), "ASCII"),
        (format!("repo@sha256:{}", "0".repeat(63)), "digest"),
    ];
    for (input, needle) in cases {
        let err = ImageReference::parse(&input).unwrap_err();
        assert!(
            matches!(&err, OciError::Reference(msg) if msg.contains(needle)),
            "input={input:?} err={err:?} expected~{needle:?}"
        );
    }
    assert!(ImageReference::parse("foo//bar").is_err());
}
