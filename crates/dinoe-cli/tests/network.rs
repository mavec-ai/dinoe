use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(format!("{name}.elf"))
}

fn dinoe(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(args)
        .output()
        .expect("failed to spawn dinoe")
}

fn refused_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

fn start_echo_server() -> (u16, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let mut failures = Vec::new();
        let (mut conn, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).unwrap();
        if &buf != b"ping" {
            failures.push(format!("conn1 ping mismatch: {:?}", buf));
        }
        conn.write_all(b"pongpeek").unwrap();
        conn.read_exact(&mut buf).unwrap();
        if &buf != b"half" {
            failures.push(format!("conn1 half mismatch: {:?}", buf));
        }
        conn.write_all(b"bye").unwrap();
        let mut rest = Vec::new();
        conn.read_to_end(&mut rest).unwrap();
        if !rest.is_empty() {
            failures.push(format!("conn1 trailing: {rest:?}"));
        }
        drop(conn);
        let (mut conn, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2];
        conn.read_exact(&mut buf).unwrap();
        if &buf != b"nb" {
            failures.push(format!("conn2 mismatch: {:?}", buf));
        }
        conn.write_all(b"nb").unwrap();
        let mut rest = Vec::new();
        conn.read_to_end(&mut rest).unwrap();
        if !rest.is_empty() {
            failures.push(format!("conn2 trailing: {rest:?}"));
        }
        failures
    });
    (port, handle)
}

#[test]
fn run_explicit_network_allowlist_fixture_over_loopback() {
    let (echo_port, server) = start_echo_server();
    let refused = refused_port();
    let net = fixture("net");
    let echo_allow = format!("127.0.0.1:{echo_port}");
    let refused_allow = format!("127.0.0.1:{refused}");
    let out = dinoe(&[
        "run",
        "--net-allow",
        &echo_allow,
        "--net-allow",
        &refused_allow,
        "--net-connect-timeout-ms",
        "2000",
        net.to_str().unwrap(),
        "--",
        &echo_port.to_string(),
        &refused.to_string(),
    ]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "socket=1\noptions=1\nunconnected=1\nblocking=1\ntimeout=1\nshutdown=1\nnonblocking=1\nrefused=1\ndone=1\n"
    );
    assert!(out.stderr.is_empty());
    let failures = server.join().unwrap();
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn run_default_deny_fixture_without_allowlist() {
    let deny = fixture("netdeny");
    let out = dinoe(&["run", deny.to_str().unwrap()]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "deny=1\ndone=1\n");
    assert!(out.stderr.is_empty());
}

#[test]
fn run_rejects_invalid_network_flags_before_running() {
    let net = fixture("net");
    for (args, needle) in [
        (
            vec!["run", "--net-allow", "localhost:80", net.to_str().unwrap()],
            "literal IP",
        ),
        (
            vec!["run", "--net-allow", "127.0.0.1:0", net.to_str().unwrap()],
            "--net-allow",
        ),
        (
            vec!["run", "--net-allow", "[::1:80", net.to_str().unwrap()],
            "--net-allow",
        ),
        (
            vec![
                "run",
                "--net-connect-timeout-ms",
                "0",
                net.to_str().unwrap(),
            ],
            "net-connect-timeout-ms",
        ),
        (
            vec![
                "run",
                "--net-connect-timeout-ms",
                "300001",
                net.to_str().unwrap(),
            ],
            "net-connect-timeout-ms",
        ),
    ] {
        let out = dinoe(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(needle), "{args:?}: {stderr}");
    }
}

#[test]
fn run_net_allow_help_documents_explicit_ip_port() {
    let out = dinoe(&["run", "--help"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--net-allow"));
    assert!(text.contains("--net-allow-udp"));
    assert!(text.contains("--net-connect-timeout-ms"));
}

#[test]
fn run_rejects_invalid_udp_allowlist_flags_before_running() {
    let net = fixture("net");
    for (args, needle) in [
        (
            vec!["run", "--net-allow-udp", "localhost:53", net.to_str().unwrap()],
            "literal IP",
        ),
        (
            vec!["run", "--net-allow-udp", "127.0.0.1:0", net.to_str().unwrap()],
            "--net-allow-udp",
        ),
        (
            vec!["run", "--net-allow-udp", "[::1:53", net.to_str().unwrap()],
            "--net-allow-udp",
        ),
        (
            vec!["run", "--net-allow-udp", "::1:53", net.to_str().unwrap()],
            "--net-allow-udp",
        ),
        (
            vec!["run", "--net-allow-udp", "127.0.0.1:99999", net.to_str().unwrap()],
            "--net-allow-udp",
        ),
    ] {
        let out = dinoe(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(needle), "{args:?}: {stderr}");
    }
}

#[test]
fn run_combined_tcp_and_udp_allowlists_share_the_64_rule_limit() {
    let net = fixture("net");
    let mut args: Vec<String> = vec!["run".to_string()];
    for port in 1..=33 {
        args.push("--net-allow".to_string());
        args.push(format!("127.0.0.1:{port}"));
    }
    for port in 1..=32 {
        args.push("--net-allow-udp".to_string());
        args.push(format!("127.0.0.1:{}", 1000 + port));
    }
    args.push(net.to_string_lossy().into_owned());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(&args)
        .output()
        .expect("failed to spawn dinoe");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--net-allow-udp"), "{stderr}");
}
