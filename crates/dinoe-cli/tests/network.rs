use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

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

fn free_udp_port(host: &str) -> Option<u16> {
    let socket = UdpSocket::bind((host, 0)).ok()?;
    Some(socket.local_addr().ok()?.port())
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

fn start_udp_echo_server() -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let port = socket.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 65_535];
        while !stop_thread.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buf) {
                Ok((len, peer)) => {
                    let _ = socket.send_to(&buf[..len], peer);
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::TimedOut
                        || err.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    });
    (port, stop, handle)
}

const NETUDP_EXPECTED: &str = "socket=1\noptions=1\nnames=1\nmalformed=1\nunconnected=1\nsource=1\nzero=1\npeek=1\ntrunc=1\ncount0=1\nwaitall=1\nefault=1\nfresh_poll=1\npoll=1\nepoll=1\ntimeout=1\nmax=1\nclosed=1\nrw=1\nrwv=1\nconnect=1\noverride=1\nreconnect=1\ndisconnect=1\nshutdown_wr=1\nshutdown_rd=1\nshutdown_rdwr=1\ndone=1\n";

#[test]
fn run_explicit_udp_allowlist_fixture_over_loopback() {
    let (echo_port, echo_stop, echo_thread) = start_udp_echo_server();
    let (other_port, other_stop, other_thread) = start_udp_echo_server();
    let net = fixture("netudp");
    let echo_allow = format!("127.0.0.1:{echo_port}");
    let other_allow = format!("127.0.0.1:{other_port}");
    let out = dinoe(&[
        "run",
        "--net-allow-udp",
        &echo_allow,
        "--net-allow-udp",
        &other_allow,
        "--net-allow-udp",
        "127.0.0.1:1",
        "--net-connect-timeout-ms",
        "2000",
        net.to_str().unwrap(),
        "--",
        &echo_port.to_string(),
        &other_port.to_string(),
    ]);
    echo_stop.store(true, Ordering::Relaxed);
    other_stop.store(true, Ordering::Relaxed);
    echo_thread.join().unwrap();
    other_thread.join().unwrap();
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), NETUDP_EXPECTED);
    assert!(out.stderr.is_empty());
}

#[test]
fn run_default_deny_udp_fixture_without_udp_allowlist() {
    let deny = fixture("netudpdeny");
    let out = dinoe(&["run", deny.to_str().unwrap()]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "deny=1\ndone=1\n");
    assert!(out.stderr.is_empty());
    // A TCP-only rule does not allow UDP.
    let out = dinoe(&[
        "run",
        "--net-allow",
        "127.0.0.1:8080",
        deny.to_str().unwrap(),
    ]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "deny=1\ndone=1\n");
    assert!(out.stderr.is_empty());
}

#[test]
fn run_net_allow_help_documents_explicit_ip_port() {
    let out = dinoe(&["run", "--help"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--net-allow"));
    assert!(text.contains("--net-allow-udp"));
    assert!(text.contains("--net-allow-tcp-inbound"));
    assert!(text.contains("--net-allow-udp-inbound"));
    assert!(text.contains("--net-connect-timeout-ms"));
}

#[test]
fn run_rejects_invalid_udp_allowlist_flags_before_running() {
    let net = fixture("net");
    for (args, needle) in [
        (
            vec![
                "run",
                "--net-allow-udp",
                "localhost:53",
                net.to_str().unwrap(),
            ],
            "literal IP",
        ),
        (
            vec![
                "run",
                "--net-allow-udp",
                "127.0.0.1:0",
                net.to_str().unwrap(),
            ],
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
            vec![
                "run",
                "--net-allow-udp",
                "127.0.0.1:99999",
                net.to_str().unwrap(),
            ],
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

#[test]
fn run_rejects_invalid_inbound_allowlist_flags_before_running() {
    let net = fixture("net");
    for (args, needle) in [
        (
            vec![
                "run",
                "--net-allow-tcp-inbound",
                "localhost:8080",
                net.to_str().unwrap(),
            ],
            "literal IP",
        ),
        (
            vec![
                "run",
                "--net-allow-tcp-inbound",
                "127.0.0.1:0",
                net.to_str().unwrap(),
            ],
            "--net-allow-tcp-inbound",
        ),
        (
            vec![
                "run",
                "--net-allow-tcp-inbound",
                "0.0.0.0:8080",
                net.to_str().unwrap(),
            ],
            "unspecified",
        ),
        (
            vec![
                "run",
                "--net-allow-tcp-inbound",
                "[::]:8080",
                net.to_str().unwrap(),
            ],
            "unspecified",
        ),
        (
            vec![
                "run",
                "--net-allow-tcp-inbound",
                "[::1:8080",
                net.to_str().unwrap(),
            ],
            "--net-allow-tcp-inbound",
        ),
        (
            vec![
                "run",
                "--net-allow-tcp-inbound",
                "::1:8080",
                net.to_str().unwrap(),
            ],
            "--net-allow-tcp-inbound",
        ),
        (
            vec![
                "run",
                "--net-allow-tcp-inbound",
                "224.0.0.1:8080",
                net.to_str().unwrap(),
            ],
            "multicast",
        ),
    ] {
        let out = dinoe(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(needle), "{args:?}: {stderr}");
    }
}

#[test]
fn run_rejects_invalid_udp_inbound_allowlist_flags_before_running() {
    let net = fixture("net");
    for (spec, needle) in [
        ("localhost:5353", "literal IP"),
        ("127.0.0.1:0", "--net-allow-udp-inbound"),
        ("0.0.0.0:5353", "unspecified"),
        ("[::]:5353", "unspecified"),
        ("[::1:5353", "--net-allow-udp-inbound"),
        ("::1:5353", "--net-allow-udp-inbound"),
        ("127.0.0.1:99999", "--net-allow-udp-inbound"),
        ("224.0.0.1:5353", "multicast"),
        ("255.255.255.255:5353", "broadcast"),
        ("[fe80::1]:5353", "link-local"),
    ] {
        let out = dinoe(&[
            "run",
            "--net-allow-udp-inbound",
            spec,
            net.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(1), "{spec}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(needle), "{spec}: {stderr}");
    }
}

#[test]
fn run_combined_udp_inbound_allowlists_share_the_64_rule_limit() {
    let hello = fixture("hello");
    let mut args: Vec<String> = vec!["run".to_string()];
    for port in 1..=16 {
        args.push("--net-allow".to_string());
        args.push(format!("127.0.0.1:{port}"));
    }
    for port in 1..=16 {
        args.push("--net-allow-udp".to_string());
        args.push(format!("127.0.0.1:{}", 1000 + port));
    }
    for port in 1..=16 {
        args.push("--net-allow-tcp-inbound".to_string());
        args.push(format!("127.0.0.1:{}", 2000 + port));
    }
    for port in 1..=16 {
        args.push("--net-allow-udp-inbound".to_string());
        args.push(format!("127.0.0.1:{}", 3000 + port));
    }
    args.push(hello.to_string_lossy().into_owned());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(&args)
        .output()
        .expect("failed to spawn dinoe");
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "hello from dinoe\n");
    // One extra UDP inbound rule overflows the shared 64-rule limit and names
    // the offending flag.
    args.insert(args.len() - 1, "--net-allow-udp-inbound".to_string());
    args.insert(args.len() - 1, "127.0.0.1:4000".to_string());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(&args)
        .output()
        .expect("failed to spawn dinoe");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--net-allow-udp-inbound"), "{stderr}");
}

#[test]
fn run_combined_inbound_allowlists_share_the_64_rule_limit() {
    let net = fixture("net");
    let mut args: Vec<String> = vec!["run".to_string()];
    for port in 1..=22 {
        args.push("--net-allow".to_string());
        args.push(format!("127.0.0.1:{port}"));
    }
    for port in 1..=21 {
        args.push("--net-allow-udp".to_string());
        args.push(format!("127.0.0.1:{}", 1000 + port));
    }
    for port in 1..=22 {
        args.push("--net-allow-tcp-inbound".to_string());
        args.push(format!("127.0.0.1:{}", 2000 + port));
    }
    args.push(net.to_string_lossy().into_owned());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_dinoe"))
        .args(&args)
        .output()
        .expect("failed to spawn dinoe");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--net-allow-tcp-inbound"), "{stderr}");
}

#[test]
fn run_netserver_fixture_with_explicit_inbound_policy() {
    let port = refused_port();
    let server = fixture("netserver");
    let allow = format!("127.0.0.1:{port}");
    let out = dinoe(&[
        "run",
        "--net-allow",
        &allow,
        "--net-allow-tcp-inbound",
        &allow,
        server.to_str().unwrap(),
        "--",
        &port.to_string(),
    ]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "socket=1\nbind=1\nlisten=1\naccept_errors=1\naccept=1\ndefaults=1\naccept_addr=1\nfifo=1\nclose_listener=1\ndone=1\n"
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn run_netserver6_fixture_with_explicit_inbound_policy_when_available() {
    let probe = match TcpListener::bind("[::1]:0") {
        Ok(probe) => probe,
        Err(_) => return,
    };
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let server = fixture("netserver6");
    let allow6 = format!("[::1]:{port}");
    let allow4 = format!("127.0.0.1:{port}");
    let out = dinoe(&[
        "run",
        "--net-allow",
        &allow6,
        "--net-allow",
        &allow4,
        "--net-allow-tcp-inbound",
        &allow6,
        server.to_str().unwrap(),
        "--",
        &port.to_string(),
    ]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "socket=1\nlisten=1\naccept=1\ndone=1\n"
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn run_netservertimeout_and_fork_fixtures() {
    let port = refused_port();
    let allow = format!("127.0.0.1:{port}");
    let timeout = fixture("netservertimeout");
    let out = dinoe(&[
        "run",
        "--net-allow",
        &allow,
        "--net-allow-tcp-inbound",
        &allow,
        timeout.to_str().unwrap(),
        "--",
        &port.to_string(),
    ]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "timeout=1\ninherit=1\ndone=1\n"
    );
    assert!(out.stderr.is_empty());

    let port = refused_port();
    let allow = format!("127.0.0.1:{port}");
    let fork = fixture("netserverfork");
    let out = dinoe(&[
        "run",
        "--net-allow",
        &allow,
        "--net-allow-tcp-inbound",
        &allow,
        fork.to_str().unwrap(),
        "--",
        &port.to_string(),
    ]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "fork_accept=1\n");
    assert!(out.stderr.is_empty());
}

#[test]
fn run_netserverdeny_fixture_defaults_deny_inbound() {
    let deny = fixture("netserverdeny");
    for args in [
        vec!["run", deny.to_str().unwrap()],
        vec![
            "run",
            "--net-allow",
            "127.0.0.1:8080",
            deny.to_str().unwrap(),
        ],
    ] {
        let out = dinoe(&args);
        assert!(out.status.success(), "{args:?}");
        assert_eq!(String::from_utf8(out.stdout).unwrap(), "deny=1\ndone=1\n");
        assert!(out.stderr.is_empty());
    }
}

const UDPSERVER_EXPECTED: &str = "socket=1\nmalformed=1\nbind=1\nconflict=1\nsource=1\nreply=1\nzero=1\nmeta=1\npoll=1\nepoll=1\ntimeout=1\nconnect=1\nrebind=1\ndone=1\n";
const UDPSERVER6_EXPECTED: &str =
    "malformed=1\nsocket=1\nbind=1\nconflict=1\nsource=1\nreply=1\nrebind=1\ndone=1\n";

#[test]
fn run_udpserver_fixture_with_explicit_inbound_policy() {
    let port = free_udp_port("127.0.0.1").expect("bind IPv4 loopback UDP probe");
    let server = fixture("udpserver");
    let allow = format!("127.0.0.1:{port}");
    let out = dinoe(&[
        "run",
        "--net-allow-udp",
        &allow,
        "--net-allow-udp-inbound",
        &allow,
        server.to_str().unwrap(),
        "--",
        &port.to_string(),
    ]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), UDPSERVER_EXPECTED);
    assert!(out.stderr.is_empty());
}

#[test]
fn run_udpserver6_fixture_with_explicit_inbound_policy_when_available() {
    let Some(port) = free_udp_port("::1") else {
        return;
    };
    let server = fixture("udpserver6");
    let allow6 = format!("[::1]:{port}");
    let out = dinoe(&[
        "run",
        "--net-allow-udp",
        &allow6,
        "--net-allow-udp-inbound",
        &allow6,
        server.to_str().unwrap(),
        "--",
        &port.to_string(),
    ]);
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), UDPSERVER6_EXPECTED);
    assert!(out.stderr.is_empty());
}

#[test]
fn run_udpserverdeny_fixture_defaults_deny_inbound() {
    let deny = fixture("udpserverdeny");
    let path = deny.to_str().unwrap();
    for args in [
        vec!["run", path],
        vec!["run", "--net-allow", "127.0.0.1:8080", path],
        vec!["run", "--net-allow-udp", "127.0.0.1:8080", path],
        vec!["run", "--net-allow-tcp-inbound", "127.0.0.1:8080", path],
    ] {
        let out = dinoe(&args);
        assert!(out.status.success(), "{args:?}");
        assert_eq!(String::from_utf8(out.stdout).unwrap(), "deny=1\ndone=1\n");
        assert!(out.stderr.is_empty(), "{args:?}");
    }
}
