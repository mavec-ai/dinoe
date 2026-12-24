use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use dinoe_core::{NetworkPolicy, RunResult, RunStatus, Sandbox};
use dinoe_net::{NetworkPump, TcpTransport, run_with_network};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(format!("{name}.elf"));
    std::fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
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
        // Connection 1: ping -> pongpeek; half -> bye; then client half-closes.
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
            failures.push(format!("conn1 trailing bytes: {rest:?}"));
        }
        drop(conn);
        // Connection 2: nb -> nb until EOF.
        let (mut conn, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2];
        conn.read_exact(&mut buf).unwrap();
        if &buf != b"nb" {
            failures.push(format!("conn2 nb mismatch: {:?}", buf));
        }
        conn.write_all(b"nb").unwrap();
        let mut rest = Vec::new();
        conn.read_to_end(&mut rest).unwrap();
        if !rest.is_empty() {
            failures.push(format!("conn2 trailing bytes: {rest:?}"));
        }
        failures
    });
    (port, handle)
}

fn assert_fixture_output(result: &RunResult, name: &str) {
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "{name}: stdout={}\nstderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stderr.is_empty(), "{name} stderr");
    assert!(
        result.unsupported_syscalls.is_empty(),
        "{name} unsupported: {:?}",
        result.unsupported_syscalls
    );
}

#[test]
fn native_network_fixture_runs_over_real_loopback_transport() {
    let (echo_port, server) = start_echo_server();
    let refused = refused_port();
    let policy = NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), echo_port)
        .unwrap()
        .allow_tcp("127.0.0.1".parse().unwrap(), refused)
        .unwrap();
    let mut sandbox = Sandbox::builder()
        .program(fixture("net"))
        .program_name("/bin/net")
        .arg(echo_port.to_string())
        .arg(refused.to_string())
        .network_policy(policy.clone())
        .build()
        .unwrap();
    let transport = TcpTransport::new(policy, Duration::from_secs(2));
    let mut pump = NetworkPump::new(transport);
    let result = run_with_network(&mut sandbox, &mut pump, 10_000_000).unwrap();
    assert_fixture_output(&result, "net.elf");
    let stdout = String::from_utf8(result.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        vec![
            "socket=1",
            "options=1",
            "unconnected=1",
            "blocking=1",
            "timeout=1",
            "shutdown=1",
            "nonblocking=1",
            "refused=1",
            "done=1",
        ]
    );
    let failures = server.join().unwrap();
    assert!(failures.is_empty(), "{failures:?}");
    assert!(sandbox.pending_network_count() == 0);
    // Live network state was rejected while connected; after exit/close cleanup
    // the sandbox falls back to a clean terminal state (snapshot still rejects
    // terminal Exited states only for run results, not network state).
}

#[test]
fn native_default_deny_fixture_gets_eacces_without_transport() {
    let mut sandbox = Sandbox::builder()
        .program(fixture("netdeny"))
        .program_name("/bin/netdeny")
        .build()
        .unwrap();
    let result = sandbox.run();
    assert_fixture_output(&result, "netdeny.elf");
    assert_eq!(
        String::from_utf8(result.stdout).unwrap(),
        "deny=1\ndone=1\n"
    );
    assert_eq!(sandbox.pending_network_count(), 0);
}

fn start_fork_server() -> (u16, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let mut failures = Vec::new();
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 13];
        match conn.read_exact(&mut buf) {
            Ok(()) => {
                if &buf != b"child\nparent\n" {
                    failures.push(format!("fork payload mismatch: {:?}", buf));
                }
                if let Err(err) = conn.write_all(b"ack") {
                    failures.push(format!("fork ack write failed: {err}"));
                }
                let mut rest = Vec::new();
                match conn.read_to_end(&mut rest) {
                    Ok(_) if rest.is_empty() => {}
                    Ok(_) => failures.push(format!("fork trailing bytes: {rest:?}")),
                    Err(err) => failures.push(format!("fork eof read failed: {err}")),
                }
            }
            Err(err) => failures.push(format!("fork payload read failed: {err}")),
        }
        failures
    });
    (port, handle)
}

#[test]
fn native_guest_fork_shares_tcp_connection() {
    let (port, server) = start_fork_server();
    let policy = NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), port)
        .unwrap();
    let mut sandbox = Sandbox::builder()
        .program(fixture("netfork"))
        .program_name("/bin/netfork")
        .arg(port.to_string())
        .network_policy(policy.clone())
        .build()
        .unwrap();
    let transport = TcpTransport::new(policy, Duration::from_secs(2));
    let mut pump = NetworkPump::new(transport);
    let result = run_with_network(&mut sandbox, &mut pump, 10_000_000).unwrap();
    assert_fixture_output(&result, "netfork.elf");
    assert_eq!(String::from_utf8(result.stdout).unwrap(), "fork_share=1\n");
    let failures = server.join().unwrap();
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(sandbox.pending_network_count(), 0);
}
