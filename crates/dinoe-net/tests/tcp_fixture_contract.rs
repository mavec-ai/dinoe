use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Duration;

use dinoe_core::{NetworkPolicy, RunResult, RunStatus, Sandbox};
use dinoe_net::{NetworkPump, TcpTransport, run_with_network};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(format!("{name}.elf"));
    std::fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

fn assert_fixture_output(result: &RunResult, name: &str, expected: &str) {
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "{name}: stdout={}\nstderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&result.stdout),
        expected,
        "{name}: stdout mismatch"
    );
    assert!(result.stderr.is_empty(), "{name} stderr");
    assert!(
        result.unsupported_syscalls.is_empty(),
        "{name} unsupported: {:?}",
        result.unsupported_syscalls
    );
}

fn run_server_fixture(name: &str, port: u16, policy: NetworkPolicy) -> (RunResult, Sandbox) {
    let mut sandbox = Sandbox::builder()
        .program(fixture(name))
        .program_name(format!("/bin/{name}"))
        .arg(port.to_string())
        .network_policy(policy.clone())
        .build()
        .unwrap();
    let transport = TcpTransport::new(policy, Duration::from_secs(2));
    let mut pump = NetworkPump::new(transport);
    let result = run_with_network(&mut sandbox, &mut pump, 5_000_000).unwrap();
    (result, sandbox)
}

#[test]
fn native_netserver_fixture_matches_expected_differential_output() {
    let port = free_loopback_port();
    let policy = NetworkPolicy::new()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), port)
        .unwrap()
        .allow_tcp("127.0.0.1".parse().unwrap(), port)
        .unwrap();
    let (result, sandbox) = run_server_fixture("netserver", port, policy);
    assert_fixture_output(
        &result,
        "netserver.elf",
        "socket=1\nbind=1\nlisten=1\naccept_errors=1\naccept=1\ndefaults=1\naccept_addr=1\nfifo=1\nclose_listener=1\ndone=1\n",
    );
    assert_eq!(sandbox.pending_network_count(), 0);
}

#[test]
fn native_netserver6_fixture_matches_expected_differential_output_when_available() {
    let listener = match TcpListener::bind("[::1]:0") {
        Ok(listener) => listener,
        Err(_) => return,
    };
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let policy = NetworkPolicy::new()
        .allow_tcp_inbound("::1".parse().unwrap(), port)
        .unwrap()
        .allow_tcp("::1".parse().unwrap(), port)
        .unwrap()
        .allow_tcp("127.0.0.1".parse().unwrap(), port)
        .unwrap();
    let (result, sandbox) = run_server_fixture("netserver6", port, policy);
    assert_fixture_output(
        &result,
        "netserver6.elf",
        "socket=1\nlisten=1\naccept=1\ndone=1\n",
    );
    assert_eq!(sandbox.pending_network_count(), 0);
}

#[test]
fn native_netservertimeout_and_fork_fixtures_pass() {
    let port = free_loopback_port();
    let policy = NetworkPolicy::new()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), port)
        .unwrap()
        .allow_tcp("127.0.0.1".parse().unwrap(), port)
        .unwrap();
    let (result, sandbox) = run_server_fixture("netservertimeout", port, policy.clone());
    assert_fixture_output(
        &result,
        "netservertimeout.elf",
        "timeout=1\ninherit=1\ndone=1\n",
    );
    assert_eq!(sandbox.pending_network_count(), 0);

    let port = free_loopback_port();
    let policy = NetworkPolicy::new()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), port)
        .unwrap()
        .allow_tcp("127.0.0.1".parse().unwrap(), port)
        .unwrap();
    let (result, sandbox) = run_server_fixture("netserverfork", port, policy);
    assert_fixture_output(&result, "netserverfork.elf", "fork_accept=1\n");
    assert_eq!(sandbox.pending_network_count(), 0);
}

#[test]
fn native_netserverdeny_fixture_defaults_deny_inbound_without_requests() {
    for policy in [
        NetworkPolicy::new(),
        NetworkPolicy::new()
            .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
            .unwrap(),
    ] {
        let mut sandbox = Sandbox::builder()
            .program(fixture("netserverdeny"))
            .program_name("/bin/netserverdeny")
            .network_policy(policy)
            .build()
            .unwrap();
        let result = sandbox.run();
        assert_fixture_output(&result, "netserverdeny.elf", "deny=1\ndone=1\n");
        assert_eq!(sandbox.pending_network_count(), 0);
    }
}
