use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use dinoe_core::{NetworkPolicy, RunStatus, Sandbox};
use dinoe_net::{NetworkPump, UdpTransport, run_with_network};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(format!("{name}.elf"));
    std::fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn start_echo_server() -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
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

#[test]
fn native_udp_fixture_matches_expected_output_over_real_loopback() {
    let (echo_port, echo_stop, echo_thread) = start_echo_server();
    let (other_port, other_stop, other_thread) = start_echo_server();
    let policy = NetworkPolicy::new()
        .allow_udp("127.0.0.1".parse().unwrap(), echo_port)
        .unwrap()
        .allow_udp("127.0.0.1".parse().unwrap(), other_port)
        .unwrap()
        .allow_udp("127.0.0.1".parse().unwrap(), 1)
        .unwrap();
    let mut sandbox = Sandbox::builder()
        .program(fixture("netudp"))
        .program_name("/bin/netudp")
        .arg(echo_port.to_string())
        .arg(other_port.to_string())
        .network_policy(policy.clone())
        .build()
        .unwrap();
    let transport = UdpTransport::new(policy);
    let mut pump = NetworkPump::new(transport);
    let result = run_with_network(&mut sandbox, &mut pump, 5_000_000).unwrap();
    echo_stop.store(true, Ordering::Relaxed);
    other_stop.store(true, Ordering::Relaxed);
    echo_thread.join().unwrap();
    other_thread.join().unwrap();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    const EXPECTED: &str = "socket=1\noptions=1\nnames=1\nmalformed=1\nunconnected=1\nsource=1\nzero=1\npeek=1\ntrunc=1\ncount0=1\nwaitall=1\nefault=1\nfresh_poll=1\npoll=1\nepoll=1\ntimeout=1\nmax=1\nclosed=1\nrw=1\nrwv=1\nconnect=1\noverride=1\nreconnect=1\ndisconnect=1\nshutdown_wr=1\nshutdown_rd=1\nshutdown_rdwr=1\ndone=1\n";
    assert_eq!(String::from_utf8_lossy(&result.stdout), EXPECTED);
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
    assert_eq!(sandbox.pending_network_count(), 0);
}

#[test]
fn native_default_deny_udp_fixture_gets_eacces_without_transport() {
    let mut sandbox = Sandbox::builder()
        .program(fixture("netudpdeny"))
        .program_name("/bin/netudpdeny")
        .build()
        .unwrap();
    let result = sandbox.run();
    assert_eq!(result.status, RunStatus::Exited(0));
    assert_eq!(String::from_utf8_lossy(&result.stdout), "deny=1\ndone=1\n");
    assert!(result.stderr.is_empty());
    assert!(result.unsupported_syscalls.is_empty());
}
