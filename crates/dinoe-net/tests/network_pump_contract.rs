use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dinoe_core::{
    NetworkCompletion, NetworkEndpoint, NetworkPolicy, NetworkRequest, RunStatus, Sandbox,
    UdpDatagram,
};
use dinoe_net::{NetworkPump, NetworkTransport, run_with_network};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../guest/fixtures")
        .join(format!("{name}.elf"));
    std::fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn policy() -> NetworkPolicy {
    NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), 8080)
        .unwrap()
}

fn local() -> NetworkEndpoint {
    NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 40031)
}

#[derive(Default)]
struct MockState {
    submitted: Vec<NetworkRequest>,
    completions: VecDeque<NetworkCompletion>,
    auto_complete: bool,
}

struct MockTransport {
    state: Arc<Mutex<MockState>>,
}

impl MockTransport {
    fn new(auto_complete: bool) -> (Self, Arc<Mutex<MockState>>) {
        let state = Arc::new(Mutex::new(MockState {
            auto_complete,
            ..MockState::default()
        }));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl NetworkTransport for MockTransport {
    fn submit(&mut self, request: NetworkRequest) {
        let mut state = self.state.lock().unwrap();
        if state.auto_complete {
            match &request {
                NetworkRequest::Connect { request_id, .. } => {
                    state.completions.push_back(NetworkCompletion::Connect {
                        request_id: *request_id,
                        result: Ok(local()),
                    });
                }
                NetworkRequest::Close { request_id, .. } => {
                    state.completions.push_back(NetworkCompletion::Close {
                        request_id: *request_id,
                    });
                }
                _ => {}
            }
        }
        state.submitted.push(request);
    }

    fn poll(&mut self, _timeout: Duration) -> Vec<NetworkCompletion> {
        self.state.lock().unwrap().completions.drain(..).collect()
    }
}

fn kind_name(request: &NetworkRequest) -> &'static str {
    match request {
        NetworkRequest::Connect { .. } => "connect",
        NetworkRequest::Send { .. } => "send",
        NetworkRequest::Recv { .. } => "recv",
        NetworkRequest::ShutdownWrite { .. } => "shutdown_write",
        NetworkRequest::Close { .. } => "close",
        NetworkRequest::UdpOpen { .. } => "udp_open",
        NetworkRequest::UdpSend { .. } => "udp_send",
        NetworkRequest::UdpRecv { .. } => "udp_recv",
        NetworkRequest::UdpClose { .. } => "udp_close",
        NetworkRequest::UdpBind { .. } => "udp_bind",
        NetworkRequest::TcpListen { .. } => "listen",
        NetworkRequest::TcpAccept { .. } => "accept",
    }
}

struct ChunkTransport {
    completions: VecDeque<NetworkCompletion>,
    pending_recv: Option<u64>,
    next_chunk_at: Option<Instant>,
}

impl ChunkTransport {
    fn new() -> Self {
        Self {
            completions: VecDeque::new(),
            pending_recv: None,
            next_chunk_at: None,
        }
    }
}

impl NetworkTransport for ChunkTransport {
    fn submit(&mut self, request: NetworkRequest) {
        match &request {
            NetworkRequest::Connect { request_id, .. } => {
                self.completions.push_back(NetworkCompletion::Connect {
                    request_id: *request_id,
                    result: Ok(local()),
                });
            }
            NetworkRequest::Recv { request_id, .. } => {
                self.pending_recv = Some(*request_id);
                if self.next_chunk_at.is_none() {
                    self.next_chunk_at = Some(Instant::now() + Duration::from_millis(30));
                }
            }
            NetworkRequest::Close { request_id, .. } => {
                self.completions.push_back(NetworkCompletion::Close {
                    request_id: *request_id,
                });
                self.pending_recv = None;
            }
            _ => {}
        }
    }

    fn poll(&mut self, timeout: Duration) -> Vec<NetworkCompletion> {
        let mut handled = false;
        if self.completions.is_empty() {
            if let (Some(request_id), Some(due)) = (self.pending_recv, self.next_chunk_at) {
                handled = true;
                let now = Instant::now();
                if now >= due {
                    self.pending_recv = None;
                    self.next_chunk_at = Some(now + Duration::from_millis(30));
                    self.completions.push_back(NetworkCompletion::Recv {
                        request_id,
                        result: Ok(Some(vec![b'x'])),
                    });
                } else if !timeout.is_zero() {
                    std::thread::sleep((due - now).min(timeout));
                    if Instant::now() >= due {
                        self.pending_recv = None;
                        self.next_chunk_at = Some(Instant::now() + Duration::from_millis(30));
                        self.completions.push_back(NetworkCompletion::Recv {
                            request_id,
                            result: Ok(Some(vec![b'x'])),
                        });
                    }
                }
            }
        }
        if !handled && self.completions.is_empty() && !timeout.is_zero() {
            std::thread::sleep(timeout);
        }
        self.completions.drain(..).collect()
    }
}

#[test]
fn pump_submits_once_ignores_stale_duplicate_and_drains_close() {
    let mut sandbox = Sandbox::builder()
        .program(fixture("netwait"))
        .program_name("/bin/netwait")
        .network_policy(policy())
        .build()
        .unwrap();
    let result = sandbox.run_steps(100_000);
    assert_eq!(result.status, RunStatus::NetworkWait);
    let connect = sandbox.pending_network_requests().remove(0);
    assert!(matches!(connect, NetworkRequest::Connect { .. }));
    let connect_id = connect.request_id();

    let (transport, state) = MockTransport::new(false);
    let mut pump = NetworkPump::new(transport);
    assert_eq!(pump.pump(&mut sandbox, Duration::ZERO).unwrap(), 0);
    assert_eq!(pump.pump(&mut sandbox, Duration::ZERO).unwrap(), 0);
    {
        let state = state.lock().unwrap();
        assert_eq!(state.submitted.len(), 1, "connect must be submitted once");
        assert_eq!(state.submitted[0].request_id(), connect_id);
    }
    assert_eq!(pump.in_flight(), 1);

    state
        .lock()
        .unwrap()
        .completions
        .push_back(NetworkCompletion::Connect {
            request_id: connect_id,
            result: Ok(local()),
        });
    assert_eq!(pump.pump(&mut sandbox, Duration::ZERO).unwrap(), 1);
    let pending = sandbox.pending_network_requests();
    assert_eq!(pending.len(), 1, "connect success arms a standing Recv");
    assert!(matches!(pending[0], NetworkRequest::Recv { .. }));
    let recv_id = pending[0].request_id();
    assert_eq!(pump.pump(&mut sandbox, Duration::ZERO).unwrap(), 0);
    assert_eq!(state.lock().unwrap().submitted.len(), 2);

    let result = sandbox.run_steps(100_000);
    assert_eq!(result.status, RunStatus::Exited(0));
    assert_eq!(result.stdout, b"connected=1\n");
    let pending = sandbox.pending_network_requests();
    assert_eq!(pending.len(), 1);
    assert!(matches!(pending[0], NetworkRequest::Close { .. }));
    let close_id = pending[0].request_id();
    assert_eq!(pump.pump(&mut sandbox, Duration::ZERO).unwrap(), 0);
    {
        let mut state = state.lock().unwrap();
        // A stale duplicate completion after close must be ignored cleanly,
        // alongside the real Close completion.
        state.completions.push_back(NetworkCompletion::Connect {
            request_id: connect_id,
            result: Ok(local()),
        });
        state.completions.push_back(NetworkCompletion::Close {
            request_id: close_id,
        });
    }
    assert_eq!(pump.pump(&mut sandbox, Duration::ZERO).unwrap(), 2);
    assert_eq!(sandbox.pending_network_count(), 0);
    assert_eq!(pump.in_flight(), 0);
    let state = state.lock().unwrap();
    let ids: Vec<u64> = state
        .submitted
        .iter()
        .map(NetworkRequest::request_id)
        .collect();
    assert_eq!(ids, vec![connect_id, recv_id, close_id]);
    assert_eq!(
        state.submitted.iter().map(kind_name).collect::<Vec<_>>(),
        vec!["connect", "recv", "close"]
    );
}

#[test]
fn run_with_network_mock_transport_completes_connect_and_close() {
    let mut sandbox = Sandbox::builder()
        .program(fixture("netwait"))
        .program_name("/bin/netwait")
        .network_policy(policy())
        .build()
        .unwrap();
    let (transport, state) = MockTransport::new(true);
    let mut pump = NetworkPump::new(transport);
    let result = run_with_network(&mut sandbox, &mut pump, 100_000).unwrap();
    assert_eq!(result.status, RunStatus::Exited(0));
    assert_eq!(result.stdout, b"connected=1\n");
    assert_eq!(sandbox.pending_network_count(), 0);
    assert_eq!(pump.in_flight(), 0);
    let state = state.lock().unwrap();
    assert_eq!(
        state.submitted.iter().map(kind_name).collect::<Vec<_>>(),
        vec!["connect", "recv", "close"]
    );
}

#[test]
fn run_with_network_expires_virtual_recv_timeout_with_mock_transport() {
    let mut sandbox = Sandbox::builder()
        .program(fixture("netrcvtimeout"))
        .program_name("/bin/netrcvtimeout")
        .network_policy(policy())
        .build()
        .unwrap();
    let (transport, state) = MockTransport::new(true);
    let mut pump = NetworkPump::new(transport);
    let started = Instant::now();
    let result = run_with_network(&mut sandbox, &mut pump, 100_000).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout={}",
        String::from_utf8_lossy(&result.stdout)
    );
    assert_eq!(result.stdout, b"r=-11\n");
    assert!(
        elapsed >= Duration::from_millis(20),
        "virtual 50ms deadline expired too early: {elapsed:?}"
    );
    assert_eq!(sandbox.pending_network_count(), 0);
    assert_eq!(pump.in_flight(), 0);
    let state = state.lock().unwrap();
    assert_eq!(
        state.submitted.iter().map(kind_name).collect::<Vec<_>>(),
        vec!["connect", "recv", "close"]
    );
}

#[test]
fn run_with_network_does_not_restart_timeout_on_progress() {
    let mut sandbox = Sandbox::builder()
        .program(fixture("netchunks"))
        .program_name("/bin/netchunks")
        .network_policy(policy())
        .build()
        .unwrap();
    let mut pump = NetworkPump::new(ChunkTransport::new());
    let started = Instant::now();
    let result = run_with_network(&mut sandbox, &mut pump, 100_000).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout={}",
        String::from_utf8_lossy(&result.stdout)
    );
    let stdout = String::from_utf8(result.stdout).unwrap();
    let count: i32 = stdout
        .strip_prefix("r=")
        .and_then(|text| text.trim_end().parse().ok())
        .unwrap_or_else(|| panic!("unexpected stdout {stdout:?}"));
    assert!(
        count == -11 || (1..=5).contains(&count),
        "timeout was restarted by host chunks: stdout={stdout:?} elapsed={elapsed:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(80),
        "deadline did not wait real time: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "timeout took too long: {elapsed:?}"
    );
    assert!(sandbox.virtual_time_ns() >= 100_000_000);
    assert_eq!(sandbox.pending_network_count(), 0);
}

#[test]
fn run_with_network_drains_close_on_deadlock() {
    let mut sandbox = Sandbox::builder()
        .program(fixture("netdeadlock"))
        .program_name("/bin/netdeadlock")
        .network_policy(policy())
        .build()
        .unwrap();
    let (transport, state) = MockTransport::new(true);
    let mut pump = NetworkPump::new(transport);
    let result = run_with_network(&mut sandbox, &mut pump, 100_000).unwrap();
    assert_eq!(result.status, RunStatus::Deadlock);
    assert_eq!(sandbox.pending_network_count(), 0);
    assert_eq!(pump.in_flight(), 0);
    let state = state.lock().unwrap();
    assert_eq!(
        state.submitted.iter().map(kind_name).collect::<Vec<_>>(),
        vec!["connect", "recv", "close"]
    );
}

#[derive(Default)]
struct UdpMockState {
    submitted: Vec<NetworkRequest>,
    completions: VecDeque<NetworkCompletion>,
    recv_count: u32,
    pending_recv: Option<u64>,
}

struct UdpMockTransport {
    state: Arc<Mutex<UdpMockState>>,
}

impl UdpMockTransport {
    fn new() -> (Self, Arc<Mutex<UdpMockState>>) {
        let state = Arc::new(Mutex::new(UdpMockState::default()));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }

    fn datagram(port: u16, data: &[u8]) -> UdpDatagram {
        UdpDatagram {
            source: NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), port),
            data: data.to_vec(),
        }
    }
}

impl NetworkTransport for UdpMockTransport {
    fn submit(&mut self, request: NetworkRequest) {
        let mut state = self.state.lock().unwrap();
        state.submitted.push(request);
        let request = state.submitted.last().unwrap().clone();
        match request {
            NetworkRequest::UdpBind { request_id, .. } => {
                state.completions.push_back(NetworkCompletion::UdpBind {
                    request_id,
                    result: Ok(()),
                });
            }
            NetworkRequest::UdpRecv { request_id, .. } => {
                state.recv_count += 1;
                if state.recv_count == 1 {
                    state.completions.push_back(NetworkCompletion::UdpRecv {
                        request_id,
                        result: Ok(Self::datagram(40000, b"hi")),
                    });
                } else {
                    state.pending_recv = Some(request_id);
                }
            }
            NetworkRequest::UdpSend { request_id, .. } => {
                if let Some(recv_id) = state.pending_recv.take() {
                    state.completions.push_back(NetworkCompletion::UdpRecv {
                        request_id: recv_id,
                        result: Ok(Self::datagram(40001, b"yo")),
                    });
                }
                state.completions.push_back(NetworkCompletion::UdpSend {
                    request_id,
                    result: Ok(()),
                });
            }
            NetworkRequest::UdpClose { request_id, .. } => {
                state.pending_recv = None;
                state
                    .completions
                    .push_back(NetworkCompletion::Close { request_id });
            }
            other => panic!("unexpected request {other:?}"),
        }
    }

    fn poll(&mut self, timeout: Duration) -> Vec<NetworkCompletion> {
        let mut state = self.state.lock().unwrap();
        if state.completions.is_empty() && !timeout.is_zero() {
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
        }
        state.completions.drain(..).collect()
    }
}

#[test]
fn run_with_network_mock_datagram_transport_pumps_udp_bind_recv_send() {
    let mut sandbox = Sandbox::builder()
        .program(fixture("udpserverwait"))
        .program_name("/bin/udpserverwait")
        .arg("8080")
        .network_policy(
            NetworkPolicy::new()
                .allow_udp_inbound("127.0.0.1".parse().unwrap(), 8080)
                .unwrap(),
        )
        .build()
        .unwrap();
    let (transport, state) = UdpMockTransport::new();
    let mut pump = NetworkPump::new(transport);
    let result = run_with_network(&mut sandbox, &mut pump, 100_000).unwrap();
    assert_eq!(
        result.status,
        RunStatus::Exited(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        result.stdout,
        b"recv=2 data=hi send=2\nrecv=2 data=yo send=2\n"
    );
    assert!(result.stderr.is_empty());
    assert_eq!(sandbox.pending_network_count(), 0);
    assert_eq!(pump.in_flight(), 0);
    let state = state.lock().unwrap();
    let kinds: Vec<&str> = state.submitted.iter().map(kind_name).collect();
    assert_eq!(kinds[0], "udp_bind");
    assert_eq!(kinds.last().copied(), Some("udp_close"));
    assert!(kinds.contains(&"udp_recv"));
    assert!(kinds.contains(&"udp_send"));
    match &state.submitted[0] {
        NetworkRequest::UdpBind {
            socket_id,
            endpoint,
            ..
        } => {
            assert_eq!(
                *endpoint,
                NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080)
            );
            assert!(*socket_id > 0);
        }
        other => panic!("expected udp_bind, got {other:?}"),
    }
    let send = state.submitted.iter().find_map(|request| match request {
        NetworkRequest::UdpSend { endpoint, data, .. } => Some((*endpoint, data.as_slice())),
        _ => None,
    });
    assert_eq!(
        send,
        Some((
            NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 40000),
            b"hi".as_slice(),
        ))
    );
}

#[test]
fn pump_fails_closed_if_reused_for_a_different_sandbox() {
    let mut first = Sandbox::builder()
        .program(fixture("hello"))
        .program_name("/bin/hello")
        .build()
        .unwrap();
    let mut second = Sandbox::builder()
        .program(fixture("hello"))
        .program_name("/bin/hello")
        .build()
        .unwrap();
    let (transport, _state) = MockTransport::new(true);
    let mut pump = NetworkPump::new(transport);
    assert_eq!(pump.pump(&mut first, Duration::ZERO).unwrap(), 0);
    let error = pump.pump(&mut second, Duration::ZERO).unwrap_err();
    assert!(
        error.to_string().contains("different sandbox"),
        "unexpected error: {error}"
    );
    assert_eq!(pump.pump(&mut first, Duration::ZERO).unwrap(), 0);
}
