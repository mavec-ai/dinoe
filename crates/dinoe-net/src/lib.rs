//! Host-side network transport abstraction and driver for Dinoe.
//!
//! The engine emits bounded [`NetworkRequest`] values and consumes
//! [`NetworkCompletion`] values; this crate supplies the native host side:
//! a transport trait, a nonblocking TCP implementation, and a pump loop that
//! bridges a [`Sandbox`] with any transport.
//!
//! The kernel enforces the explicit default-deny [`NetworkPolicy`] before
//! creating requests. `TcpTransport` independently re-checks the same policy
//! before touching an OS socket (defense in depth).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::fmt;
use std::time::{Duration, Instant};

mod tcp;
mod udp;
pub use tcp::TcpTransport;
pub use udp::UdpTransport;

use dinoe_core::{
    Error, NetworkCompletion, NetworkPolicy, NetworkRequest, RunResult, RunStatus, Sandbox,
};

/// One host-side network transport implementation.
///
/// `submit` accepts a request exactly once per id; the transport must
/// eventually deliver a matching completion through `poll` (unless the request
/// is cancelled by a later `Close` for that socket). Requests may be completed
/// out of order; the kernel matches by request id and ignores stale ids whose
/// socket was closed.
pub trait NetworkTransport {
    /// Submit one kernel request.
    fn submit(&mut self, request: NetworkRequest);
    /// Progress transport work and return ready completions, waiting at most
    /// `timeout` for host events. A zero timeout must not block.
    fn poll(&mut self, timeout: Duration) -> Vec<NetworkCompletion>;
}

impl<T: NetworkTransport + ?Sized> NetworkTransport for Box<T> {
    fn submit(&mut self, request: NetworkRequest) {
        (**self).submit(request);
    }

    fn poll(&mut self, timeout: Duration) -> Vec<NetworkCompletion> {
        (**self).poll(timeout)
    }
}

/// Composite native transport routing TCP stream requests to
/// [`TcpTransport`] and UDP datagram requests to [`UdpTransport`].
pub struct HostTransport {
    tcp: TcpTransport,
    udp: UdpTransport,
}

impl HostTransport {
    /// Create a composite transport enforcing `policy` for both protocols and
    /// bounding each TCP connect attempt by `connect_timeout`.
    #[must_use]
    pub fn new(policy: NetworkPolicy, connect_timeout: Duration) -> Self {
        Self {
            tcp: TcpTransport::new(policy.clone(), connect_timeout),
            udp: UdpTransport::new(policy),
        }
    }

    /// Current policy enforced independently by both inner transports.
    #[must_use]
    pub fn policy(&self) -> &NetworkPolicy {
        self.udp.policy()
    }
}

impl NetworkTransport for HostTransport {
    fn submit(&mut self, request: NetworkRequest) {
        match request {
            NetworkRequest::Connect { .. }
            | NetworkRequest::Send { .. }
            | NetworkRequest::Recv { .. }
            | NetworkRequest::ShutdownWrite { .. }
            | NetworkRequest::Close { .. }
            | NetworkRequest::TcpListen { .. }
            | NetworkRequest::TcpAccept { .. } => self.tcp.submit(request),
            NetworkRequest::UdpOpen { .. }
            | NetworkRequest::UdpSend { .. }
            | NetworkRequest::UdpRecv { .. }
            | NetworkRequest::UdpClose { .. }
            | NetworkRequest::UdpBind { .. } => self.udp.submit(request),
        }
    }

    fn poll(&mut self, timeout: Duration) -> Vec<NetworkCompletion> {
        let mut completions = self.tcp.poll(Duration::ZERO);
        completions.extend(self.udp.poll(Duration::ZERO));
        if !completions.is_empty() || timeout.is_zero() {
            return completions;
        }
        let start = Instant::now();
        loop {
            if !self.tcp.has_pending_work() && !self.udp.has_pending_work() {
                break;
            }
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                break;
            }
            let remaining = timeout.saturating_sub(elapsed);
            std::thread::sleep(remaining.min(Duration::from_millis(1)));
            completions.extend(self.tcp.poll(Duration::ZERO));
            completions.extend(self.udp.poll(Duration::ZERO));
            if !completions.is_empty() {
                break;
            }
        }
        completions
    }
}

/// Error returned by the network pump driver.
#[derive(Debug)]
pub enum NetworkDriverError {
    /// The sandbox rejected a completion or another engine operation failed.
    Engine(Error),
    /// The host transport took too long or stalled without progress.
    Transport(String),
}

impl fmt::Display for NetworkDriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Engine(err) => write!(f, "{err}"),
            Self::Transport(msg) => write!(f, "network transport error: {msg}"),
        }
    }
}

impl StdError for NetworkDriverError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Engine(err) => Some(err),
            Self::Transport(_) => None,
        }
    }
}

impl From<Error> for NetworkDriverError {
    fn from(value: Error) -> Self {
        Self::Engine(value)
    }
}

/// Deterministic pump bridging a sandbox and a [`NetworkTransport`].
///
/// Tracks which request ids were submitted so repeated `pump` calls do not
/// duplicate work while the kernel still lists a pending request.
pub struct NetworkPump {
    transport: Box<dyn NetworkTransport>,
    submitted: BTreeSet<u64>,
    owner: Option<u64>,
}

impl NetworkPump {
    /// Wrap a transport implementation.
    pub fn new(transport: impl NetworkTransport + 'static) -> Self {
        Self {
            transport: Box::new(transport),
            submitted: BTreeSet::new(),
            owner: None,
        }
    }

    /// Wrap an already boxed transport.
    pub fn from_boxed(transport: Box<dyn NetworkTransport>) -> Self {
        Self {
            transport,
            submitted: BTreeSet::new(),
            owner: None,
        }
    }

    /// Borrow the transport for host-specific inspection/tests.
    #[must_use]
    pub fn transport(&self) -> &dyn NetworkTransport {
        &*self.transport
    }

    /// Mutably borrow the transport for host-specific inspection/tests.
    pub fn transport_mut(&mut self) -> &mut dyn NetworkTransport {
        &mut *self.transport
    }

    /// Submit newly pending kernel requests, poll the transport once, and
    /// apply returned completions. Returns the number of completions applied.
    ///
    /// # Errors
    ///
    /// Returns an engine error if the kernel rejects a completion (malformed
    /// host transport output).
    pub fn pump(
        &mut self,
        sandbox: &mut Sandbox,
        timeout: Duration,
    ) -> Result<usize, NetworkDriverError> {
        // Request ids are sandbox-local. Fail closed if one pump is accidentally
        // shared between different sandboxes so submitted/completion state can
        // never cross-wire; callers must create one pump per sandbox.
        let owner = sandbox.instance_id();
        match self.owner {
            Some(bound) if bound != owner => {
                return Err(NetworkDriverError::Transport(
                    "network pump is bound to a different sandbox; use one pump per sandbox"
                        .to_string(),
                ));
            }
            Some(_) => {}
            None => self.owner = Some(owner),
        }
        let requests = sandbox.pending_network_requests();
        let pending_ids: BTreeSet<u64> = requests.iter().map(NetworkRequest::request_id).collect();
        self.submitted.retain(|id| pending_ids.contains(id));
        for request in requests {
            let id = request.request_id();
            if self.submitted.insert(id) {
                self.transport.submit(request);
            }
        }
        let completions = self.transport.poll(timeout);
        let mut applied = 0usize;
        for completion in completions {
            let id = completion.request_id();
            self.submitted.remove(&id);
            sandbox.complete_network_request(completion)?;
            applied += 1;
        }
        Ok(applied)
    }

    /// Number of submitted requests not yet completed/cancelled.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.submitted.len()
    }
}

/// Slice size (guest instructions) between cooperative nonblocking network
/// pumps. Bounds latency for busy-polling guests without changing semantics.
pub const NETWORK_RUN_SLICE_STEPS: u64 = 50_000;
/// Maximum real wait per `poll` slice when host events are pending.
const POLL_SLICE: Duration = Duration::from_millis(10);

fn finalize_result(status: RunStatus, steps: u64, result: RunResult) -> RunResult {
    RunResult {
        status,
        steps,
        stdout: result.stdout,
        stderr: result.stderr,
        unsupported_syscalls: result.unsupported_syscalls,
    }
}

/// Run a sandbox with a network pump until it terminates, exhausts `max_steps`,
/// or deadlocks. Guest execution is sliced so host network progress continues
/// while runnable guests busy-poll.
///
/// # Errors
///
/// Returns an error if completion delivery or transport handling fails.
pub fn run_with_network(
    sandbox: &mut Sandbox,
    pump: &mut NetworkPump,
    max_steps: u64,
) -> Result<RunResult, NetworkDriverError> {
    let mut total_steps = 0u64;
    // Absolute virtual deadline -> real-time budget remaining across host
    // completions. Completions must not restart a guest socket timeout.
    let mut deadline_tracker: Option<(u64, Duration)> = None;
    loop {
        // Always give the transport a nonblocking turn before running.
        pump.pump(sandbox, Duration::ZERO)?;
        let remaining = max_steps.saturating_sub(total_steps);
        let budget = remaining.min(NETWORK_RUN_SLICE_STEPS);
        let result = sandbox.run_steps(budget);
        total_steps = total_steps.saturating_add(result.steps);
        match result.status {
            RunStatus::Exited(_) | RunStatus::Fault(_) | RunStatus::Deadlock => {
                // Drain host Close requests queued by process teardown/terminal
                // stops. Require progress so a transport that returns no (or
                // only stale) completions cannot loop forever.
                while sandbox.pending_network_count() > 0 {
                    let before = sandbox.pending_network_count();
                    let applied = pump.pump(sandbox, Duration::ZERO)?;
                    if applied == 0 || sandbox.pending_network_count() >= before {
                        break;
                    }
                }
                let status = result.status.clone();
                return Ok(finalize_result(status, total_steps, result));
            }
            RunStatus::StepLimit => {
                if total_steps >= max_steps {
                    return Ok(finalize_result(RunStatus::StepLimit, total_steps, result));
                }
                pump.pump(sandbox, Duration::ZERO)?;
            }
            RunStatus::PtyWait => {
                return Ok(finalize_result(RunStatus::PtyWait, total_steps, result));
            }
            RunStatus::NetworkWait => {
                if sandbox.pending_network_count() == 0 {
                    deadline_tracker = None;
                    // No host request can change state; loop to let the
                    // scheduler report deadlock.
                    continue;
                }
                let deadline = sandbox.next_wait_deadline_ns();
                let mut remaining = if let Some(deadline_ns) = deadline {
                    let virtual_remaining =
                        Duration::from_nanos(deadline_ns.saturating_sub(sandbox.virtual_time_ns()));
                    match deadline_tracker {
                        Some((tracked, rem)) if tracked == deadline_ns => rem,
                        _ => {
                            deadline_tracker = Some((deadline_ns, virtual_remaining));
                            virtual_remaining
                        }
                    }
                } else {
                    deadline_tracker = None;
                    Duration::ZERO
                };
                loop {
                    if sandbox.pending_network_count() == 0 {
                        break;
                    }
                    if deadline.is_some() && remaining.is_zero() {
                        sandbox.expire_next_deadline();
                        deadline_tracker = None;
                        break;
                    }
                    let slice = if deadline.is_some() {
                        remaining.min(POLL_SLICE)
                    } else {
                        POLL_SLICE
                    };
                    let started = Instant::now();
                    let applied = pump.pump(sandbox, slice)?;
                    let elapsed = started.elapsed();
                    if let Some(deadline_ns) = deadline {
                        remaining = remaining.saturating_sub(elapsed);
                        if let Some((tracked, rem)) = &mut deadline_tracker {
                            if *tracked == deadline_ns {
                                *rem = remaining;
                            }
                        }
                    }
                    if applied > 0 {
                        break;
                    }
                    if deadline.is_some() && remaining.is_zero() {
                        sandbox.expire_next_deadline();
                        deadline_tracker = None;
                        break;
                    }
                }
            }
        }
    }
}

/// Parse one CLI/API `--net-allow` literal (`IPv4:PORT` or `[IPv6]:PORT`) into
/// a single-rule policy, rejecting hostnames, wildcards and malformed ports.
///
/// # Errors
///
/// Returns a human-readable validation message.
pub fn parse_allow_literal(spec: &str) -> Result<(std::net::IpAddr, u16), String> {
    parse_allow_literal_for(spec, "--net-allow")
}

fn parse_allow_literal_for(spec: &str, flag: &str) -> Result<(std::net::IpAddr, u16), String> {
    let (host, port_text) = if let Some(rest) = spec.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(format!("invalid {flag} {spec:?}: missing closing ']'"));
        };
        let Some(port) = tail.strip_prefix(':') else {
            return Err(format!("invalid {flag} {spec:?}: expected [IPv6]:PORT"));
        };
        (host, port)
    } else {
        let Some((host, port)) = spec.rsplit_once(':') else {
            return Err(format!("invalid {flag} {spec:?}: expected IP:PORT"));
        };
        if host.contains(':') {
            return Err(format!(
                "invalid {flag} {spec:?}: IPv6 addresses must use [IPv6]:PORT"
            ));
        }
        (host, port)
    };
    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|_| format!("invalid {flag} {spec:?}: host must be a literal IP address"))?;
    let port: u16 = port_text
        .parse()
        .map_err(|_| format!("invalid {flag} {spec:?}: port must be 1..65535"))?;
    if port == 0 {
        return Err(format!("invalid {flag} {spec:?}: port must be 1..65535"));
    }
    Ok((ip, port))
}

/// Build a [`NetworkPolicy`] from CLI/API allowlist literals.
///
/// # Errors
///
/// Returns a human-readable message for invalid literals, duplicate overflow
/// or invalid destinations.
pub fn policy_from_allow_literals<'a>(
    specs: impl IntoIterator<Item = &'a str>,
) -> Result<NetworkPolicy, String> {
    policy_from_allow_literals_with_udp(specs, std::iter::empty::<&'a str>())
}

/// Build one combined TCP+UDP [`NetworkPolicy`] from separate `--net-allow`
/// (TCP) and `--net-allow-udp` (UDP) literal lists. Duplicate rules are
/// deduplicated and the combined rule set stays bounded by the policy limit.
///
/// # Errors
///
/// Returns a human-readable message naming the offending flag for invalid
/// literals, invalid destinations and combined-limit overflow.
pub fn policy_from_allow_literals_with_udp<'a, 'b>(
    tcp_specs: impl IntoIterator<Item = &'a str>,
    udp_specs: impl IntoIterator<Item = &'b str>,
) -> Result<NetworkPolicy, String> {
    policy_from_allow_literals_with_inbound(
        tcp_specs,
        udp_specs,
        std::iter::empty::<&'static str>(),
    )
}

/// Build one combined TCP+UDP [`NetworkPolicy`] with explicit TCP inbound
/// listener rules from CLI/API literal lists. Duplicate rules are deduplicated
/// and all directions share the combined policy limit.
///
/// # Errors
///
/// Returns a human-readable message naming the offending flag for invalid
/// literals, invalid destinations and combined-limit overflow.
pub fn policy_from_allow_literals_with_inbound<'a, 'b, 'c>(
    tcp_specs: impl IntoIterator<Item = &'a str>,
    udp_specs: impl IntoIterator<Item = &'b str>,
    inbound_tcp_specs: impl IntoIterator<Item = &'c str>,
) -> Result<NetworkPolicy, String> {
    policy_from_allow_literals_with_udp_inbound(
        tcp_specs,
        udp_specs,
        inbound_tcp_specs,
        std::iter::empty::<&'static str>(),
    )
}

/// Build one combined TCP+UDP [`NetworkPolicy`] with explicit TCP and UDP
/// inbound rules from CLI/API literal lists. Duplicate rules are deduplicated
/// and all directions/protocols share the combined policy limit.
///
/// # Errors
///
/// Returns a human-readable message naming the offending flag for invalid
/// literals, invalid destinations and combined-limit overflow.
pub fn policy_from_allow_literals_with_udp_inbound<'a, 'b, 'c, 'd>(
    tcp_specs: impl IntoIterator<Item = &'a str>,
    udp_specs: impl IntoIterator<Item = &'b str>,
    inbound_tcp_specs: impl IntoIterator<Item = &'c str>,
    inbound_udp_specs: impl IntoIterator<Item = &'d str>,
) -> Result<NetworkPolicy, String> {
    let mut policy = NetworkPolicy::new();
    for spec in tcp_specs {
        let (ip, port) = parse_allow_literal_for(spec, "--net-allow")?;
        policy = policy
            .allow_tcp(ip, port)
            .map_err(|err| format!("invalid --net-allow {spec:?}: {err}"))?;
    }
    for spec in udp_specs {
        let (ip, port) = parse_allow_literal_for(spec, "--net-allow-udp")?;
        policy = policy
            .allow_udp(ip, port)
            .map_err(|err| format!("invalid --net-allow-udp {spec:?}: {err}"))?;
    }
    for spec in inbound_tcp_specs {
        let (ip, port) = parse_allow_literal_for(spec, "--net-allow-tcp-inbound")?;
        policy = policy
            .allow_tcp_inbound(ip, port)
            .map_err(|err| format!("invalid --net-allow-tcp-inbound {spec:?}: {err}"))?;
    }
    for spec in inbound_udp_specs {
        let (ip, port) = parse_allow_literal_for(spec, "--net-allow-udp-inbound")?;
        policy = policy
            .allow_udp_inbound(ip, port)
            .map_err(|err| format!("invalid --net-allow-udp-inbound {spec:?}: {err}"))?;
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_literal_parser_rejects_hostnames_and_accepts_ipv6_brackets() {
        assert_eq!(
            parse_allow_literal("127.0.0.1:8080").unwrap(),
            ("127.0.0.1".parse().unwrap(), 8080)
        );
        assert_eq!(
            parse_allow_literal("[::1]:443").unwrap(),
            ("::1".parse().unwrap(), 443)
        );
        for bad in [
            "localhost:80",
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "::1:80",
            "[::1:80",
            "127.0.0.1:abc",
            "",
        ] {
            assert!(parse_allow_literal(bad).is_err(), "{bad:?}");
        }
        let policy =
            policy_from_allow_literals(["127.0.0.1:8080", "[::1]:8080", "127.0.0.1:8080"]).unwrap();
        assert_eq!(policy.len(), 2);
        assert!(policy.allows(
            dinoe_core::NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080),
            dinoe_core::NetworkProtocol::Tcp
        ));
        assert!(!policy.allows(
            dinoe_core::NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 80),
            dinoe_core::NetworkProtocol::Tcp
        ));
        assert!(policy_from_allow_literals(["0.0.0.0:80"]).is_err());
        assert!(policy_from_allow_literals(["224.0.0.1:80"]).is_err());
    }

    #[test]
    fn combined_tcp_and_udp_policy_literals_share_the_rule_limit() {
        let policy = policy_from_allow_literals_with_udp(
            ["127.0.0.1:8080"],
            ["127.0.0.1:9090", "[::1]:9090", "[::1]:9090"],
        )
        .unwrap();
        assert_eq!(policy.len(), 3);
        assert!(policy.allows(
            dinoe_core::NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080),
            dinoe_core::NetworkProtocol::Tcp
        ));
        assert!(policy.allows(
            dinoe_core::NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 9090),
            dinoe_core::NetworkProtocol::Udp
        ));
        assert!(policy.allows(
            dinoe_core::NetworkEndpoint::from_ip("::1".parse().unwrap(), 9090),
            dinoe_core::NetworkProtocol::Udp
        ));
        assert!(!policy.allows(
            dinoe_core::NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 9090),
            dinoe_core::NetworkProtocol::Tcp
        ));
        assert!(!policy.allows(
            dinoe_core::NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 8080),
            dinoe_core::NetworkProtocol::Udp
        ));

        let tcp_specs: Vec<String> = (1..=33).map(|port| format!("127.0.0.1:{port}")).collect();
        let udp_specs: Vec<String> = (1..=31)
            .map(|port| format!("127.0.0.1:{}", 1000 + port))
            .collect();
        let policy = policy_from_allow_literals_with_udp(
            tcp_specs.iter().map(String::as_str),
            udp_specs.iter().map(String::as_str),
        )
        .unwrap();
        assert_eq!(policy.len(), 64);
        // A duplicate within the full policy deduplicates without overflow.
        let mut duplicate = udp_specs.clone();
        duplicate.push("127.0.0.1:1001".to_string());
        assert!(
            policy_from_allow_literals_with_udp(
                tcp_specs.iter().map(String::as_str),
                duplicate.iter().map(String::as_str),
            )
            .is_ok()
        );
        // One new combined rule overflows the shared 64-rule limit.
        let mut overflow = udp_specs.clone();
        overflow.push("127.0.0.1:2001".to_string());
        let err = policy_from_allow_literals_with_udp(
            tcp_specs.iter().map(String::as_str),
            overflow.iter().map(String::as_str),
        )
        .unwrap_err();
        assert!(err.contains("--net-allow-udp"), "{err}");
        let err = policy_from_allow_literals_with_udp([], ["localhost:53"]).unwrap_err();
        assert!(err.contains("--net-allow-udp"), "{err}");
        assert!(err.contains("literal IP"), "{err}");
        let err = policy_from_allow_literals_with_udp([], ["127.0.0.1:0"]).unwrap_err();
        assert!(err.contains("--net-allow-udp"), "{err}");
        let err = policy_from_allow_literals_with_udp([], ["::1:53"]).unwrap_err();
        assert!(err.contains("--net-allow-udp"), "{err}");

        let policy = policy_from_allow_literals_with_inbound(
            ["127.0.0.1:8080"],
            ["127.0.0.1:9090"],
            ["127.0.0.1:8080", "[::1]:8443", "[::1]:8443"],
        )
        .unwrap();
        assert_eq!(policy.len(), 4);
        assert!(
            policy.allows_tcp_inbound(dinoe_core::NetworkEndpoint::from_ip(
                "127.0.0.1".parse().unwrap(),
                8080
            ))
        );
        assert!(
            policy.allows_tcp_inbound(dinoe_core::NetworkEndpoint::from_ip(
                "::1".parse().unwrap(),
                8443
            ))
        );
        assert_eq!(
            policy
                .entries()
                .filter(|rule| rule.direction == dinoe_core::NetworkDirection::Inbound)
                .count(),
            2
        );
        for bad in [
            "localhost:8080",
            "0.0.0.0:8080",
            "[::]:8080",
            "127.0.0.1:0",
            "::1:8080",
            "224.0.0.1:8080",
        ] {
            let err = policy_from_allow_literals_with_inbound([], [], [bad]).unwrap_err();
            assert!(err.contains("--net-allow-tcp-inbound"), "{bad}: {err}");
        }
        let inbound: Vec<String> = (1..=32)
            .map(|port| format!("127.0.0.1:{}", 3000 + port))
            .collect();
        let inbound2: Vec<String> = (1..=65)
            .map(|port| format!("127.0.0.1:{}", 4000 + port))
            .collect();
        let policy = policy_from_allow_literals_with_inbound(
            tcp_specs.iter().map(String::as_str),
            udp_specs.iter().map(String::as_str),
            inbound.iter().map(String::as_str),
        );
        // 33 TCP + 31 UDP + 32 inbound exceeds 64.
        assert!(policy.unwrap_err().contains("--net-allow-tcp-inbound"));
        let err = policy_from_allow_literals_with_inbound(
            ["127.0.0.1:1", "127.0.0.1:2"],
            [],
            inbound2.iter().take(63).map(String::as_str),
        )
        .unwrap_err();
        assert!(err.contains("--net-allow-tcp-inbound"), "{err}");

        let policy = policy_from_allow_literals_with_udp_inbound(
            ["127.0.0.1:8080"],
            ["127.0.0.1:9090"],
            ["127.0.0.1:8443"],
            ["127.0.0.1:5353", "[::1]:5353", "127.0.0.1:5353"],
        )
        .unwrap();
        assert_eq!(policy.len(), 5);
        assert!(
            policy.allows_udp_inbound(dinoe_core::NetworkEndpoint::from_ip(
                "127.0.0.1".parse().unwrap(),
                5353
            ))
        );
        assert!(
            policy.allows_udp_inbound(dinoe_core::NetworkEndpoint::from_ip(
                "::1".parse().unwrap(),
                5353
            ))
        );
        assert!(
            !policy.allows_udp_inbound(dinoe_core::NetworkEndpoint::from_ip(
                "127.0.0.1".parse().unwrap(),
                8443
            ))
        );
        assert!(!policy.allows(
            dinoe_core::NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 5353),
            dinoe_core::NetworkProtocol::Udp
        ));
        for bad in [
            "localhost:5353",
            "0.0.0.0:5353",
            "[::]:5353",
            "127.0.0.1:0",
            "::1:5353",
            "224.0.0.1:5353",
            "255.255.255.255:5353",
        ] {
            let err = policy_from_allow_literals_with_udp_inbound([], [], [], [bad]).unwrap_err();
            assert!(err.contains("--net-allow-udp-inbound"), "{bad}: {err}");
        }
        let overflow_udp: Vec<String> = (1..=62)
            .map(|port| format!("127.0.0.1:{}", 6000 + port))
            .collect();
        let err = policy_from_allow_literals_with_udp_inbound(
            ["127.0.0.1:1", "127.0.0.1:2"],
            [],
            ["127.0.0.1:8443"],
            overflow_udp.iter().map(String::as_str),
        )
        .unwrap_err();
        assert!(err.contains("--net-allow-udp-inbound"), "{err}");
    }
}
