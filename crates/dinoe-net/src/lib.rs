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
pub use tcp::TcpTransport;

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
}

impl NetworkPump {
    /// Wrap a transport implementation.
    pub fn new(transport: impl NetworkTransport + 'static) -> Self {
        Self {
            transport: Box::new(transport),
            submitted: BTreeSet::new(),
        }
    }

    /// Wrap an already boxed transport.
    pub fn from_boxed(transport: Box<dyn NetworkTransport>) -> Self {
        Self {
            transport,
            submitted: BTreeSet::new(),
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
                        if let Some((tracked, rem)) = &mut deadline_tracker
                            && *tracked == deadline_ns
                        {
                            *rem = remaining;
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
    let (host, port_text) = if let Some(rest) = spec.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(format!("invalid --net-allow {spec:?}: missing closing ']'"));
        };
        let Some(port) = tail.strip_prefix(':') else {
            return Err(format!(
                "invalid --net-allow {spec:?}: expected [IPv6]:PORT"
            ));
        };
        (host, port)
    } else {
        let Some((host, port)) = spec.rsplit_once(':') else {
            return Err(format!("invalid --net-allow {spec:?}: expected IP:PORT"));
        };
        if host.contains(':') {
            return Err(format!(
                "invalid --net-allow {spec:?}: IPv6 addresses must use [IPv6]:PORT"
            ));
        }
        (host, port)
    };
    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|_| format!("invalid --net-allow {spec:?}: host must be a literal IP address"))?;
    let port: u16 = port_text
        .parse()
        .map_err(|_| format!("invalid --net-allow {spec:?}: port must be 1..65535"))?;
    if port == 0 {
        return Err(format!(
            "invalid --net-allow {spec:?}: port must be 1..65535"
        ));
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
    let mut policy = NetworkPolicy::new();
    for spec in specs {
        let (ip, port) = parse_allow_literal(spec)?;
        policy = policy
            .allow_tcp(ip, port)
            .map_err(|err| format!("invalid --net-allow {spec:?}: {err}"))?;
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
}
