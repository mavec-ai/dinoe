use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use dinoe_core::{
    NetDomain, NetError, NetIp, NetworkCompletion, NetworkEndpoint, NetworkPolicy, NetworkProtocol,
    NetworkRequest, UdpDatagram,
};
use dinoe_net::{HostTransport, NetworkTransport, TcpTransport, UdpTransport};

fn localhost(port: u16) -> NetworkEndpoint {
    NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), port)
}

fn v6_loopback(port: u16) -> NetworkEndpoint {
    NetworkEndpoint::from_ip("::1".parse().unwrap(), port)
}

fn policy_v4(port: u16) -> NetworkPolicy {
    NetworkPolicy::new()
        .allow_udp("127.0.0.1".parse().unwrap(), port)
        .unwrap()
}

struct Collect {
    completions: VecDeque<NetworkCompletion>,
}

impl Collect {
    fn new() -> Self {
        Self {
            completions: VecDeque::new(),
        }
    }

    fn wait(
        &mut self,
        transport: &mut impl NetworkTransport,
        count: usize,
        timeout: Duration,
    ) -> Vec<NetworkCompletion> {
        let deadline = Instant::now() + timeout;
        while self.completions.len() < count {
            self.completions
                .extend(transport.poll(Duration::from_millis(5)));
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {count} completion(s), have {:?}",
                self.completions
            );
        }
        self.completions.drain(..).collect()
    }

    fn wait_one(
        &mut self,
        transport: &mut impl NetworkTransport,
        predicate: impl Fn(&NetworkCompletion) -> bool,
        timeout: Duration,
    ) -> NetworkCompletion {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(index) = self.completions.iter().position(&predicate) {
                return self.completions.remove(index).unwrap();
            }
            self.completions
                .extend(transport.poll(Duration::from_millis(5)));
            if let Some(index) = self.completions.iter().position(&predicate) {
                return self.completions.remove(index).unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for completion; buffered {:?}",
                self.completions
            );
        }
    }
}

#[test]
fn udp_transport_open_send_recv_source_filter_zero_length_and_close() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let server_thread = thread::spawn(move || {
        let mut buf = [0u8; 64];
        let (n, peer) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        // Send one datagram from a disallowed source port before the allowed
        // reply; the host transport must filter it and deliver only "ok".
        let bad = UdpSocket::bind("127.0.0.1:0").unwrap();
        bad.send_to(b"bad", peer).unwrap();
        server.send_to(b"ok", peer).unwrap();
        // Zero-length datagram round trip.
        let (n, _) = server.recv_from(&mut buf).unwrap();
        assert_eq!(n, 0);
        server.send_to(&[], peer).unwrap();
    });
    let mut transport = UdpTransport::new(policy_v4(port));
    assert_eq!(transport.policy().len(), 1);
    let mut collect = Collect::new();

    transport.submit(NetworkRequest::UdpOpen {
        request_id: 1,
        socket_id: 10,
        family: NetDomain::Ipv4,
        v6only: false,
    });
    let open = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpOpen { request_id: 1, .. }),
        Duration::from_secs(2),
    );
    match open {
        NetworkCompletion::UdpOpen {
            request_id: 1,
            result: Ok(local),
        } => {
            assert_eq!(local.ip, NetIp::V4([0, 0, 0, 0]));
            assert_ne!(local.port, 0);
        }
        other => panic!("unexpected open completion: {other:?}"),
    }

    transport.submit(NetworkRequest::UdpSend {
        request_id: 2,
        socket_id: 10,
        endpoint: localhost(port),
        data: b"ping".to_vec(),
    });
    let send = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpSend { request_id: 2, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        send,
        NetworkCompletion::UdpSend {
            request_id: 2,
            result: Ok(())
        }
    );

    transport.submit(NetworkRequest::UdpRecv {
        request_id: 3,
        socket_id: 10,
        max_len: 16,
    });
    let recv = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpRecv { request_id: 3, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        recv,
        NetworkCompletion::UdpRecv {
            request_id: 3,
            result: Ok(UdpDatagram {
                source: localhost(port),
                data: b"ok".to_vec(),
            })
        }
    );

    transport.submit(NetworkRequest::UdpSend {
        request_id: 4,
        socket_id: 10,
        endpoint: localhost(port),
        data: Vec::new(),
    });
    let send_zero = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpSend { request_id: 4, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        send_zero,
        NetworkCompletion::UdpSend {
            request_id: 4,
            result: Ok(())
        }
    );
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 5,
        socket_id: 10,
        max_len: 16,
    });
    let recv_zero = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpRecv { request_id: 5, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        recv_zero,
        NetworkCompletion::UdpRecv {
            request_id: 5,
            result: Ok(UdpDatagram {
                source: localhost(port),
                data: Vec::new(),
            })
        }
    );

    transport.submit(NetworkRequest::UdpClose {
        request_id: 6,
        socket_id: 10,
    });
    let close = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Close { request_id: 6 }),
        Duration::from_secs(2),
    );
    assert_eq!(close, NetworkCompletion::Close { request_id: 6 });
    server_thread.join().unwrap();
}

#[test]
fn udp_transport_denied_oversized_malformed_close_and_wrong_protocol() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();

    // Empty policy still allows host socket open, but all sends/sources fail
    // closed; malformed family/v6only fails closed too.
    let mut empty = UdpTransport::new(NetworkPolicy::new());
    empty.submit(NetworkRequest::UdpOpen {
        request_id: 1,
        socket_id: 1,
        family: NetDomain::Ipv4,
        v6only: false,
    });
    assert!(matches!(
        empty.poll(Duration::ZERO).as_slice(),
        [NetworkCompletion::UdpOpen {
            request_id: 1,
            result: Ok(local),
        }] if *local == NetworkEndpoint::from_ip("0.0.0.0".parse().unwrap(), local.port)
    ));
    empty.submit(NetworkRequest::UdpSend {
        request_id: 2,
        socket_id: 1,
        endpoint: localhost(port),
        data: b"x".to_vec(),
    });
    assert_eq!(
        empty.poll(Duration::ZERO),
        vec![NetworkCompletion::UdpSend {
            request_id: 2,
            result: Err(NetError::Denied),
        }]
    );
    empty.submit(NetworkRequest::UdpOpen {
        request_id: 3,
        socket_id: 2,
        family: NetDomain::Ipv4,
        v6only: true,
    });
    assert_eq!(
        empty.poll(Duration::ZERO),
        vec![NetworkCompletion::UdpOpen {
            request_id: 3,
            result: Err(NetError::Denied),
        }]
    );

    let mut transport = UdpTransport::new(policy_v4(port));
    // Send/recv for unknown socket fail closed with protocol errors.
    transport.submit(NetworkRequest::UdpSend {
        request_id: 10,
        socket_id: 99,
        endpoint: localhost(port),
        data: b"x".to_vec(),
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::UdpSend {
            request_id: 10,
            result: Err(NetError::Other),
        }]
    );
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 11,
        socket_id: 99,
        max_len: 8,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::UdpRecv {
            request_id: 11,
            result: Err(NetError::Other),
        }]
    );
    transport.submit(NetworkRequest::UdpOpen {
        request_id: 12,
        socket_id: 3,
        family: NetDomain::Ipv4,
        v6only: false,
    });
    assert!(matches!(
        transport.poll(Duration::ZERO).as_slice(),
        [NetworkCompletion::UdpOpen {
            request_id: 12,
            result: Ok(_),
        }]
    ));
    // Denied literal policy, invalid wildcard destination, oversized payload.
    transport.submit(NetworkRequest::UdpSend {
        request_id: 13,
        socket_id: 3,
        endpoint: NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), port.wrapping_add(1)),
        data: b"x".to_vec(),
    });
    transport.submit(NetworkRequest::UdpSend {
        request_id: 14,
        socket_id: 3,
        endpoint: NetworkEndpoint::from_ip("0.0.0.0".parse().unwrap(), port),
        data: b"x".to_vec(),
    });
    transport.submit(NetworkRequest::UdpSend {
        request_id: 15,
        socket_id: 3,
        endpoint: localhost(port),
        data: vec![0u8; dinoe_core::NET_UDP_MAX_PAYLOAD_V4 + 1],
    });
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 16,
        socket_id: 3,
        max_len: 0,
    });
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 17,
        socket_id: 3,
        max_len: 65_537,
    });
    let completions = transport.poll(Duration::ZERO);
    assert_eq!(completions.len(), 5, "{completions:?}");
    assert!(completions.contains(&NetworkCompletion::UdpSend {
        request_id: 13,
        result: Err(NetError::Denied),
    }));
    assert!(completions.contains(&NetworkCompletion::UdpSend {
        request_id: 14,
        result: Err(NetError::Denied),
    }));
    assert!(completions.contains(&NetworkCompletion::UdpSend {
        request_id: 15,
        result: Err(NetError::MessageTooLarge),
    }));
    assert!(completions.contains(&NetworkCompletion::UdpRecv {
        request_id: 16,
        result: Err(NetError::Other),
    }));
    assert!(completions.contains(&NetworkCompletion::UdpRecv {
        request_id: 17,
        result: Err(NetError::Other),
    }));
    // A small allowed payload is accepted by the host transport. Protocol
    // boundary payloads are kernel-validated; hosts map any lower OS UDP
    // datagram limit (for example macOS maxdgram) to MessageTooLarge.
    transport.submit(NetworkRequest::UdpSend {
        request_id: 18,
        socket_id: 3,
        endpoint: localhost(port),
        data: vec![7u8; 512],
    });
    assert_eq!(
        transport.poll(Duration::from_secs(1)),
        vec![NetworkCompletion::UdpSend {
            request_id: 18,
            result: Ok(()),
        }]
    );

    // Pending receive + duplicate receive; close cancels and poll is bounded.
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 19,
        socket_id: 3,
        max_len: 8,
    });
    assert!(transport.poll(Duration::ZERO).is_empty());
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 20,
        socket_id: 3,
        max_len: 8,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::UdpRecv {
            request_id: 20,
            result: Err(NetError::Other),
        }]
    );
    let start = Instant::now();
    assert!(transport.poll(Duration::from_millis(20)).is_empty());
    assert!(start.elapsed() >= Duration::from_millis(10));
    transport.submit(NetworkRequest::UdpClose {
        request_id: 21,
        socket_id: 3,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::Close { request_id: 21 }]
    );
    let after_close = Instant::now();
    assert!(transport.poll(Duration::from_millis(20)).is_empty());
    assert!(after_close.elapsed() < Duration::from_millis(15));
    transport.submit(NetworkRequest::UdpSend {
        request_id: 22,
        socket_id: 3,
        endpoint: localhost(port),
        data: b"x".to_vec(),
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::UdpSend {
            request_id: 22,
            result: Err(NetError::Other),
        }]
    );

    // Wrong-protocol requests fail closed on both concrete transports.
    let mut udp = UdpTransport::new(policy_v4(port));
    udp.submit(NetworkRequest::Connect {
        request_id: 30,
        socket_id: 30,
        endpoint: localhost(port),
        nodelay: false,
        keepalive: false,
    });
    udp.submit(NetworkRequest::Send {
        request_id: 31,
        socket_id: 30,
        data: b"x".to_vec(),
    });
    udp.submit(NetworkRequest::Recv {
        request_id: 32,
        socket_id: 30,
        max_len: 8,
    });
    udp.submit(NetworkRequest::ShutdownWrite {
        request_id: 33,
        socket_id: 30,
    });
    udp.submit(NetworkRequest::Close {
        request_id: 34,
        socket_id: 30,
    });
    let completions = udp.poll(Duration::ZERO);
    assert!(completions.contains(&NetworkCompletion::Connect {
        request_id: 30,
        result: Err(NetError::Other),
    }));
    assert!(completions.contains(&NetworkCompletion::Send {
        request_id: 31,
        result: Err(NetError::Other),
    }));
    assert!(completions.contains(&NetworkCompletion::Recv {
        request_id: 32,
        result: Err(NetError::Other),
    }));
    assert!(completions.contains(&NetworkCompletion::ShutdownWrite {
        request_id: 33,
        result: Err(NetError::Other),
    }));
    assert!(completions.contains(&NetworkCompletion::Close { request_id: 34 }));

    let mut tcp = TcpTransport::new(policy_v4(port), Duration::from_millis(50));
    tcp.submit(NetworkRequest::UdpOpen {
        request_id: 40,
        socket_id: 40,
        family: NetDomain::Ipv4,
        v6only: false,
    });
    tcp.submit(NetworkRequest::UdpSend {
        request_id: 41,
        socket_id: 40,
        endpoint: localhost(port),
        data: b"x".to_vec(),
    });
    tcp.submit(NetworkRequest::UdpRecv {
        request_id: 42,
        socket_id: 40,
        max_len: 8,
    });
    tcp.submit(NetworkRequest::UdpClose {
        request_id: 43,
        socket_id: 40,
    });
    let completions = tcp.poll(Duration::ZERO);
    assert!(completions.contains(&NetworkCompletion::UdpOpen {
        request_id: 40,
        result: Err(NetError::Other),
    }));
    assert!(completions.contains(&NetworkCompletion::UdpSend {
        request_id: 41,
        result: Err(NetError::Other),
    }));
    assert!(completions.contains(&NetworkCompletion::UdpRecv {
        request_id: 42,
        result: Err(NetError::Other),
    }));
    assert!(completions.contains(&NetworkCompletion::Close { request_id: 43 }));

    // Wrong-protocol Close must release a live host socket rather than leave
    // it mapped until drop.
    let mut udp_live = UdpTransport::new(policy_v4(port));
    udp_live.submit(NetworkRequest::UdpOpen {
        request_id: 44,
        socket_id: 44,
        family: NetDomain::Ipv4,
        v6only: false,
    });
    assert!(matches!(
        udp_live.poll(Duration::ZERO).as_slice(),
        [NetworkCompletion::UdpOpen {
            request_id: 44,
            result: Ok(_),
        }]
    ));
    udp_live.submit(NetworkRequest::Close {
        request_id: 45,
        socket_id: 44,
    });
    assert_eq!(
        udp_live.poll(Duration::ZERO),
        vec![NetworkCompletion::Close { request_id: 45 }]
    );
    udp_live.submit(NetworkRequest::UdpSend {
        request_id: 46,
        socket_id: 44,
        endpoint: localhost(port),
        data: b"x".to_vec(),
    });
    assert_eq!(
        udp_live.poll(Duration::ZERO),
        vec![NetworkCompletion::UdpSend {
            request_id: 46,
            result: Err(NetError::Other),
        }]
    );
}

#[test]
fn udp_transport_ipv6_dual_stack_mapped_v4_and_v6only() {
    let server6 = match UdpSocket::bind("[::1]:0") {
        Ok(socket) => socket,
        Err(_) => return,
    };
    server6
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let port6 = server6.local_addr().unwrap().port();
    let server4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    server4
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let port4 = server4.local_addr().unwrap().port();

    let thread6 = thread::spawn(move || {
        let mut buf = [0u8; 16];
        let (n, peer) = server6.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"v6");
        assert!(matches!(peer, std::net::SocketAddr::V6(_)));
        server6.send_to(b"r6", peer).unwrap();
    });
    let thread4 = thread::spawn(move || {
        let mut buf = [0u8; 16];
        let (n, peer) = server4.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"v4");
        server4.send_to(b"r4", peer).unwrap();
    });

    let policy = NetworkPolicy::new()
        .allow_udp("::1".parse().unwrap(), port6)
        .unwrap()
        .allow_udp("127.0.0.1".parse().unwrap(), port4)
        .unwrap();
    assert!(policy.allows(v6_loopback(port6), NetworkProtocol::Udp));
    assert!(policy.allows(localhost(port4), NetworkProtocol::Udp));
    let mut transport = UdpTransport::new(policy);
    let mut collect = Collect::new();
    transport.submit(NetworkRequest::UdpOpen {
        request_id: 1,
        socket_id: 20,
        family: NetDomain::Ipv6,
        v6only: false,
    });
    let open = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpOpen { request_id: 1, .. }),
        Duration::from_secs(2),
    );
    match open {
        NetworkCompletion::UdpOpen {
            result: Ok(local), ..
        } => {
            assert_eq!(local.ip, NetIp::V6([0; 16]));
            assert_ne!(local.port, 0);
        }
        other => panic!("unexpected v6 open: {other:?}"),
    }
    transport.submit(NetworkRequest::UdpSend {
        request_id: 2,
        socket_id: 20,
        endpoint: v6_loopback(port6),
        data: b"v6".to_vec(),
    });
    let send = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpSend { request_id: 2, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        send,
        NetworkCompletion::UdpSend {
            request_id: 2,
            result: Ok(())
        }
    );
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 3,
        socket_id: 20,
        max_len: 16,
    });
    let recv = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpRecv { request_id: 3, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        recv,
        NetworkCompletion::UdpRecv {
            request_id: 3,
            result: Ok(UdpDatagram {
                source: v6_loopback(port6),
                data: b"r6".to_vec(),
            })
        }
    );

    // Dual-stack socket accepts a canonical IPv4 destination by mapping it to
    // ::ffff:a.b.c.d on the wire, and canonicalizes the mapped reply source.
    transport.submit(NetworkRequest::UdpSend {
        request_id: 4,
        socket_id: 20,
        endpoint: localhost(port4),
        data: b"v4".to_vec(),
    });
    let send4 = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpSend { request_id: 4, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        send4,
        NetworkCompletion::UdpSend {
            request_id: 4,
            result: Ok(())
        }
    );
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 5,
        socket_id: 20,
        max_len: 16,
    });
    let recv4 = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpRecv { request_id: 5, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        recv4,
        NetworkCompletion::UdpRecv {
            request_id: 5,
            result: Ok(UdpDatagram {
                source: localhost(port4),
                data: b"r4".to_vec(),
            })
        }
    );
    transport.submit(NetworkRequest::UdpClose {
        request_id: 6,
        socket_id: 20,
    });
    collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Close { request_id: 6 }),
        Duration::from_secs(2),
    );
    thread6.join().unwrap();
    thread4.join().unwrap();

    // IPV6_V6ONLY=1 fails closed for canonical IPv4 destinations.
    let policy = NetworkPolicy::new()
        .allow_udp("127.0.0.1".parse().unwrap(), port4)
        .unwrap()
        .allow_udp("::1".parse().unwrap(), port6)
        .unwrap();
    let mut only = UdpTransport::new(policy);
    only.submit(NetworkRequest::UdpOpen {
        request_id: 10,
        socket_id: 30,
        family: NetDomain::Ipv6,
        v6only: true,
    });
    assert!(matches!(
        only.poll(Duration::ZERO).as_slice(),
        [NetworkCompletion::UdpOpen {
            request_id: 10,
            result: Ok(local),
        }] if matches!(local.ip, NetIp::V6(_))
    ));
    only.submit(NetworkRequest::UdpSend {
        request_id: 11,
        socket_id: 30,
        endpoint: localhost(port4),
        data: b"x".to_vec(),
    });
    assert_eq!(
        only.poll(Duration::ZERO),
        vec![NetworkCompletion::UdpSend {
            request_id: 11,
            result: Err(NetError::Unreachable),
        }]
    );
}

#[test]
fn host_transport_routes_tcp_and_udp_and_combines_polls() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let udp_server = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let udp_port = udp_server.local_addr().unwrap().port();

    let tcp_thread = thread::spawn(move || {
        let (mut stream, _) = tcp_listener.accept().unwrap();
        let mut buf = [0u8; 3];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"tcp");
        stream.write_all(b"ack").unwrap();
    });
    let udp_thread = thread::spawn(move || {
        let mut buf = [0u8; 16];
        let (n, peer) = udp_server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"udp");
        udp_server.send_to(b"uac", peer).unwrap();
    });

    let policy = NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), tcp_port)
        .unwrap()
        .allow_udp("127.0.0.1".parse().unwrap(), udp_port)
        .unwrap();
    let mut transport = HostTransport::new(policy.clone(), Duration::from_secs(2));
    assert_eq!(transport.policy(), &policy);
    let mut collect = Collect::new();

    transport.submit(NetworkRequest::Connect {
        request_id: 1,
        socket_id: 10,
        endpoint: localhost(tcp_port),
        nodelay: true,
        keepalive: false,
    });
    transport.submit(NetworkRequest::UdpOpen {
        request_id: 2,
        socket_id: 20,
        family: NetDomain::Ipv4,
        v6only: false,
    });
    let both = collect.wait(&mut transport, 2, Duration::from_secs(2));
    assert!(both.iter().any(|c| matches!(
        c,
        NetworkCompletion::Connect {
            request_id: 1,
            result: Ok(_)
        }
    )));
    assert!(both.iter().any(|c| matches!(
        c,
        NetworkCompletion::UdpOpen {
            request_id: 2,
            result: Ok(_)
        }
    )));

    transport.submit(NetworkRequest::Send {
        request_id: 3,
        socket_id: 10,
        data: b"tcp".to_vec(),
    });
    transport.submit(NetworkRequest::UdpSend {
        request_id: 4,
        socket_id: 20,
        endpoint: localhost(udp_port),
        data: b"udp".to_vec(),
    });
    let both = collect.wait(&mut transport, 2, Duration::from_secs(2));
    assert!(both.iter().any(|c| matches!(
        c,
        NetworkCompletion::Send {
            request_id: 3,
            result: Ok(3)
        }
    )));
    assert!(both.iter().any(|c| matches!(
        c,
        NetworkCompletion::UdpSend {
            request_id: 4,
            result: Ok(())
        }
    )));

    transport.submit(NetworkRequest::Recv {
        request_id: 5,
        socket_id: 10,
        max_len: 8,
    });
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 6,
        socket_id: 20,
        max_len: 8,
    });
    let both = collect.wait(&mut transport, 2, Duration::from_secs(2));
    assert!(both.iter().any(|c| matches!(
        c,
        NetworkCompletion::Recv {
            request_id: 5,
            result: Ok(Some(data))
        } if data == b"ack"
    )));
    assert!(both.iter().any(|c| matches!(
        c,
        NetworkCompletion::UdpRecv {
            request_id: 6,
            result: Ok(UdpDatagram { source, data })
        } if *source == localhost(udp_port) && data == b"uac"
    )));

    transport.submit(NetworkRequest::Close {
        request_id: 7,
        socket_id: 10,
    });
    transport.submit(NetworkRequest::UdpClose {
        request_id: 8,
        socket_id: 20,
    });
    let both = collect.wait(&mut transport, 2, Duration::from_secs(2));
    assert!(both.contains(&NetworkCompletion::Close { request_id: 7 }));
    assert!(both.contains(&NetworkCompletion::Close { request_id: 8 }));
    tcp_thread.join().unwrap();
    udp_thread.join().unwrap();
}

#[test]
fn udp_transport_max_payload_boundary_and_host_os_limit_mapping() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let server_thread = thread::spawn(move || -> Option<usize> {
        let mut buf = vec![0u8; 65_535];
        match server.recv_from(&mut buf) {
            Ok((len, peer)) => {
                let _ = server.send_to(&buf[..len], peer);
                Some(len)
            }
            Err(_) => None,
        }
    });
    let mut transport = UdpTransport::new(policy_v4(port));
    let mut collect = Collect::new();
    transport.submit(NetworkRequest::UdpOpen {
        request_id: 1,
        socket_id: 30,
        family: NetDomain::Ipv4,
        v6only: false,
    });
    collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpOpen { request_id: 1, .. }),
        Duration::from_secs(2),
    );
    transport.submit(NetworkRequest::UdpSend {
        request_id: 2,
        socket_id: 30,
        endpoint: localhost(port),
        data: vec![0u8; 65_508],
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpSend { request_id: 2, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpSend {
            request_id: 2,
            result: Err(NetError::MessageTooLarge),
        }
    );
    let mut big = vec![0u8; 65_507];
    big[0] = 42;
    transport.submit(NetworkRequest::UdpSend {
        request_id: 3,
        socket_id: 30,
        endpoint: localhost(port),
        data: big,
    });
    let send = collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpSend { request_id: 3, .. }),
        Duration::from_secs(3),
    );
    match send {
        NetworkCompletion::UdpSend {
            request_id: 3,
            result: Ok(()),
        } => {
            assert_eq!(server_thread.join().unwrap(), Some(65_507));
            transport.submit(NetworkRequest::UdpRecv {
                request_id: 4,
                socket_id: 30,
                max_len: 65_536,
            });
            let recv = collect.wait_one(
                &mut transport,
                |c| matches!(c, NetworkCompletion::UdpRecv { request_id: 4, .. }),
                Duration::from_secs(3),
            );
            match recv {
                NetworkCompletion::UdpRecv {
                    request_id: 4,
                    result: Ok(datagram),
                } => {
                    assert_eq!(datagram.source, localhost(port));
                    assert_eq!(datagram.data.len(), 65_507);
                    assert_eq!(datagram.data[0], 42);
                }
                other => panic!("unexpected max-payload recv completion: {other:?}"),
            }
        }
        NetworkCompletion::UdpSend {
            request_id: 3,
            result: Err(NetError::MessageTooLarge),
        } => {
            // Host OS UDP maxdgram can be lower than the protocol maximum
            // (macOS default 9216); the OS EMSGSIZE is mapped explicitly.
            assert_eq!(server_thread.join().unwrap(), None);
        }
        other => panic!("unexpected max-payload send completion: {other:?}"),
    }
    transport.submit(NetworkRequest::UdpClose {
        request_id: 5,
        socket_id: 30,
    });
    collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Close { request_id: 5 }),
        Duration::from_secs(2),
    );
}

fn free_udp_port(host: &str) -> Option<u16> {
    let socket = UdpSocket::bind((host, 0)).ok()?;
    Some(socket.local_addr().ok()?.port())
}

#[test]
fn udp_transport_bind_serves_arbitrary_sources_and_learned_replies() {
    let port = free_udp_port("127.0.0.1").expect("bind IPv4 loopback UDP probe");
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), port)
        .unwrap();
    let mut transport = UdpTransport::new(policy.clone());
    let mut collect = Collect::new();
    // Invalid/denied bind requests fail closed without creating a socket.
    for (request_id, endpoint) in [
        (90, localhost(port.wrapping_add(1).max(1))),
        (91, NetworkEndpoint::new(NetIp::V4([0, 0, 0, 0]), port)),
        (92, NetworkEndpoint::new(NetIp::V4([127, 0, 0, 1]), 0)),
        (
            93,
            NetworkEndpoint::new(
                NetIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
                port,
            ),
        ),
        (94, v6_loopback(port)),
    ] {
        transport.submit(NetworkRequest::UdpBind {
            request_id,
            socket_id: 40,
            endpoint,
        });
        assert_eq!(
            collect.wait_one(
                &mut transport,
                |c| matches!(c, NetworkCompletion::UdpBind { request_id: r, .. } if *r == request_id),
                Duration::from_secs(2),
            ),
            NetworkCompletion::UdpBind {
                request_id,
                result: Err(NetError::Denied),
            }
        );
    }
    // Outbound-only or TCP-inbound policies do not authorize UDP bind.
    let outbound_only = NetworkPolicy::new()
        .allow_udp("127.0.0.1".parse().unwrap(), port)
        .unwrap();
    let mut denied = UdpTransport::new(outbound_only);
    denied.submit(NetworkRequest::UdpBind {
        request_id: 1,
        socket_id: 40,
        endpoint: localhost(port),
    });
    assert_eq!(
        Collect::new().wait_one(
            &mut denied,
            |c| matches!(c, NetworkCompletion::UdpBind { request_id: 1, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpBind {
            request_id: 1,
            result: Err(NetError::Denied),
        }
    );

    transport.submit(NetworkRequest::UdpBind {
        request_id: 1,
        socket_id: 10,
        endpoint: localhost(port),
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpBind { request_id: 1, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpBind {
            request_id: 1,
            result: Ok(()),
        }
    );
    // Duplicate live bind (same transport new socket id, or separate transport)
    // maps EADDRINUSE and never enables reuse sharing.
    transport.submit(NetworkRequest::UdpBind {
        request_id: 2,
        socket_id: 11,
        endpoint: localhost(port),
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpBind { request_id: 2, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpBind {
            request_id: 2,
            result: Err(NetError::AddrInUse),
        }
    );
    let mut second = UdpTransport::new(policy.clone());
    second.submit(NetworkRequest::UdpBind {
        request_id: 3,
        socket_id: 12,
        endpoint: localhost(port),
    });
    assert_eq!(
        Collect::new().wait_one(
            &mut second,
            |c| matches!(c, NetworkCompletion::UdpBind { request_id: 3, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpBind {
            request_id: 3,
            result: Err(NetError::AddrInUse),
        }
    );
    second.submit(NetworkRequest::UdpClose {
        request_id: 4,
        socket_id: 12,
    });
    Collect::new().wait_one(
        &mut second,
        |c| matches!(c, NetworkCompletion::Close { request_id: 4 }),
        Duration::from_secs(2),
    );

    // Arbitrary client ports (not in the outbound policy) are received and
    // learned, allowing a reply from the bound endpoint.
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 5,
        socket_id: 10,
        max_len: 64,
    });
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let client_port = client.local_addr().unwrap().port();
    client.send_to(b"hello", ("127.0.0.1", port)).unwrap();
    let source = match collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::UdpRecv { request_id: 5, .. }),
        Duration::from_secs(2),
    ) {
        NetworkCompletion::UdpRecv {
            request_id: 5,
            result: Ok(datagram),
        } => {
            assert_eq!(datagram.source, localhost(client_port));
            assert_eq!(datagram.data, b"hello");
            datagram.source
        }
        other => panic!("unexpected bind recv completion {other:?}"),
    };
    transport.submit(NetworkRequest::UdpSend {
        request_id: 6,
        socket_id: 10,
        endpoint: source,
        data: b"reply".to_vec(),
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpSend { request_id: 6, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpSend {
            request_id: 6,
            result: Ok(()),
        }
    );
    let mut buf = [0u8; 32];
    let (n, from) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"reply");
    assert_eq!(from, std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    // Unlearned arbitrary destination remains denied without outbound policy.
    transport.submit(NetworkRequest::UdpSend {
        request_id: 7,
        socket_id: 10,
        endpoint: localhost(client_port.wrapping_add(1).max(1)),
        data: b"no".to_vec(),
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpSend { request_id: 7, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpSend {
            request_id: 7,
            result: Err(NetError::Denied),
        }
    );
    transport.submit(NetworkRequest::UdpClose {
        request_id: 8,
        socket_id: 10,
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Close { request_id: 8 }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Close { request_id: 8 }
    );
    // Port is released after close and can be rebound.
    transport.submit(NetworkRequest::UdpBind {
        request_id: 9,
        socket_id: 10,
        endpoint: localhost(port),
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpBind { request_id: 9, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpBind {
            request_id: 9,
            result: Ok(()),
        }
    );
    transport.submit(NetworkRequest::UdpClose {
        request_id: 10,
        socket_id: 10,
    });
    collect.wait_one(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Close { request_id: 10 }),
        Duration::from_secs(2),
    );
    client.send_to(b"after-close", ("127.0.0.1", port)).unwrap();
}

#[test]
fn udp_transport_bind_route_wrong_protocol_and_ipv6() {
    // HostTransport routes UdpBind to the UDP transport.
    let port = free_udp_port("127.0.0.1").expect("bind IPv4 loopback UDP probe");
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), port)
        .unwrap();
    let mut host = HostTransport::new(policy.clone(), Duration::from_secs(2));
    let mut collect = Collect::new();
    host.submit(NetworkRequest::UdpBind {
        request_id: 1,
        socket_id: 5,
        endpoint: localhost(port),
    });
    assert_eq!(
        collect.wait_one(
            &mut host,
            |c| matches!(c, NetworkCompletion::UdpBind { request_id: 1, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpBind {
            request_id: 1,
            result: Ok(()),
        }
    );
    host.submit(NetworkRequest::UdpClose {
        request_id: 2,
        socket_id: 5,
    });
    collect.wait_one(
        &mut host,
        |c| matches!(c, NetworkCompletion::Close { request_id: 2 }),
        Duration::from_secs(2),
    );
    // TcpTransport fails closed on a UdpBind request.
    let mut tcp = TcpTransport::new(policy, Duration::from_secs(2));
    tcp.submit(NetworkRequest::UdpBind {
        request_id: 3,
        socket_id: 6,
        endpoint: localhost(port),
    });
    assert_eq!(
        Collect::new().wait_one(
            &mut tcp,
            |c| matches!(c, NetworkCompletion::UdpBind { request_id: 3, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpBind {
            request_id: 3,
            result: Err(NetError::Other),
        }
    );

    // IPv6 concrete listener binds v6only and serves ::1 clients when available.
    let Some(port6) = free_udp_port("::1") else {
        return;
    };
    let policy6 = NetworkPolicy::new()
        .allow_udp_inbound("::1".parse().unwrap(), port6)
        .unwrap();
    let mut transport6 = UdpTransport::new(policy6);
    let mut c6 = Collect::new();
    transport6.submit(NetworkRequest::UdpBind {
        request_id: 1,
        socket_id: 7,
        endpoint: v6_loopback(port6),
    });
    assert_eq!(
        c6.wait_one(
            &mut transport6,
            |c| matches!(c, NetworkCompletion::UdpBind { request_id: 1, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpBind {
            request_id: 1,
            result: Ok(()),
        }
    );
    transport6.submit(NetworkRequest::UdpRecv {
        request_id: 2,
        socket_id: 7,
        max_len: 64,
    });
    let client = UdpSocket::bind("[::1]:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let client_port = client.local_addr().unwrap().port();
    client.send_to(b"v6", ("::1", port6)).unwrap();
    let source = match c6.wait_one(
        &mut transport6,
        |c| matches!(c, NetworkCompletion::UdpRecv { request_id: 2, .. }),
        Duration::from_secs(2),
    ) {
        NetworkCompletion::UdpRecv {
            request_id: 2,
            result: Ok(datagram),
        } => {
            assert_eq!(datagram.source, v6_loopback(client_port));
            assert_eq!(datagram.data, b"v6");
            datagram.source
        }
        other => panic!("unexpected ipv6 bind recv completion {other:?}"),
    };
    transport6.submit(NetworkRequest::UdpSend {
        request_id: 3,
        socket_id: 7,
        endpoint: source,
        data: b"ok".to_vec(),
    });
    assert_eq!(
        c6.wait_one(
            &mut transport6,
            |c| matches!(c, NetworkCompletion::UdpSend { request_id: 3, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpSend {
            request_id: 3,
            result: Ok(()),
        }
    );
    let mut buf = [0u8; 8];
    let (n, from) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"ok");
    assert_eq!(
        from,
        format!("[::1]:{port6}")
            .parse::<std::net::SocketAddr>()
            .unwrap()
    );
    transport6.submit(NetworkRequest::UdpClose {
        request_id: 4,
        socket_id: 7,
    });
    c6.wait_one(
        &mut transport6,
        |c| matches!(c, NetworkCompletion::Close { request_id: 4 }),
        Duration::from_secs(2),
    );
}

#[test]
fn udp_transport_bind_learns_128_peers_fifo_without_reorder_on_duplicate() {
    let port = free_udp_port("127.0.0.1").expect("bind IPv4 loopback UDP probe");
    let policy = NetworkPolicy::new()
        .allow_udp_inbound("127.0.0.1".parse().unwrap(), port)
        .unwrap();
    let mut transport = UdpTransport::new(policy);
    let mut collect = Collect::new();
    transport.submit(NetworkRequest::UdpBind {
        request_id: 1,
        socket_id: 50,
        endpoint: localhost(port),
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpBind { request_id: 1, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpBind {
            request_id: 1,
            result: Ok(()),
        }
    );
    let mut clients = Vec::new();
    let mut client_ports = Vec::new();
    for index in 0..129u64 {
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_port = client.local_addr().unwrap().port();
        client.send_to(b"d", ("127.0.0.1", port)).unwrap();
        transport.submit(NetworkRequest::UdpRecv {
            request_id: 100 + index,
            socket_id: 50,
            max_len: 8,
        });
        match collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpRecv { request_id, .. } if *request_id == 100 + index),
            Duration::from_secs(2),
        ) {
            NetworkCompletion::UdpRecv {
                request_id,
                result: Ok(datagram),
            } => {
                assert_eq!(request_id, 100 + index);
                assert_eq!(datagram.source, localhost(client_port));
                assert_eq!(datagram.data, b"d");
            }
            other => panic!("unexpected recv completion {other:?}"),
        }
        clients.push(client);
        client_ports.push(client_port);
    }
    // 129 unique sources evict only the oldest (index 0).
    transport.submit(NetworkRequest::UdpSend {
        request_id: 300,
        socket_id: 50,
        endpoint: localhost(client_ports[0]),
        data: b"x".to_vec(),
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(
                c,
                NetworkCompletion::UdpSend {
                    request_id: 300,
                    ..
                }
            ),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpSend {
            request_id: 300,
            result: Err(NetError::Denied),
        }
    );
    // A duplicate from the oldest retained source does not reorder it; a new
    // 129th source therefore evicts index 1 next, not index 2.
    clients[1].send_to(b"d", ("127.0.0.1", port)).unwrap();
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 200,
        socket_id: 50,
        max_len: 8,
    });
    match collect.wait_one(
        &mut transport,
        |c| {
            matches!(
                c,
                NetworkCompletion::UdpRecv {
                    request_id: 200,
                    ..
                }
            )
        },
        Duration::from_secs(2),
    ) {
        NetworkCompletion::UdpRecv {
            result: Ok(datagram),
            ..
        } => assert_eq!(datagram.source, localhost(client_ports[1])),
        other => panic!("unexpected recv completion {other:?}"),
    }
    let newest = UdpSocket::bind("127.0.0.1:0").unwrap();
    let newest_port = newest.local_addr().unwrap().port();
    newest.send_to(b"d", ("127.0.0.1", port)).unwrap();
    transport.submit(NetworkRequest::UdpRecv {
        request_id: 201,
        socket_id: 50,
        max_len: 8,
    });
    match collect.wait_one(
        &mut transport,
        |c| {
            matches!(
                c,
                NetworkCompletion::UdpRecv {
                    request_id: 201,
                    ..
                }
            )
        },
        Duration::from_secs(2),
    ) {
        NetworkCompletion::UdpRecv {
            result: Ok(datagram),
            ..
        } => assert_eq!(datagram.source, localhost(newest_port)),
        other => panic!("unexpected recv completion {other:?}"),
    }
    transport.submit(NetworkRequest::UdpSend {
        request_id: 301,
        socket_id: 50,
        endpoint: localhost(client_ports[1]),
        data: b"x".to_vec(),
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(
                c,
                NetworkCompletion::UdpSend {
                    request_id: 301,
                    ..
                }
            ),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpSend {
            request_id: 301,
            result: Err(NetError::Denied),
        }
    );
    transport.submit(NetworkRequest::UdpSend {
        request_id: 302,
        socket_id: 50,
        endpoint: localhost(client_ports[2]),
        data: b"x".to_vec(),
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(
                c,
                NetworkCompletion::UdpSend {
                    request_id: 302,
                    ..
                }
            ),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpSend {
            request_id: 302,
            result: Ok(()),
        }
    );
    transport.submit(NetworkRequest::UdpClose {
        request_id: 303,
        socket_id: 50,
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Close { request_id: 303 }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Close { request_id: 303 }
    );
    drop(newest);
    drop(clients);
    drop(transport);
}

#[test]
fn udp_transport_rejects_duplicate_live_socket_ids_without_replacing_them() {
    let mut transport = UdpTransport::new(policy_v4(8080));
    let mut collect = Collect::new();
    transport.submit(NetworkRequest::UdpOpen {
        request_id: 1,
        socket_id: 10,
        family: NetDomain::Ipv4,
        v6only: false,
    });
    assert!(matches!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpOpen { request_id: 1, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpOpen {
            request_id: 1,
            result: Ok(_)
        }
    ));
    transport.submit(NetworkRequest::UdpOpen {
        request_id: 2,
        socket_id: 10,
        family: NetDomain::Ipv4,
        v6only: false,
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::UdpOpen { request_id: 2, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::UdpOpen {
            request_id: 2,
            result: Err(NetError::Other)
        }
    );
    // The original socket remains live and closes cleanly.
    transport.submit(NetworkRequest::UdpClose {
        request_id: 3,
        socket_id: 10,
    });
    assert_eq!(
        collect.wait_one(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Close { request_id: 3 }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Close { request_id: 3 }
    );
}
