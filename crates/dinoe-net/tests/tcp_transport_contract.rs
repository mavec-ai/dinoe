use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use dinoe_core::{NetError, NetworkCompletion, NetworkEndpoint, NetworkPolicy, NetworkRequest};
use dinoe_net::{NetworkTransport, TcpTransport};

fn policy_for(port: u16) -> NetworkPolicy {
    NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), port)
        .unwrap()
}

fn localhost(port: u16) -> NetworkEndpoint {
    NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), port)
}

fn wait_for(
    transport: &mut TcpTransport,
    predicate: impl Fn(&NetworkCompletion) -> bool,
    timeout: Duration,
) -> NetworkCompletion {
    let deadline = Instant::now() + timeout;
    loop {
        let ready = transport.poll(Duration::from_millis(5));
        if let Some(found) = ready.into_iter().find(&predicate) {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for transport completion"
        );
    }
}

#[test]
fn tcp_transport_connect_send_recv_shutdown_and_close_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, peer) = listener.accept().unwrap();
        accepted_tx.send(peer).unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        stream.write_all(b"world").unwrap();
        // Wait for client shutdown/close: read until EOF.
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    });
    let mut transport = TcpTransport::new(policy_for(port), Duration::from_secs(2));
    assert_eq!(transport.policy().len(), 1);
    transport.submit(NetworkRequest::Connect {
        request_id: 1,
        socket_id: 7,
        endpoint: localhost(port),
        nodelay: true,
        keepalive: false,
    });
    let connect = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Connect { request_id: 1, .. }),
        Duration::from_secs(2),
    );
    match connect {
        NetworkCompletion::Connect {
            request_id: 1,
            result: Ok(local),
        } => {
            assert!(matches!(local.ip, dinoe_core::NetIp::V4([127, 0, 0, 1])));
            assert_ne!(local.port, 0);
        }
        other => panic!("unexpected connect completion: {other:?}"),
    }
    transport.submit(NetworkRequest::Send {
        request_id: 2,
        socket_id: 7,
        data: b"hello".to_vec(),
    });
    let send = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Send { request_id: 2, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        send,
        NetworkCompletion::Send {
            request_id: 2,
            result: Ok(5)
        }
    );
    // Poll for the read complete; data may arrive in a later progress tick.
    transport.submit(NetworkRequest::Recv {
        request_id: 3,
        socket_id: 7,
        max_len: 16,
    });
    let recv = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Recv { request_id: 3, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        recv,
        NetworkCompletion::Recv {
            request_id: 3,
            result: Ok(Some(b"world".to_vec()))
        }
    );
    // Half-close write; server observes EOF and closes, then Recv returns EOF.
    transport.submit(NetworkRequest::ShutdownWrite {
        request_id: 5,
        socket_id: 7,
    });
    let shutdown = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::ShutdownWrite { request_id: 5, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        shutdown,
        NetworkCompletion::ShutdownWrite {
            request_id: 5,
            result: Ok(())
        }
    );
    transport.submit(NetworkRequest::Recv {
        request_id: 4,
        socket_id: 7,
        max_len: 16,
    });
    let eof = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Recv { request_id: 4, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        eof,
        NetworkCompletion::Recv {
            request_id: 4,
            result: Ok(None)
        }
    );
    transport.submit(NetworkRequest::Close {
        request_id: 6,
        socket_id: 7,
    });
    let close = transport.poll(Duration::ZERO);
    assert_eq!(close, vec![NetworkCompletion::Close { request_id: 6 }]);
    assert!(accepted_rx.recv_timeout(Duration::from_secs(2)).is_ok());
    server.join().unwrap();
}

#[test]
fn tcp_transport_denied_policy_never_opens_connection() {
    let mut transport = TcpTransport::new(NetworkPolicy::new(), Duration::from_secs(2));
    transport.submit(NetworkRequest::Connect {
        request_id: 1,
        socket_id: 1,
        endpoint: localhost(8080),
        nodelay: false,
        keepalive: false,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::Connect {
            request_id: 1,
            result: Err(NetError::Denied)
        }]
    );
    assert!(transport.policy().is_empty());
}

#[test]
fn tcp_transport_connection_refused_maps_to_refused() {
    // Reserve an ephemeral port then close the listener so connect is refused.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut transport = TcpTransport::new(policy_for(port), Duration::from_secs(2));
    transport.submit(NetworkRequest::Connect {
        request_id: 11,
        socket_id: 3,
        endpoint: localhost(port),
        nodelay: false,
        keepalive: false,
    });
    let completion = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Connect { request_id: 11, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        completion,
        NetworkCompletion::Connect {
            request_id: 11,
            result: Err(NetError::Refused)
        }
    );
}

#[test]
fn tcp_transport_close_cancels_pending_recv_and_closes_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut stream = stream;
        ready_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(2));
        // Client Close must close the connection; read observes EOF/reset.
        let mut buf = [0u8; 1];
        let _ = stream.read(&mut buf);
    });
    let mut transport = TcpTransport::new(policy_for(port), Duration::from_secs(2));
    transport.submit(NetworkRequest::Connect {
        request_id: 1,
        socket_id: 9,
        endpoint: localhost(port),
        nodelay: true,
        keepalive: false,
    });
    let _ = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Connect { request_id: 1, .. }),
        Duration::from_secs(2),
    );
    ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    transport.submit(NetworkRequest::Recv {
        request_id: 2,
        socket_id: 9,
        max_len: 8,
    });
    assert!(transport.poll(Duration::ZERO).is_empty(), "recv is pending");
    transport.submit(NetworkRequest::Close {
        request_id: 3,
        socket_id: 9,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::Close { request_id: 3 }]
    );
    release_tx.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn tcp_transport_ipv6_loopback_when_available() {
    let listener = match TcpListener::bind("[::1]:0") {
        Ok(listener) => listener,
        Err(_) => return,
    };
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"v6");
        stream.write_all(b"v6").unwrap();
    });
    let policy = NetworkPolicy::new()
        .allow_tcp("::1".parse().unwrap(), port)
        .unwrap();
    let mut transport = TcpTransport::new(policy, Duration::from_secs(2));
    let endpoint = NetworkEndpoint::from_ip("::1".parse().unwrap(), port);
    assert!(matches!(endpoint.ip, dinoe_core::NetIp::V6(_)));
    transport.submit(NetworkRequest::Connect {
        request_id: 1,
        socket_id: 4,
        endpoint,
        nodelay: false,
        keepalive: false,
    });
    let connect = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Connect { request_id: 1, .. }),
        Duration::from_secs(2),
    );
    match connect {
        NetworkCompletion::Connect {
            result: Ok(local), ..
        } => assert!(matches!(local.ip, dinoe_core::NetIp::V6(_))),
        other => panic!("unexpected IPv6 connect: {other:?}"),
    }
    transport.submit(NetworkRequest::Send {
        request_id: 2,
        socket_id: 4,
        data: b"v6".to_vec(),
    });
    let send = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Send { request_id: 2, .. }),
        Duration::from_secs(2),
    );
    assert!(matches!(
        send,
        NetworkCompletion::Send { result: Ok(2), .. }
    ));
    transport.submit(NetworkRequest::Recv {
        request_id: 3,
        socket_id: 4,
        max_len: 8,
    });
    let recv = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::Recv { request_id: 3, .. }),
        Duration::from_secs(2),
    );
    assert_eq!(
        recv,
        NetworkCompletion::Recv {
            request_id: 3,
            result: Ok(Some(b"v6".to_vec()))
        }
    );
    transport.submit(NetworkRequest::Close {
        request_id: 4,
        socket_id: 4,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::Close { request_id: 4 }]
    );
    server.join().unwrap();
}

#[test]
fn tcp_transport_rejects_invalid_destination_without_host_socket() {
    let policy = NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), 1)
        .unwrap();
    let mut transport = TcpTransport::new(policy, Duration::from_millis(200));
    // Simulate a malformed/untrusted request bypassing the kernel policy.
    transport.submit(NetworkRequest::Connect {
        request_id: 1,
        socket_id: 9,
        endpoint: NetworkEndpoint::from_ip("0.0.0.0".parse().unwrap(), 1),
        nodelay: false,
        keepalive: false,
    });
    let completion = transport.poll(Duration::ZERO);
    assert_eq!(
        completion,
        vec![NetworkCompletion::Connect {
            request_id: 1,
            result: Err(NetError::Denied),
        }]
    );

    // An allowed loopback endpoint still fails closed if the destination is
    // swapped for an unspecified one before submission.
    transport.submit(NetworkRequest::Connect {
        request_id: 2,
        socket_id: 10,
        endpoint: NetworkEndpoint::new(dinoe_core::NetIp::V6([0; 16]), 1),
        nodelay: false,
        keepalive: false,
    });
    let completion = transport.poll(Duration::ZERO);
    assert_eq!(
        completion,
        vec![NetworkCompletion::Connect {
            request_id: 2,
            result: Err(NetError::Denied),
        }]
    );
}

#[test]
fn tcp_transport_huge_connect_timeout_fails_closed_without_panic() {
    let policy = NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), 1)
        .unwrap();
    let mut transport = TcpTransport::new(policy, Duration::MAX);
    transport.submit(NetworkRequest::Connect {
        request_id: 77,
        socket_id: 5,
        endpoint: NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 1),
        nodelay: false,
        keepalive: false,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::Connect {
            request_id: 77,
            result: Err(NetError::TimedOut),
        }]
    );
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

fn inbound_policy(port: u16) -> NetworkPolicy {
    NetworkPolicy::new()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), port)
        .unwrap()
}

#[test]
fn tcp_transport_listener_accept_data_plane_close_and_duplicate() {
    let port = free_loopback_port();
    let mut transport = TcpTransport::new(inbound_policy(port), Duration::from_secs(2));
    // Policy-denied listener never reaches the OS.
    transport.submit(NetworkRequest::TcpListen {
        request_id: 99,
        socket_id: 99,
        endpoint: localhost(port.wrapping_add(1).max(1)),
        backlog: 4,
        nodelay: false,
        keepalive: false,
        reuseaddr: false,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::TcpListen {
            request_id: 99,
            result: Err(NetError::Denied)
        }]
    );
    transport.submit(NetworkRequest::TcpListen {
        request_id: 1,
        socket_id: 10,
        endpoint: localhost(port),
        backlog: 4,
        nodelay: true,
        keepalive: false,
        reuseaddr: false,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::TcpListen {
            request_id: 1,
            result: Ok(())
        }]
    );
    // A second live listener on the same endpoint maps host EADDRINUSE.
    transport.submit(NetworkRequest::TcpListen {
        request_id: 2,
        socket_id: 12,
        endpoint: localhost(port),
        backlog: 1,
        nodelay: false,
        keepalive: false,
        reuseaddr: false,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::TcpListen {
            request_id: 2,
            result: Err(NetError::AddrInUse)
        }]
    );
    transport.submit(NetworkRequest::TcpAccept {
        request_id: 3,
        socket_id: 10,
        accepted_socket_id: 11,
    });
    assert!(transport.poll(Duration::ZERO).is_empty());
    let client = thread::spawn(move || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        stream.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");
        let mut ok = [0u8; 2];
        stream.read_exact(&mut ok).unwrap();
        assert_eq!(&ok, b"ok");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    });
    let accept = wait_for(
        &mut transport,
        |c| matches!(c, NetworkCompletion::TcpAccept { request_id: 3, .. }),
        Duration::from_secs(2),
    );
    match accept {
        NetworkCompletion::TcpAccept {
            request_id: 3,
            result: Ok(accepted),
        } => {
            assert_eq!(accepted.local, localhost(port));
            assert!(matches!(
                accepted.peer.ip,
                dinoe_core::NetIp::V4([127, 0, 0, 1])
            ));
            assert_ne!(accepted.peer.port, 0);
        }
        other => panic!("unexpected accept completion: {other:?}"),
    }
    transport.submit(NetworkRequest::Send {
        request_id: 4,
        socket_id: 11,
        data: b"pong".to_vec(),
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Send { request_id: 4, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Send {
            request_id: 4,
            result: Ok(4)
        }
    );
    transport.submit(NetworkRequest::Recv {
        request_id: 5,
        socket_id: 11,
        max_len: 8,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Recv { request_id: 5, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Recv {
            request_id: 5,
            result: Ok(Some(b"ping".to_vec()))
        }
    );
    // Closing the listener leaves the accepted child stream active.
    transport.submit(NetworkRequest::Close {
        request_id: 6,
        socket_id: 10,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Close { request_id: 6 }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Close { request_id: 6 }
    );
    transport.submit(NetworkRequest::Send {
        request_id: 7,
        socket_id: 11,
        data: b"ok".to_vec(),
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Send { request_id: 7, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Send {
            request_id: 7,
            result: Ok(2)
        }
    );
    transport.submit(NetworkRequest::ShutdownWrite {
        request_id: 8,
        socket_id: 11,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::ShutdownWrite { request_id: 8, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::ShutdownWrite {
            request_id: 8,
            result: Ok(())
        }
    );
    client.join().unwrap();
    transport.submit(NetworkRequest::Close {
        request_id: 9,
        socket_id: 11,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Close { request_id: 9 }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Close { request_id: 9 }
    );
}

#[test]
fn tcp_transport_listener_close_cancels_pending_accept_and_releases_port() {
    let port = free_loopback_port();
    let mut transport = TcpTransport::new(inbound_policy(port), Duration::from_secs(2));
    transport.submit(NetworkRequest::TcpListen {
        request_id: 1,
        socket_id: 20,
        endpoint: localhost(port),
        backlog: 2,
        nodelay: false,
        keepalive: false,
        reuseaddr: true,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::TcpListen {
            request_id: 1,
            result: Ok(())
        }]
    );
    transport.submit(NetworkRequest::TcpAccept {
        request_id: 2,
        socket_id: 20,
        accepted_socket_id: 21,
    });
    assert!(transport.poll(Duration::ZERO).is_empty());
    transport.submit(NetworkRequest::Close {
        request_id: 3,
        socket_id: 20,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::Close { request_id: 3 }]
    );
    // Pending accept was cancelled and the listening port is immediately reusable.
    assert!(transport.poll(Duration::from_millis(10)).is_empty());
    let rebound = TcpListener::bind(("127.0.0.1", port));
    assert!(rebound.is_ok(), "listener port not released after close");
}

#[test]
fn tcp_transport_listener_rejects_invalid_requests_and_ipv6_loopback() {
    let port = free_loopback_port();
    let mut transport = TcpTransport::new(inbound_policy(port), Duration::from_secs(2));
    let bad_requests = vec![
        NetworkRequest::TcpListen {
            request_id: 1,
            socket_id: 1,
            endpoint: NetworkEndpoint::from_ip("0.0.0.0".parse().unwrap(), port),
            backlog: 1,
            nodelay: false,
            keepalive: false,
            reuseaddr: false,
        },
        NetworkRequest::TcpListen {
            request_id: 2,
            socket_id: 1,
            endpoint: NetworkEndpoint::from_ip("127.0.0.1".parse().unwrap(), 0),
            backlog: 1,
            nodelay: false,
            keepalive: false,
            reuseaddr: false,
        },
        NetworkRequest::TcpListen {
            request_id: 3,
            socket_id: 1,
            endpoint: localhost(port),
            backlog: 128,
            nodelay: false,
            keepalive: false,
            reuseaddr: false,
        },
        NetworkRequest::TcpListen {
            request_id: 4,
            socket_id: 1,
            endpoint: NetworkEndpoint::new(
                dinoe_core::NetIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
                port,
            ),
            backlog: 1,
            nodelay: false,
            keepalive: false,
            reuseaddr: false,
        },
    ];
    for request in bad_requests {
        let request_id = request.request_id();
        transport.submit(request);
        assert_eq!(
            transport.poll(Duration::ZERO),
            vec![NetworkCompletion::TcpListen {
                request_id,
                result: Err(NetError::Denied)
            }]
        );
    }
    transport.submit(NetworkRequest::TcpAccept {
        request_id: 5,
        socket_id: 999,
        accepted_socket_id: 1000,
    });
    transport.submit(NetworkRequest::TcpAccept {
        request_id: 6,
        socket_id: 10,
        accepted_socket_id: 10,
    });
    let completions = transport.poll(Duration::ZERO);
    assert_eq!(completions.len(), 2);
    assert!(completions.iter().all(|c| matches!(
        c,
        NetworkCompletion::TcpAccept {
            result: Err(NetError::Other),
            ..
        }
    )));

    // IPv6 single-stack loopback listener when the host supports it.
    let Ok(probe) = TcpListener::bind("[::1]:0") else {
        return;
    };
    let port6 = probe.local_addr().unwrap().port();
    drop(probe);
    let policy = NetworkPolicy::new()
        .allow_tcp_inbound("::1".parse().unwrap(), port6)
        .unwrap();
    let mut transport6 = TcpTransport::new(policy, Duration::from_secs(2));
    transport6.submit(NetworkRequest::TcpListen {
        request_id: 1,
        socket_id: 30,
        endpoint: NetworkEndpoint::from_ip("::1".parse().unwrap(), port6),
        backlog: 2,
        nodelay: false,
        keepalive: false,
        reuseaddr: false,
    });
    assert_eq!(
        transport6.poll(Duration::ZERO),
        vec![NetworkCompletion::TcpListen {
            request_id: 1,
            result: Ok(())
        }]
    );
    transport6.submit(NetworkRequest::TcpAccept {
        request_id: 2,
        socket_id: 30,
        accepted_socket_id: 31,
    });
    let client = thread::spawn(move || {
        let _stream = TcpStream::connect(("::1", port6)).unwrap();
        thread::sleep(Duration::from_millis(50));
    });
    let accept = wait_for(
        &mut transport6,
        |c| matches!(c, NetworkCompletion::TcpAccept { request_id: 2, .. }),
        Duration::from_secs(2),
    );
    match accept {
        NetworkCompletion::TcpAccept {
            request_id: 2,
            result: Ok(accepted),
        } => {
            assert!(matches!(accepted.local.ip, dinoe_core::NetIp::V6(_)));
            assert!(matches!(accepted.peer.ip, dinoe_core::NetIp::V6(_)));
            assert_eq!(accepted.local.port, port6);
        }
        other => panic!("unexpected ipv6 accept: {other:?}"),
    }
    client.join().unwrap();
    transport6.submit(NetworkRequest::Close {
        request_id: 3,
        socket_id: 31,
    });
    assert_eq!(
        transport6.poll(Duration::ZERO),
        vec![NetworkCompletion::Close { request_id: 3 }]
    );
    transport6.submit(NetworkRequest::Close {
        request_id: 4,
        socket_id: 30,
    });
    assert_eq!(
        transport6.poll(Duration::ZERO),
        vec![NetworkCompletion::Close { request_id: 4 }]
    );
}

#[test]
fn host_transport_routes_tcp_listeners() {
    let port = free_loopback_port();
    let policy = inbound_policy(port);
    let mut transport = dinoe_net::HostTransport::new(policy.clone(), Duration::from_secs(2));
    assert_eq!(transport.policy(), &policy);
    transport.submit(NetworkRequest::TcpListen {
        request_id: 1,
        socket_id: 40,
        endpoint: localhost(port),
        backlog: 1,
        nodelay: false,
        keepalive: false,
        reuseaddr: false,
    });
    let completions = transport.poll(Duration::ZERO);
    assert_eq!(
        completions,
        vec![NetworkCompletion::TcpListen {
            request_id: 1,
            result: Ok(())
        }]
    );
    transport.submit(NetworkRequest::Close {
        request_id: 2,
        socket_id: 40,
    });
    assert_eq!(
        transport.poll(Duration::ZERO),
        vec![NetworkCompletion::Close { request_id: 2 }]
    );
}

#[test]
fn tcp_transport_wrong_protocol_close_releases_live_socket_and_listener() {
    let connect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let connect_port = connect_listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = connect_listener.accept().unwrap();
        let mut buf = [0u8; 1];
        let _ = stream.read(&mut buf);
    });
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen_port = probe.local_addr().unwrap().port();
    drop(probe);
    let policy = NetworkPolicy::new()
        .allow_tcp("127.0.0.1".parse().unwrap(), connect_port)
        .unwrap()
        .allow_tcp_inbound("127.0.0.1".parse().unwrap(), listen_port)
        .unwrap();
    let mut transport = TcpTransport::new(policy, Duration::from_secs(2));
    transport.submit(NetworkRequest::Connect {
        request_id: 1,
        socket_id: 50,
        endpoint: localhost(connect_port),
        nodelay: false,
        keepalive: false,
    });
    assert!(matches!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Connect { request_id: 1, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Connect {
            request_id: 1,
            result: Ok(_),
        }
    ));
    // Wrong-protocol UdpClose releases the live connection.
    transport.submit(NetworkRequest::UdpClose {
        request_id: 2,
        socket_id: 50,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Close { request_id: 2 }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Close { request_id: 2 }
    );
    server.join().unwrap();
    transport.submit(NetworkRequest::Send {
        request_id: 3,
        socket_id: 50,
        data: b"x".to_vec(),
    });
    assert!(matches!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Send { request_id: 3, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Send {
            request_id: 3,
            result: Err(NetError::Other),
        }
    ));
    // A live listener is removed as well, releasing its port for a new listen.
    transport.submit(NetworkRequest::TcpListen {
        request_id: 4,
        socket_id: 60,
        endpoint: localhost(listen_port),
        backlog: 4,
        nodelay: false,
        keepalive: false,
        reuseaddr: false,
    });
    assert!(matches!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::TcpListen { request_id: 4, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::TcpListen {
            request_id: 4,
            result: Ok(()),
        }
    ));
    transport.submit(NetworkRequest::UdpClose {
        request_id: 5,
        socket_id: 60,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Close { request_id: 5 }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Close { request_id: 5 }
    );
    transport.submit(NetworkRequest::TcpListen {
        request_id: 6,
        socket_id: 61,
        endpoint: localhost(listen_port),
        backlog: 4,
        nodelay: false,
        keepalive: false,
        reuseaddr: false,
    });
    assert!(matches!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::TcpListen { request_id: 6, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::TcpListen {
            request_id: 6,
            result: Ok(()),
        }
    ));
    transport.submit(NetworkRequest::Close {
        request_id: 7,
        socket_id: 61,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Close { request_id: 7 }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Close { request_id: 7 }
    );
}

#[test]
fn tcp_transport_rejects_duplicate_live_socket_ids_without_replacing_them() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").unwrap();
    });
    let mut transport = TcpTransport::new(policy_for(port), Duration::from_secs(2));
    transport.submit(NetworkRequest::Connect {
        request_id: 1,
        socket_id: 7,
        endpoint: localhost(port),
        nodelay: false,
        keepalive: false,
    });
    assert!(matches!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Connect { request_id: 1, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Connect {
            request_id: 1,
            result: Ok(_)
        }
    ));
    // A second connect with the same live socket id fails closed and does not
    // destroy or replace the existing host connection.
    transport.submit(NetworkRequest::Connect {
        request_id: 2,
        socket_id: 7,
        endpoint: localhost(port),
        nodelay: false,
        keepalive: false,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Connect { request_id: 2, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Connect {
            request_id: 2,
            result: Err(NetError::Other)
        }
    );
    transport.submit(NetworkRequest::Send {
        request_id: 3,
        socket_id: 7,
        data: b"ping".to_vec(),
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Send { request_id: 3, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Send {
            request_id: 3,
            result: Ok(4)
        }
    );
    transport.submit(NetworkRequest::Recv {
        request_id: 4,
        socket_id: 7,
        max_len: 4,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Recv { request_id: 4, .. }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Recv {
            request_id: 4,
            result: Ok(Some(b"pong".to_vec()))
        }
    );
    transport.submit(NetworkRequest::Close {
        request_id: 5,
        socket_id: 7,
    });
    assert_eq!(
        wait_for(
            &mut transport,
            |c| matches!(c, NetworkCompletion::Close { request_id: 5 }),
            Duration::from_secs(2),
        ),
        NetworkCompletion::Close { request_id: 5 }
    );
    server.join().unwrap();

    // Duplicate listener socket ids also fail closed and keep the original.
    let listen_port = free_loopback_port();
    let mut inbound = TcpTransport::new(inbound_policy(listen_port), Duration::from_secs(2));
    inbound.submit(NetworkRequest::TcpListen {
        request_id: 10,
        socket_id: 20,
        endpoint: localhost(listen_port),
        backlog: 2,
        nodelay: false,
        keepalive: false,
        reuseaddr: false,
    });
    assert_eq!(
        inbound.poll(Duration::ZERO),
        vec![NetworkCompletion::TcpListen {
            request_id: 10,
            result: Ok(())
        }]
    );
    inbound.submit(NetworkRequest::TcpListen {
        request_id: 11,
        socket_id: 20,
        endpoint: localhost(listen_port),
        backlog: 2,
        nodelay: false,
        keepalive: false,
        reuseaddr: false,
    });
    assert_eq!(
        inbound.poll(Duration::ZERO),
        vec![NetworkCompletion::TcpListen {
            request_id: 11,
            result: Err(NetError::Other)
        }]
    );
    inbound.submit(NetworkRequest::Close {
        request_id: 12,
        socket_id: 20,
    });
    assert_eq!(
        inbound.poll(Duration::ZERO),
        vec![NetworkCompletion::Close { request_id: 12 }]
    );
}
