use std::io::{Read, Write};
use std::net::TcpListener;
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
