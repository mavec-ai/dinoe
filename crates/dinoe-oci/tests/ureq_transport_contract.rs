#![cfg(feature = "ureq")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use dinoe_oci::UreqTransport;
use dinoe_oci::registry::{RegistryRequest, RegistryTransport, RegistryTransportError};

fn serve_once(
    response: Vec<u8>,
    delay: Option<Duration>,
) -> (String, mpsc::Receiver<String>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    request.extend_from_slice(&buf[..n]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                    if request.len() > 64 * 1024 {
                        break;
                    }
                }
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&request).into_owned());
        if let Some(delay) = delay {
            thread::sleep(delay);
        }
        let _ = stream.write_all(&response);
        let _ = stream.flush();
    });
    (
        format!("http://{addr}/v2/test/manifests/latest"),
        rx,
        handle,
    )
}

fn http_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn returns_status_headers_body_and_forwards_headers_without_following_redirects() {
    let response = http_response(
        "404 Not Found",
        &[("Content-Type", "application/json"), ("X-Test", "yes")],
        b"missing",
    );
    let (url, rx, handle) = serve_once(response, None);
    let mut transport = UreqTransport::with_timeout(Duration::from_secs(2));
    let result = transport
        .get(&RegistryRequest {
            url: url.clone(),
            headers: vec![
                ("User-Agent".to_string(), "dinoe-test".to_string()),
                ("X-Custom".to_string(), "value".to_string()),
            ],
            max_body: 1024,
        })
        .unwrap();
    assert_eq!(result.status, 404);
    assert_eq!(result.body, b"missing");
    assert!(
        result
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("x-test") && value == "yes")
    );
    let request = rx.recv().unwrap();
    assert!(
        request.starts_with("GET /v2/test/manifests/latest HTTP/1.1"),
        "{request}"
    );
    assert!(
        request.contains("user-agent: dinoe-test") || request.contains("User-Agent: dinoe-test"),
        "{request}"
    );
    assert!(
        request.contains("x-custom: value") || request.contains("X-Custom: value"),
        "{request}"
    );
    handle.join().unwrap();

    let response = http_response("302 Found", &[("Location", "/elsewhere")], b"");
    let (url, _rx, handle) = serve_once(response, None);
    let result = transport
        .get(&RegistryRequest {
            url,
            headers: Vec::new(),
            max_body: 1024,
        })
        .unwrap();
    assert_eq!(result.status, 302);
    assert!(
        result
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("location") && value == "/elsewhere")
    );
    handle.join().unwrap();

    // Unrelated obs-text (non-UTF-8) response headers are preserved lossily
    // instead of failing an otherwise valid request.
    let raw = b"HTTP/1.1 200 OK\r\nX-Opaque: \xff\r\nContent-Length: 2\r\n\r\nok".to_vec();
    let (url, _rx, handle) = serve_once(raw, None);
    let result = transport
        .get(&RegistryRequest {
            url,
            headers: Vec::new(),
            max_body: 1024,
        })
        .unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(result.body, b"ok");
    assert!(result.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("x-opaque") && value.contains('\u{fffd}')
    }));
    handle.join().unwrap();
}

#[test]
fn enforces_body_limit_exactly_and_reports_timeout_and_invalid_url() {
    let body = b"0123456789";
    let response = http_response("200 OK", &[("Content-Type", "text/plain")], body);
    let (url, _rx, handle) = serve_once(response, None);
    let mut transport = UreqTransport::with_timeout(Duration::from_secs(2));
    let result = transport
        .get(&RegistryRequest {
            url,
            headers: Vec::new(),
            max_body: body.len(),
        })
        .unwrap();
    assert_eq!(result.body, body);
    handle.join().unwrap();

    let response = http_response("200 OK", &[], body);
    let (url, _rx, handle) = serve_once(response, None);
    let err = transport
        .get(&RegistryRequest {
            url,
            headers: Vec::new(),
            max_body: body.len() - 1,
        })
        .unwrap_err();
    assert!(
        matches!(err, RegistryTransportError::ResponseTooLarge),
        "{err:?}"
    );
    handle.join().unwrap();

    let response = http_response("200 OK", &[], b"late");
    let (url, _rx, handle) = serve_once(response, Some(Duration::from_millis(250)));
    let mut short = UreqTransport::with_timeout(Duration::from_millis(50));
    let err = short
        .get(&RegistryRequest {
            url,
            headers: Vec::new(),
            max_body: 100,
        })
        .unwrap_err();
    assert!(matches!(err, RegistryTransportError::Other(_)), "{err:?}");
    handle.join().unwrap();

    let err = transport
        .get(&RegistryRequest {
            url: "http://[::1".to_string(),
            headers: Vec::new(),
            max_body: 100,
        })
        .unwrap_err();
    assert!(matches!(err, RegistryTransportError::Other(_)), "{err:?}");
}
