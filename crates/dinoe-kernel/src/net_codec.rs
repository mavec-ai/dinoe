//! Deterministic binary protocol between the kernel network state machine and
//! a host transport (used by WASM ABI 8 and SDK hosts).
//!
//! All integers are little-endian. Requests:
//!
//! ```text
//! u32 count
//! repeat count:
//!   u8 op (1=Connect, 2=Send, 3=Recv, 4=ShutdownWrite, 5=Close,
//!          6=UdpOpen, 7=UdpSend, 8=UdpRecv, 9=UdpClose,
//!          10=TcpListen, 11=TcpAccept, 12=UdpBind)
//!   u64 request_id
//!   u64 socket_id
//!   Connect: u8 family (4|6), addr bytes (4|16), u16 port, u8 flags (bit0 nodelay, bit1 keepalive)
//!   Send:    u32 len, len bytes (1..=65536)
//!   Recv:    u32 max_len (1..=65536)
//!   ShutdownWrite/Close: no body
//!   UdpOpen: u8 family (4|6), u8 v6only (0|1)
//!   UdpSend: endpoint family/bytes/port, u32 len (0..=65527), len bytes
//!   UdpRecv: u32 max_len (1..=65536)
//!   UdpClose: no body
//!   TcpListen: endpoint family/bytes/port, u16 backlog (0..=127),
//!              u8 flags (bit0 nodelay, bit1 keepalive, bit2 reuseaddr)
//!   TcpAccept: u64 accepted_socket_id (nonzero, != socket_id)
//!   UdpBind: endpoint family/bytes/port (concrete canonical local endpoint)
//! ```
//!
//! Completions (one per blob):
//!
//! ```text
//! u8 tag
//! u64 request_id
//! 1 ConnectDone: u8 family (4|6), addr bytes, u16 port
//! 2 ConnectError / 4 SendError / 7 RecvError / 9 ShutdownError / 12 UdpOpenError /
//!   14 UdpSendError / 16 UdpRecvError / 18 TcpListenError / 20 TcpAcceptError:
//!   u8 error_code, u8 0
//! 3 SendOk: u32 bytes_written (1..=request length)
//! 5 RecvData: u32 len (1..=65536), len bytes
//! 6 RecvEof: u8 0
//! 8 ShutdownDone: u8 0
//! 10 CloseDone: u8 0
//! 11 UdpOpenDone: endpoint family/bytes/port
//! 13 UdpSendDone: u8 0
//! 15 UdpRecvData: endpoint source family/bytes/port, u32 len (0..=65527), len bytes
//! 17 TcpListenDone: u8 0
//! 19 TcpAcceptDone: local endpoint family/bytes/port, peer endpoint family/bytes/port
//! 21 UdpBindDone: u8 0
//! 2 ConnectError / ... / 20 TcpAcceptError / 22 UdpBindError: error body
//! ```

use std::fmt;

use thiserror::Error;

use crate::net::{
    AcceptedConnection, NET_LISTEN_MAX_BACKLOG, NET_MAX_MESSAGE_BYTES, NET_MAX_PENDING_REQUESTS,
    NET_UDP_MAX_PAYLOAD_V6, NetDomain, NetError, NetIp, NetworkCompletion, NetworkEndpoint,
    NetworkRequest, UdpDatagram,
};

/// Worst-case endpoint wire size: family byte + max IPv6 address + port.
const MAX_ENCODED_ENDPOINT_BYTES: usize = 1 + 16 + 2;
/// Maximum encoded request batch size (bounded by request count and payloads).
/// The largest single request is a max-size IPv6 `UdpSend`
/// (`op + ids + endpoint + length + payload`).
pub const MAX_ENCODED_REQUESTS_BYTES: usize = 4 + NET_MAX_PENDING_REQUESTS
    * (1 + 8 + 8 + MAX_ENCODED_ENDPOINT_BYTES + 4 + NET_UDP_MAX_PAYLOAD_V6);
/// Maximum encoded single completion blob size (endpoint + length + payload).
pub const MAX_ENCODED_COMPLETION_BYTES: usize = 1 + 8 + 32 + 4 + NET_MAX_MESSAGE_BYTES;

const OP_CONNECT: u8 = 1;
const OP_SEND: u8 = 2;
const OP_RECV: u8 = 3;
const OP_SHUTDOWN_WRITE: u8 = 4;
const OP_CLOSE: u8 = 5;
const OP_UDP_OPEN: u8 = 6;
const OP_UDP_SEND: u8 = 7;
const OP_UDP_RECV: u8 = 8;
const OP_UDP_CLOSE: u8 = 9;
const OP_TCP_LISTEN: u8 = 10;
const OP_TCP_ACCEPT: u8 = 11;
const OP_UDP_BIND: u8 = 12;

const TAG_CONNECT_DONE: u8 = 1;
const TAG_CONNECT_ERROR: u8 = 2;
const TAG_SEND_OK: u8 = 3;
const TAG_SEND_ERROR: u8 = 4;
const TAG_RECV_DATA: u8 = 5;
const TAG_RECV_EOF: u8 = 6;
const TAG_RECV_ERROR: u8 = 7;
const TAG_SHUTDOWN_DONE: u8 = 8;
const TAG_SHUTDOWN_ERROR: u8 = 9;
const TAG_CLOSE_DONE: u8 = 10;
const TAG_UDP_OPEN_DONE: u8 = 11;
const TAG_UDP_OPEN_ERROR: u8 = 12;
const TAG_UDP_SEND_DONE: u8 = 13;
const TAG_UDP_SEND_ERROR: u8 = 14;
const TAG_UDP_RECV_DATA: u8 = 15;
const TAG_UDP_RECV_ERROR: u8 = 16;
const TAG_TCP_LISTEN_DONE: u8 = 17;
const TAG_TCP_LISTEN_ERROR: u8 = 18;
const TAG_TCP_ACCEPT_DONE: u8 = 19;
const TAG_TCP_ACCEPT_ERROR: u8 = 20;
const TAG_UDP_BIND_DONE: u8 = 21;
const TAG_UDP_BIND_ERROR: u8 = 22;

/// Codec error for malformed/oversized host protocol data.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetCodecError {
    /// Input ended before the declared field/body.
    #[error("truncated network protocol data at offset {0}")]
    Truncated(usize),
    /// Trailing bytes remained after decoding.
    #[error("trailing network protocol bytes at offset {0}")]
    Trailing(usize),
    /// Unknown operation/tag/family/error code/flag.
    #[error("invalid network protocol value: {0}")]
    Invalid(&'static str),
    /// A list/field exceeded its configured bound.
    #[error("network protocol bound exceeded: {0}")]
    TooLarge(&'static str),
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_family(out: &mut Vec<u8>, family: NetDomain) {
    out.push(match family {
        NetDomain::Ipv4 => 4,
        NetDomain::Ipv6 => 6,
    });
}

fn put_endpoint(out: &mut Vec<u8>, endpoint: NetworkEndpoint) {
    match endpoint.ip {
        NetIp::V4(octets) => {
            out.push(4);
            out.extend_from_slice(&octets);
        }
        NetIp::V6(octets) => {
            out.push(6);
            out.extend_from_slice(&octets);
        }
    }
    put_u16(out, endpoint.port);
}

struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], NetCodecError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(NetCodecError::TooLarge("field"))?;
        if end > self.data.len() {
            return Err(NetCodecError::Truncated(self.offset));
        }
        let slice = &self.data[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, NetCodecError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, NetCodecError> {
        let raw: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| NetCodecError::Truncated(self.offset))?;
        Ok(u16::from_le_bytes(raw))
    }

    fn u32(&mut self) -> Result<u32, NetCodecError> {
        let raw: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| NetCodecError::Truncated(self.offset))?;
        Ok(u32::from_le_bytes(raw))
    }

    fn u64(&mut self) -> Result<u64, NetCodecError> {
        let raw: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| NetCodecError::Truncated(self.offset))?;
        Ok(u64::from_le_bytes(raw))
    }

    fn family(&mut self) -> Result<NetDomain, NetCodecError> {
        match self.u8()? {
            4 => Ok(NetDomain::Ipv4),
            6 => Ok(NetDomain::Ipv6),
            _ => Err(NetCodecError::Invalid("address family")),
        }
    }

    fn endpoint(&mut self) -> Result<NetworkEndpoint, NetCodecError> {
        let family = self.u8()?;
        let ip = match family {
            4 => NetIp::V4(
                self.take(4)?
                    .try_into()
                    .map_err(|_| NetCodecError::Truncated(self.offset))?,
            ),
            6 => NetIp::V6(
                self.take(16)?
                    .try_into()
                    .map_err(|_| NetCodecError::Truncated(self.offset))?,
            ),
            _ => return Err(NetCodecError::Invalid("address family")),
        };
        let port = self.u16()?;
        Ok(NetworkEndpoint::new(ip, port))
    }

    fn finish(&self) -> Result<(), NetCodecError> {
        if self.offset == self.data.len() {
            Ok(())
        } else {
            Err(NetCodecError::Trailing(self.offset))
        }
    }
}

/// Encode pending kernel requests deterministically (`request_id` order is the
/// caller's responsibility; kernel maps are ordered by id).
///
/// # Errors
///
/// Returns [`NetCodecError`] if a request contains invalid data or bounds are
/// exceeded.
pub fn encode_requests(requests: &[NetworkRequest]) -> Result<Vec<u8>, NetCodecError> {
    if requests.len() > NET_MAX_PENDING_REQUESTS {
        return Err(NetCodecError::TooLarge("request count"));
    }
    let mut out = Vec::new();
    put_u32(&mut out, requests.len() as u32);
    for request in requests {
        out.push(request.op_code());
        put_u64(&mut out, request.request_id());
        put_u64(&mut out, request.socket_id());
        match request {
            NetworkRequest::Connect {
                endpoint,
                nodelay,
                keepalive,
                ..
            } => {
                let endpoint = endpoint.canonical();
                endpoint
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("connect endpoint"))?;
                put_endpoint(&mut out, endpoint);
                out.push(u8::from(*nodelay) | (u8::from(*keepalive) << 1));
            }
            NetworkRequest::Send { data, .. } => {
                if data.is_empty() {
                    return Err(NetCodecError::Invalid("empty send payload"));
                }
                if data.len() > NET_MAX_MESSAGE_BYTES {
                    return Err(NetCodecError::TooLarge("send payload"));
                }
                put_u32(&mut out, data.len() as u32);
                out.extend_from_slice(data);
            }
            NetworkRequest::Recv { max_len, .. } => {
                if *max_len == 0 || *max_len as usize > NET_MAX_MESSAGE_BYTES {
                    return Err(NetCodecError::TooLarge("recv max_len"));
                }
                put_u32(&mut out, *max_len);
            }
            NetworkRequest::ShutdownWrite { .. }
            | NetworkRequest::Close { .. }
            | NetworkRequest::UdpClose { .. } => {}
            NetworkRequest::UdpBind { endpoint, .. } => {
                if endpoint.canonical() != *endpoint {
                    return Err(NetCodecError::Invalid("udp bind endpoint"));
                }
                endpoint
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("udp bind endpoint"))?;
                put_endpoint(&mut out, *endpoint);
            }
            NetworkRequest::TcpListen {
                endpoint,
                backlog,
                nodelay,
                keepalive,
                reuseaddr,
                ..
            } => {
                if endpoint.canonical() != *endpoint {
                    return Err(NetCodecError::Invalid("tcp listen endpoint"));
                }
                endpoint
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("tcp listen endpoint"))?;
                if *backlog > NET_LISTEN_MAX_BACKLOG {
                    return Err(NetCodecError::TooLarge("tcp listen backlog"));
                }
                put_endpoint(&mut out, *endpoint);
                put_u16(&mut out, *backlog);
                out.push(
                    u8::from(*nodelay) | (u8::from(*keepalive) << 1) | (u8::from(*reuseaddr) << 2),
                );
            }
            NetworkRequest::TcpAccept {
                socket_id,
                accepted_socket_id,
                ..
            } => {
                if *accepted_socket_id == 0 || accepted_socket_id == socket_id {
                    return Err(NetCodecError::Invalid("tcp accepted socket id"));
                }
                put_u64(&mut out, *accepted_socket_id);
            }
            NetworkRequest::UdpOpen { family, v6only, .. } => {
                if *v6only && *family == NetDomain::Ipv4 {
                    return Err(NetCodecError::Invalid("udp v6only"));
                }
                put_family(&mut out, *family);
                out.push(u8::from(*v6only));
            }
            NetworkRequest::UdpSend { endpoint, data, .. } => {
                let endpoint = endpoint.canonical();
                endpoint
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("udp send endpoint"))?;
                if data.len() > NET_MAX_MESSAGE_BYTES
                    || data.len() > endpoint.max_datagram_payload()
                {
                    return Err(NetCodecError::TooLarge("udp send payload"));
                }
                put_endpoint(&mut out, endpoint);
                put_u32(&mut out, data.len() as u32);
                out.extend_from_slice(data);
            }
            NetworkRequest::UdpRecv { max_len, .. } => {
                if *max_len == 0 || *max_len as usize > NET_MAX_MESSAGE_BYTES {
                    return Err(NetCodecError::TooLarge("udp recv max_len"));
                }
                put_u32(&mut out, *max_len);
            }
        }
    }
    Ok(out)
}

fn check_request_batch_len(len: usize) -> Result<(), NetCodecError> {
    if len > MAX_ENCODED_REQUESTS_BYTES {
        return Err(NetCodecError::TooLarge("request batch"));
    }
    Ok(())
}

/// Decode a request batch. Intended for tests/independent hosts; validates all
/// bounds and exact length.
///
/// # Errors
///
/// Returns [`NetCodecError`] for malformed or oversized data.
pub fn decode_requests(bytes: &[u8]) -> Result<Vec<NetworkRequest>, NetCodecError> {
    check_request_batch_len(bytes.len())?;
    let mut r = Reader::new(bytes);
    let count = r.u32()? as usize;
    if count > NET_MAX_PENDING_REQUESTS {
        return Err(NetCodecError::TooLarge("request count"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let op = r.u8()?;
        let request_id = r.u64()?;
        let socket_id = r.u64()?;
        if request_id == 0 || socket_id == 0 {
            return Err(NetCodecError::Invalid("zero request/socket id"));
        }
        let request = match op {
            OP_CONNECT => {
                let endpoint = r.endpoint()?;
                if endpoint.canonical() != endpoint {
                    return Err(NetCodecError::Invalid("connect endpoint"));
                }
                endpoint
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("connect endpoint"))?;
                let flags = r.u8()?;
                if flags & !0x03 != 0 {
                    return Err(NetCodecError::Invalid("connect flags"));
                }
                NetworkRequest::Connect {
                    request_id,
                    socket_id,
                    endpoint,
                    nodelay: flags & 1 != 0,
                    keepalive: flags & 2 != 0,
                }
            }
            OP_SEND => {
                let len = r.u32()? as usize;
                if len == 0 {
                    return Err(NetCodecError::Invalid("empty send payload"));
                }
                if len > NET_MAX_MESSAGE_BYTES {
                    return Err(NetCodecError::TooLarge("send payload"));
                }
                let data = r.take(len)?.to_vec();
                NetworkRequest::Send {
                    request_id,
                    socket_id,
                    data,
                }
            }
            OP_RECV => {
                let max_len = r.u32()?;
                if max_len == 0 || max_len as usize > NET_MAX_MESSAGE_BYTES {
                    return Err(NetCodecError::TooLarge("recv max_len"));
                }
                NetworkRequest::Recv {
                    request_id,
                    socket_id,
                    max_len,
                }
            }
            OP_SHUTDOWN_WRITE => NetworkRequest::ShutdownWrite {
                request_id,
                socket_id,
            },
            OP_CLOSE => NetworkRequest::Close {
                request_id,
                socket_id,
            },
            OP_UDP_OPEN => {
                let family = r.family()?;
                let v6only = r.u8()?;
                if v6only > 1 || (v6only == 1 && family == NetDomain::Ipv4) {
                    return Err(NetCodecError::Invalid("udp v6only"));
                }
                NetworkRequest::UdpOpen {
                    request_id,
                    socket_id,
                    family,
                    v6only: v6only == 1,
                }
            }
            OP_UDP_SEND => {
                let endpoint = r.endpoint()?;
                if endpoint.canonical() != endpoint {
                    return Err(NetCodecError::Invalid("udp send endpoint"));
                }
                endpoint
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("udp send endpoint"))?;
                let len = r.u32()? as usize;
                if len > NET_MAX_MESSAGE_BYTES || len > endpoint.max_datagram_payload() {
                    return Err(NetCodecError::TooLarge("udp send payload"));
                }
                let data = r.take(len)?.to_vec();
                NetworkRequest::UdpSend {
                    request_id,
                    socket_id,
                    endpoint,
                    data,
                }
            }
            OP_UDP_RECV => {
                let max_len = r.u32()?;
                if max_len == 0 || max_len as usize > NET_MAX_MESSAGE_BYTES {
                    return Err(NetCodecError::TooLarge("udp recv max_len"));
                }
                NetworkRequest::UdpRecv {
                    request_id,
                    socket_id,
                    max_len,
                }
            }
            OP_UDP_CLOSE => NetworkRequest::UdpClose {
                request_id,
                socket_id,
            },
            OP_UDP_BIND => {
                let endpoint = r.endpoint()?;
                if endpoint.canonical() != endpoint {
                    return Err(NetCodecError::Invalid("udp bind endpoint"));
                }
                endpoint
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("udp bind endpoint"))?;
                NetworkRequest::UdpBind {
                    request_id,
                    socket_id,
                    endpoint,
                }
            }
            OP_TCP_LISTEN => {
                let endpoint = r.endpoint()?;
                if endpoint.canonical() != endpoint {
                    return Err(NetCodecError::Invalid("tcp listen endpoint"));
                }
                endpoint
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("tcp listen endpoint"))?;
                let backlog = r.u16()?;
                if backlog > NET_LISTEN_MAX_BACKLOG {
                    return Err(NetCodecError::TooLarge("tcp listen backlog"));
                }
                let flags = r.u8()?;
                if flags & !0x07 != 0 {
                    return Err(NetCodecError::Invalid("tcp listen flags"));
                }
                NetworkRequest::TcpListen {
                    request_id,
                    socket_id,
                    endpoint,
                    backlog,
                    nodelay: flags & 1 != 0,
                    keepalive: flags & 2 != 0,
                    reuseaddr: flags & 4 != 0,
                }
            }
            OP_TCP_ACCEPT => {
                let accepted_socket_id = r.u64()?;
                if accepted_socket_id == 0 || accepted_socket_id == socket_id {
                    return Err(NetCodecError::Invalid("tcp accepted socket id"));
                }
                NetworkRequest::TcpAccept {
                    request_id,
                    socket_id,
                    accepted_socket_id,
                }
            }
            _ => return Err(NetCodecError::Invalid("request op")),
        };
        out.push(request);
    }
    r.finish()?;
    Ok(out)
}

fn push_error_body(out: &mut Vec<u8>, error: NetError) {
    out.push(error.code());
    out.push(0);
}

/// Encode one completion blob.
///
/// # Errors
///
/// Returns [`NetCodecError`] for invalid payload sizes/endpoints.
pub fn encode_completion(completion: &NetworkCompletion) -> Result<Vec<u8>, NetCodecError> {
    let mut out = Vec::new();
    match completion {
        NetworkCompletion::Connect { request_id, result } => match result {
            Ok(local) => {
                let local = local.canonical();
                local
                    .validate_local()
                    .map_err(|_| NetCodecError::Invalid("local endpoint"))?;
                out.push(TAG_CONNECT_DONE);
                put_u64(&mut out, *request_id);
                put_endpoint(&mut out, local);
            }
            Err(error) => {
                out.push(TAG_CONNECT_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
        NetworkCompletion::Send { request_id, result } => match result {
            Ok(bytes) => {
                if *bytes == 0 || *bytes as usize > NET_MAX_MESSAGE_BYTES {
                    return Err(NetCodecError::Invalid("send completion length"));
                }
                out.push(TAG_SEND_OK);
                put_u64(&mut out, *request_id);
                put_u32(&mut out, *bytes);
            }
            Err(error) => {
                out.push(TAG_SEND_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
        NetworkCompletion::Recv { request_id, result } => match result {
            Ok(Some(data)) => {
                if data.is_empty() {
                    return Err(NetCodecError::Invalid("empty recv data"));
                }
                if data.len() > NET_MAX_MESSAGE_BYTES {
                    return Err(NetCodecError::TooLarge("recv data"));
                }
                out.push(TAG_RECV_DATA);
                put_u64(&mut out, *request_id);
                put_u32(&mut out, data.len() as u32);
                out.extend_from_slice(data);
            }
            Ok(None) => {
                out.push(TAG_RECV_EOF);
                put_u64(&mut out, *request_id);
                out.push(0);
            }
            Err(error) => {
                out.push(TAG_RECV_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
        NetworkCompletion::ShutdownWrite { request_id, result } => match result {
            Ok(()) => {
                out.push(TAG_SHUTDOWN_DONE);
                put_u64(&mut out, *request_id);
                out.push(0);
            }
            Err(error) => {
                out.push(TAG_SHUTDOWN_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
        NetworkCompletion::Close { request_id } => {
            out.push(TAG_CLOSE_DONE);
            put_u64(&mut out, *request_id);
            out.push(0);
        }
        NetworkCompletion::UdpOpen { request_id, result } => match result {
            Ok(local) => {
                let local = local.canonical();
                local
                    .validate_udp_local()
                    .map_err(|_| NetCodecError::Invalid("udp local endpoint"))?;
                out.push(TAG_UDP_OPEN_DONE);
                put_u64(&mut out, *request_id);
                put_endpoint(&mut out, local);
            }
            Err(error) => {
                out.push(TAG_UDP_OPEN_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
        NetworkCompletion::UdpSend { request_id, result } => match result {
            Ok(()) => {
                out.push(TAG_UDP_SEND_DONE);
                put_u64(&mut out, *request_id);
                out.push(0);
            }
            Err(error) => {
                out.push(TAG_UDP_SEND_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
        NetworkCompletion::UdpRecv { request_id, result } => match result {
            Ok(datagram) => {
                let source = datagram.source.canonical();
                source
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("udp source endpoint"))?;
                if datagram.data.len() > NET_MAX_MESSAGE_BYTES
                    || datagram.data.len() > source.max_datagram_payload()
                {
                    return Err(NetCodecError::TooLarge("udp recv data"));
                }
                out.push(TAG_UDP_RECV_DATA);
                put_u64(&mut out, *request_id);
                put_endpoint(&mut out, source);
                put_u32(&mut out, datagram.data.len() as u32);
                out.extend_from_slice(&datagram.data);
            }
            Err(error) => {
                out.push(TAG_UDP_RECV_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
        NetworkCompletion::UdpBind { request_id, result } => match result {
            Ok(()) => {
                out.push(TAG_UDP_BIND_DONE);
                put_u64(&mut out, *request_id);
                out.push(0);
            }
            Err(error) => {
                out.push(TAG_UDP_BIND_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
        NetworkCompletion::TcpListen { request_id, result } => match result {
            Ok(()) => {
                out.push(TAG_TCP_LISTEN_DONE);
                put_u64(&mut out, *request_id);
                out.push(0);
            }
            Err(error) => {
                out.push(TAG_TCP_LISTEN_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
        NetworkCompletion::TcpAccept { request_id, result } => match result {
            Ok(accepted) => {
                let local = accepted.local;
                let peer = accepted.peer;
                if local.canonical() != local || peer.canonical() != peer {
                    return Err(NetCodecError::Invalid("tcp accept endpoint"));
                }
                local
                    .validate_remote()
                    .map_err(|_| NetCodecError::Invalid("tcp accept local endpoint"))?;
                peer.validate_remote()
                    .map_err(|_| NetCodecError::Invalid("tcp accept peer endpoint"))?;
                if !matches!(
                    (local.ip, peer.ip),
                    (NetIp::V4(_), NetIp::V4(_)) | (NetIp::V6(_), NetIp::V6(_))
                ) {
                    return Err(NetCodecError::Invalid("tcp accept endpoint family"));
                }
                out.push(TAG_TCP_ACCEPT_DONE);
                put_u64(&mut out, *request_id);
                put_endpoint(&mut out, local);
                put_endpoint(&mut out, peer);
            }
            Err(error) => {
                out.push(TAG_TCP_ACCEPT_ERROR);
                put_u64(&mut out, *request_id);
                push_error_body(&mut out, *error);
            }
        },
    }
    Ok(out)
}

fn read_error(r: &mut Reader<'_>) -> Result<NetError, NetCodecError> {
    let code = r.u8()?;
    let reserved = r.u8()?;
    if reserved != 0 {
        return Err(NetCodecError::Invalid("error reserved byte"));
    }
    NetError::from_code(code).ok_or(NetCodecError::Invalid("network error code"))
}

/// Decode one completion blob (no trailing bytes accepted).
///
/// # Errors
///
/// Returns [`NetCodecError`] for malformed or oversized host data.
pub fn decode_completion(bytes: &[u8]) -> Result<NetworkCompletion, NetCodecError> {
    if bytes.len() > MAX_ENCODED_COMPLETION_BYTES {
        return Err(NetCodecError::TooLarge("completion"));
    }
    let mut r = Reader::new(bytes);
    let tag = r.u8()?;
    let request_id = r.u64()?;
    if request_id == 0 {
        return Err(NetCodecError::Invalid("zero request id"));
    }
    let completion = match tag {
        TAG_CONNECT_DONE => {
            let local = r.endpoint()?;
            if local.canonical() != local {
                return Err(NetCodecError::Invalid("local endpoint"));
            }
            local
                .validate_local()
                .map_err(|_| NetCodecError::Invalid("local endpoint"))?;
            NetworkCompletion::Connect {
                request_id,
                result: Ok(local),
            }
        }
        TAG_CONNECT_ERROR => NetworkCompletion::Connect {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        TAG_SEND_OK => {
            let bytes = r.u32()?;
            if bytes == 0 || bytes as usize > NET_MAX_MESSAGE_BYTES {
                return Err(NetCodecError::Invalid("send completion length"));
            }
            NetworkCompletion::Send {
                request_id,
                result: Ok(bytes),
            }
        }
        TAG_SEND_ERROR => NetworkCompletion::Send {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        TAG_RECV_DATA => {
            let len = r.u32()? as usize;
            if len == 0 {
                return Err(NetCodecError::Invalid("empty recv data"));
            }
            if len > NET_MAX_MESSAGE_BYTES {
                return Err(NetCodecError::TooLarge("recv data"));
            }
            let data = r.take(len)?.to_vec();
            NetworkCompletion::Recv {
                request_id,
                result: Ok(Some(data)),
            }
        }
        TAG_RECV_EOF => {
            if r.u8()? != 0 {
                return Err(NetCodecError::Invalid("eof reserved byte"));
            }
            NetworkCompletion::Recv {
                request_id,
                result: Ok(None),
            }
        }
        TAG_RECV_ERROR => NetworkCompletion::Recv {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        TAG_SHUTDOWN_DONE => {
            if r.u8()? != 0 {
                return Err(NetCodecError::Invalid("shutdown reserved byte"));
            }
            NetworkCompletion::ShutdownWrite {
                request_id,
                result: Ok(()),
            }
        }
        TAG_SHUTDOWN_ERROR => NetworkCompletion::ShutdownWrite {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        TAG_CLOSE_DONE => {
            if r.u8()? != 0 {
                return Err(NetCodecError::Invalid("close reserved byte"));
            }
            NetworkCompletion::Close { request_id }
        }
        TAG_UDP_OPEN_DONE => {
            let local = r.endpoint()?;
            if local.canonical() != local {
                return Err(NetCodecError::Invalid("udp local endpoint"));
            }
            local
                .validate_udp_local()
                .map_err(|_| NetCodecError::Invalid("udp local endpoint"))?;
            NetworkCompletion::UdpOpen {
                request_id,
                result: Ok(local),
            }
        }
        TAG_UDP_OPEN_ERROR => NetworkCompletion::UdpOpen {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        TAG_UDP_SEND_DONE => {
            if r.u8()? != 0 {
                return Err(NetCodecError::Invalid("udp send reserved byte"));
            }
            NetworkCompletion::UdpSend {
                request_id,
                result: Ok(()),
            }
        }
        TAG_UDP_SEND_ERROR => NetworkCompletion::UdpSend {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        TAG_UDP_RECV_DATA => {
            let source = r.endpoint()?;
            if source.canonical() != source {
                return Err(NetCodecError::Invalid("udp source endpoint"));
            }
            source
                .validate_remote()
                .map_err(|_| NetCodecError::Invalid("udp source endpoint"))?;
            let len = r.u32()? as usize;
            if len > NET_MAX_MESSAGE_BYTES || len > source.max_datagram_payload() {
                return Err(NetCodecError::TooLarge("udp recv data"));
            }
            let data = r.take(len)?.to_vec();
            NetworkCompletion::UdpRecv {
                request_id,
                result: Ok(UdpDatagram { source, data }),
            }
        }
        TAG_UDP_RECV_ERROR => NetworkCompletion::UdpRecv {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        TAG_UDP_BIND_DONE => {
            if r.u8()? != 0 {
                return Err(NetCodecError::Invalid("udp bind reserved byte"));
            }
            NetworkCompletion::UdpBind {
                request_id,
                result: Ok(()),
            }
        }
        TAG_UDP_BIND_ERROR => NetworkCompletion::UdpBind {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        TAG_TCP_LISTEN_DONE => {
            if r.u8()? != 0 {
                return Err(NetCodecError::Invalid("tcp listen reserved byte"));
            }
            NetworkCompletion::TcpListen {
                request_id,
                result: Ok(()),
            }
        }
        TAG_TCP_LISTEN_ERROR => NetworkCompletion::TcpListen {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        TAG_TCP_ACCEPT_DONE => {
            let local = r.endpoint()?;
            let peer = r.endpoint()?;
            if local.canonical() != local || peer.canonical() != peer {
                return Err(NetCodecError::Invalid("tcp accept endpoint"));
            }
            local
                .validate_remote()
                .map_err(|_| NetCodecError::Invalid("tcp accept local endpoint"))?;
            peer.validate_remote()
                .map_err(|_| NetCodecError::Invalid("tcp accept peer endpoint"))?;
            if !matches!(
                (local.ip, peer.ip),
                (NetIp::V4(_), NetIp::V4(_)) | (NetIp::V6(_), NetIp::V6(_))
            ) {
                return Err(NetCodecError::Invalid("tcp accept endpoint family"));
            }
            NetworkCompletion::TcpAccept {
                request_id,
                result: Ok(AcceptedConnection { local, peer }),
            }
        }
        TAG_TCP_ACCEPT_ERROR => NetworkCompletion::TcpAccept {
            request_id,
            result: Err(read_error(&mut r)?),
        },
        _ => return Err(NetCodecError::Invalid("completion tag")),
    };
    r.finish()?;
    Ok(completion)
}

impl fmt::Display for NetworkEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            NetIp::V4(octets) => write!(
                f,
                "{}.{}.{}.{}:{}",
                octets[0], octets[1], octets[2], octets[3], self.port
            ),
            NetIp::V6(_) => write!(f, "[{}]:{}", self.ip.to_ip(), self.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::NetIp;

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> NetworkEndpoint {
        NetworkEndpoint::new(NetIp::V4([a, b, c, d]), port)
    }

    fn v6_lo(port: u16) -> NetworkEndpoint {
        let mut octets = [0u8; 16];
        octets[15] = 1;
        NetworkEndpoint::new(NetIp::V6(octets), port)
    }

    fn all_requests() -> Vec<NetworkRequest> {
        vec![
            NetworkRequest::Connect {
                request_id: 1,
                socket_id: 2,
                endpoint: v4(127, 0, 0, 1, 8080),
                nodelay: true,
                keepalive: false,
            },
            NetworkRequest::Send {
                request_id: 3,
                socket_id: 2,
                data: b"hello".to_vec(),
            },
            NetworkRequest::Recv {
                request_id: 4,
                socket_id: 2,
                max_len: 4096,
            },
            NetworkRequest::ShutdownWrite {
                request_id: 5,
                socket_id: 2,
            },
            NetworkRequest::Close {
                request_id: 6,
                socket_id: 2,
            },
            NetworkRequest::UdpOpen {
                request_id: 7,
                socket_id: 3,
                family: NetDomain::Ipv4,
                v6only: false,
            },
            NetworkRequest::UdpOpen {
                request_id: 8,
                socket_id: 4,
                family: NetDomain::Ipv6,
                v6only: true,
            },
            NetworkRequest::UdpSend {
                request_id: 9,
                socket_id: 3,
                endpoint: v4(127, 0, 0, 1, 53),
                data: Vec::new(),
            },
            NetworkRequest::UdpSend {
                request_id: 10,
                socket_id: 4,
                endpoint: v6_lo(53),
                data: b"dns".to_vec(),
            },
            NetworkRequest::UdpRecv {
                request_id: 11,
                socket_id: 3,
                max_len: 65536,
            },
            NetworkRequest::UdpClose {
                request_id: 12,
                socket_id: 3,
            },
            NetworkRequest::TcpListen {
                request_id: 13,
                socket_id: 5,
                endpoint: v4(127, 0, 0, 1, 8080),
                backlog: 7,
                nodelay: true,
                keepalive: false,
                reuseaddr: true,
            },
            NetworkRequest::TcpListen {
                request_id: 14,
                socket_id: 6,
                endpoint: v6_lo(8443),
                backlog: 127,
                nodelay: false,
                keepalive: true,
                reuseaddr: false,
            },
            NetworkRequest::TcpAccept {
                request_id: 15,
                socket_id: 5,
                accepted_socket_id: 7,
            },
            NetworkRequest::UdpBind {
                request_id: 16,
                socket_id: 8,
                endpoint: v4(127, 0, 0, 1, 5353),
            },
            NetworkRequest::UdpBind {
                request_id: 17,
                socket_id: 9,
                endpoint: v6_lo(5354),
            },
        ]
    }

    fn all_completions() -> Vec<NetworkCompletion> {
        vec![
            NetworkCompletion::Connect {
                request_id: 1,
                result: Ok(v6_lo(50000)),
            },
            NetworkCompletion::Connect {
                request_id: 2,
                result: Err(NetError::Refused),
            },
            NetworkCompletion::Send {
                request_id: 3,
                result: Ok(5),
            },
            NetworkCompletion::Send {
                request_id: 4,
                result: Err(NetError::Reset),
            },
            NetworkCompletion::Recv {
                request_id: 5,
                result: Ok(Some(vec![1, 2, 3])),
            },
            NetworkCompletion::Recv {
                request_id: 6,
                result: Ok(None),
            },
            NetworkCompletion::Recv {
                request_id: 7,
                result: Err(NetError::TimedOut),
            },
            NetworkCompletion::ShutdownWrite {
                request_id: 8,
                result: Ok(()),
            },
            NetworkCompletion::ShutdownWrite {
                request_id: 9,
                result: Err(NetError::Other),
            },
            NetworkCompletion::Close { request_id: 10 },
            NetworkCompletion::UdpOpen {
                request_id: 11,
                result: Ok(v4(0, 0, 0, 0, 40000)),
            },
            NetworkCompletion::UdpOpen {
                request_id: 12,
                result: Err(NetError::Denied),
            },
            NetworkCompletion::UdpSend {
                request_id: 13,
                result: Ok(()),
            },
            NetworkCompletion::UdpSend {
                request_id: 14,
                result: Err(NetError::MessageTooLarge),
            },
            NetworkCompletion::UdpRecv {
                request_id: 15,
                result: Ok(UdpDatagram {
                    source: v4(127, 0, 0, 1, 53),
                    data: Vec::new(),
                }),
            },
            NetworkCompletion::UdpRecv {
                request_id: 16,
                result: Ok(UdpDatagram {
                    source: v6_lo(53),
                    data: vec![9, 8],
                }),
            },
            NetworkCompletion::UdpRecv {
                request_id: 17,
                result: Err(NetError::Reset),
            },
            NetworkCompletion::TcpListen {
                request_id: 18,
                result: Ok(()),
            },
            NetworkCompletion::TcpListen {
                request_id: 19,
                result: Err(NetError::AddrInUse),
            },
            NetworkCompletion::TcpAccept {
                request_id: 20,
                result: Ok(AcceptedConnection {
                    local: v4(127, 0, 0, 1, 8080),
                    peer: v4(127, 0, 0, 1, 50123),
                }),
            },
            NetworkCompletion::TcpAccept {
                request_id: 21,
                result: Ok(AcceptedConnection {
                    local: v6_lo(8443),
                    peer: v6_lo(50124),
                }),
            },
            NetworkCompletion::TcpAccept {
                request_id: 22,
                result: Err(NetError::Aborted),
            },
            NetworkCompletion::UdpBind {
                request_id: 23,
                result: Ok(()),
            },
            NetworkCompletion::UdpBind {
                request_id: 24,
                result: Err(NetError::AddrInUse),
            },
        ]
    }

    #[test]
    fn requests_roundtrip_and_exact_connect_encoding() {
        let requests = all_requests();
        let encoded = encode_requests(&requests).unwrap();
        assert_eq!(decode_requests(&encoded).unwrap(), requests);
        let connect = encode_requests(&[requests[0].clone()]).unwrap();
        assert_eq!(
            connect,
            vec![
                1, 0, 0, 0, // count
                1, // connect
                1, 0, 0, 0, 0, 0, 0, 0, // request id
                2, 0, 0, 0, 0, 0, 0, 0, // socket id
                4, 127, 0, 0, 1, // family + ip
                0x90, 0x1f, // port 8080 LE u16
                1,    // nodelay
            ]
        );
    }

    #[test]
    fn completions_roundtrip() {
        for completion in all_completions() {
            let encoded = encode_completion(&completion).unwrap();
            assert_eq!(decode_completion(&encoded).unwrap(), completion);
        }
        let close = encode_completion(&NetworkCompletion::Close { request_id: 9 }).unwrap();
        assert_eq!(close, vec![10, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
        let udp_open = encode_requests(&[NetworkRequest::UdpOpen {
            request_id: 1,
            socket_id: 2,
            family: NetDomain::Ipv6,
            v6only: true,
        }])
        .unwrap();
        assert_eq!(
            udp_open,
            vec![
                1, 0, 0, 0, // count
                6, // UdpOpen
                1, 0, 0, 0, 0, 0, 0, 0, // request id
                2, 0, 0, 0, 0, 0, 0, 0, // socket id
                6, 1, // family IPv6, v6only
            ]
        );
        let udp_send = encode_completion(&NetworkCompletion::UdpSend {
            request_id: 3,
            result: Ok(()),
        })
        .unwrap();
        assert_eq!(udp_send, vec![13, 3, 0, 0, 0, 0, 0, 0, 0, 0]);
        let udp_empty = encode_completion(&NetworkCompletion::UdpRecv {
            request_id: 4,
            result: Ok(UdpDatagram {
                source: v4(127, 0, 0, 1, 53),
                data: Vec::new(),
            }),
        })
        .unwrap();
        assert_eq!(
            udp_empty,
            vec![
                15, 4, 0, 0, 0, 0, 0, 0, 0, // tag + id
                4, 127, 0, 0, 1, 53, 0, // source endpoint (port 53 LE)
                0, 0, 0, 0, // zero-length data
            ]
        );
    }

    #[test]
    fn codec_rejects_malformed_requests() {
        assert_eq!(decode_requests(&[]), Err(NetCodecError::Truncated(0)));
        assert_eq!(decode_requests(&[0; 4]), Ok(Vec::new()));
        assert_eq!(decode_requests(&[0; 5]), Err(NetCodecError::Trailing(4)));
        let too_many = (NET_MAX_PENDING_REQUESTS as u32 + 1).to_le_bytes();
        assert_eq!(
            decode_requests(&too_many),
            Err(NetCodecError::TooLarge("request count"))
        );
        // Zero ids, bad op, bad family, bad flags, zero send, oversized recv.
        let mut zero_id = vec![1, 0, 0, 0, 4];
        zero_id.extend_from_slice(&[0u8; 16]);
        assert_eq!(
            decode_requests(&zero_id),
            Err(NetCodecError::Invalid("zero request/socket id"))
        );
        let mut bad_op = vec![1, 0, 0, 0, 99];
        bad_op.extend_from_slice(&[1u8; 16]);
        assert_eq!(
            decode_requests(&bad_op),
            Err(NetCodecError::Invalid("request op"))
        );
        let mut connect = vec![1, 0, 0, 0, OP_CONNECT];
        connect.extend_from_slice(&[1u8; 16]);
        connect.push(4);
        connect.extend_from_slice(&[1, 2, 3, 4]);
        connect.extend_from_slice(&80u16.to_le_bytes());
        connect.push(0x04);
        assert_eq!(
            decode_requests(&connect),
            Err(NetCodecError::Invalid("connect flags"))
        );
        let mut send0 = vec![1, 0, 0, 0, OP_SEND];
        send0.extend_from_slice(&[1u8; 16]);
        send0.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_requests(&send0),
            Err(NetCodecError::Invalid("empty send payload"))
        );
        let mut recv0 = vec![1, 0, 0, 0, OP_RECV];
        recv0.extend_from_slice(&[1u8; 16]);
        recv0.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_requests(&recv0),
            Err(NetCodecError::TooLarge("recv max_len"))
        );
        let mut recvbig = vec![1, 0, 0, 0, OP_RECV];
        recvbig.extend_from_slice(&[1u8; 16]);
        recvbig.extend_from_slice(&(NET_MAX_MESSAGE_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            decode_requests(&recvbig),
            Err(NetCodecError::TooLarge("recv max_len"))
        );
        // Invalid mapped/remote endpoint in a connect request.
        let mut bad_ep = vec![1, 0, 0, 0, OP_CONNECT];
        bad_ep.extend_from_slice(&[1u8; 16]);
        bad_ep.push(4);
        bad_ep.extend_from_slice(&[0, 0, 0, 0]);
        bad_ep.extend_from_slice(&80u16.to_le_bytes());
        bad_ep.push(0);
        assert_eq!(
            decode_requests(&bad_ep),
            Err(NetCodecError::Invalid("connect endpoint"))
        );
        // UDP request validation: family/v6only, payload bounds/canonicality.
        let mut udp_bad_family = vec![1, 0, 0, 0, OP_UDP_OPEN];
        udp_bad_family.extend_from_slice(&[1u8; 16]);
        udp_bad_family.extend_from_slice(&[5, 0]);
        assert_eq!(
            decode_requests(&udp_bad_family),
            Err(NetCodecError::Invalid("address family"))
        );
        let mut udp_v4_v6only = vec![1, 0, 0, 0, OP_UDP_OPEN];
        udp_v4_v6only.extend_from_slice(&[1u8; 16]);
        udp_v4_v6only.extend_from_slice(&[4, 1]);
        assert_eq!(
            decode_requests(&udp_v4_v6only),
            Err(NetCodecError::Invalid("udp v6only"))
        );
        let mut udp_v6only_flag = vec![1, 0, 0, 0, OP_UDP_OPEN];
        udp_v6only_flag.extend_from_slice(&[1u8; 16]);
        udp_v6only_flag.extend_from_slice(&[6, 2]);
        assert_eq!(
            decode_requests(&udp_v6only_flag),
            Err(NetCodecError::Invalid("udp v6only"))
        );
        let mut udp_send_big = vec![1, 0, 0, 0, OP_UDP_SEND];
        udp_send_big.extend_from_slice(&[1u8; 16]);
        udp_send_big.push(4);
        udp_send_big.extend_from_slice(&[127, 0, 0, 1]);
        udp_send_big.extend_from_slice(&53u16.to_le_bytes());
        udp_send_big.extend_from_slice(&65508u32.to_le_bytes());
        assert_eq!(
            decode_requests(&udp_send_big),
            Err(NetCodecError::TooLarge("udp send payload"))
        );
        let mut udp_send_unspec = vec![1, 0, 0, 0, OP_UDP_SEND];
        udp_send_unspec.extend_from_slice(&[1u8; 16]);
        udp_send_unspec.push(4);
        udp_send_unspec.extend_from_slice(&[0, 0, 0, 0]);
        udp_send_unspec.extend_from_slice(&53u16.to_le_bytes());
        udp_send_unspec.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_requests(&udp_send_unspec),
            Err(NetCodecError::Invalid("udp send endpoint"))
        );
        let mut udp_recv0 = vec![1, 0, 0, 0, OP_UDP_RECV];
        udp_recv0.extend_from_slice(&[1u8; 16]);
        udp_recv0.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_requests(&udp_recv0),
            Err(NetCodecError::TooLarge("udp recv max_len"))
        );
        let mut udp_recvbig = vec![1, 0, 0, 0, OP_UDP_RECV];
        udp_recvbig.extend_from_slice(&[1u8; 16]);
        udp_recvbig.extend_from_slice(&(NET_MAX_MESSAGE_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            decode_requests(&udp_recvbig),
            Err(NetCodecError::TooLarge("udp recv max_len"))
        );
    }

    #[test]
    fn codec_rejects_malformed_completions() {
        assert_eq!(decode_completion(&[]), Err(NetCodecError::Truncated(0)));
        let mut bad_tag = vec![99];
        bad_tag.extend_from_slice(&[1u8; 8]);
        assert_eq!(
            decode_completion(&bad_tag),
            Err(NetCodecError::Invalid("completion tag"))
        );
        let mut zero = vec![TAG_CLOSE_DONE];
        zero.extend_from_slice(&[0u8; 9]);
        assert_eq!(
            decode_completion(&zero),
            Err(NetCodecError::Invalid("zero request id"))
        );
        let mut bad_err = vec![TAG_SEND_ERROR];
        bad_err.extend_from_slice(&[1u8; 8]);
        bad_err.extend_from_slice(&[14, 0]);
        assert_eq!(
            decode_completion(&bad_err),
            Err(NetCodecError::Invalid("network error code"))
        );
        let mut addr_in_use = vec![TAG_TCP_LISTEN_ERROR];
        addr_in_use.extend_from_slice(&1u64.to_le_bytes());
        addr_in_use.extend_from_slice(&[13, 0]);
        assert_eq!(
            decode_completion(&addr_in_use),
            Ok(NetworkCompletion::TcpListen {
                request_id: 1,
                result: Err(NetError::AddrInUse),
            })
        );
        let mut reserved = vec![TAG_RECV_EOF];
        reserved.extend_from_slice(&[1u8; 8]);
        reserved.push(1);
        assert_eq!(
            decode_completion(&reserved),
            Err(NetCodecError::Invalid("eof reserved byte"))
        );
        let mut empty_recv = vec![TAG_RECV_DATA];
        empty_recv.extend_from_slice(&[1u8; 8]);
        empty_recv.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_completion(&empty_recv),
            Err(NetCodecError::Invalid("empty recv data"))
        );
        let mut big_recv = vec![TAG_RECV_DATA];
        big_recv.extend_from_slice(&[1u8; 8]);
        big_recv.extend_from_slice(&(NET_MAX_MESSAGE_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            decode_completion(&big_recv),
            Err(NetCodecError::TooLarge("recv data"))
        );
        let mut trailing = vec![TAG_CLOSE_DONE];
        trailing.extend_from_slice(&[1u8; 8]);
        trailing.extend_from_slice(&[0, 7]);
        assert_eq!(
            decode_completion(&trailing),
            Err(NetCodecError::Trailing(10))
        );
        let mut bad_local = vec![TAG_CONNECT_DONE];
        bad_local.extend_from_slice(&[1u8; 8]);
        bad_local.push(4);
        bad_local.extend_from_slice(&[0, 0, 0, 0]);
        bad_local.extend_from_slice(&50000u16.to_le_bytes());
        assert_eq!(
            decode_completion(&bad_local),
            Err(NetCodecError::Invalid("local endpoint"))
        );
        // UDP completion tags: reserved byte, invalid source/local, size/family.
        let mut udp_send_reserved = vec![TAG_UDP_SEND_DONE];
        udp_send_reserved.extend_from_slice(&[1u8; 8]);
        udp_send_reserved.push(1);
        assert_eq!(
            decode_completion(&udp_send_reserved),
            Err(NetCodecError::Invalid("udp send reserved byte"))
        );
        let mut udp_local_unspec = vec![TAG_UDP_OPEN_DONE];
        udp_local_unspec.extend_from_slice(&1u64.to_le_bytes());
        udp_local_unspec.push(4);
        udp_local_unspec.extend_from_slice(&[0, 0, 0, 0]);
        udp_local_unspec.extend_from_slice(&40000u16.to_le_bytes());
        assert_eq!(
            decode_completion(&udp_local_unspec),
            Ok(NetworkCompletion::UdpOpen {
                request_id: 1,
                result: Ok(v4(0, 0, 0, 0, 40000)),
            })
        );
        let mut udp_local_zero = vec![TAG_UDP_OPEN_DONE];
        udp_local_zero.extend_from_slice(&1u64.to_le_bytes());
        udp_local_zero.push(4);
        udp_local_zero.extend_from_slice(&[127, 0, 0, 1]);
        udp_local_zero.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            decode_completion(&udp_local_zero),
            Err(NetCodecError::Invalid("udp local endpoint"))
        );
        let mut udp_source_mapped = vec![TAG_UDP_RECV_DATA];
        udp_source_mapped.extend_from_slice(&[1u8; 8]);
        udp_source_mapped.push(6);
        udp_source_mapped
            .extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
        udp_source_mapped.extend_from_slice(&53u16.to_le_bytes());
        udp_source_mapped.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_completion(&udp_source_mapped),
            Err(NetCodecError::Invalid("udp source endpoint"))
        );
        let mut udp_source_big = vec![TAG_UDP_RECV_DATA];
        udp_source_big.extend_from_slice(&[1u8; 8]);
        udp_source_big.push(4);
        udp_source_big.extend_from_slice(&[127, 0, 0, 1]);
        udp_source_big.extend_from_slice(&53u16.to_le_bytes());
        udp_source_big.extend_from_slice(&65508u32.to_le_bytes());
        assert_eq!(
            decode_completion(&udp_source_big),
            Err(NetCodecError::TooLarge("udp recv data"))
        );
    }

    #[test]
    fn tcp_listener_requests_and_completions_roundtrip_and_reject_malformed() {
        let listen = NetworkRequest::TcpListen {
            request_id: 1,
            socket_id: 2,
            endpoint: v4(127, 0, 0, 1, 8080),
            backlog: 7,
            nodelay: true,
            keepalive: false,
            reuseaddr: true,
        };
        let encoded = encode_requests(std::slice::from_ref(&listen)).unwrap();
        assert_eq!(
            encoded,
            vec![
                1, 0, 0, 0,  // count
                10, // TcpListen
                1, 0, 0, 0, 0, 0, 0, 0, // request id
                2, 0, 0, 0, 0, 0, 0, 0, // socket id
                4, 127, 0, 0, 1, // family + IPv4
                0x90, 0x1f, // port 8080 LE u16
                7, 0,    // backlog u16 LE
                0x05, // nodelay | reuseaddr
            ]
        );
        assert_eq!(decode_requests(&encoded).unwrap(), vec![listen]);

        let accept = NetworkRequest::TcpAccept {
            request_id: 3,
            socket_id: 2,
            accepted_socket_id: 4,
        };
        let encoded = encode_requests(std::slice::from_ref(&accept)).unwrap();
        assert_eq!(
            encoded,
            vec![
                1, 0, 0, 0,  // count
                11, // TcpAccept
                3, 0, 0, 0, 0, 0, 0, 0, // request id
                2, 0, 0, 0, 0, 0, 0, 0, // listener socket id
                4, 0, 0, 0, 0, 0, 0, 0, // accepted child id
            ]
        );
        assert_eq!(decode_requests(&encoded).unwrap(), vec![accept]);

        let done = encode_completion(&NetworkCompletion::TcpListen {
            request_id: 5,
            result: Ok(()),
        })
        .unwrap();
        assert_eq!(done, vec![17, 5, 0, 0, 0, 0, 0, 0, 0, 0]);
        let accept_done = encode_completion(&NetworkCompletion::TcpAccept {
            request_id: 6,
            result: Ok(AcceptedConnection {
                local: v4(127, 0, 0, 1, 8080),
                peer: v4(127, 0, 0, 1, 50000),
            }),
        })
        .unwrap();
        assert_eq!(
            decode_completion(&accept_done).unwrap(),
            NetworkCompletion::TcpAccept {
                request_id: 6,
                result: Ok(AcceptedConnection {
                    local: v4(127, 0, 0, 1, 8080),
                    peer: v4(127, 0, 0, 1, 50000),
                }),
            }
        );
        assert_eq!(accept_done[0], TAG_TCP_ACCEPT_DONE);

        let listen_bytes = encode_requests(&[NetworkRequest::TcpListen {
            request_id: 1,
            socket_id: 2,
            endpoint: v4(127, 0, 0, 1, 8080),
            backlog: 7,
            nodelay: false,
            keepalive: false,
            reuseaddr: false,
        }])
        .unwrap();
        let header_len = 4 + 1 + 16 + 1 + 4 + 2;
        let decode_bad = |bytes: Vec<u8>| decode_requests(&bytes);
        // backlog 128 -> TooLarge
        let mut b = listen_bytes.clone();
        b[header_len..header_len + 2].copy_from_slice(&128u16.to_le_bytes());
        assert_eq!(
            decode_bad(b),
            Err(NetCodecError::TooLarge("tcp listen backlog"))
        );
        // unsupported flag bit
        let mut b = listen_bytes.clone();
        b[header_len + 2] = 0x08;
        assert_eq!(
            decode_bad(b),
            Err(NetCodecError::Invalid("tcp listen flags"))
        );
        // trailing byte
        let mut b = listen_bytes.clone();
        b.push(0);
        assert_eq!(
            decode_bad(b),
            Err(NetCodecError::Trailing(listen_bytes.len()))
        );
        // wildcard endpoint
        let mut b = listen_bytes.clone();
        b[4 + 1 + 16 + 1..4 + 1 + 16 + 1 + 4].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            decode_bad(b),
            Err(NetCodecError::Invalid("tcp listen endpoint"))
        );
        // mapped IPv6 endpoint
        let mut b = vec![1, 0, 0, 0, OP_TCP_LISTEN];
        b.extend_from_slice(&[1u8; 16]);
        b.push(6);
        b.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
        b.extend_from_slice(&80u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.push(0);
        assert_eq!(
            decode_bad(b),
            Err(NetCodecError::Invalid("tcp listen endpoint"))
        );
        // port 0 endpoint
        let mut b = listen_bytes.clone();
        b[4 + 1 + 16 + 1 + 4..4 + 1 + 16 + 1 + 4 + 2].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            decode_bad(b),
            Err(NetCodecError::Invalid("tcp listen endpoint"))
        );
        // TcpAccept zero/distinct id checks and trailing
        let accept_bytes = encode_requests(&[NetworkRequest::TcpAccept {
            request_id: 3,
            socket_id: 2,
            accepted_socket_id: 4,
        }])
        .unwrap();
        let mut b = accept_bytes.clone();
        b[4 + 1 + 16..4 + 1 + 16 + 8].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            decode_bad(b),
            Err(NetCodecError::Invalid("tcp accepted socket id"))
        );
        let mut b = accept_bytes.clone();
        b[4 + 1 + 16..4 + 1 + 16 + 8].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(
            decode_bad(b),
            Err(NetCodecError::Invalid("tcp accepted socket id"))
        );
        let mut b = accept_bytes.clone();
        b.push(0);
        assert_eq!(
            decode_bad(b),
            Err(NetCodecError::Trailing(accept_bytes.len()))
        );

        // Malformed completions: reserved byte, wrong family, invalid endpoints,
        // bad error codes, trailing bytes.
        let mut b = vec![TAG_TCP_LISTEN_DONE];
        b.extend_from_slice(&1u64.to_le_bytes());
        b.push(1);
        assert_eq!(
            decode_completion(&b),
            Err(NetCodecError::Invalid("tcp listen reserved byte"))
        );
        let mut b = vec![TAG_TCP_ACCEPT_DONE];
        b.extend_from_slice(&1u64.to_le_bytes());
        b.push(4);
        b.extend_from_slice(&[127, 0, 0, 1]);
        b.extend_from_slice(&8080u16.to_le_bytes());
        b.push(6);
        b.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        b.extend_from_slice(&50000u16.to_le_bytes());
        assert_eq!(
            decode_completion(&b),
            Err(NetCodecError::Invalid("tcp accept endpoint family"))
        );
        let mut b = vec![TAG_TCP_ACCEPT_DONE];
        b.extend_from_slice(&1u64.to_le_bytes());
        b.push(4);
        b.extend_from_slice(&[0, 0, 0, 0]);
        b.extend_from_slice(&8080u16.to_le_bytes());
        b.push(4);
        b.extend_from_slice(&[127, 0, 0, 1]);
        b.extend_from_slice(&50000u16.to_le_bytes());
        assert_eq!(
            decode_completion(&b),
            Err(NetCodecError::Invalid("tcp accept local endpoint"))
        );
        let mut b = vec![TAG_TCP_ACCEPT_ERROR];
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&[0, 0]);
        assert_eq!(
            decode_completion(&b),
            Err(NetCodecError::Invalid("network error code"))
        );
        let mut b = vec![TAG_TCP_ACCEPT_ERROR];
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&[14, 0]);
        assert_eq!(
            decode_completion(&b),
            Err(NetCodecError::Invalid("network error code"))
        );
        let mut b = vec![TAG_TCP_LISTEN_ERROR];
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&[13, 1]);
        assert_eq!(
            decode_completion(&b),
            Err(NetCodecError::Invalid("error reserved byte"))
        );
        let mut b = vec![TAG_TCP_LISTEN_DONE];
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&[0, 7]);
        assert_eq!(decode_completion(&b), Err(NetCodecError::Trailing(10)));
    }

    #[test]
    fn decode_rejects_noncanonical_mapped_endpoints() {
        let mut request = Vec::new();
        put_u32(&mut request, 1);
        request.push(OP_CONNECT);
        put_u64(&mut request, 1);
        put_u64(&mut request, 2);
        request.push(6);
        request.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
        put_u16(&mut request, 8080);
        request.push(0);
        assert_eq!(
            decode_requests(&request),
            Err(NetCodecError::Invalid("connect endpoint"))
        );

        let mut completion = vec![TAG_CONNECT_DONE];
        completion.extend_from_slice(&1u64.to_le_bytes());
        completion.push(6);
        completion.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
        completion.extend_from_slice(&40000u16.to_le_bytes());
        assert_eq!(
            decode_completion(&completion),
            Err(NetCodecError::Invalid("local endpoint"))
        );
    }

    #[test]
    fn encode_rejects_invalid_payloads_and_endpoints() {
        let request = NetworkRequest::Send {
            request_id: 1,
            socket_id: 1,
            data: Vec::new(),
        };
        assert_eq!(
            encode_requests(&[request]).unwrap_err(),
            NetCodecError::Invalid("empty send payload")
        );
        let request = NetworkRequest::Connect {
            request_id: 1,
            socket_id: 1,
            endpoint: v4(0, 0, 0, 0, 80),
            nodelay: false,
            keepalive: false,
        };
        assert_eq!(
            encode_requests(&[request]).unwrap_err(),
            NetCodecError::Invalid("connect endpoint")
        );
        assert_eq!(
            encode_completion(&NetworkCompletion::Send {
                request_id: 1,
                result: Ok(0)
            })
            .unwrap_err(),
            NetCodecError::Invalid("send completion length")
        );
        assert_eq!(
            encode_completion(&NetworkCompletion::Recv {
                request_id: 1,
                result: Ok(Some(Vec::new()))
            })
            .unwrap_err(),
            NetCodecError::Invalid("empty recv data")
        );
        assert_eq!(
            encode_requests(&[NetworkRequest::UdpOpen {
                request_id: 1,
                socket_id: 1,
                family: NetDomain::Ipv4,
                v6only: true,
            }])
            .unwrap_err(),
            NetCodecError::Invalid("udp v6only")
        );
        assert_eq!(
            encode_requests(&[NetworkRequest::UdpSend {
                request_id: 1,
                socket_id: 1,
                endpoint: v4(0, 0, 0, 0, 53),
                data: Vec::new(),
            }])
            .unwrap_err(),
            NetCodecError::Invalid("udp send endpoint")
        );
        assert_eq!(
            encode_requests(&[NetworkRequest::UdpSend {
                request_id: 1,
                socket_id: 1,
                endpoint: v4(127, 0, 0, 1, 53),
                data: vec![0; 65508],
            }])
            .unwrap_err(),
            NetCodecError::TooLarge("udp send payload")
        );
        assert_eq!(
            encode_requests(&[NetworkRequest::UdpRecv {
                request_id: 1,
                socket_id: 1,
                max_len: 0,
            }])
            .unwrap_err(),
            NetCodecError::TooLarge("udp recv max_len")
        );
        assert_eq!(
            encode_completion(&NetworkCompletion::UdpOpen {
                request_id: 1,
                result: Ok(v4(224, 0, 0, 1, 53)),
            })
            .unwrap_err(),
            NetCodecError::Invalid("udp local endpoint")
        );
        assert_eq!(
            encode_completion(&NetworkCompletion::UdpRecv {
                request_id: 1,
                result: Ok(UdpDatagram {
                    source: v4(127, 0, 0, 1, 53),
                    data: vec![0; 65508],
                })
            })
            .unwrap_err(),
            NetCodecError::TooLarge("udp recv data")
        );
    }

    #[test]
    fn udp_bind_codec_roundtrip_and_validation() {
        let request = NetworkRequest::UdpBind {
            request_id: 9,
            socket_id: 8,
            endpoint: v4(127, 0, 0, 1, 5353),
        };
        let encoded = encode_requests(std::slice::from_ref(&request)).unwrap();
        assert_eq!(encoded[4], OP_UDP_BIND);
        assert_eq!(encoded.len(), 4 + 1 + 8 + 8 + 1 + 4 + 2);
        assert_eq!(decode_requests(&encoded).unwrap(), vec![request]);
        let v6_encoded = encode_requests(&[NetworkRequest::UdpBind {
            request_id: 10,
            socket_id: 8,
            endpoint: v6_lo(5353),
        }])
        .unwrap();
        assert!(matches!(
            decode_requests(&v6_encoded).unwrap()[0],
            NetworkRequest::UdpBind { endpoint, .. } if endpoint == v6_lo(5353)
        ));
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_requests(&trailing),
            Err(NetCodecError::Trailing(encoded.len()))
        );
        for endpoint in [
            v4(0, 0, 0, 0, 5353),
            v4(127, 0, 0, 1, 0),
            v4(224, 0, 0, 1, 5353),
            v4(255, 255, 255, 255, 5353),
            NetworkEndpoint::new(
                NetIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
                5353,
            ),
        ] {
            assert_eq!(
                encode_requests(&[NetworkRequest::UdpBind {
                    request_id: 1,
                    socket_id: 2,
                    endpoint,
                }])
                .unwrap_err(),
                NetCodecError::Invalid("udp bind endpoint")
            );
        }
        let done = encode_completion(&NetworkCompletion::UdpBind {
            request_id: 7,
            result: Ok(()),
        })
        .unwrap();
        assert_eq!(done[0], TAG_UDP_BIND_DONE);
        assert_eq!(
            decode_completion(&done).unwrap(),
            NetworkCompletion::UdpBind {
                request_id: 7,
                result: Ok(())
            }
        );
        let mut bad_reserved = done.clone();
        bad_reserved[9] = 1;
        assert_eq!(
            decode_completion(&bad_reserved),
            Err(NetCodecError::Invalid("udp bind reserved byte"))
        );
        let err = encode_completion(&NetworkCompletion::UdpBind {
            request_id: 8,
            result: Err(NetError::AddrInUse),
        })
        .unwrap();
        assert_eq!(err[0], TAG_UDP_BIND_ERROR);
        assert_eq!(
            decode_completion(&err).unwrap(),
            NetworkCompletion::UdpBind {
                request_id: 8,
                result: Err(NetError::AddrInUse)
            }
        );
        for len in [0, 4, 9] {
            assert!(matches!(
                decode_requests(&encoded[..len]),
                Err(NetCodecError::Truncated(_))
            ));
        }
    }

    #[test]
    fn codec_request_batch_bound_covers_worst_case_ipv6_udp_send() {
        let worst_single = 1 + 8 + 8 + 1 + 16 + 2 + 4 + NET_UDP_MAX_PAYLOAD_V6;
        assert_eq!(
            MAX_ENCODED_REQUESTS_BYTES,
            4 + NET_MAX_PENDING_REQUESTS * worst_single
        );
        assert_eq!(check_request_batch_len(MAX_ENCODED_REQUESTS_BYTES), Ok(()));
        assert_eq!(
            check_request_batch_len(MAX_ENCODED_REQUESTS_BYTES + 1),
            Err(NetCodecError::TooLarge("request batch"))
        );
        let endpoint = NetworkEndpoint::new(
            NetIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            8080,
        );
        let request = NetworkRequest::UdpSend {
            request_id: 1,
            socket_id: 2,
            endpoint,
            data: vec![0u8; NET_UDP_MAX_PAYLOAD_V6],
        };
        let encoded = encode_requests(&[request]).unwrap();
        assert_eq!(encoded.len(), 4 + worst_single);
        assert_eq!(decode_requests(&encoded).unwrap().len(), 1);
    }
}
