//! Bounded OCI/Docker image reference parsing and host normalization.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::model::parse_sha256_digest;
use crate::{MAX_OCI_REFERENCE_BYTES, OciError};

/// Maximum repository name length from the OCI Distribution specification.
pub const MAX_OCI_REPOSITORY_BYTES: usize = 255;
/// Maximum tag length from the OCI Distribution specification.
pub const MAX_OCI_TAG_BYTES: usize = 128;
/// Maximum DNS host name length.
const MAX_HOST_BYTES: usize = 253;
/// Maximum DNS label length.
const MAX_LABEL_BYTES: usize = 63;

/// A validated registry host with an optional explicit port.
///
/// `host` is canonical lowercase without IPv6 brackets; `loopback` is derived
/// from the literal host (DNS `localhost`, `127.0.0.0/8`, or IPv6 `::1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct HostPort {
    host: String,
    port: Option<u16>,
    loopback: bool,
}

impl HostPort {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        parse_host_port(raw)
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn port(&self) -> Option<u16> {
        self.port
    }

    pub(crate) fn is_loopback(&self) -> bool {
        self.loopback
    }

    /// Render canonical `host[:port]` (IPv6 hosts in brackets).
    pub(crate) fn display(&self) -> String {
        let mut out = String::new();
        if self.host.contains(':') {
            out.push('[');
            out.push_str(&self.host);
            out.push(']');
        } else {
            out.push_str(&self.host);
        }
        if let Some(port) = self.port {
            out.push(':');
            out.push_str(&port.to_string());
        }
        out
    }

    /// True when an allowed-host entry matches a URL host/effective port.
    ///
    /// A wildcard-free entry without a port allows only the URL scheme's
    /// default port; an entry with a port requires that exact port.
    pub(crate) fn matches_url(
        &self,
        url_host: &str,
        effective_port: u16,
        scheme_default_port: u16,
    ) -> bool {
        if self.host != url_host {
            return false;
        }
        match self.port {
            Some(port) => port == effective_port,
            None => effective_port == scheme_default_port,
        }
    }
}

fn parse_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() {
        return Err("port must not be empty".to_string());
    }
    if raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port {raw:?}: expected digits 1..=65535"));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("invalid port {raw:?}: expected 1..=65535"))?;
    if port == 0 {
        return Err("invalid port 0: expected 1..=65535".to_string());
    }
    Ok(port)
}

fn parse_ipv4_literal(raw: &str) -> Result<Ipv4Addr, String> {
    let octets: Vec<&str> = raw.split('.').collect();
    if octets.len() != 4 {
        return Err(format!("invalid host IPv4 address {raw:?}"));
    }
    for octet in octets {
        if octet.is_empty() || (octet.len() > 1 && octet.starts_with('0')) {
            return Err(format!("invalid host IPv4 address {raw:?}"));
        }
    }
    Ipv4Addr::from_str(raw).map_err(|_| format!("invalid host IPv4 address {raw:?}"))
}

fn validate_hostname(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("invalid host: empty host".to_string());
    }
    if raw.len() > MAX_HOST_BYTES {
        return Err(format!(
            "invalid host: hostname exceeds {MAX_HOST_BYTES} bytes"
        ));
    }
    for label in raw.split('.') {
        if label.is_empty() {
            return Err(format!("invalid host {raw:?}: empty label"));
        }
        if label.len() > MAX_LABEL_BYTES {
            return Err(format!(
                "invalid host {raw:?}: label exceeds {MAX_LABEL_BYTES} bytes"
            ));
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(format!(
                "invalid host {raw:?}: label must not start or end with '-'"
            ));
        }
        for &b in bytes {
            if !(b.is_ascii_alphanumeric() || b == b'-') {
                return Err(format!("invalid host {raw:?}: invalid hostname character"));
            }
        }
    }
    Ok(raw.to_ascii_lowercase())
}

pub(crate) fn parse_host_port(raw: &str) -> Result<HostPort, String> {
    if raw.is_empty() {
        return Err("invalid host: empty host".to_string());
    }
    if raw.len() > MAX_HOST_BYTES + 6 {
        return Err("invalid host: host and port are too long".to_string());
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'@')
    {
        return Err(format!("invalid host {raw:?}"));
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(format!("invalid host {raw:?}: missing ']'"));
        };
        let inside = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(port) = after.strip_prefix(':') {
            Some(parse_port(port)?)
        } else {
            return Err(format!("invalid host {raw:?}: expected ':' after ']'"));
        };
        let addr = Ipv6Addr::from_str(inside)
            .map_err(|_| format!("invalid host IPv6 address {inside:?}"))?;
        let host = addr.to_string();
        let loopback = addr.is_loopback();
        return Ok(HostPort {
            host,
            port,
            loopback,
        });
    }
    if raw.contains('[') || raw.contains(']') {
        return Err(format!("invalid host {raw:?}: unexpected bracket"));
    }
    let colon_count = raw.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        return Err(format!(
            "invalid host {raw:?}: IPv6 literals must be bracketed"
        ));
    }
    let (host_raw, port) = if let Some((host, port)) = raw.split_once(':') {
        (host, Some(parse_port(port)?))
    } else {
        (raw, None)
    };
    if host_raw.is_empty() {
        return Err(format!("invalid host {raw:?}: empty host"));
    }
    let host_is_ipv4 =
        host_raw.bytes().all(|b| b.is_ascii_digit() || b == b'.') && host_raw.contains('.');
    let (host, loopback) = if host_is_ipv4 {
        let addr = parse_ipv4_literal(host_raw)?;
        (addr.to_string(), addr.is_loopback())
    } else {
        let host = validate_hostname(host_raw)?;
        let loopback = host == "localhost";
        (host, loopback)
    };
    Ok(HostPort {
        host,
        port,
        loopback,
    })
}

/// A parsed and normalized OCI/Docker image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    canonical_registry: String,
    endpoint: HostPort,
    repository: String,
    tag: Option<String>,
    digest: Option<String>,
}

fn reference_error(message: impl Into<String>) -> OciError {
    OciError::Reference(message.into())
}

fn validate_tag(tag: &str) -> Result<(), OciError> {
    let bytes = tag.as_bytes();
    if bytes.is_empty() || tag.len() > MAX_OCI_TAG_BYTES {
        return Err(reference_error(format!(
            "invalid tag {tag:?}: expected 1..={MAX_OCI_TAG_BYTES} characters"
        )));
    }
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !first_ok || !rest_ok {
        return Err(reference_error(format!(
            "invalid tag {tag:?}: expected [A-Za-z0-9_][A-Za-z0-9._-]{{0,127}}"
        )));
    }
    Ok(())
}

fn validate_repository_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_lowercase() || bytes[i].is_ascii_digit()) {
            i += 1;
        }
        if i == start {
            return false;
        }
        if i == bytes.len() {
            break;
        }
        match bytes[i] {
            b'.' => i += 1,
            b'_' => {
                i += 1;
                if i < bytes.len() && bytes[i] == b'_' {
                    i += 1;
                }
            }
            b'-' => {
                while i < bytes.len() && bytes[i] == b'-' {
                    i += 1;
                }
            }
            _ => return false,
        }
        if i == bytes.len() {
            return false;
        }
    }
    true
}

fn validate_repository(raw: &str) -> Result<String, OciError> {
    if raw.is_empty() {
        return Err(reference_error(
            "invalid repository: name must not be empty",
        ));
    }
    if raw.len() > MAX_OCI_REPOSITORY_BYTES {
        return Err(reference_error(format!(
            "invalid repository: name exceeds {MAX_OCI_REPOSITORY_BYTES} bytes"
        )));
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") {
        return Err(reference_error("invalid repository: empty path component"));
    }
    for component in raw.split('/') {
        if !validate_repository_component(component) {
            return Err(reference_error(format!(
                "invalid repository {raw:?}: components must match OCI lowercase repository grammar"
            )));
        }
    }
    Ok(raw.to_string())
}

impl ImageReference {
    /// Parse and normalize a bounded image reference.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::Reference`] when the input is empty, too long,
    /// contains unsupported characters/components, or has invalid host/tag/
    /// digest syntax.
    pub fn parse(input: &str) -> Result<Self, OciError> {
        if input.is_empty() {
            return Err(reference_error("reference must not be empty"));
        }
        if input.len() > MAX_OCI_REFERENCE_BYTES {
            return Err(reference_error(format!(
                "reference exceeds {MAX_OCI_REFERENCE_BYTES} bytes"
            )));
        }
        if !input.is_ascii() {
            return Err(reference_error(
                "reference must contain only ASCII characters",
            ));
        }
        for byte in input.bytes() {
            if byte == b' ' {
                return Err(reference_error("reference must not contain whitespace"));
            }
            if byte < 0x20 || byte == 0x7f {
                return Err(reference_error(
                    "reference must not contain control characters",
                ));
            }
            match byte {
                b'\\' => {
                    return Err(reference_error("reference must not contain a backslash"));
                }
                b'?' => return Err(reference_error("reference must not contain a query")),
                b'#' => {
                    return Err(reference_error("reference must not contain a fragment"));
                }
                _ => {}
            }
        }
        if input.contains("://") {
            return Err(reference_error(
                "reference must not include a URL scheme; pass host/repository[:tag][@digest]",
            ));
        }

        let (name_tag, digest) = if let Some(at) = input.find('@') {
            let digest_raw = &input[at + 1..];
            if digest_raw.contains('@') {
                return Err(reference_error("reference must contain at most one '@'"));
            }
            if digest_raw.is_empty() {
                return Err(reference_error(
                    "invalid reference digest: digest must not be empty",
                ));
            }
            let hex = parse_sha256_digest(digest_raw).map_err(|err| {
                let message = match err {
                    OciError::Layout(message) => message,
                    other => other.to_string(),
                };
                reference_error(format!("invalid reference digest: {message}"))
            })?;
            (&input[..at], Some(format!("sha256:{hex}")))
        } else {
            (input, None)
        };

        let last_slash = name_tag.rfind('/');
        let last_segment_start = last_slash.map_or(0, |idx| idx + 1);
        let last_segment = &name_tag[last_segment_start..];
        let (name_part, mut tag) = if let Some(colon) = last_segment.find(':') {
            let colon_idx = last_segment_start + colon;
            let tag_raw = &name_tag[colon_idx + 1..];
            validate_tag(tag_raw)?;
            (&name_tag[..colon_idx], Some(tag_raw.to_string()))
        } else {
            (name_tag, None)
        };
        if name_part.is_empty() {
            return Err(reference_error(
                "invalid reference: missing repository name",
            ));
        }
        if name_part.starts_with('/') || name_part.ends_with('/') || name_part.contains("//") {
            return Err(reference_error("invalid repository: empty path component"));
        }

        let (domain_raw, remote_raw) = if let Some(slash) = name_part.find('/') {
            let first = &name_part[..slash];
            let rest = &name_part[slash + 1..];
            let first_lower = first.to_ascii_lowercase();
            let domain_like = first_lower == "localhost"
                || first.contains('.')
                || first.contains(':')
                || first.starts_with('[');
            if domain_like {
                (Some(first), rest)
            } else {
                (None, name_part)
            }
        } else {
            (None, name_part)
        };
        if remote_raw.is_empty() {
            return Err(reference_error(
                "invalid repository: missing repository path after registry host",
            ));
        }

        let (canonical_registry, endpoint) = match domain_raw {
            None => {
                let endpoint = HostPort::parse("registry-1.docker.io").map_err(|err| {
                    reference_error(format!("invalid reference registry host: {err}"))
                })?;
                ("docker.io".to_string(), endpoint)
            }
            Some(raw) => {
                let lower = raw.to_ascii_lowercase();
                if lower == "docker.io" || lower == "index.docker.io" {
                    let endpoint = HostPort::parse("registry-1.docker.io").map_err(|err| {
                        reference_error(format!("invalid reference registry host: {err}"))
                    })?;
                    ("docker.io".to_string(), endpoint)
                } else {
                    let endpoint = HostPort::parse(raw).map_err(|err| {
                        reference_error(format!("invalid reference registry host: {err}"))
                    })?;
                    (endpoint.display(), endpoint)
                }
            }
        };
        let mut repository = remote_raw.to_string();
        if canonical_registry == "docker.io" && !repository.contains('/') {
            repository = format!("library/{repository}");
        }
        let repository = validate_repository(&repository)?;
        if tag.is_none() && digest.is_none() {
            tag = Some("latest".to_string());
        }
        Ok(Self {
            canonical_registry,
            endpoint,
            repository,
            tag,
            digest,
        })
    }

    /// Canonical string `registry/repository[:tag][@digest]`.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut out =
            String::with_capacity(self.canonical_registry.len() + self.repository.len() + 80);
        out.push_str(&self.canonical_registry);
        out.push('/');
        out.push_str(&self.repository);
        if let Some(tag) = &self.tag {
            out.push(':');
            out.push_str(tag);
        }
        if let Some(digest) = &self.digest {
            out.push('@');
            out.push_str(digest);
        }
        out
    }

    /// Canonical user-facing registry (`docker.io` or literal `host[:port]`).
    #[must_use]
    pub fn registry(&self) -> &str {
        &self.canonical_registry
    }

    /// Network endpoint host (without IPv6 brackets, without port).
    #[must_use]
    pub fn endpoint_host(&self) -> &str {
        self.endpoint.host()
    }

    /// Network endpoint port, when explicitly present in the reference.
    #[must_use]
    pub fn endpoint_port(&self) -> Option<u16> {
        self.endpoint.port()
    }

    /// Normalized repository path (including Docker Hub `library/`).
    #[must_use]
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Optional tag (defaults to `latest` only when no digest was supplied).
    #[must_use]
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Optional canonical `sha256:<64 lower hex>` digest.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    /// Digest when pinned, otherwise the tag (or `latest`).
    #[must_use]
    pub fn manifest_target(&self) -> &str {
        self.digest
            .as_deref()
            .or(self.tag.as_deref())
            .unwrap_or("latest")
    }

    /// True when the literal endpoint host is loopback.
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        self.endpoint.is_loopback()
    }
}

impl fmt::Display for ImageReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}
