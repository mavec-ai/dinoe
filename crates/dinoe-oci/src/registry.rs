//! Pull-only OCI Distribution client with explicit network policy.
//!
//! The protocol engine is transport-agnostic: callers provide a
//! [`RegistryTransport`] implementation (the optional `ureq` feature supplies
//! [`UreqTransport`]); this module owns reference/policy validation, manual
//! redirect handling, anonymous Bearer challenge exchange, response bounds and
//! digest/size verification before applying the image through the shared
//! bounded importer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use dinoe_core::{FilesystemImage, Limits};
use serde_json::Value;

use crate::importer::{BlobSource, apply_image_manifest, parse_json};
use crate::model::{
    Descriptor, ImageIndex, MEDIA_TYPE_INDEX, MEDIA_TYPE_MANIFEST, parse_sha256_digest, sha256_hex,
};
use crate::reference::{HostPort, ImageReference};
use crate::{
    MAX_OCI_DESCRIPTORS, MAX_OCI_INDEX_DEPTH, MAX_OCI_INDEX_TOTAL_BYTES, MAX_OCI_JSON_BYTES,
    OciError,
};
use thiserror::Error;

/// Maximum number of explicit host allowlist entries.
pub const MAX_REGISTRY_ALLOWED_HOSTS: usize = 64;
/// Maximum bytes of a fully constructed registry URL.
pub const MAX_REGISTRY_URL_BYTES: usize = 2048;
/// Maximum redirect hops followed for one request.
pub const MAX_REGISTRY_REDIRECTS: usize = 5;
/// Maximum Bearer token acquisitions per request.
pub const MAX_REGISTRY_AUTH_ATTEMPTS: usize = 2;
/// Maximum bytes accepted for a token endpoint JSON response.
pub const MAX_REGISTRY_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum bytes accepted for a returned bearer token.
pub const MAX_REGISTRY_TOKEN_BYTES: usize = 16 * 1024;
/// Maximum bytes accepted for one `WWW-Authenticate` challenge.
pub const MAX_REGISTRY_CHALLENGE_BYTES: usize = 8 * 1024;
/// Default overall HTTP request timeout used by [`UreqTransport`].
pub const REGISTRY_TIMEOUT_SECONDS: u64 = 60;

const MANIFEST_ACCEPT: &str =
    "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json";
const USER_AGENT: &str = concat!("dinoe-oci/", env!("CARGO_PKG_VERSION"));

/// Explicit network egress policy for registry pulls.
///
/// The default policy denies every host and scheme. Every outbound URL
/// (registry, token realm and redirects) must match an explicitly allowed
/// exact `host[:port]` entry. HTTPS is required except for loopback HTTP when
/// [`Self::allow_insecure_loopback_http`] is enabled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryPolicy {
    allowed_hosts: BTreeSet<HostPort>,
    allow_insecure_loopback_http: bool,
    loopback_http_endpoint: bool,
    require_digest: bool,
}

impl RegistryPolicy {
    /// Create a deny-all policy with no network access permitted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one exact `host[:port]` entry to the allowlist.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::Policy`] for invalid host/port syntax or when the
    /// allowlist would exceed [`MAX_REGISTRY_ALLOWED_HOSTS`].
    pub fn allow_host(mut self, host: &str) -> Result<Self, OciError> {
        let parsed = HostPort::parse(host)
            .map_err(|err| OciError::Policy(format!("invalid allowed host {host:?}: {err}")))?;
        if !self.allowed_hosts.contains(&parsed)
            && self.allowed_hosts.len() >= MAX_REGISTRY_ALLOWED_HOSTS
        {
            return Err(OciError::Policy(format!(
                "allowed host list exceeds {MAX_REGISTRY_ALLOWED_HOSTS} entries"
            )));
        }
        self.allowed_hosts.insert(parsed);
        Ok(self)
    }

    /// Permit plain HTTP (alongside HTTPS) only for literal loopback URLs
    /// (token realms, redirects, and the registry endpoint when selected with
    /// [`Self::loopback_http_endpoint`]).
    #[must_use]
    pub fn allow_insecure_loopback_http(mut self, allow: bool) -> Self {
        self.allow_insecure_loopback_http = allow;
        self
    }

    /// Select plain HTTP for the initial registry endpoint when it is a
    /// literal loopback host. Requires [`Self::allow_insecure_loopback_http`]
    /// to actually permit the HTTP URL; without this method loopback registry
    /// endpoints continue to use HTTPS.
    #[must_use]
    pub fn loopback_http_endpoint(mut self, use_http: bool) -> Self {
        self.loopback_http_endpoint = use_http;
        self
    }

    /// Require every reference to include a pinned `@sha256:...` digest.
    #[must_use]
    pub fn require_digest(mut self, require: bool) -> Self {
        self.require_digest = require;
        self
    }

    fn validate_url(&self, url: &RegistryUrl) -> Result<(), OciError> {
        if url.scheme == Scheme::Http && !(self.allow_insecure_loopback_http && url.loopback) {
            return Err(OciError::Policy(format!(
                "insecure HTTP is not allowed for {}",
                url.origin_display()
            )));
        }
        let default_port = url.scheme.default_port();
        let effective_port = url.effective_port();
        if self
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.matches_url(&url.host, effective_port, default_port))
        {
            Ok(())
        } else {
            Err(OciError::Policy(format!(
                "host {} is not allowed; configure an explicit host allowlist",
                url.origin_display()
            )))
        }
    }
}

/// One bounded HTTP GET request passed to a [`RegistryTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryRequest {
    /// Absolute validated HTTP(S) URL.
    pub url: String,
    /// Request headers (`User-Agent`, optional `Accept`/`Authorization`).
    pub headers: Vec<(String, String)>,
    /// Hard cap in bytes for the response body (transport must enforce).
    pub max_body: usize,
}

/// One bounded HTTP response returned by a [`RegistryTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers (case-insensitive names preserved).
    pub headers: Vec<(String, String)>,
    /// Response body, guaranteed by transport to be `<= max_body`.
    pub body: Vec<u8>,
}

/// Transport-level failure categories.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RegistryTransportError {
    /// The response body exceeded the request's `max_body`.
    #[error("response body exceeds requested limit")]
    ResponseTooLarge,
    /// Connection, TLS, timeout, framing or URL failure.
    #[error("{0}")]
    Other(String),
}

/// Synchronous single-GET transport implementation.
///
/// Implementations MUST NOT follow redirects automatically, decompress or
/// alter the response body, or bypass the protocol client's URL policy. They
/// MUST enforce `request.max_body` while reading the response.
pub trait RegistryTransport {
    /// Perform one GET request and return the bounded response.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryTransportError`] on network/TLS/timeout/framing
    /// failure or when the response body exceeds `request.max_body`.
    fn get(
        &mut self,
        request: &RegistryRequest,
    ) -> Result<RegistryResponse, RegistryTransportError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Https,
    Http,
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RegistryUrl {
    scheme: Scheme,
    host: String,
    port: Option<u16>,
    loopback: bool,
    path_query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    scheme: Scheme,
    host: String,
    port: u16,
}

impl RegistryUrl {
    fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("URL must not be empty".to_string());
        }
        if raw.len() > MAX_REGISTRY_URL_BYTES {
            return Err(format!("URL exceeds {MAX_REGISTRY_URL_BYTES} bytes"));
        }
        if !raw.is_ascii() {
            return Err("URL must contain only ASCII characters".to_string());
        }
        if raw
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
        {
            return Err(
                "URL contains disallowed whitespace, control, backslash or fragment".to_string(),
            );
        }
        let Some((scheme_raw, rest)) = raw.split_once("://") else {
            return Err("URL must be absolute with http:// or https://".to_string());
        };
        let scheme = if scheme_raw.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else if scheme_raw.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else {
            return Err(format!("unsupported URL scheme {scheme_raw:?}"));
        };
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return Err("URL is missing a host".to_string());
        }
        if authority.contains('@') {
            return Err("URL userinfo is not allowed".to_string());
        }
        let host_port =
            HostPort::parse(authority).map_err(|err| format!("invalid URL authority: {err}"))?;
        let mut port = host_port.port();
        if port == Some(scheme.default_port()) {
            port = None;
        }
        let tail = &rest[authority_end..];
        let path_query = if tail.is_empty() {
            "/".to_string()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else if tail.starts_with('/') {
            tail.to_string()
        } else {
            return Err("invalid URL path".to_string());
        };
        Ok(Self {
            scheme,
            host: host_port.host().to_string(),
            port,
            loopback: host_port.is_loopback(),
            path_query,
        })
    }

    fn effective_port(&self) -> u16 {
        self.port.unwrap_or(self.scheme.default_port())
    }

    fn origin(&self) -> Origin {
        Origin {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.effective_port(),
        }
    }

    fn host_display(&self) -> String {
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

    fn origin_display(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.host_display())
    }

    fn with_query_params(&self, extra: &[(&str, &str)]) -> Result<Self, String> {
        let mut path_query = self.path_query.clone();
        for (key, value) in extra {
            if path_query.contains('?') {
                path_query.push('&');
            } else {
                path_query.push('?');
            }
            path_query.push_str(key);
            path_query.push('=');
            path_query.push_str(&percent_encode(value));
        }
        let raw = format!(
            "{}://{}{}",
            self.scheme.as_str(),
            self.host_display(),
            path_query
        );
        Self::parse(&raw)
    }

    fn resolve_location(&self, location: &str) -> Result<Self, String> {
        let location = location.trim();
        if location.is_empty() {
            return Err("empty Location header".to_string());
        }
        if location.len() > MAX_REGISTRY_URL_BYTES {
            return Err(format!(
                "redirect URL exceeds {MAX_REGISTRY_URL_BYTES} bytes"
            ));
        }
        if location
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
        {
            return Err("redirect Location contains disallowed characters".to_string());
        }
        if location
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
            || location
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        {
            return Self::parse(location);
        }
        if let Some(rest) = location.strip_prefix("//") {
            return Self::parse(&format!("{}://{rest}", self.scheme.as_str()));
        }
        if location.starts_with('/') {
            return Self::parse(&format!(
                "{}://{}{}",
                self.scheme.as_str(),
                self.host_display(),
                location
            ));
        }
        Err("redirect Location must be absolute or origin-root-relative".to_string())
    }
}

impl fmt::Display for RegistryUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}{}",
            self.scheme.as_str(),
            self.host_display(),
            self.path_query
        )
    }
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX_UPPER[(byte >> 4) as usize]));
            out.push(char::from(HEX_UPPER[(byte & 0x0f) as usize]));
        }
    }
    out
}

const HEX_UPPER: [u8; 16] = *b"0123456789ABCDEF";

fn sanitize_message(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let replacement = if ch.is_control() { ' ' } else { ch };
        let mut buf = [0u8; 4];
        let encoded = replacement.encode_utf8(&mut buf);
        if out.len().saturating_add(encoded.len()) > max_bytes {
            break;
        }
        out.push(replacement);
    }
    out.trim().to_string()
}

fn header_first<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn error_message(err: OciError) -> String {
    match err {
        OciError::Layout(message) => message,
        other => other.to_string(),
    }
}

/// Build a sanitized "HTTP <status>[: CODE: message]" description from a
/// bounded error body. Never includes the raw body or headers.
fn status_detail(status: u16, body: &[u8]) -> String {
    let mut detail = format!("HTTP {status}");
    if body.is_empty() || body.len() > 64 * 1024 {
        return detail;
    }
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return detail;
    };
    let Some(object) = value.as_object() else {
        return detail;
    };
    if let Some(errors) = object.get("errors").and_then(Value::as_array) {
        if let Some(first) = errors.first().and_then(Value::as_object) {
            let code = first
                .get("code")
                .and_then(Value::as_str)
                .map(|value| sanitize_message(value, 64))
                .filter(|value| !value.is_empty());
            let message = first
                .get("message")
                .and_then(Value::as_str)
                .map(|value| sanitize_message(value, 256))
                .filter(|value| !value.is_empty());
            match (code, message) {
                (Some(code), Some(message)) => {
                    detail.push_str(&format!(": {code}: {message}"));
                }
                (Some(code), None) => detail.push_str(&format!(": {code}")),
                (None, Some(message)) => detail.push_str(&format!(": {message}")),
                (None, None) => {}
            }
            return detail;
        }
    }
    let error = object
        .get("error")
        .and_then(Value::as_str)
        .map(|value| sanitize_message(value, 64))
        .filter(|value| !value.is_empty());
    let description = object
        .get("error_description")
        .and_then(Value::as_str)
        .map(|value| sanitize_message(value, 256))
        .filter(|value| !value.is_empty());
    match (error, description) {
        (Some(error), Some(description)) => {
            detail.push_str(&format!(": {error}: {description}"));
        }
        (Some(error), None) => detail.push_str(&format!(": {error}")),
        (None, Some(description)) => detail.push_str(&format!(": {description}")),
        (None, None) => {}
    }
    detail
}

fn registry_status_error(status: u16, body: &[u8]) -> OciError {
    OciError::Registry(status_detail(status, body))
}

fn transport_call(
    transport: &mut dyn RegistryTransport,
    url: &RegistryUrl,
    accept: Option<&str>,
    auth: Option<&str>,
    max_body: usize,
) -> Result<RegistryResponse, OciError> {
    let mut headers = Vec::with_capacity(3);
    headers.push(("User-Agent".to_string(), USER_AGENT.to_string()));
    if let Some(accept) = accept {
        headers.push(("Accept".to_string(), accept.to_string()));
    }
    if let Some(auth) = auth {
        headers.push(("Authorization".to_string(), auth.to_string()));
    }
    let request = RegistryRequest {
        url: url.to_string(),
        headers,
        max_body,
    };
    transport.get(&request).map_err(|err| match err {
        RegistryTransportError::ResponseTooLarge => {
            OciError::LimitExceeded(format!("registry response body exceeds {max_body} bytes"))
        }
        RegistryTransportError::Other(message) => {
            OciError::Registry(format!("transport error: {message}"))
        }
    })
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn perform_get(
    transport: &mut dyn RegistryTransport,
    policy: &RegistryPolicy,
    url: &RegistryUrl,
    accept: Option<&str>,
    initial_auth: Option<&str>,
    max_body: usize,
) -> Result<RegistryResponse, OciError> {
    policy.validate_url(url)?;
    let initial_origin = url.origin();
    let mut current = url.clone();
    let mut auth = initial_auth.map(str::to_string);
    let mut redirects = 0usize;
    loop {
        let response = transport_call(transport, &current, accept, auth.as_deref(), max_body)?;
        if !is_redirect(response.status) {
            return Ok(response);
        }
        if redirects >= MAX_REGISTRY_REDIRECTS {
            return Err(OciError::Registry(format!(
                "too many redirects (limit {MAX_REGISTRY_REDIRECTS})"
            )));
        }
        let location = header_first(&response.headers, "location")
            .map(str::trim)
            .ok_or_else(|| {
                OciError::Registry(format!(
                    "redirect response HTTP {} is missing Location header",
                    response.status
                ))
            })?;
        let next = current
            .resolve_location(location)
            .map_err(|err| OciError::Registry(format!("invalid redirect Location: {err}")))?;
        policy.validate_url(&next)?;
        if next.origin() != initial_origin {
            auth = None;
        }
        redirects += 1;
        current = next;
    }
}

#[derive(Debug, Clone)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

fn parse_auth_params(input: &str) -> Result<BTreeMap<String, String>, String> {
    let bytes = input.as_bytes();
    let mut index = 0usize;
    let mut params = BTreeMap::new();
    while index < bytes.len() {
        while index < bytes.len() && (bytes[index] == b',' || bytes[index].is_ascii_whitespace()) {
            index += 1;
        }
        if index == bytes.len() {
            break;
        }
        let key_start = index;
        while index < bytes.len()
            && (bytes[index].is_ascii_alphanumeric()
                || bytes[index] == b'-'
                || bytes[index] == b'_')
        {
            index += 1;
        }
        if index == key_start {
            return Err("malformed auth parameter name".to_string());
        }
        let key = input[key_start..index].to_ascii_lowercase();
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            return Err(format!("malformed auth parameter {key:?}"));
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let value = if index < bytes.len() && bytes[index] == b'"' {
            index += 1;
            let mut value = String::new();
            let mut closed = false;
            while index < bytes.len() {
                let byte = bytes[index];
                if byte == b'\\' {
                    index += 1;
                    if index >= bytes.len() {
                        return Err("unterminated escape in auth parameter".to_string());
                    }
                    let escaped = bytes[index];
                    if escaped < 0x20 || escaped == 0x7f {
                        return Err("control character in auth parameter".to_string());
                    }
                    value.push(char::from(escaped));
                    index += 1;
                } else if byte == b'"' {
                    index += 1;
                    closed = true;
                    break;
                } else {
                    if !(0x20..0x7f).contains(&byte) {
                        return Err("invalid character in auth parameter".to_string());
                    }
                    value.push(char::from(byte));
                    index += 1;
                }
            }
            if !closed {
                return Err("unterminated quoted auth parameter".to_string());
            }
            value
        } else {
            let start = index;
            while index < bytes.len() && bytes[index] != b',' {
                if bytes[index] < 0x20 || bytes[index] >= 0x7f {
                    return Err("invalid character in auth parameter".to_string());
                }
                index += 1;
            }
            let raw = input[start..index].trim();
            if raw.is_empty() {
                return Err(format!("empty auth parameter {key:?}"));
            }
            raw.to_string()
        };
        params.insert(key, value);
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index < bytes.len() {
            if bytes[index] != b',' {
                return Err("expected comma between auth parameters".to_string());
            }
            index += 1;
        }
    }
    Ok(params)
}

fn split_auth_challenges(value: &str) -> Vec<&str> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    let mut quote = false;
    let mut escape = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if escape {
            escape = false;
        } else if quote && byte == b'\\' {
            escape = true;
        } else if byte == b'"' {
            quote = !quote;
        } else if !quote && byte == b',' {
            let mut look = index + 1;
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            let token_start = look;
            while look < bytes.len()
                && (bytes[look].is_ascii_alphanumeric()
                    || matches!(
                        bytes[look],
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                            | b'-'
                    ))
            {
                look += 1;
            }
            let token = &value[token_start..look];
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            if !token.is_empty() && bytes.get(look).copied() != Some(b'=') {
                out.push(value[start..index].trim());
                start = token_start;
                index = token_start;
                continue;
            }
        }
        index += 1;
    }
    out.push(value[start..].trim());
    out.retain(|part| !part.is_empty());
    out
}

fn parse_bearer_challenge(headers: &[(String, String)]) -> Result<BearerChallenge, OciError> {
    for (key, value) in headers {
        if !key.eq_ignore_ascii_case("www-authenticate") {
            continue;
        }
        for challenge in split_auth_challenges(value) {
            if challenge.len() > MAX_REGISTRY_CHALLENGE_BYTES {
                return Err(OciError::Registry(format!(
                    "WWW-Authenticate challenge exceeds {MAX_REGISTRY_CHALLENGE_BYTES} bytes"
                )));
            }
            let trimmed = challenge.trim();
            let mut split = trimmed.splitn(2, char::is_whitespace);
            let scheme = split.next().unwrap_or("");
            let rest = split.next().unwrap_or("").trim();
            if !scheme.eq_ignore_ascii_case("bearer") {
                continue;
            }
            let params = parse_auth_params(rest)
                .map_err(|err| OciError::Registry(format!("invalid Bearer challenge: {err}")))?;
            let realm = params
                .get("realm")
                .filter(|realm| !realm.is_empty())
                .cloned()
                .ok_or_else(|| {
                    OciError::Registry("invalid Bearer challenge: missing realm".to_string())
                })?;
            if realm.len() > MAX_REGISTRY_URL_BYTES {
                return Err(OciError::Registry(
                    "invalid Bearer challenge: realm is too long".to_string(),
                ));
            }
            return Ok(BearerChallenge {
                realm,
                service: params
                    .get("service")
                    .filter(|value| !value.is_empty())
                    .cloned(),
                scope: params
                    .get("scope")
                    .filter(|value| !value.is_empty())
                    .cloned(),
            });
        }
    }
    Err(OciError::Registry(
        "unsupported authentication challenge (only anonymous Bearer token exchange is supported)"
            .to_string(),
    ))
}

fn build_token_url(challenge: &BearerChallenge) -> Result<RegistryUrl, OciError> {
    let realm = RegistryUrl::parse(&challenge.realm)
        .map_err(|err| OciError::Registry(format!("invalid token realm URL: {err}")))?;
    let mut params: Vec<(&str, &str)> = Vec::new();
    if let Some(service) = &challenge.service {
        params.push(("service", service));
    }
    if let Some(scope) = &challenge.scope {
        params.push(("scope", scope));
    }
    realm
        .with_query_params(&params)
        .map_err(|err| OciError::Registry(format!("invalid token URL: {err}")))
}

fn valid_bearer_token(token: &str) -> bool {
    if token.is_empty() || token.len() > MAX_REGISTRY_TOKEN_BYTES {
        return false;
    }
    let bytes = token.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
    }
    if end == 0 {
        return false;
    }
    bytes[..end]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/'))
}

fn parse_token_response(response: &RegistryResponse) -> Result<String, OciError> {
    let value: Value = serde_json::from_slice(&response.body)
        .map_err(|_| OciError::Registry("token endpoint returned malformed JSON".to_string()))?;
    let Some(object) = value.as_object() else {
        return Err(OciError::Registry(
            "token endpoint response must be a JSON object".to_string(),
        ));
    };
    let token = if let Some(raw) = object.get("token") {
        raw.as_str().ok_or_else(|| {
            OciError::Registry("token endpoint field token must be a string".to_string())
        })?
    } else if let Some(raw) = object.get("access_token") {
        raw.as_str().ok_or_else(|| {
            OciError::Registry("token endpoint field access_token must be a string".to_string())
        })?
    } else {
        return Err(OciError::Registry(
            "token endpoint response is missing token".to_string(),
        ));
    };
    if token.len() > MAX_REGISTRY_TOKEN_BYTES {
        return Err(OciError::LimitExceeded(format!(
            "bearer token exceeds {MAX_REGISTRY_TOKEN_BYTES} bytes"
        )));
    }
    if !valid_bearer_token(token) {
        return Err(OciError::Registry(
            "token endpoint returned an invalid bearer token".to_string(),
        ));
    }
    Ok(token.to_string())
}

fn manifest_media_type(headers: &[(String, String)]) -> Result<String, OciError> {
    let Some(raw) = header_first(headers, "content-type") else {
        return Err(OciError::Registry(
            "manifest response is missing Content-Type".to_string(),
        ));
    };
    let media = raw.split(';').next().unwrap_or("").trim();
    if media.eq_ignore_ascii_case(MEDIA_TYPE_INDEX) {
        Ok(MEDIA_TYPE_INDEX.to_string())
    } else if media.eq_ignore_ascii_case(MEDIA_TYPE_MANIFEST) {
        Ok(MEDIA_TYPE_MANIFEST.to_string())
    } else if media.is_empty() {
        Err(OciError::Registry(
            "manifest response has an empty Content-Type".to_string(),
        ))
    } else {
        Err(OciError::UnsupportedMediaType(media.to_string()))
    }
}

fn verify_digest_header(headers: &[(String, String)], actual_hex: &str) -> Result<(), OciError> {
    if let Some(raw) = header_first(headers, "docker-content-digest") {
        let raw = raw.trim();
        let hex = parse_sha256_digest(raw).map_err(|err| {
            OciError::Registry(format!(
                "invalid Docker-Content-Digest {raw:?}: {}",
                error_message(err)
            ))
        })?;
        if hex != actual_hex {
            return Err(OciError::Registry(format!(
                "Docker-Content-Digest mismatch: header {raw}, actual sha256:{actual_hex}"
            )));
        }
    }
    Ok(())
}

fn map_index_error(err: OciError) -> OciError {
    match err {
        OciError::Layout(message) => OciError::Registry(format!("invalid image index: {message}")),
        other => other,
    }
}

struct RegistrySession<'a> {
    reference: ImageReference,
    policy: &'a RegistryPolicy,
    transport: &'a mut dyn RegistryTransport,
    token: Option<String>,
    descriptors: usize,
    metadata_bytes: usize,
}

impl<'a> RegistrySession<'a> {
    fn new(
        reference: ImageReference,
        policy: &'a RegistryPolicy,
        transport: &'a mut dyn RegistryTransport,
    ) -> Result<Self, OciError> {
        if policy.loopback_http_endpoint && !policy.allow_insecure_loopback_http {
            return Err(OciError::Policy(
                "loopback_http_endpoint requires allow_insecure_loopback_http".to_string(),
            ));
        }
        if policy.require_digest && reference.digest().is_none() {
            return Err(OciError::Policy(format!(
                "require_digest policy rejects unpinned reference {}",
                reference
            )));
        }
        Ok(Self {
            reference,
            policy,
            transport,
            token: None,
            descriptors: 0,
            metadata_bytes: 0,
        })
    }

    fn endpoint_url(&self, path: &str) -> Result<RegistryUrl, OciError> {
        let use_http = self.reference.is_loopback()
            && self.policy.allow_insecure_loopback_http
            && self.policy.loopback_http_endpoint;
        let scheme = if use_http { "http" } else { "https" };
        let host = if self.reference.endpoint_host().contains(':') {
            format!("[{}]", self.reference.endpoint_host())
        } else {
            self.reference.endpoint_host().to_string()
        };
        let port = self
            .reference
            .endpoint_port()
            .map(|port| format!(":{port}"))
            .unwrap_or_default();
        let raw = format!("{scheme}://{host}{port}/{path}");
        let url = RegistryUrl::parse(&raw)
            .map_err(|err| OciError::Registry(format!("invalid registry URL: {err}")))?;
        self.policy.validate_url(&url)?;
        Ok(url)
    }

    fn authorized_get(
        &mut self,
        url: &RegistryUrl,
        accept: Option<&str>,
        max_body: usize,
    ) -> Result<RegistryResponse, OciError> {
        self.policy.validate_url(url)?;
        let mut acquisitions = 0usize;
        loop {
            let auth = self.token.as_ref().map(|token| format!("Bearer {token}"));
            let response = perform_get(
                &mut *self.transport,
                self.policy,
                url,
                accept,
                auth.as_deref(),
                max_body,
            )?;
            if response.status != 401 {
                return Ok(response);
            }
            if acquisitions >= MAX_REGISTRY_AUTH_ATTEMPTS {
                return Err(OciError::Registry(format!(
                    "authentication failed after {MAX_REGISTRY_AUTH_ATTEMPTS} Bearer attempts: {}",
                    status_detail(response.status, &response.body)
                )));
            }
            let challenge = parse_bearer_challenge(&response.headers)?;
            let token_url = build_token_url(&challenge)?;
            self.policy.validate_url(&token_url)?;
            let token_response = perform_get(
                &mut *self.transport,
                self.policy,
                &token_url,
                Some("application/json"),
                None,
                MAX_REGISTRY_TOKEN_RESPONSE_BYTES,
            )?;
            if token_response.status != 200 {
                return Err(OciError::Registry(format!(
                    "token endpoint returned {}",
                    status_detail(token_response.status, &token_response.body)
                )));
            }
            if token_response.body.len() > MAX_REGISTRY_TOKEN_RESPONSE_BYTES {
                return Err(OciError::LimitExceeded(format!(
                    "token response body exceeds {MAX_REGISTRY_TOKEN_RESPONSE_BYTES} bytes"
                )));
            }
            self.token = Some(parse_token_response(&token_response)?);
            acquisitions += 1;
        }
    }

    fn bump_descriptor(&mut self) -> Result<(), OciError> {
        self.descriptors = self.descriptors.saturating_add(1);
        if self.descriptors > MAX_OCI_DESCRIPTORS {
            return Err(OciError::LimitExceeded(format!(
                "too many index descriptors examined (limit {MAX_OCI_DESCRIPTORS})"
            )));
        }
        Ok(())
    }

    fn fetch_metadata_descriptor(
        &mut self,
        descriptor: &Descriptor,
        what: &str,
    ) -> Result<Vec<u8>, OciError> {
        if descriptor.media_type != MEDIA_TYPE_INDEX && descriptor.media_type != MEDIA_TYPE_MANIFEST
        {
            return Err(OciError::Registry(format!(
                "invalid {what} descriptor mediaType {:?}",
                descriptor.media_type
            )));
        }
        let expected_hex = parse_sha256_digest(&descriptor.digest)
            .map_err(|err| {
                OciError::Registry(format!(
                    "invalid {what} descriptor digest: {}",
                    error_message(err)
                ))
            })?
            .to_string();
        if descriptor.size > MAX_OCI_JSON_BYTES as u64 {
            return Err(OciError::LimitExceeded(format!(
                "{what} blob {} size {} exceeds limit {MAX_OCI_JSON_BYTES} bytes",
                descriptor.digest, descriptor.size
            )));
        }
        let url = self.endpoint_url(&format!(
            "v2/{}/manifests/{}",
            self.reference.repository(),
            descriptor.digest
        ))?;
        let response = self.authorized_get(&url, Some(MANIFEST_ACCEPT), MAX_OCI_JSON_BYTES)?;
        if response.status != 200 {
            return Err(registry_status_error(response.status, &response.body));
        }
        if response.body.len() > MAX_OCI_JSON_BYTES {
            return Err(OciError::LimitExceeded(format!(
                "registry response body exceeds {MAX_OCI_JSON_BYTES} bytes"
            )));
        }
        let response_media = manifest_media_type(&response.headers)?;
        if response_media != descriptor.media_type {
            return Err(OciError::Registry(format!(
                "{what} media type mismatch: descriptor {:?}, response {response_media:?}",
                descriptor.media_type
            )));
        }
        let actual_hex = sha256_hex(&response.body);
        verify_digest_header(&response.headers, &actual_hex)?;
        if actual_hex != expected_hex {
            return Err(OciError::Registry(format!(
                "{what} digest mismatch: descriptor {}, actual sha256:{actual_hex}",
                descriptor.digest
            )));
        }
        if response.body.len() as u64 != descriptor.size {
            return Err(OciError::Registry(format!(
                "{what} size mismatch: descriptor {} bytes, actual {}",
                descriptor.size,
                response.body.len()
            )));
        }
        self.charge_metadata(response.body.len())?;
        Ok(response.body)
    }

    fn search_nested_index(
        &mut self,
        descriptor: &Descriptor,
        depth: usize,
    ) -> Result<Option<Descriptor>, OciError> {
        if depth > MAX_OCI_INDEX_DEPTH {
            return Err(OciError::LimitExceeded(format!(
                "nested image index depth exceeds {MAX_OCI_INDEX_DEPTH}"
            )));
        }
        let bytes = self.fetch_metadata_descriptor(descriptor, "nested image index")?;
        let index: ImageIndex = parse_json(&bytes, "nested image index")
            .map_err(|message| OciError::Registry(format!("invalid image index: {message}")))?;
        index
            .validate("nested image index")
            .map_err(map_index_error)?;
        for child in &index.manifests {
            self.bump_descriptor()?;
            match child.media_type.as_str() {
                MEDIA_TYPE_INDEX => {
                    if let Some(found) = self.search_nested_index(child, depth + 1)? {
                        return Ok(Some(found));
                    }
                }
                MEDIA_TYPE_MANIFEST if child.platform_matches() => {
                    return Ok(Some(child.clone()));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn select_from_index(&mut self, index: &ImageIndex) -> Result<Descriptor, OciError> {
        for descriptor in &index.manifests {
            self.bump_descriptor()?;
            match descriptor.media_type.as_str() {
                MEDIA_TYPE_INDEX => {
                    if let Some(found) = self.search_nested_index(descriptor, 1)? {
                        return Ok(found);
                    }
                }
                MEDIA_TYPE_MANIFEST if descriptor.platform_matches() => {
                    return Ok(descriptor.clone());
                }
                _ => {}
            }
        }
        Err(OciError::Registry(
            "no manifest compatible with linux/arm64 found".to_string(),
        ))
    }

    fn pull(mut self, add_defaults: bool, limits: &Limits) -> Result<FilesystemImage, OciError> {
        let url = self.endpoint_url(&format!(
            "v2/{}/manifests/{}",
            self.reference.repository(),
            self.reference.manifest_target()
        ))?;
        let response = self.authorized_get(&url, Some(MANIFEST_ACCEPT), MAX_OCI_JSON_BYTES)?;
        if response.status != 200 {
            return Err(registry_status_error(response.status, &response.body));
        }
        if response.body.len() > MAX_OCI_JSON_BYTES {
            return Err(OciError::LimitExceeded(format!(
                "registry response body exceeds {MAX_OCI_JSON_BYTES} bytes"
            )));
        }
        let media_type = manifest_media_type(&response.headers)?;
        let actual_hex = sha256_hex(&response.body);
        verify_digest_header(&response.headers, &actual_hex)?;
        if let Some(expected) = self.reference.digest() {
            let expected_hex = parse_sha256_digest(expected)
                .map_err(|err| {
                    OciError::Registry(format!(
                        "invalid requested manifest digest: {}",
                        error_message(err)
                    ))
                })?
                .to_string();
            if actual_hex != expected_hex {
                return Err(OciError::Registry(format!(
                    "manifest digest mismatch: requested {expected}, actual sha256:{actual_hex}"
                )));
            }
        }
        self.charge_metadata(response.body.len())?;
        let manifest_bytes = if media_type == MEDIA_TYPE_INDEX {
            let index: ImageIndex = parse_json(&response.body, "image index")
                .map_err(|message| OciError::Registry(format!("invalid image index: {message}")))?;
            index.validate("image index").map_err(map_index_error)?;
            let selected = self.select_from_index(&index)?;
            self.fetch_metadata_descriptor(&selected, "image manifest")?
        } else {
            response.body
        };
        let mut image = FilesystemImage::new_empty();
        apply_image_manifest(&mut self, &manifest_bytes, &mut image, limits)?;
        if add_defaults {
            image.add_default_devices();
        }
        image.validate(limits).map_err(|err| match err {
            dinoe_core::Error::LimitExceeded(message) => OciError::LimitExceeded(message),
            other => OciError::Layer(format!("imported image is invalid: {other}")),
        })?;
        Ok(image)
    }
}

impl BlobSource for RegistrySession<'_> {
    fn charge_metadata(&mut self, bytes: usize) -> Result<(), OciError> {
        self.metadata_bytes = self.metadata_bytes.saturating_add(bytes);
        if self.metadata_bytes > MAX_OCI_INDEX_TOTAL_BYTES {
            return Err(OciError::LimitExceeded(format!(
                "registry metadata reads exceed {MAX_OCI_INDEX_TOTAL_BYTES} bytes"
            )));
        }
        Ok(())
    }

    fn read_blob(
        &mut self,
        descriptor: &Descriptor,
        max: usize,
        what: &str,
    ) -> Result<Vec<u8>, OciError> {
        let expected_hex = parse_sha256_digest(&descriptor.digest)
            .map_err(|err| {
                OciError::Registry(format!(
                    "invalid {what} descriptor digest: {}",
                    error_message(err)
                ))
            })?
            .to_string();
        if descriptor.size > max as u64 {
            return Err(OciError::LimitExceeded(format!(
                "{what} blob {} size {} exceeds limit {max} bytes",
                descriptor.digest, descriptor.size
            )));
        }
        let url = self.endpoint_url(&format!(
            "v2/{}/blobs/{}",
            self.reference.repository(),
            descriptor.digest
        ))?;
        let response = self.authorized_get(&url, None, max)?;
        if response.status != 200 {
            return Err(registry_status_error(response.status, &response.body));
        }
        if response.body.len() > max {
            return Err(OciError::LimitExceeded(format!(
                "registry response body exceeds {max} bytes"
            )));
        }
        let actual_hex = sha256_hex(&response.body);
        verify_digest_header(&response.headers, &actual_hex)?;
        if actual_hex != expected_hex {
            return Err(OciError::Registry(format!(
                "{what} blob {} digest mismatch: actual sha256:{actual_hex}",
                descriptor.digest
            )));
        }
        if response.body.len() as u64 != descriptor.size {
            return Err(OciError::Registry(format!(
                "{what} blob {} size mismatch: descriptor {} bytes, actual {}",
                descriptor.digest,
                descriptor.size,
                response.body.len()
            )));
        }
        Ok(response.body)
    }
}

/// Pull an OCI image from a registry without seeding default `/dev` devices.
///
/// # Errors
///
/// Returns [`OciError::Reference`], [`OciError::Policy`], [`OciError::Registry`],
/// [`OciError::LimitExceeded`], or content validation errors.
pub fn import_registry_empty(
    reference: &str,
    policy: &RegistryPolicy,
    transport: &mut dyn RegistryTransport,
    limits: &Limits,
) -> Result<FilesystemImage, OciError> {
    let parsed = ImageReference::parse(reference)?;
    RegistrySession::new(parsed, policy, transport)?.pull(false, limits)
}

/// Pull an OCI image from a registry and seed standard `/dev` defaults.
///
/// # Errors
///
/// Returns the same errors as [`import_registry_empty`].
pub fn import_registry(
    reference: &str,
    policy: &RegistryPolicy,
    transport: &mut dyn RegistryTransport,
    limits: &Limits,
) -> Result<FilesystemImage, OciError> {
    let parsed = ImageReference::parse(reference)?;
    RegistrySession::new(parsed, policy, transport)?.pull(true, limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoTransport;

    impl RegistryTransport for NoTransport {
        fn get(
            &mut self,
            _request: &RegistryRequest,
        ) -> Result<RegistryResponse, RegistryTransportError> {
            Err(RegistryTransportError::Other("unexpected".to_string()))
        }
    }

    #[test]
    fn metadata_and_descriptor_bounds_are_enforced() {
        let policy = RegistryPolicy::new()
            .allow_host("registry.example")
            .unwrap();
        let reference = ImageReference::parse("registry.example/app:t").unwrap();
        let mut transport = NoTransport;
        let mut session = RegistrySession::new(reference, &policy, &mut transport).unwrap();
        assert!(session.charge_metadata(MAX_OCI_INDEX_TOTAL_BYTES).is_ok());
        let err = session.charge_metadata(1).unwrap_err();
        assert!(matches!(err, OciError::LimitExceeded(_)), "{err:?}");
        session.descriptors = MAX_OCI_DESCRIPTORS - 1;
        assert!(session.bump_descriptor().is_ok());
        let err = session.bump_descriptor().unwrap_err();
        assert!(matches!(err, OciError::LimitExceeded(_)), "{err:?}");
    }
}
