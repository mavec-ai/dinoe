//! Optional native `ureq` + rustls transport for registry pulls.
//!
//! This module is compiled only with the `ureq` feature (native CLI/library
//! use); it never enters the WASM engine build.

use std::time::Duration;

use crate::registry::{
    REGISTRY_TIMEOUT_SECONDS, RegistryRequest, RegistryResponse, RegistryTransport,
    RegistryTransportError,
};

const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;

/// Blocking HTTP(S) transport using `ureq` with rustls verification.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    /// Create a transport with the default 60-second overall request timeout.
    #[must_use]
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_secs(REGISTRY_TIMEOUT_SECONDS))
    }

    /// Create a transport with a custom overall per-request timeout.
    #[must_use]
    pub fn with_timeout(timeout: Duration) -> Self {
        let config = ureq::config::Config::builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .timeout_global(Some(timeout))
            .max_response_header_size(MAX_RESPONSE_HEADER_BYTES)
            .user_agent("")
            .accept("")
            .build();
        Self {
            agent: config.new_agent(),
        }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

fn map_ureq_error(err: ureq::Error) -> RegistryTransportError {
    match err {
        ureq::Error::BodyExceedsLimit(_) => RegistryTransportError::ResponseTooLarge,
        ureq::Error::Timeout(_) => RegistryTransportError::Other("request timed out".to_string()),
        ureq::Error::HostNotFound => RegistryTransportError::Other("host not found".to_string()),
        ureq::Error::ConnectionFailed => {
            RegistryTransportError::Other("connection failed".to_string())
        }
        other => RegistryTransportError::Other(other.to_string()),
    }
}

impl RegistryTransport for UreqTransport {
    fn get(
        &mut self,
        request: &RegistryRequest,
    ) -> Result<RegistryResponse, RegistryTransportError> {
        let max_body = u64::try_from(request.max_body).map_err(|_| {
            RegistryTransportError::Other("request body limit is too large".to_string())
        })?;
        let mut builder = self.agent.get(&request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let mut response = builder.call().map_err(map_ureq_error)?;
        let status = response.status().as_u16();
        let mut headers = Vec::new();
        for (name, value) in response.headers() {
            // HTTP allows obs-text bytes in header values. Only headers the
            // protocol actually consumes are parsed/validated strictly; preserve
            // unrelated headers lossily instead of failing the whole request.
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            headers.push((name.as_str().to_string(), value));
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(max_body)
            .read_to_vec()
            .map_err(map_ureq_error)?;
        if body.len() > request.max_body {
            return Err(RegistryTransportError::ResponseTooLarge);
        }
        Ok(RegistryResponse {
            status,
            headers,
            body,
        })
    }
}
