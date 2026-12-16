//! Configuration and builder for the high-level BACnet client.
//!
//! [`ClientConfig`] holds the parameters used to construct a
//! [`BacnetClient`](super::BacnetClient): the local interface/port to bind, the
//! request and segment timeouts, and how many times to retry. Use
//! [`BacnetClient::builder`](super::BacnetClient::builder) to construct a client
//! fluently:
//!
//! ```rust,no_run
//! use bacnet_rs::client::BacnetClient;
//! use std::time::Duration;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let client = BacnetClient::builder()
//!     .local_addr("0.0.0.0")
//!     .port(0)
//!     .timeout(Duration::from_secs(3))
//!     .retries(2)
//!     .build()?;
//! # let _ = client;
//! # Ok(())
//! # }
//! ```

use std::time::Duration;

use super::{BacnetClient, ClientError};

/// Default per-request timeout used when none is configured.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default time to wait for a SegmentACK: the value the standard suggests for
/// `APDU_Segment_Timeout` (Clause 12.11).
pub const DEFAULT_SEGMENT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default host to bind to (all interfaces, OS-assigned ephemeral port).
pub const DEFAULT_HOST: &str = "0.0.0.0";

/// Configuration parameters for a [`BacnetClient`](super::BacnetClient).
///
/// Construct one via [`BacnetClient::builder`](super::BacnetClient::builder)
/// rather than directly; the builder applies sensible defaults.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Local host/interface to bind the UDP socket to.
    pub host: String,
    /// Local UDP port to bind. `0` lets the OS assign an ephemeral port.
    pub port: u16,
    /// How long to wait for the response to a request (`APDU_Timeout`).
    pub timeout: Duration,
    /// How long to wait for the device to acknowledge segments of a segmented
    /// request (`APDU_Segment_Timeout`). While receiving a segmented response
    /// the client waits four times as long for each further segment.
    pub segment_timeout: Duration,
    /// Number of retransmissions (`Number_Of_APDU_Retries`).
    ///
    /// A request that gets no response within [`timeout`](Self::timeout) is
    /// sent again this many times, and so is a window of request segments
    /// that is not acknowledged within
    /// [`segment_timeout`](Self::segment_timeout). The device may then see a
    /// request more than once, as the standard allows; leave this at `0` if
    /// that is not acceptable for the requests you send.
    pub retries: u8,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.to_string(),
            port: 0,
            timeout: DEFAULT_TIMEOUT,
            segment_timeout: DEFAULT_SEGMENT_TIMEOUT,
            retries: 0,
        }
    }
}

impl ClientConfig {
    /// The address string (`host:port`) the socket will bind to.
    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Fluent builder for a [`BacnetClient`](super::BacnetClient).
///
/// Obtain one from [`BacnetClient::builder`](super::BacnetClient::builder).
#[derive(Debug, Clone, Default)]
pub struct ClientBuilder {
    config: ClientConfig,
}

impl ClientBuilder {
    /// Create a builder with default configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the local host/interface to bind to (default `"0.0.0.0"`).
    pub fn local_addr(mut self, host: impl Into<String>) -> Self {
        self.config.host = host.into();
        self
    }

    /// Set the local UDP port to bind (default `0`, an OS-assigned port).
    pub fn port(mut self, port: u16) -> Self {
        self.config.port = port;
        self
    }

    /// Set how long to wait for the response to a request (default 5 seconds).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.config.timeout = timeout;
        self
    }

    /// Set how long to wait for a SegmentACK (default 5 seconds). See
    /// [`ClientConfig::segment_timeout`].
    pub fn segment_timeout(mut self, segment_timeout: Duration) -> Self {
        self.config.segment_timeout = segment_timeout;
        self
    }

    /// Set the number of retransmissions after a timeout (default `0`). See
    /// [`ClientConfig::retries`].
    pub fn retries(mut self, retries: u8) -> Self {
        self.config.retries = retries;
        self
    }

    /// Consume the builder and bind the client's socket.
    pub fn build(self) -> Result<BacnetClient, ClientError> {
        BacnetClient::from_config(self.config)
    }
}
