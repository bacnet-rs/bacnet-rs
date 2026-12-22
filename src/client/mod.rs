//! BACnet Client Utilities
//!
//! This module provides high-level client utilities for common BACnet operations
//! such as device discovery, object enumeration, and property reading.
//!
//! The entry point is [`BacnetClient`]. Construct one with [`BacnetClient::new`]
//! for defaults, or with [`BacnetClient::builder`] to customize the local
//! interface, port, timeout, and retries. All methods return [`ClientError`] on
//! failure.

mod config;
mod error;
mod transaction;

pub use config::{
    ClientBuilder, ClientConfig, DEFAULT_HOST, DEFAULT_SEGMENT_TIMEOUT, DEFAULT_TIMEOUT,
    DEFAULT_WINDOW_SIZE,
};
pub use error::ClientError;

use transaction::InvokeIdAllocator;

#[cfg(feature = "std")]
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
#[cfg(feature = "std")]
use std::time::{Duration, Instant};

#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeMap as HashMap, string::String, vec::Vec};

use crate::{
    app::{
        segmentation::{
            AckOutcome, Segment, SegmentAck, SegmentReceiver, SegmentSender,
            CONFIRMED_REQUEST_SEGMENT_HEADER_LEN, MAX_WINDOW_SIZE,
        },
        Apdu, MaxApduSize, MaxSegments,
    },
    datalink::bip::BACNET_IP_PORT,
    encoding::{
        decode_object_identifier,
        tag::{ApplicationTagNumber, Tag, TagClass},
    },
    network::{NetworkAddress, NetworkLayerMessage, NetworkMessageType, Npdu},
    object::{EngineeringUnits, ObjectIdentifier, ObjectType, PropertyIdentifier, Segmentation},
    property::{encode_property_value, PropertyValue},
    service::{
        AbortReason, ConfirmedServiceChoice, IAmRequest, PropertyReference, PropertyResultValue,
        ReadAccessResult, ReadAccessSpecification, ReadPropertyMultipleRequest,
        ReadPropertyMultipleResponse, ReadPropertyRequest, ReadPropertyResponse, RejectReason,
        UnconfirmedServiceChoice, WhoIsRequest, WritePropertyRequest,
    },
};

/// BVLC function code: Original-Unicast-NPDU.
const BVLC_ORIGINAL_UNICAST: u8 = 0x0A;
/// BVLC function code: Original-Broadcast-NPDU (local subnet broadcast).
const BVLC_ORIGINAL_BROADCAST: u8 = 0x0B;

/// Segments accepted in one response when the configured
/// `max_segments_accepted` states no bound (`Unspecified` or
/// `GreaterThan64`), so that a device cannot make the client buffer without
/// limit.
const UNBOUNDED_RESPONSE_SEGMENTS: usize = 1024;

/// Largest APDU the client itself sends or accepts (BACnet/IP).
const LOCAL_MAX_APDU: usize = 1476;
/// Octets of header in an unsegmented Confirmed-Request: PDU type and flags,
/// max-segments/max-APDU, invoke ID and service choice.
const CONFIRMED_REQUEST_HEADER_LEN: usize = 4;

/// A PDU recognised as belonging to the confirmed request in flight. What it
/// means depends on the state of the transaction (Clause 5.4.4).
enum ConfirmedResponse {
    /// The whole response: ComplexAck service data, or empty for a SimpleAck.
    Complete(Vec<u8>),
    /// One segment of a segmented ComplexAck.
    Segment {
        header: SegmentHeader,
        data: Vec<u8>,
    },
    /// The device acknowledging segments of a segmented request.
    SegmentAck(SegmentAck),
    /// An Error PDU.
    Error { class: u32, code: u32 },
    /// A Reject PDU.
    Reject(RejectReason),
    /// An Abort PDU sent by the server.
    Abort(AbortReason),
}

/// Segmentation fields from the header of a segmented ComplexAck.
struct SegmentHeader {
    sequence_number: u8,
    proposed_window_size: u8,
    more_follows: bool,
}

impl SegmentHeader {
    /// The segment these fields describe, carrying `data`.
    fn segment<'a>(&self, data: &'a [u8]) -> Segment<'a> {
        Segment {
            sequence_number: self.sequence_number,
            proposed_window_size: self.proposed_window_size,
            more_follows: self.more_follows,
            data,
        }
    }
}

/// High-level BACnet client for device communication
#[cfg(feature = "std")]
pub struct BacnetClient {
    socket: UdpSocket,
    timeout: Duration,
    /// How long to wait for a SegmentACK (`APDU_Segment_Timeout`).
    segment_timeout: Duration,
    /// Window size proposed for segmented requests and the largest granted
    /// for segmented responses (1 to 127).
    window_size: u8,
    /// Most segments accepted in one response, as advertised in the header of
    /// every confirmed request and enforced while reassembling.
    max_segments_accepted: MaxSegments,
    /// `Number_Of_APDU_Retries`: retransmissions of an unanswered request,
    /// and of an unacknowledged window of segments.
    retries: u8,
    /// Allocates invoke IDs for confirmed-request transactions.
    invoke_ids: InvokeIdAllocator,
}

/// Discovered BACnet device information
#[derive(Debug, Clone)]
pub struct DeviceInfo {
    pub device_id: u32,
    /// UDP address of the device, or of the BACnet router used as its next hop.
    pub address: SocketAddr,
    /// BACnet source network/address from a routed I-Am response.
    ///
    /// This is `None` for directly connected BACnet/IP devices. For a routed
    /// device it must be used as DNET/DADR on subsequent requests.
    pub route: Option<NetworkAddress>,
    pub vendor_id: u16,
    pub vendor_name: String,
    pub max_apdu: u32,
    pub segmentation: Segmentation,
}

impl DeviceInfo {
    /// Return the complete destination needed for subsequent requests.
    pub fn target(&self) -> BacnetTarget {
        self.into()
    }
}

/// A BACnet router discovered through I-Am-Router-To-Network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredRouter {
    /// UDP address to use as the next hop.
    pub address: SocketAddr,
    /// BACnet network numbers advertised by this router.
    pub networks: Vec<u16>,
}

/// What a device can receive: the limits it announces in its I-Am and,
/// optionally, the one it publishes only as a property of its Device object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceCapabilities {
    /// The device's `Max_APDU_Length_Accepted`, in octets.
    pub max_apdu: u32,
    /// The device's `Segmentation_Supported`.
    pub segmentation: Segmentation,
    /// The device's `Max_Segments_Accepted`: the most segments it takes in
    /// one request. `None` when unknown, in which case the client does not
    /// limit the number of segments it sends. An I-Am does not carry this;
    /// see [`BacnetClient::resolve_target`].
    pub max_segments_accepted: Option<u32>,
}

/// Physical next hop plus an optional BACnet network-layer destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacnetTarget {
    pub address: SocketAddr,
    pub route: Option<NetworkAddress>,
    /// The device's receive limits, when known.
    ///
    /// With these the client sends a request that exceeds the device's maximum
    /// APDU length as a segmented request, or fails with
    /// [`ClientError::RequestTooLarge`] if the device cannot receive segments,
    /// or with [`ClientError::TooManySegments`] if it would need more
    /// segments than the device accepts.
    /// Without them (`None`) every request is sent unsegmented.
    ///
    /// A target converted from a [`DeviceInfo`] carries the values from the
    /// device's I-Am, which leaves `Max_Segments_Accepted` unknown;
    /// [`BacnetClient::resolve_target`] fills that in too.
    pub capabilities: Option<DeviceCapabilities>,
}

impl BacnetTarget {
    pub fn new(address: SocketAddr) -> Self {
        Self {
            address,
            route: None,
            capabilities: None,
        }
    }

    pub fn routed(address: SocketAddr, route: NetworkAddress) -> Self {
        Self {
            address,
            route: Some(route),
            capabilities: None,
        }
    }

    /// Record the device's maximum APDU length and segmentation support, so
    /// that oversized requests are segmented (see
    /// [`capabilities`](Self::capabilities)).
    pub fn with_capabilities(mut self, max_apdu: u32, segmentation: Segmentation) -> Self {
        self.capabilities = Some(DeviceCapabilities {
            max_apdu,
            segmentation,
            max_segments_accepted: None,
        });
        self
    }

    /// Record the device's `Max_Segments_Accepted`, so that a request needing
    /// more segments fails with [`ClientError::TooManySegments`] before
    /// anything is sent. Call it after
    /// [`with_capabilities`](Self::with_capabilities): it has no effect on a
    /// target whose capabilities are unknown.
    pub fn with_max_segments_accepted(mut self, max_segments_accepted: u32) -> Self {
        if let Some(capabilities) = self.capabilities.as_mut() {
            capabilities.max_segments_accepted = Some(max_segments_accepted);
        }
        self
    }
}

impl From<SocketAddr> for BacnetTarget {
    fn from(address: SocketAddr) -> Self {
        Self::new(address)
    }
}

impl From<&DeviceInfo> for BacnetTarget {
    fn from(device: &DeviceInfo) -> Self {
        Self {
            address: device.address,
            route: device.route.clone(),
            capabilities: Some(DeviceCapabilities {
                max_apdu: device.max_apdu,
                segmentation: device.segmentation,
                max_segments_accepted: None,
            }),
        }
    }
}

impl From<&BacnetTarget> for BacnetTarget {
    fn from(target: &BacnetTarget) -> Self {
        target.clone()
    }
}

struct DecodedBacnetIpFrame<'a> {
    source: SocketAddr,
    npdu: Npdu,
    payload: &'a [u8],
}

/// Object information with common properties
#[derive(Debug, Clone)]
pub struct ObjectInfo {
    pub object_identifier: ObjectIdentifier,
    pub object_name: Option<String>,
    pub description: Option<String>,
    pub present_value: Option<PropertyValue>,
    pub units: Option<EngineeringUnits>,
    pub status_flags: Option<Vec<bool>>,
}

/// Result of a verified write (see [`BacnetClient::write_property_verified`]).
///
/// A BACnet `SimpleAck` only confirms the device *accepted* the WriteProperty
/// request — not that the value became effective. For commandable objects the
/// `Present_Value` is resolved from the priority array, so an accepted write can
/// still be overridden by a higher-priority slot (or the property may not be
/// commandable at the chosen priority). This type makes that difference visible.
#[derive(Debug, Clone, PartialEq)]
pub enum WriteOutcome {
    /// The device acknowledged the write and a read-back confirms the value.
    Verified,
    /// The device acknowledged the write, but reading the property back shows a
    /// different value — the write did not take effect.
    NotEffective {
        /// The value the property actually holds after the write.
        read_back: PropertyValue,
    },
}

#[cfg(feature = "std")]
impl BacnetClient {
    /// Create a new BACnet client with default configuration.
    ///
    /// Binds to all interfaces on an OS-assigned ephemeral port with a 5 second
    /// timeout. Use [`BacnetClient::builder`] to customize.
    pub fn new() -> Result<Self, ClientError> {
        Self::from_config(ClientConfig::default())
    }

    /// Create a new BACnet client with a specific local socket address (any
    /// type implementing [`ToSocketAddrs`]).
    pub fn new_with_local_addr<A: ToSocketAddrs>(addr: A) -> Result<Self, ClientError> {
        Self::from_socket(UdpSocket::bind(addr)?, &ClientConfig::default())
    }

    /// Begin building a client with custom configuration.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// The per-request timeout this client is configured with.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The local socket address the client is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr, ClientError> {
        Ok(self.socket.local_addr()?)
    }

    /// Construct a client from a fully-specified [`ClientConfig`], binding the
    /// UDP socket.
    pub(crate) fn from_config(config: ClientConfig) -> Result<Self, ClientError> {
        Self::from_socket(UdpSocket::bind(config.bind_addr())?, &config)
    }

    /// Wrap a bound socket in a client configured by `config`.
    fn from_socket(socket: UdpSocket, config: &ClientConfig) -> Result<Self, ClientError> {
        // A blocked receive must wake in time for whichever timer is shorter.
        socket.set_read_timeout(Some(config.timeout.min(config.segment_timeout)))?;

        Ok(Self {
            socket,
            timeout: config.timeout,
            segment_timeout: config.segment_timeout,
            window_size: config.window_size.clamp(1, MAX_WINDOW_SIZE),
            max_segments_accepted: config.max_segments_accepted,
            retries: config.retries,
            invoke_ids: InvokeIdAllocator::new(),
        })
    }

    /// Discover a device by IP address
    pub fn discover_device(&self, target_addr: SocketAddr) -> Result<DeviceInfo, ClientError> {
        // Send Who-Is request
        let whois = WhoIsRequest::new();
        let mut buffer = Vec::new();
        whois.encode(&mut buffer)?;

        // Create and send message
        let message =
            self.create_unconfirmed_message(UnconfirmedServiceChoice::WhoIs as u8, &buffer);
        self.socket.send_to(&message, target_addr)?;

        // Wait for I-Am response
        let mut recv_buffer = [0u8; 1500];
        let start_time = Instant::now();

        while start_time.elapsed() < self.timeout {
            match self.socket.recv_from(&mut recv_buffer) {
                Ok((len, source)) => {
                    if source == target_addr {
                        if let Some(device_info) =
                            self.parse_iam_response(&recv_buffer[..len], source)
                        {
                            return Ok(device_info);
                        }
                    }
                }
                // A per-recv socket timeout is WouldBlock on Unix and TimedOut
                // on Windows; both mean "nothing yet", so keep waiting until our
                // own deadline elapses.
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e.into()),
            }
        }

        Err(ClientError::Timeout)
    }

    /// Broadcast a Who-Is on the local subnet and collect every device that
    /// answers with an I-Am, until the configured timeout elapses.
    ///
    /// `low_limit` and `high_limit` bound the device-instance range; pass both
    /// to target a range, or `None`/`None` to ask every device. Results are
    /// de-duplicated by device id.
    ///
    /// Unlike [`discover_device`](Self::discover_device) (which unicasts to a
    /// single known address), this reaches all devices on the local network.
    pub fn who_is(
        &self,
        low_limit: Option<u32>,
        high_limit: Option<u32>,
    ) -> Result<Vec<DeviceInfo>, ClientError> {
        let broadcast = SocketAddr::from(([255, 255, 255, 255], BACNET_IP_PORT));
        self.who_is_to(broadcast, low_limit, high_limit)
    }

    /// Discover every BACnet router visible through the limited IP broadcast.
    pub fn who_is_router(
        &self,
        destination_network: Option<u16>,
    ) -> Result<Vec<DiscoveredRouter>, ClientError> {
        let broadcast = SocketAddr::from(([255, 255, 255, 255], BACNET_IP_PORT));
        self.who_is_router_to(broadcast, destination_network)
    }

    /// Send Who-Is-Router-To-Network to an explicit UDP destination.
    ///
    /// With `destination_network = None`, all receiving routers may respond
    /// with their reachable networks. With a network number, only routers that
    /// can reach that network should respond.
    pub fn who_is_router_to(
        &self,
        target_addr: SocketAddr,
        destination_network: Option<u16>,
    ) -> Result<Vec<DiscoveredRouter>, ClientError> {
        self.socket.set_broadcast(true)?;
        let frame =
            self.create_who_is_router_frame(destination_network, is_broadcast_target(target_addr));
        self.socket.send_to(&frame, target_addr)?;
        self.collect_router_responses()
    }

    /// Send a Who-Is to a specific address (broadcast or unicast) and collect
    /// all I-Am replies until the timeout elapses.
    ///
    /// This is the explicit-target form of [`who_is`](Self::who_is); use it for
    /// subnet-directed broadcasts (e.g. `192.168.1.255:47808`) or to query a
    /// BBMD/foreign-device peer directly.
    ///
    /// Broadcast targets (the limited broadcast `255.255.255.255` or a local
    /// interface's subnet broadcast) are sent as a global-broadcast NPDU in an
    /// Original-Broadcast-NPDU BVLC, matching the reference bacnet-stack;
    /// anything else is sent as a plain unicast frame.
    pub fn who_is_to(
        &self,
        target_addr: SocketAddr,
        low_limit: Option<u32>,
        high_limit: Option<u32>,
    ) -> Result<Vec<DeviceInfo>, ClientError> {
        // Enable broadcast so sends to a broadcast address are permitted.
        self.socket.set_broadcast(true)?;

        let whois = match (low_limit, high_limit) {
            (Some(low), Some(high)) => WhoIsRequest::for_range(low, high),
            _ => WhoIsRequest::new(),
        };
        let mut buffer = Vec::new();
        whois.encode(&mut buffer)?;

        let message = self.create_unconfirmed_frame(
            UnconfirmedServiceChoice::WhoIs as u8,
            &buffer,
            is_broadcast_target(target_addr),
        );
        self.socket.send_to(&message, target_addr)?;

        self.collect_iam_responses()
    }

    /// Send Who-Is through a known BACnet router to every station on a
    /// downstream BACnet network and collect the resulting I-Am responses.
    ///
    /// The UDP datagram is unicast to `router_addr`; `destination_network` is
    /// encoded as DNET with an empty DADR, which is a broadcast on that BACnet
    /// network. Pass both instance limits to restrict the scan, or neither to
    /// discover every device on the network.
    pub fn who_is_network(
        &self,
        router_addr: SocketAddr,
        destination_network: u16,
        low_limit: Option<u32>,
        high_limit: Option<u32>,
    ) -> Result<Vec<DeviceInfo>, ClientError> {
        // Permit either a unicast router address or a subnet broadcast address.
        self.socket.set_broadcast(true)?;

        let whois = match (low_limit, high_limit) {
            (Some(low), Some(high)) => WhoIsRequest::for_range(low, high),
            _ => WhoIsRequest::new(),
        };
        let mut service_data = Vec::new();
        whois.encode(&mut service_data)?;

        let message = self.create_who_is_network_frame(destination_network, &service_data);
        self.socket.send_to(&message, router_addr)?;

        self.collect_iam_responses()
    }

    /// Read the device's object list
    pub fn read_object_list<T>(
        &self,
        target: T,
        device_id: u32,
    ) -> Result<Vec<ObjectIdentifier>, ClientError>
    where
        T: Into<BacnetTarget>,
    {
        let target = target.into();
        let device_object = ObjectIdentifier::new(ObjectType::Device, device_id);
        let property_ref = PropertyReference::new(PropertyIdentifier::ObjectList); // Object_List property
        let read_spec = ReadAccessSpecification::new(device_object, vec![property_ref]);
        let rpm_request = ReadPropertyMultipleRequest::new(vec![read_spec]);

        let response_data = self.send_confirmed_request(
            &target,
            ConfirmedServiceChoice::ReadPropertyMultiple,
            &self.encode_rpm_request(&rpm_request)?,
        )?;

        // The Object_List property comes back as a list of object identifiers
        // inside the ReadPropertyMultiple result. Prefer the structured decoder;
        // the device object itself is dropped.
        let mut objects = Vec::new();
        if let Ok(response) = ReadPropertyMultipleResponse::decode(&response_data) {
            for access in response.read_access_results {
                for result in access.results {
                    if let PropertyResultValue::Value(values) = result.value {
                        for value in values {
                            if let PropertyValue::ObjectIdentifier(oid) = value {
                                if oid.object_type != ObjectType::Device {
                                    objects.push(oid);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Backstop: if the structured decode produced nothing (e.g. an encoding
        // variant it doesn't yet fully handle), scan the raw response for object
        // identifiers so discovery still works.
        if objects.is_empty() {
            objects = Self::scan_object_identifiers(&response_data);
        }

        Ok(objects)
    }

    /// Scan a raw response buffer for application-tagged object identifiers
    /// (tag `0xC4`), skipping the device object. Used as a fallback when the
    /// structured ReadPropertyMultiple decoder yields nothing.
    fn scan_object_identifiers(data: &[u8]) -> Vec<ObjectIdentifier> {
        let mut objects = Vec::new();
        let mut pos = 0;

        while pos < data.len() {
            // Look for an application-tagged, 4-octet object identifier.
            let is_object_id_tag = matches!(
                Tag::decode(&data[pos..]),
                Ok((tag, _))
                    if tag.class == TagClass::Application
                        && tag.number == u32::from(ApplicationTagNumber::ObjectIdentifier)
                        && tag.content_length() == Some(4)
            );

            if is_object_id_tag {
                match decode_object_identifier(&data[pos..]) {
                    Ok((identifier, consumed)) => {
                        if identifier.object_type != ObjectType::Device {
                            objects.push(identifier);
                        }
                        pos += consumed;
                    }
                    Err(_) => pos += 1,
                }
            } else {
                pos += 1;
            }
        }

        objects
    }

    /// Read properties for multiple objects
    pub fn read_objects_properties<T>(
        &self,
        target: T,
        objects: &[ObjectIdentifier],
    ) -> Result<Vec<ObjectInfo>, ClientError>
    where
        T: Into<BacnetTarget>,
    {
        let target = target.into();
        let mut objects_info = Vec::new();
        let batch_size = 5;

        for chunk in objects.chunks(batch_size) {
            let mut read_specs = Vec::new();

            for obj in chunk {
                let mut property_refs = Vec::new();

                // Always read basic properties
                property_refs.push(PropertyReference::new(PropertyIdentifier::ObjectName)); // Object_Name
                property_refs.push(PropertyReference::new(PropertyIdentifier::Description)); // Description

                // Add Present_Value for input/output/value objects
                match obj.object_type {
                    ObjectType::AnalogInput
                    | ObjectType::AnalogOutput
                    | ObjectType::AnalogValue
                    | ObjectType::BinaryInput
                    | ObjectType::BinaryOutput
                    | ObjectType::BinaryValue
                    | ObjectType::MultiStateInput
                    | ObjectType::MultiStateOutput
                    | ObjectType::MultiStateValue => {
                        property_refs
                            .push(PropertyReference::new(PropertyIdentifier::PresentValue)); // Present_Value
                        property_refs.push(PropertyReference::new(PropertyIdentifier::StatusFlags));
                        // Status_Flags
                    }
                    _ => {}
                }

                // Add Units for analog objects
                match obj.object_type {
                    ObjectType::AnalogInput
                    | ObjectType::AnalogOutput
                    | ObjectType::AnalogValue => {
                        property_refs.push(PropertyReference::new(PropertyIdentifier::Units));
                    }
                    _ => {}
                }

                read_specs.push(ReadAccessSpecification::new(*obj, property_refs));
            }

            let rpm_request = ReadPropertyMultipleRequest::new(read_specs);

            match self.send_confirmed_request(
                &target,
                ConfirmedServiceChoice::ReadPropertyMultiple,
                &self.encode_rpm_request(&rpm_request)?,
            ) {
                Ok(response_data) => {
                    match ReadPropertyMultipleResponse::decode(&response_data) {
                        Ok(response) => {
                            for access in response.read_access_results {
                                objects_info.push(Self::object_info_from_access(access));
                            }
                        }
                        Err(_) => {
                            // Add objects with minimal info on parse failure
                            for obj in chunk {
                                objects_info.push(ObjectInfo {
                                    object_identifier: *obj,
                                    object_name: None,
                                    description: None,
                                    present_value: None,
                                    units: None,
                                    status_flags: None,
                                });
                            }
                        }
                    }
                }
                Err(_) => {
                    // Add objects with minimal info on communication failure
                    for obj in chunk {
                        objects_info.push(ObjectInfo {
                            object_identifier: *obj,
                            object_name: None,
                            description: None,
                            present_value: None,
                            units: None,
                            status_flags: None,
                        });
                    }
                }
            }

            // Small delay between requests
            std::thread::sleep(Duration::from_millis(100));
        }

        Ok(objects_info)
    }

    /// Read any set of properties from any set of objects in one
    /// ReadPropertyMultiple request.
    ///
    /// Each [`ReadAccessSpecification`] names an object and the properties to
    /// read from it. The results come back in the same order, one
    /// [`ReadAccessResult`] per object; a property the device could not read
    /// is reported inside its result as [`PropertyResultValue::Error`] rather
    /// than failing the whole call.
    ///
    /// Nothing is batched: everything is sent as a single request. If that
    /// exceeds the device's maximum APDU length it is sent segmented, provided
    /// the target's capabilities are known (see
    /// [`BacnetTarget::capabilities`]), and a response too large for one APDU
    /// is reassembled from its segments.
    pub fn read_property_multiple<T>(
        &self,
        target: T,
        specifications: Vec<ReadAccessSpecification>,
    ) -> Result<Vec<ReadAccessResult>, ClientError>
    where
        T: Into<BacnetTarget>,
    {
        let target = target.into();
        let request = ReadPropertyMultipleRequest::new(specifications);

        let response_data = self.send_confirmed_request(
            &target,
            ConfirmedServiceChoice::ReadPropertyMultiple,
            &self.encode_rpm_request(&request)?,
        )?;

        let response = ReadPropertyMultipleResponse::decode(&response_data)?;
        Ok(response.read_access_results)
    }

    /// Read a device's `Max_Segments_Accepted` from its Device object.
    ///
    /// Returns `None` if the device does not have the property, which is
    /// usual for one that does not support segmentation.
    pub fn read_max_segments_accepted<T>(
        &self,
        target: T,
        device_id: u32,
    ) -> Result<Option<u32>, ClientError>
    where
        T: Into<BacnetTarget>,
    {
        let read = self.read_property(
            target,
            ObjectIdentifier::new(ObjectType::Device, device_id),
            PropertyIdentifier::MaxSegmentsAccepted,
        );
        match read {
            Ok(values) => match values.first() {
                Some(PropertyValue::Unsigned(value)) => {
                    Ok(Some(u32::try_from(*value).unwrap_or(u32::MAX)))
                }
                other => Err(ClientError::Decode(format!(
                    "Max_Segments_Accepted is not an unsigned integer: {other:?}"
                ))),
            },
            // The device answered, but has no such property.
            Err(ClientError::PropertyError { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The target for a discovered device, with every receive limit the
    /// client makes use of.
    ///
    /// `device.target()` carries what the I-Am announced. This additionally
    /// reads `Max_Segments_Accepted` from a device that can receive segments,
    /// so that a request needing more segments than the device takes fails
    /// with [`ClientError::TooManySegments`] instead of being aborted by the
    /// device part-way through.
    pub fn resolve_target(&self, device: &DeviceInfo) -> Result<BacnetTarget, ClientError> {
        let target = device.target();
        if !matches!(
            device.segmentation,
            Segmentation::Both | Segmentation::Receive
        ) {
            return Ok(target);
        }
        match self.read_max_segments_accepted(&target, device.device_id)? {
            Some(max_segments) => Ok(target.with_max_segments_accepted(max_segments)),
            None => Ok(target),
        }
    }

    /// Read a property of an object and return all decoded values.
    ///
    /// Most properties decode to a single value; arrays and lists (e.g.
    /// `Object_List`, `Priority_Array`) decode to several, so the full set is
    /// returned. Returns [`ClientError::PropertyError`] if the device reports
    /// the property as unknown, or [`ClientError::Timeout`] if there is no
    /// response.
    pub fn read_property<T>(
        &self,
        target: T,
        object: ObjectIdentifier,
        property: PropertyIdentifier,
    ) -> Result<Vec<PropertyValue>, ClientError>
    where
        T: Into<BacnetTarget>,
    {
        let target = target.into();
        let request = ReadPropertyRequest::new(object, property);
        let mut service_data = Vec::new();
        request.encode(&mut service_data)?;

        let response_data = self.send_confirmed_request(
            &target,
            ConfirmedServiceChoice::ReadProperty,
            &service_data,
        )?;

        Ok(ReadPropertyResponse::decode(&response_data)?.property_values)
    }

    /// Write a single property of an object.
    ///
    /// `priority` is the BACnet command priority (1-16) for commandable
    /// properties such as Present_Value; pass `None` to omit it. A successful
    /// write is acknowledged with a SimpleAck; a device-side failure surfaces as
    /// [`ClientError::PropertyError`] / [`ClientError::Rejected`] /
    /// [`ClientError::Abort`].
    pub fn write_property<T>(
        &self,
        target: T,
        object: ObjectIdentifier,
        property: PropertyIdentifier,
        value: &PropertyValue,
        priority: Option<u8>,
    ) -> Result<(), ClientError>
    where
        T: Into<BacnetTarget>,
    {
        let target = target.into();
        let mut encoded_value = Vec::new();
        encode_property_value(value, &mut encoded_value)?;

        let property_id: u32 = property.into();
        let request = match priority {
            Some(p) => WritePropertyRequest::with_priority(object, property_id, encoded_value, p),
            None => WritePropertyRequest::new(object, property_id, encoded_value),
        };

        let mut service_data = Vec::new();
        request.encode(&mut service_data)?;

        // A successful WriteProperty is a SimpleAck (empty service data); any
        // Error/Reject/Abort is surfaced as a typed error by the request path.
        self.send_confirmed_request(
            &target,
            ConfirmedServiceChoice::WriteProperty,
            &service_data,
        )?;

        Ok(())
    }

    /// Write a property and then read it back to confirm it took effect.
    ///
    /// This is the safe way to command a value: it returns
    /// - `Err(..)` if the device *refused* the write (Error/Reject/Abort) or a
    ///   transfer failed;
    /// - `Ok(WriteOutcome::Verified)` if the read-back matches `value`;
    /// - `Ok(WriteOutcome::NotEffective { read_back })` if the device
    ///   acknowledged the write but the property still reports a different value
    ///   (e.g. a higher-priority command is winning, or the property is not
    ///   commandable at this priority).
    ///
    /// Floating-point values are compared with a small tolerance.
    ///
    /// A device commonly returns the SimpleAck *before* `Present_Value` reflects
    /// the new command (priority-array resolution can lag), so the read-back is
    /// polled a few times before concluding the write did not take effect.
    pub fn write_property_verified<T>(
        &self,
        target: T,
        object: ObjectIdentifier,
        property: PropertyIdentifier,
        value: &PropertyValue,
        priority: Option<u8>,
    ) -> Result<WriteOutcome, ClientError>
    where
        T: Into<BacnetTarget>,
    {
        /// How many times to read back before concluding the write didn't take.
        const VERIFY_ATTEMPTS: u32 = 4;
        /// Delay between read-back attempts, giving the device time to apply the
        /// command to `Present_Value`.
        const VERIFY_DELAY: Duration = Duration::from_millis(150);

        let target = target.into();
        self.write_property(&target, object, property, value, priority)?;

        let mut read_back = Vec::new();
        for attempt in 0..VERIFY_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(VERIFY_DELAY);
            }
            read_back = self.read_property(&target, object, property)?;
            if read_back.iter().any(|v| values_equivalent(value, v)) {
                return Ok(WriteOutcome::Verified);
            }
        }

        // Not verified: report the value the property actually holds.
        let read_back = read_back.into_iter().next().unwrap_or(PropertyValue::Null);
        Ok(WriteOutcome::NotEffective { read_back })
    }

    /// Create an unconfirmed message
    fn create_unconfirmed_message(&self, service_choice: u8, service_data: &[u8]) -> Vec<u8> {
        self.create_unconfirmed_frame(service_choice, service_data, false)
    }

    /// Build a BACnet/IP frame for an unconfirmed request.
    ///
    /// `broadcast` selects the frame shape as a pair, matching YABE: a broadcast carries a global-broadcast NPDU
    ///
    /// (DNET `0xFFFF`, hop count 255) inside an Original-Broadcast-NPDU BVLC,
    /// while a unicast carries a plain local NPDU inside Original-Unicast-NPDU.
    fn create_unconfirmed_frame(
        &self,
        service_choice: u8,
        service_data: &[u8],
        broadcast: bool,
    ) -> Vec<u8> {
        let (npdu, bvlc_function) = if broadcast {
            (Npdu::global_broadcast(), BVLC_ORIGINAL_BROADCAST)
        } else {
            let mut npdu = Npdu::new();
            npdu.control.expecting_reply = false;
            npdu.control.priority = 0;
            (npdu, BVLC_ORIGINAL_UNICAST)
        };

        self.create_unconfirmed_frame_with_npdu(service_choice, service_data, npdu, bvlc_function)
    }

    /// Build an unconfirmed BACnet/IP frame from an explicitly addressed NPDU.
    fn create_unconfirmed_frame_with_npdu(
        &self,
        service_choice: u8,
        service_data: &[u8],
        npdu: Npdu,
        bvlc_function: u8,
    ) -> Vec<u8> {
        let npdu_buffer = npdu.encode();

        // Create unconfirmed service request APDU
        let mut apdu = vec![0x10]; // Unconfirmed-Request PDU type
        apdu.push(service_choice);
        apdu.extend_from_slice(service_data);

        // Combine NPDU and APDU
        let mut message = npdu_buffer;
        message.extend_from_slice(&apdu);

        // Wrap in BVLC header for BACnet/IP
        let mut bvlc_message = vec![0x81, bvlc_function, 0x00, 0x00];
        bvlc_message.extend_from_slice(&message);

        // Update BVLC length
        let total_len = bvlc_message.len() as u16;
        bvlc_message[2] = (total_len >> 8) as u8;
        bvlc_message[3] = (total_len & 0xFF) as u8;

        bvlc_message
    }

    /// Build a Who-Is whose NPDU destination is a broadcast on `network`.
    fn create_who_is_network_frame(&self, network: u16, service_data: &[u8]) -> Vec<u8> {
        // The IP packet is unicast to the known router. The NPDU destination,
        // not the BVLC function or IP address, asks the router to broadcast the
        // Who-Is on the downstream BACnet network. An empty DADR means every
        // station on DNET.
        let mut npdu = Npdu::new();
        npdu.set_destination(NetworkAddress::new(network, Vec::new()));
        npdu.hop_count = Some(255);

        self.create_unconfirmed_frame_with_npdu(
            UnconfirmedServiceChoice::WhoIs as u8,
            service_data,
            npdu,
            BVLC_ORIGINAL_UNICAST,
        )
    }

    /// Build a Who-Is-Router-To-Network network-layer message.
    fn create_who_is_router_frame(
        &self,
        destination_network: Option<u16>,
        broadcast: bool,
    ) -> Vec<u8> {
        let mut npdu = Npdu::new();
        npdu.control.network_message = true;

        let message_data = destination_network.map(|network| network.to_be_bytes().to_vec());
        let network_message =
            NetworkLayerMessage::new(NetworkMessageType::WhoIsRouterToNetwork, message_data);

        let mut payload = npdu.encode();
        payload.extend_from_slice(&network_message.encode());
        Self::wrap_bvlc(
            if broadcast {
                BVLC_ORIGINAL_BROADCAST
            } else {
                BVLC_ORIGINAL_UNICAST
            },
            &payload,
        )
    }

    fn wrap_bvlc(function: u8, payload: &[u8]) -> Vec<u8> {
        let total_len = 4 + payload.len();
        let mut frame = Vec::with_capacity(total_len);
        frame.extend_from_slice(&[0x81, function, (total_len >> 8) as u8, total_len as u8]);
        frame.extend_from_slice(payload);
        frame
    }

    /// Collect and de-duplicate I-Am responses until the client timeout.
    fn collect_iam_responses(&self) -> Result<Vec<DeviceInfo>, ClientError> {
        let mut devices = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut recv_buffer = [0u8; 1500];
        let start_time = Instant::now();

        while start_time.elapsed() < self.timeout {
            match self.socket.recv_from(&mut recv_buffer) {
                Ok((len, source)) => {
                    if let Some(info) = self.parse_iam_response(&recv_buffer[..len], source) {
                        if seen.insert(info.device_id) {
                            devices.push(info);
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
        }

        Ok(devices)
    }

    fn collect_router_responses(&self) -> Result<Vec<DiscoveredRouter>, ClientError> {
        let mut routers: Vec<DiscoveredRouter> = Vec::new();
        let mut recv_buffer = [0u8; 1500];
        let start_time = Instant::now();

        while start_time.elapsed() < self.timeout {
            match self.socket.recv_from(&mut recv_buffer) {
                Ok((len, source)) => {
                    if let Some(response) =
                        self.parse_i_am_router_response(&recv_buffer[..len], source)
                    {
                        if let Some(existing) = routers
                            .iter_mut()
                            .find(|router| router.address == response.address)
                        {
                            for network in response.networks {
                                if !existing.networks.contains(&network) {
                                    existing.networks.push(network);
                                }
                            }
                            existing.networks.sort_unstable();
                        } else {
                            routers.push(response);
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
        }

        routers.sort_by_key(|router| router.address);
        Ok(routers)
    }

    /// Send a confirmed request and wait for the matching response.
    ///
    /// A fresh invoke ID is allocated for the transaction. Returns the
    /// ComplexAck service data on success, an empty `Vec` for a SimpleAck, or a
    /// typed [`ClientError`] if the device responds with Error/Reject/Abort or
    /// the request times out.
    ///
    /// This is the client transaction state machine of Clause 5.4.4:
    ///
    /// - A request too large for the device's maximum APDU length is sent in
    ///   segments when the target's capabilities are known (see
    ///   [`BacnetTarget::capabilities`]).
    /// - A request that gets no response within the timeout is sent again, up
    ///   to the configured number of retries, with the same invoke ID.
    /// - A segmented ComplexAck is reassembled: each window of segments is
    ///   acknowledged with a SegmentACK and the complete service data is
    ///   returned once the final segment arrives.
    fn send_confirmed_request(
        &self,
        target: &BacnetTarget,
        service_choice: ConfirmedServiceChoice,
        service_data: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let invoke_id = self.invoke_ids.next_id();
        let segment_size = Self::request_segment_size(target, service_data.len())?;
        let mut retry_count = 0;

        loop {
            // A response can already arrive while the last request segments
            // are awaiting their acknowledgment.
            let early_response = match segment_size {
                Some(segment_size) => self.send_segmented_request(
                    target,
                    invoke_id,
                    service_choice,
                    service_data,
                    segment_size,
                )?,
                None => {
                    let apdu = Apdu::ConfirmedRequest {
                        segmented: false,
                        more_follows: false,
                        segmented_response_accepted: true,
                        max_segments: self.max_segments_accepted,
                        max_response_size: MaxApduSize::Up1476,
                        invoke_id,
                        sequence_number: None,
                        proposed_window_size: None,
                        service_choice,
                        service_data: service_data.to_vec(),
                    };
                    self.send_apdu(target, &apdu, true)?;
                    None
                }
            };

            match self.await_confirmation(target, invoke_id, early_response)? {
                Some(response_data) => return Ok(response_data),
                // TimeoutUnsegmented / TimeoutSegmented: send it all again.
                None if retry_count < self.retries => retry_count += 1,
                // FinalTimeout.
                None => return Err(ClientError::Timeout),
            }
        }
    }

    /// Wait for the response to a request that has been sent in full.
    ///
    /// Covers the states AWAIT_CONFIRMATION and, once the first segment of a
    /// segmented ComplexAck arrives, SEGMENTED_CONF. `first` is a response
    /// that arrived while the request was still being acknowledged.
    ///
    /// Returns `Ok(None)` if nothing at all arrived within the timeout, which
    /// lets the caller retry the request. Once a segmented response has
    /// started there is no retry: a gap longer than four segment timeouts
    /// fails with [`ClientError::Timeout`].
    fn await_confirmation(
        &self,
        target: &BacnetTarget,
        invoke_id: u8,
        first: Option<ConfirmedResponse>,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        let mut recv_buffer = [0u8; 1500];
        let mut pending = first;
        let mut receiver: Option<SegmentReceiver> = None;
        let mut deadline = Instant::now() + self.timeout;

        loop {
            let response = match pending.take() {
                Some(response) => response,
                None => {
                    if Instant::now() >= deadline {
                        return match receiver {
                            Some(_) => Err(ClientError::Timeout),
                            None => Ok(None),
                        };
                    }
                    let Some(len) = self.recv_from_target(target, &mut recv_buffer)? else {
                        continue;
                    };
                    match Self::interpret_confirmed_response(&recv_buffer[..len], invoke_id) {
                        Some(response) => response,
                        None => continue,
                    }
                }
            };

            // SEGMENTED_CONF: only further segments, or an Abort, are expected.
            if let Some(active) = receiver.as_mut() {
                let received = match response {
                    ConfirmedResponse::Segment { header, data } => {
                        match active.receive(header.segment(&data)) {
                            Ok(received) => received,
                            Err(abort_reason) => {
                                return Err(self.abort_transaction(
                                    target,
                                    invoke_id,
                                    abort_reason,
                                ));
                            }
                        }
                    }
                    ConfirmedResponse::Abort(abort_reason) => {
                        return Err(ClientError::Abort(abort_reason));
                    }
                    // UnexpectedPDU_Received.
                    ConfirmedResponse::Complete(_)
                    | ConfirmedResponse::SegmentAck(_)
                    | ConfirmedResponse::Error { .. }
                    | ConfirmedResponse::Reject(_) => {
                        return Err(self.abort_transaction(
                            target,
                            invoke_id,
                            AbortReason::InvalidApduInThisState,
                        ));
                    }
                };

                if let Some(ack) = received.ack {
                    self.send_apdu(target, &ack.to_apdu(invoke_id, false), false)?;
                }
                if received.complete {
                    return Ok(receiver.take().and_then(SegmentReceiver::into_data));
                }
                // Every segment, wanted or not, restarts the segment timer.
                deadline = Instant::now() + 4 * self.segment_timeout;
                continue;
            }

            // AWAIT_CONFIRMATION.
            match response {
                ConfirmedResponse::Complete(data) => return Ok(Some(data)),
                ConfirmedResponse::Error { class, code } => {
                    return Err(ClientError::PropertyError { class, code });
                }
                ConfirmedResponse::Reject(reject_reason) => {
                    return Err(ClientError::Rejected(reject_reason));
                }
                ConfirmedResponse::Abort(abort_reason) => {
                    return Err(ClientError::Abort(abort_reason));
                }
                // A repeated acknowledgment of a request segment: discard.
                ConfirmedResponse::SegmentAck(_) => {}
                ConfirmedResponse::Segment { header, data } => {
                    let started = SegmentReceiver::start(
                        header.segment(&data),
                        self.window_size,
                        self.max_segments_accepted
                            .limit()
                            .unwrap_or(UNBOUNDED_RESPONSE_SEGMENTS),
                    );
                    let (started, received) = match started {
                        Ok(started) => started,
                        // Not the first segment, or an unusable window size.
                        Err(abort_reason) => {
                            return Err(self.abort_transaction(target, invoke_id, abort_reason));
                        }
                    };

                    if let Some(ack) = received.ack {
                        self.send_apdu(target, &ack.to_apdu(invoke_id, false), false)?;
                    }
                    if received.complete {
                        return Ok(started.into_data());
                    }
                    receiver = Some(started);
                    deadline = Instant::now() + 4 * self.segment_timeout;
                }
            }
        }
    }

    /// Decide whether a request carrying `service_data_len` octets of service
    /// data must be segmented for `target`, returning the service data to put
    /// in each segment if so.
    fn request_segment_size(
        target: &BacnetTarget,
        service_data_len: usize,
    ) -> Result<Option<usize>, ClientError> {
        // With the device's limits unknown there is nothing to size against.
        let Some(capabilities) = target.capabilities else {
            return Ok(None);
        };

        let max_apdu = (capabilities.max_apdu as usize).min(LOCAL_MAX_APDU);
        let size = CONFIRMED_REQUEST_HEADER_LEN + service_data_len;
        if size <= max_apdu {
            return Ok(None);
        }

        let can_receive_segments = matches!(
            capabilities.segmentation,
            Segmentation::Both | Segmentation::Receive
        );
        let segment_size = max_apdu.saturating_sub(CONFIRMED_REQUEST_SEGMENT_HEADER_LEN);
        if !can_receive_segments || segment_size == 0 {
            return Err(ClientError::RequestTooLarge { size, max_apdu });
        }

        // CannotSend (Clause 5.4.4.1): more segments than the device accepts.
        if let Some(max_segments) = capabilities.max_segments_accepted {
            let segments = service_data_len.div_ceil(segment_size);
            if segments > max_segments as usize {
                return Err(ClientError::TooManySegments {
                    segments,
                    max_segments,
                });
            }
        }
        Ok(Some(segment_size))
    }

    /// Deliver a request as a series of segments: the state SEGMENTED_REQUEST.
    ///
    /// Returns `Ok(None)` once the device has acknowledged the last segment;
    /// the caller then waits for the response as for an unsegmented request.
    /// Returns `Ok(Some(response))` if the device answered after every segment
    /// had been sent but before that last acknowledgment arrived, which is
    /// allowed: the caller handles it as the response.
    ///
    /// The device is given the segment timeout to acknowledge each window; a
    /// window that goes unacknowledged is retransmitted up to the configured
    /// number of retries before the request fails with
    /// [`ClientError::Timeout`].
    fn send_segmented_request(
        &self,
        target: &BacnetTarget,
        invoke_id: u8,
        service_choice: ConfirmedServiceChoice,
        service_data: &[u8],
        segment_size: usize,
    ) -> Result<Option<ConfirmedResponse>, ClientError> {
        let size = CONFIRMED_REQUEST_HEADER_LEN + service_data.len();
        let mut sender =
            SegmentSender::new(service_data.to_vec(), segment_size, self.window_size, None)
                .map_err(|_| ClientError::RequestTooLarge {
                    size,
                    max_apdu: segment_size + CONFIRMED_REQUEST_SEGMENT_HEADER_LEN,
                })?;

        let send_window = |sender: &SegmentSender| -> Result<(), ClientError> {
            for segment in sender.window() {
                let apdu = Apdu::ConfirmedRequest {
                    segmented: true,
                    more_follows: segment.more_follows,
                    segmented_response_accepted: true,
                    max_segments: self.max_segments_accepted,
                    max_response_size: MaxApduSize::Up1476,
                    invoke_id,
                    sequence_number: Some(segment.sequence_number),
                    proposed_window_size: Some(segment.proposed_window_size),
                    service_choice,
                    service_data: segment.data.to_vec(),
                };
                self.send_apdu(target, &apdu, true)?;
            }
            Ok(())
        };

        let mut recv_buffer = [0u8; 1500];
        send_window(&sender)?;
        let mut deadline = Instant::now() + self.segment_timeout;

        loop {
            if Instant::now() >= deadline {
                // Timeout, or FinalTimeout once the retries are used up.
                if !sender.retry(self.retries) {
                    return Err(ClientError::Timeout);
                }
                send_window(&sender)?;
                deadline = Instant::now() + self.segment_timeout;
                continue;
            }

            let Some(len) = self.recv_from_target(target, &mut recv_buffer)? else {
                continue;
            };
            let Some(response) = Self::interpret_confirmed_response(&recv_buffer[..len], invoke_id)
            else {
                continue;
            };

            let ack = match response {
                ConfirmedResponse::SegmentAck(ack) => ack,
                ConfirmedResponse::Abort(abort_reason) => {
                    return Err(ClientError::Abort(abort_reason));
                }
                ConfirmedResponse::Reject(reject_reason) => {
                    return Err(ClientError::Rejected(reject_reason));
                }
                // A response is acceptable as soon as every segment has been
                // sent; before that it is out of sequence.
                response @ (ConfirmedResponse::Complete(_)
                | ConfirmedResponse::Segment { .. }
                | ConfirmedResponse::Error { .. }) => {
                    if sender.sent_all_segments() {
                        return Ok(Some(response));
                    }
                    return Err(self.abort_transaction(
                        target,
                        invoke_id,
                        AbortReason::InvalidApduInThisState,
                    ));
                }
            };

            match sender.acknowledge(ack) {
                Ok(AckOutcome::Complete) => return Ok(None),
                Ok(AckOutcome::Advanced) => send_window(&sender)?,
                // A duplicate acknowledgment only restarts the timer.
                Ok(AckOutcome::Ignored) => {}
                Err(abort_reason) => {
                    return Err(self.abort_transaction(target, invoke_id, abort_reason));
                }
            }
            deadline = Instant::now() + self.segment_timeout;
        }
    }

    /// Send an Abort for a transaction the client cannot continue, so the
    /// device stops too, and return the error to report locally. A failure to
    /// send the Abort takes precedence.
    fn abort_transaction(
        &self,
        target: &BacnetTarget,
        invoke_id: u8,
        abort_reason: AbortReason,
    ) -> ClientError {
        let abort = Apdu::Abort {
            server: false,
            invoke_id,
            abort_reason,
        };
        match self.send_apdu(target, &abort, false) {
            Ok(()) => ClientError::Abort(abort_reason),
            Err(error) => error,
        }
    }

    /// Receive one datagram, returning its length if it came from `target`.
    ///
    /// `Ok(None)` means nothing usable arrived yet: either a datagram from
    /// another peer, or the per-recv socket timeout (WouldBlock on Unix,
    /// TimedOut on Windows). The caller keeps waiting until its own deadline.
    fn recv_from_target(
        &self,
        target: &BacnetTarget,
        buffer: &mut [u8],
    ) -> Result<Option<usize>, ClientError> {
        match self.socket.recv_from(buffer) {
            Ok((len, source)) if source == target.address => Ok(Some(len)),
            Ok(_) => Ok(None),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Wrap an encoded APDU in NPDU + BVLC framing addressed to `target`.
    fn create_apdu_frame(
        target: &BacnetTarget,
        apdu_data: &[u8],
        expecting_reply: bool,
    ) -> Vec<u8> {
        let mut npdu = Npdu::new();
        npdu.control.expecting_reply = expecting_reply;
        npdu.control.priority = 0;
        if let Some(route) = &target.route {
            npdu.set_destination(route.clone());
            npdu.hop_count = Some(255);
        }
        let npdu_data = npdu.encode();

        let mut message = npdu_data;
        message.extend_from_slice(apdu_data);
        Self::wrap_bvlc(BVLC_ORIGINAL_UNICAST, &message)
    }

    /// Encode and send an APDU to `target`.
    fn send_apdu(
        &self,
        target: &BacnetTarget,
        apdu: &Apdu,
        expecting_reply: bool,
    ) -> Result<(), ClientError> {
        let frame = Self::create_apdu_frame(target, &apdu.encode(), expecting_reply);
        self.socket.send_to(&frame, target.address)?;
        Ok(())
    }

    /// Parse I-Am response
    fn parse_iam_response(&self, data: &[u8], source: SocketAddr) -> Option<DeviceInfo> {
        let frame = Self::decode_bacnet_ip_frame(data, source)?;
        let apdu = frame.payload;

        if apdu.len() < 2 || apdu[0] != 0x10 || apdu[1] != UnconfirmedServiceChoice::IAm as u8 {
            return None;
        }

        match IAmRequest::decode(&apdu[2..]) {
            Ok(iam) => {
                let vendor_name = crate::vendor::get_vendor_name(iam.vendor_identifier)
                    .unwrap_or("Unknown Vendor")
                    .to_string();

                Some(DeviceInfo {
                    device_id: iam.device_identifier.instance,
                    address: frame.source,
                    route: frame.npdu.source,
                    vendor_id: iam.vendor_identifier,
                    vendor_name,
                    max_apdu: iam.max_apdu_length_accepted,
                    segmentation: iam.segmentation_supported,
                })
            }
            Err(_) => None,
        }
    }

    fn parse_i_am_router_response(
        &self,
        data: &[u8],
        source: SocketAddr,
    ) -> Option<DiscoveredRouter> {
        let frame = Self::decode_bacnet_ip_frame(data, source)?;
        if !frame.npdu.is_network_message() {
            return None;
        }

        let message = NetworkLayerMessage::decode(frame.payload).ok()?;
        if message.message_type != NetworkMessageType::IAmRouterToNetwork {
            return None;
        }

        let bytes = message.data().unwrap_or_default();
        if bytes.len() % 2 != 0 {
            return None;
        }
        let mut networks: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
            .collect();
        networks.sort_unstable();
        networks.dedup();

        Some(DiscoveredRouter {
            address: frame.source,
            networks,
        })
    }

    fn decode_bacnet_ip_frame(
        data: &[u8],
        udp_source: SocketAddr,
    ) -> Option<DecodedBacnetIpFrame<'_>> {
        if data.len() < 6 || data[0] != 0x81 {
            return None;
        }
        let bvlc_length = u16::from_be_bytes([data[2], data[3]]) as usize;
        if data.len() != bvlc_length {
            return None;
        }

        // Forwarded-NPDU carries the original B/IP source between the BVLC
        // header and NPDU. Other NPDU-bearing BVLC functions start at byte 4.
        let (npdu_start, source) = if data[1] == 0x04 {
            if data.len() < 12 {
                return None;
            }
            let source = SocketAddr::from((
                [data[4], data[5], data[6], data[7]],
                u16::from_be_bytes([data[8], data[9]]),
            ));
            (10, source)
        } else {
            (4, udp_source)
        };

        let (npdu, npdu_len) = Npdu::decode(&data[npdu_start..]).ok()?;
        let payload_start = npdu_start + npdu_len;
        if payload_start > data.len() {
            return None;
        }

        Some(DecodedBacnetIpFrame {
            source,
            npdu,
            payload: &data[payload_start..],
        })
    }

    /// Interpret a received datalink frame as a PDU of the transaction with
    /// `expected_invoke_id`.
    ///
    /// Returns `None` when the frame is unrelated (wrong invoke ID, not a
    /// server PDU, or unparseable) and the caller should keep waiting.
    ///
    /// `None` rather than an error is deliberate: this is called from a
    /// per-request receive loop with a single transaction in flight, so frames
    /// that don't match are simply other traffic on the socket and must be
    /// skipped, not treated as failures. If this ever moves behind a shared
    /// event loop that demultiplexes all incoming messages, that loop would need
    /// to dispatch frames to the waiting transaction by invoke ID instead of
    /// dropping non-matching ones here.
    fn interpret_confirmed_response(
        data: &[u8],
        expected_invoke_id: u8,
    ) -> Option<ConfirmedResponse> {
        let frame = Self::decode_bacnet_ip_frame(data, SocketAddr::from(([0, 0, 0, 0], 0)))?;
        let apdu = Apdu::decode(frame.payload).ok()?;

        match apdu {
            Apdu::ComplexAck {
                segmented: true,
                more_follows,
                invoke_id,
                sequence_number: Some(sequence_number),
                proposed_window_size: Some(proposed_window_size),
                service_data,
                ..
            } if invoke_id == expected_invoke_id => Some(ConfirmedResponse::Segment {
                header: SegmentHeader {
                    sequence_number,
                    proposed_window_size,
                    more_follows,
                },
                data: service_data,
            }),
            Apdu::ComplexAck {
                segmented: false,
                invoke_id,
                service_data,
                ..
            } if invoke_id == expected_invoke_id => Some(ConfirmedResponse::Complete(service_data)),
            Apdu::SimpleAck { invoke_id, .. } if invoke_id == expected_invoke_id => {
                Some(ConfirmedResponse::Complete(Vec::new()))
            }
            // Only the server of the transaction acknowledges request segments.
            Apdu::SegmentAck {
                negative,
                server: true,
                invoke_id,
                sequence_number,
                window_size,
            } if invoke_id == expected_invoke_id => {
                Some(ConfirmedResponse::SegmentAck(SegmentAck {
                    negative,
                    sequence_number,
                    window_size,
                }))
            }
            Apdu::Error {
                invoke_id,
                error_class,
                error_code,
                ..
            } if invoke_id == expected_invoke_id => Some(ConfirmedResponse::Error {
                class: error_class as u32,
                code: error_code as u32,
            }),
            Apdu::Reject {
                invoke_id,
                reject_reason,
            } if invoke_id == expected_invoke_id => Some(ConfirmedResponse::Reject(reject_reason)),
            // An Abort with 'server' = FALSE is one a client sends; it cannot
            // be addressed to this transaction.
            Apdu::Abort {
                server: true,
                invoke_id,
                abort_reason,
            } if invoke_id == expected_invoke_id => Some(ConfirmedResponse::Abort(abort_reason)),
            _ => None,
        }
    }

    /// Encode ReadPropertyMultiple request
    fn encode_rpm_request(
        &self,
        request: &ReadPropertyMultipleRequest,
    ) -> Result<Vec<u8>, ClientError> {
        let mut buffer = Vec::new();

        request.encode(&mut buffer)?;

        Ok(buffer)
    }

    /// Map a decoded ReadPropertyMultiple result for a single object into the
    /// client's [`ObjectInfo`] view, pulling out the common properties.
    ///
    /// Per-property errors (`PropertyResultValue::Error`) are skipped, leaving
    /// that field `None`.
    fn object_info_from_access(access: ReadAccessResult) -> ObjectInfo {
        let mut info = ObjectInfo {
            object_identifier: access.object_identifier,
            object_name: None,
            description: None,
            present_value: None,
            units: None,
            status_flags: None,
        };

        for result in access.results {
            let values = match result.value {
                PropertyResultValue::Value(values) => values,
                PropertyResultValue::Error(..) => continue,
            };
            let first = values.into_iter().next();

            match result.property_identifier {
                PropertyIdentifier::ObjectName => {
                    if let Some(PropertyValue::CharacterString(s)) = first {
                        info.object_name = Some(s.to_string_lossy().into_owned());
                    }
                }
                PropertyIdentifier::Description => {
                    if let Some(PropertyValue::CharacterString(s)) = first {
                        info.description = Some(s.to_string_lossy().into_owned());
                    }
                }
                PropertyIdentifier::PresentValue => {
                    info.present_value = first;
                }
                PropertyIdentifier::Units => {
                    if let Some(PropertyValue::Enumerated(units_id)) = first {
                        info.units = Some(EngineeringUnits::from(units_id));
                    }
                }
                PropertyIdentifier::StatusFlags => {
                    if let Some(PropertyValue::BitString(bits)) = first {
                        info.status_flags = Some(bits);
                    }
                }
                _ => {}
            }
        }

        info
    }
}

/// Compare a written value against a read-back value when verifying a write,
/// tolerating floating-point rounding for Real/Double (including a Real written
/// value read back as a Double, or vice versa).
#[cfg(feature = "std")]
fn values_equivalent(written: &PropertyValue, read_back: &PropertyValue) -> bool {
    const REAL_TOLERANCE: f64 = 1e-3;
    match (written, read_back) {
        (PropertyValue::Real(a), PropertyValue::Real(b)) => {
            (f64::from(*a) - f64::from(*b)).abs() <= REAL_TOLERANCE
        }
        (PropertyValue::Double(a), PropertyValue::Double(b)) => (a - b).abs() <= REAL_TOLERANCE,
        (PropertyValue::Real(a), PropertyValue::Double(b)) => {
            (f64::from(*a) - b).abs() <= REAL_TOLERANCE
        }
        (PropertyValue::Double(a), PropertyValue::Real(b)) => {
            (a - f64::from(*b)).abs() <= REAL_TOLERANCE
        }
        (a, b) => a == b,
    }
}

/// Whether a Who-Is target should be framed as a broadcast.
///
/// True for the IPv4 limited broadcast (`255.255.255.255`) and for the
/// subnet-directed broadcast address of any local interface. A directed
/// broadcast for a *remote* subnet can't be recognized without that subnet's
/// mask, so it falls back to unicast framing; IPv6 has no broadcast at all.
#[cfg(feature = "std")]
fn is_broadcast_target(addr: SocketAddr) -> bool {
    let std::net::IpAddr::V4(ip) = addr.ip() else {
        return false;
    };
    if ip.is_broadcast() {
        return true;
    }
    if_addrs::get_if_addrs()
        .map(|interfaces| {
            interfaces.iter().any(|iface| match &iface.addr {
                if_addrs::IfAddr::V4(v4) => v4.broadcast == Some(ip),
                _ => false,
            })
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_object_id_encoding() {
        let object_id = ObjectIdentifier::new(ObjectType::AnalogInput, 123);
        let encoded: u32 = match object_id.try_into() {
            Ok(value) => value,
            Err(_) => panic!("Object identifier encoding failed"),
        };
        let decoded = ObjectIdentifier::from(encoded);
        assert_eq!(decoded.object_type, ObjectType::AnalogInput);
        assert_eq!(decoded.instance, 123);

        let object_id = ObjectIdentifier::new(ObjectType::Device, 5047);
        let encoded: u32 = match object_id.try_into() {
            Ok(value) => value,
            Err(_) => panic!("Object identifier encoding failed"),
        };
        let decoded = ObjectIdentifier::from(encoded);
        assert_eq!(decoded.object_type, ObjectType::Device);
        assert_eq!(decoded.instance, 5047);
    }

    #[test]
    fn test_request_segment_size_honours_max_segments_accepted() {
        let addr: SocketAddr = "192.0.2.1:47808".parse().unwrap();
        let target = BacnetTarget::new(addr).with_capabilities(50, Segmentation::Both);
        // 44 octets of service data fit in each segment of a 50-octet APDU.
        assert_eq!(
            BacnetClient::request_segment_size(&target, 88).unwrap(),
            Some(44)
        );

        let exact = target.clone().with_max_segments_accepted(2);
        assert_eq!(
            BacnetClient::request_segment_size(&exact, 88).unwrap(),
            Some(44)
        );
        assert!(matches!(
            BacnetClient::request_segment_size(&exact, 89),
            Err(ClientError::TooManySegments {
                segments: 3,
                max_segments: 2
            })
        ));

        // A request that fits in one APDU is not subject to the limit.
        let none = target.with_max_segments_accepted(0);
        assert_eq!(BacnetClient::request_segment_size(&none, 46).unwrap(), None);

        // Without capabilities there is nothing to record the limit against.
        let unknown = BacnetTarget::new(addr).with_max_segments_accepted(2);
        assert_eq!(unknown.capabilities, None);
    }

    #[test]
    fn test_config_defaults() {
        let config = ClientConfig::default();
        assert_eq!(config.host, DEFAULT_HOST);
        assert_eq!(config.port, 0);
        assert_eq!(config.timeout, DEFAULT_TIMEOUT);
        assert_eq!(config.segment_timeout, DEFAULT_SEGMENT_TIMEOUT);
        assert_eq!(config.window_size, DEFAULT_WINDOW_SIZE);
        assert_eq!(config.max_segments_accepted, MaxSegments::SixtyFour);
        assert_eq!(config.retries, 0);
        assert_eq!(config.bind_addr(), "0.0.0.0:0");
    }

    #[test]
    fn test_builder_sets_fields() {
        // Bind to loopback on an OS-assigned port so the test is hermetic.
        let client = BacnetClient::builder()
            .local_addr("127.0.0.1")
            .port(0)
            .timeout(Duration::from_millis(250))
            .segment_timeout(Duration::from_millis(100))
            .window_size(4)
            .max_segments_accepted(MaxSegments::Sixteen)
            .retries(3)
            .build()
            .expect("client should bind");

        assert_eq!(client.timeout(), Duration::from_millis(250));
        assert_eq!(client.segment_timeout, Duration::from_millis(100));
        assert_eq!(client.window_size, 4);
        assert_eq!(client.max_segments_accepted, MaxSegments::Sixteen);
        assert_eq!(client.retries, 3);

        let local = client.local_addr().expect("local addr");
        assert!(local.ip().is_loopback());
        assert_ne!(local.port(), 0, "OS should assign a real port");
    }

    #[test]
    fn test_new_uses_defaults() {
        let client = BacnetClient::new().expect("client should bind");
        assert_eq!(client.timeout(), DEFAULT_TIMEOUT);
    }

    /// Loopback-bound client for frame-construction tests.
    fn test_client() -> BacnetClient {
        BacnetClient::builder()
            .local_addr("127.0.0.1")
            .port(0)
            .build()
            .expect("client should bind")
    }

    #[test]
    fn test_broadcast_whois_frame_matches_reference_stack() {
        // The frame YABE sends for a global
        // Who-Is (issue #58): Original-Broadcast-NPDU BVLC around an NPDU
        // with DNET 0xFFFF, DLEN 0, hop count 255.
        let client = test_client();
        let frame =
            client.create_unconfirmed_frame(UnconfirmedServiceChoice::WhoIs as u8, &[], true);
        assert_eq!(
            frame,
            [
                0x81, 0x0B, 0x00, 0x0C, // BVLC: Original-Broadcast-NPDU, length 12
                0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF, // NPDU: dest DNET 0xFFFF, hop 255
                0x10, 0x08, // APDU: Unconfirmed-Request, Who-Is
            ]
        );
    }

    #[test]
    fn test_unicast_whois_frame_uses_local_npdu() {
        let client = test_client();
        let frame =
            client.create_unconfirmed_frame(UnconfirmedServiceChoice::WhoIs as u8, &[], false);
        assert_eq!(
            frame,
            [
                0x81, 0x0A, 0x00, 0x08, // BVLC: Original-Unicast-NPDU, length 8
                0x01, 0x00, // NPDU: no destination
                0x10, 0x08, // APDU: Unconfirmed-Request, Who-Is
            ]
        );
    }

    #[test]
    fn test_network_whois_unicasts_to_router_with_downstream_broadcast_npdu() {
        let client = test_client();
        let frame = client.create_who_is_network_frame(200, &[]);

        assert_eq!(
            frame,
            [
                0x81, 0x0A, 0x00, 0x0C, // BVLC: Original-Unicast-NPDU, length 12
                0x01, 0x20, 0x00, 0xC8, 0x00, 0xFF, // NPDU: DNET 200 broadcast
                0x10, 0x08, // APDU: Unconfirmed-Request, Who-Is
            ]
        );
    }

    #[test]
    fn test_network_whois_preserves_device_instance_range() {
        let client = test_client();
        let request = WhoIsRequest::for_range(100, 200);
        let mut service_data = Vec::new();
        request.encode(&mut service_data).unwrap();

        let frame = client.create_who_is_network_frame(300, &service_data);
        let (npdu, npdu_len) = Npdu::decode(&frame[4..]).unwrap();
        assert_eq!(npdu.destination, Some(NetworkAddress::new(300, Vec::new())));

        let apdu = &frame[4 + npdu_len..];
        assert_eq!(apdu[..2], [0x10, UnconfirmedServiceChoice::WhoIs as u8]);
        assert_eq!(WhoIsRequest::decode(&apdu[2..]).unwrap(), request);
    }

    #[test]
    fn test_who_is_router_frames_encode_optional_network() {
        let client = test_client();

        assert_eq!(
            client.create_who_is_router_frame(None, true),
            [
                0x81, 0x0B, 0x00, 0x07, // BVLC Original-Broadcast-NPDU
                0x01, 0x80, // NPDU network-layer message
                0x00, // Who-Is-Router-To-Network, all networks
            ]
        );
        assert_eq!(
            client.create_who_is_router_frame(Some(200), false),
            [
                0x81, 0x0A, 0x00, 0x09, // BVLC Original-Unicast-NPDU
                0x01, 0x80, // NPDU network-layer message
                0x00, 0x00, 0xC8, // Who-Is-Router-To-Network 200
            ]
        );
    }

    #[test]
    fn test_i_am_router_response_decodes_advertised_networks() {
        let client = test_client();
        let frame = [
            0x81, 0x0A, 0x00, 0x0B, // BVLC Original-Unicast-NPDU
            0x01, 0x80, // NPDU network-layer message
            0x01, // I-Am-Router-To-Network
            0x00, 0xC8, // network 200
            0x01, 0x2C, // network 300
        ];
        let source = "192.0.2.10:47808".parse().unwrap();

        let router = client.parse_i_am_router_response(&frame, source).unwrap();
        assert_eq!(
            router,
            DiscoveredRouter {
                address: source,
                networks: vec![200, 300],
            }
        );
    }

    #[test]
    fn test_routed_i_am_preserves_router_and_npdu_source() {
        let client = test_client();
        let route = NetworkAddress::new(200, vec![5]);
        let mut npdu = Npdu::new();
        npdu.set_source(route.clone());

        let iam = IAmRequest::new(
            ObjectIdentifier::new(ObjectType::Device, 1234),
            1476,
            Segmentation::NoSegmentation,
            1,
        );
        let mut service_data = Vec::new();
        iam.encode(&mut service_data).unwrap();
        let mut payload = npdu.encode();
        payload.extend_from_slice(&[0x10, UnconfirmedServiceChoice::IAm as u8]);
        payload.extend_from_slice(&service_data);
        let frame = BacnetClient::wrap_bvlc(BVLC_ORIGINAL_UNICAST, &payload);
        let router: SocketAddr = "192.0.2.10:47808".parse().unwrap();

        let device = client.parse_iam_response(&frame, router).unwrap();
        assert_eq!(device.device_id, 1234);
        assert_eq!(device.address, router);
        assert_eq!(device.route, Some(route));
    }

    #[test]
    fn test_confirmed_request_to_routed_device_encodes_dnet_and_dadr() {
        let target = BacnetTarget::routed(
            "192.0.2.10:47808".parse().unwrap(),
            NetworkAddress::new(200, vec![5]),
        );
        let frame = BacnetClient::create_apdu_frame(&target, &[0xAA, 0xBB], true);

        assert_eq!(frame[1], BVLC_ORIGINAL_UNICAST);
        let (npdu, npdu_len) = Npdu::decode(&frame[4..]).unwrap();
        assert!(npdu.control.expecting_reply);
        assert_eq!(npdu.destination, target.route);
        assert_eq!(npdu.hop_count, Some(255));
        assert_eq!(&frame[4 + npdu_len..], &[0xAA, 0xBB]);
    }

    #[test]
    fn test_is_broadcast_target() {
        assert!(is_broadcast_target(
            "255.255.255.255:47808".parse().unwrap()
        ));
        assert!(!is_broadcast_target("127.0.0.1:47808".parse().unwrap()));
        assert!(!is_broadcast_target("10.161.1.211:47808".parse().unwrap()));
        // IPv6 has no broadcast.
        assert!(!is_broadcast_target("[::1]:47808".parse().unwrap()));
    }

    #[test]
    fn test_error_display() {
        assert_eq!(ClientError::Timeout.to_string(), "request timed out");

        // Known class + code are named, with the raw numbers retained.
        let known = ClientError::PropertyError { class: 1, code: 31 };
        assert_eq!(
            known.to_string(),
            "unknown-object (class object[1], code 31)"
        );

        // Property/write-access-denied — the case seen against real hardware.
        let denied = ClientError::PropertyError { class: 2, code: 40 };
        assert_eq!(
            denied.to_string(),
            "write-access-denied (class property[2], code 40)"
        );

        // Unknown code falls back to the numeric form.
        let unknown = ClientError::PropertyError {
            class: 2,
            code: 222,
        };
        assert_eq!(
            unknown.to_string(),
            "BACnet error (class property[2], code 222)"
        );
    }
}
