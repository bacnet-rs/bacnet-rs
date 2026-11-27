//! BACnet Application Layer Services
//!
//! This module implements BACnet application layer services as defined in ASHRAE Standard 135.
//! Services are the fundamental communication primitives that enable devices to interact in a
//! BACnet network, providing standardized operations for reading data, writing values, receiving
//! notifications, and managing devices.
//!
//! # Overview
//!
//! BACnet services define the application-level protocols for device communication. They abstract
//! the underlying network complexity and provide a consistent interface for building automation
//! operations. Each service defines:
//!
//! - **Request Structure**: Parameters needed to invoke the service
//! - **Response Structure**: Data returned by the service
//! - **Error Handling**: Standardized error codes and descriptions
//! - **Encoding Rules**: How requests and responses are serialized
//!
//! # Service Categories
//!
//! BACnet services are organized into functional groups:
//!
//! ## Alarm and Event Services
//! Handle alarm conditions and event notifications:
//! - **AcknowledgeAlarm**: Acknowledge alarm conditions
//! - **ConfirmedEventNotification**: Reliable event notifications
//! - **UnconfirmedEventNotification**: Best-effort event notifications
//! - **GetAlarmSummary**: Retrieve active alarms
//! - **GetEventInformation**: Get detailed event information
//!
//! ## File Access Services
//! Provide file system operations for devices that support file access:
//! - **AtomicReadFile**: Read file contents atomically
//! - **AtomicWriteFile**: Write file contents atomically
//! - **CreateObject**: Create new objects (including file objects)
//! - **DeleteObject**: Remove objects from the device
//!
//! ## Object Access Services
//! Core services for reading and writing object properties:
//! - **ReadProperty**: Read a single property value
//! - **ReadPropertyMultiple**: Read multiple properties efficiently
//! - **WriteProperty**: Write a single property value
//! - **WritePropertyMultiple**: Write multiple properties efficiently
//!
//! ## Remote Device Management Services
//! Enable device configuration and management:
//! - **DeviceCommunicationControl**: Enable/disable device communication
//! - **ConfirmedPrivateTransfer**: Vendor-specific communications
//! - **UnconfirmedPrivateTransfer**: Vendor-specific notifications
//! - **ReinitializeDevice**: Restart or reconfigure devices
//!
//! ## Virtual Terminal Services
//! Support text-based terminal access:
//! - **VTOpen**: Open virtual terminal session
//! - **VTClose**: Close virtual terminal session
//! - **VTData**: Exchange terminal data
//!
//! ## Remote Device Discovery
//! Services for network discovery and device identification:
//! - **WhoIs**: Discover devices on the network
//! - **IHave**: Announce object availability
//! - **WhoHas**: Search for specific objects
//! - **IAm**: Device identification response
//!
//! # Service Types
//!
//! BACnet services are classified by their reliability requirements:
//!
//! ## Confirmed Services
//! These services require acknowledgment from the recipient and provide reliable delivery:
//! - Use sequence numbers for duplicate detection
//! - Support segmentation for large messages
//! - Provide error responses for failed operations
//! - Include timeout and retry mechanisms
//!
//! ## Unconfirmed Services  
//! These services are "fire-and-forget" with no acknowledgment:
//! - Lower overhead and faster transmission
//! - No delivery guarantee
//! - Suitable for periodic updates and notifications
//! - No error reporting mechanism
//!
//! # Examples
//!
//! ## Reading a Property
//!
//! ```rust
//! use bacnet_rs::service::{ConfirmedServiceChoice, ReadPropertyRequest};
//! use bacnet_rs::object::{ObjectIdentifier, ObjectType, PropertyIdentifier};
//!
//! // Create a read property request
//! let object_id = ObjectIdentifier::new(ObjectType::AnalogInput, 1);
//! let request = ReadPropertyRequest::new(object_id, PropertyIdentifier::PresentValue);
//!
//! // This would be sent as a confirmed service
//! let service_choice = ConfirmedServiceChoice::ReadProperty;
//! ```
//!
//! ## Device Discovery
//!
//! ```rust
//! use bacnet_rs::service::{UnconfirmedServiceChoice, WhoIsRequest};
//!
//! // Create a Who-Is request to discover all devices
//! let who_is = WhoIsRequest::new();
//!
//! // This would be sent as an unconfirmed service
//! let service_choice = UnconfirmedServiceChoice::WhoIs;
//! ```
//!
//! ## Reading Multiple Properties
//!
//! ```rust
//! use bacnet_rs::service::{ConfirmedServiceChoice, ReadPropertyMultipleRequest, ReadAccessSpecification, PropertyReference};
//! use bacnet_rs::object::{ObjectIdentifier, ObjectType, PropertyIdentifier};
//!
//! // Create a read property multiple request
//! let object_id = ObjectIdentifier::new(ObjectType::Device, 12345);
//! let property_refs = vec![
//!     PropertyReference::new(PropertyIdentifier::ObjectName),
//!     PropertyReference::new(PropertyIdentifier::ModelName),
//!     PropertyReference::new(PropertyIdentifier::VendorName),
//! ];
//! let spec = ReadAccessSpecification::new(object_id, property_refs);
//!
//! let request = ReadPropertyMultipleRequest::new(vec![spec]);
//!
//! let service_choice = ConfirmedServiceChoice::ReadPropertyMultiple;
//! ```
//!
//! # Error Handling
//!
//! Services can fail for various reasons, and BACnet defines standardized error responses:
//!
//! ```rust
//! use bacnet_rs::service::ServiceError;
//!
//! // Example error handling
//! let error = ServiceError::InvalidParameters("Missing required property".to_string());
//!
//! match error {
//!     ServiceError::UnsupportedService => println!("Service not supported"),
//!     ServiceError::InvalidParameters(msg) => println!("Invalid parameters: {}", msg),
//!     ServiceError::Timeout => println!("Request timed out"),
//!     ServiceError::EncodingError(msg) => println!("Encoding error: {}", msg),
//!     _ => println!("Other error: {:?}", error),
//! }
//! ```
//!
//! # Protocol Integration
//!
//! Services integrate with the lower protocol layers:
//!
//! 1. **Application Layer**: Services define the high-level operations
//! 2. **Transport Layer**: Handles reliability, segmentation, and flow control
//! 3. **Network Layer**: Provides routing and addressing
//! 4. **Data Link Layer**: Manages frame transmission and media access
//!
//! This layered approach allows services to work across different network types
//! and provides a consistent programming interface regardless of the underlying
//! communication technology.

/// The AcknowledgeAlarm service
pub mod acknowledge_alarm;
/// ConfirmedEventNotification and UnconfirmedEventNotification services
pub mod cov_notification;
/// GetEventInformation and GetAlarmSummary services
pub mod event_information;
/// ConfirmedEventNotification and UnconfirmedEventNotification services
pub mod event_notification;
/// AddListElement and RemoveListElement services
pub mod list_element;

#[cfg(feature = "std")]
use std::error::Error;

#[cfg(feature = "std")]
use std::fmt;

#[cfg(not(feature = "std"))]
use core::fmt;

#[cfg(not(feature = "std"))]
use alloc::{format, string::String, vec::Vec};

/// Result type for service operations
#[cfg(feature = "std")]
pub type Result<T> = std::result::Result<T, ServiceError>;

#[cfg(not(feature = "std"))]
pub type Result<T> = core::result::Result<T, ServiceError>;

/// Errors that can occur during service operations
#[derive(Debug)]
pub enum ServiceError {
    /// Service is not supported
    UnsupportedService,
    /// Invalid service parameters
    InvalidParameters(String),
    /// Service timeout
    Timeout,
    /// Service rejected by remote device
    Rejected(RejectReason),
    /// Service aborted by remote device
    Aborted(AbortReason),
    /// Encoding/decoding error
    EncodingError(String),
    /// Unsupported service choice
    UnsupportedServiceChoice(u8),
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceError::UnsupportedService => write!(f, "Service not supported"),
            ServiceError::InvalidParameters(msg) => write!(f, "Invalid parameters: {}", msg),
            ServiceError::Timeout => write!(f, "Service timeout"),
            ServiceError::Rejected(reason) => write!(f, "Service rejected: {:?}", reason),
            ServiceError::Aborted(reason) => write!(f, "Service aborted: {:?}", reason),
            ServiceError::EncodingError(msg) => write!(f, "Encoding error: {}", msg),
            ServiceError::UnsupportedServiceChoice(choice) => {
                write!(f, "Unsupported service choice: {}", choice)
            }
        }
    }
}

#[cfg(feature = "std")]
impl Error for ServiceError {}

/// Confirmed service choices
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ConfirmedServiceChoice {
    // Alarm and Event Services
    AcknowledgeAlarm = 0,
    ConfirmedCovNotification = 1,
    ConfirmedEventNotification = 2,
    GetAlarmSummary = 3,
    GetEnrollmentSummary = 4,
    GetEventInformation = 29,

    // File Access Services
    AtomicReadFile = 6,
    AtomicWriteFile = 7,

    // Object Access Services
    AddListElement = 8,
    RemoveListElement = 9,
    CreateObject = 10,
    DeleteObject = 11,
    ReadProperty = 12,
    ReadPropertyMultiple = 14,
    WriteProperty = 15,
    WritePropertyMultiple = 16,

    // Remote Device Management Services
    DeviceCommunicationControl = 17,
    ReinitializeDevice = 20,

    // Virtual Terminal Services
    VtOpen = 21,
    VtClose = 22,
    VtData = 23,

    // Security Services
    Authenticate = 24,
    RequestKey = 25,

    // Other Services
    ReadRange = 26,
    SubscribeCOV = 5,
    SubscribeCOVProperty = 28,

    // Protocol Revision 30 - Security Services
    AuthRequest = 34,
}

impl TryFrom<u8> for ConfirmedServiceChoice {
    type Error = ServiceError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::AcknowledgeAlarm),
            1 => Ok(Self::ConfirmedCovNotification),
            2 => Ok(Self::ConfirmedEventNotification),
            3 => Ok(Self::GetAlarmSummary),
            4 => Ok(Self::GetEnrollmentSummary),
            29 => Ok(Self::GetEventInformation),
            6 => Ok(Self::AtomicReadFile),
            7 => Ok(Self::AtomicWriteFile),
            8 => Ok(Self::AddListElement),
            9 => Ok(Self::RemoveListElement),
            10 => Ok(Self::CreateObject),
            11 => Ok(Self::DeleteObject),
            12 => Ok(Self::ReadProperty),
            14 => Ok(Self::ReadPropertyMultiple),
            15 => Ok(Self::WriteProperty),
            16 => Ok(Self::WritePropertyMultiple),
            17 => Ok(Self::DeviceCommunicationControl),
            20 => Ok(Self::ReinitializeDevice),
            21 => Ok(Self::VtOpen),
            22 => Ok(Self::VtClose),
            23 => Ok(Self::VtData),
            24 => Ok(Self::Authenticate),
            25 => Ok(Self::RequestKey),
            26 => Ok(Self::ReadRange),
            5 => Ok(Self::SubscribeCOV),
            28 => Ok(Self::SubscribeCOVProperty),
            34 => Ok(Self::AuthRequest),
            _ => Err(ServiceError::UnsupportedServiceChoice(value)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UnconfirmedServiceChoice {
    IAm = 0,
    IHave = 1,
    UnconfirmedCOVNotification = 2,
    UnconfirmedEventNotification = 3,
    UnconfirmedPrivateTransfer = 4,
    UnconfirmedTextMessage = 5,
    TimeSynchronization = 6,
    WhoHas = 7,
    WhoIs = 8,
    UtcTimeSynchronization = 9,
    WriteGroup = 10,
    UnconfirmedCOVNotificationMultiple = 11,
    UnconfirmedAuditNotification = 12,
    WhoAmI = 13,
    YouAre = 14,
}

impl TryFrom<u8> for UnconfirmedServiceChoice {
    type Error = ServiceError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::IAm),
            1 => Ok(Self::IHave),
            2 => Ok(Self::UnconfirmedCOVNotification),
            3 => Ok(Self::UnconfirmedEventNotification),
            4 => Ok(Self::UnconfirmedPrivateTransfer),
            5 => Ok(Self::UnconfirmedTextMessage),
            6 => Ok(Self::TimeSynchronization),
            7 => Ok(Self::WhoHas),
            8 => Ok(Self::WhoIs),
            9 => Ok(Self::UtcTimeSynchronization),
            10 => Ok(Self::WriteGroup),
            11 => Ok(Self::UnconfirmedCOVNotificationMultiple),
            12 => Ok(Self::UnconfirmedAuditNotification),
            13 => Ok(Self::WhoAmI),
            14 => Ok(Self::YouAre),
            _ => Err(ServiceError::UnsupportedServiceChoice(value)),
        }
    }
}

generate_custom_enum!(
    /// Reject reason codes
    RejectReason{
    Other = 0,
    BufferOverflow = 1,
    InconsistentParameters = 2,
    InvalidParameterDataType = 3,
    InvalidTag = 4,
    MissingRequiredParameter = 5,
    ParameterOutOfRange = 6,
    TooManyArguments = 7,
    UndefinedEnumeration = 8,
    UnrecognizedService = 9,
    InvalidDataEncoding = 10,
}, u8, 64..=255);

generate_custom_enum!(
    /// Abort reason codes (ASHRAE 135 `BACnetAbortReason`).
    ///
    /// Unrecognized values surface as `Reserved` (codes 12-63, reserved by
    /// ASHRAE) or `Custom` (codes 64-255, vendor-proprietary) so any abort
    /// reason round-trips losslessly.
    AbortReason{
    Other = 0,
    BufferOverflow = 1,
    InvalidApduInThisState = 2,
    PreemptedByHigherPriorityTask = 3,
    SegmentationNotSupported = 4,
    SecurityError = 5,
    InsufficientSecurity = 6,
    WindowSizeOutOfRange = 7,
    ApplicationExceededReplyTime = 8,
    OutOfResources = 9,
    TsmTimeout = 10,
    ApduTooLong = 11,
}, u8, 64..=255);

generate_custom_enum!(
    /// Error class of a BACnet `Error` PDU (ASHRAE 135 `BACnetErrorClass`).
    ///
    /// Which *kind* of thing went wrong, where the code says what. The pair is
    /// what a device answers a request it will not satisfy - a property that
    /// does not exist, an object that is not there, a service it does not
    /// implement - and callers routinely need to tell one from another to
    /// decide whether asking again could ever help.
    ///
    /// ASHRAE reserves classes below 64 for itself and leaves 64 and above to
    /// vendors, so an unnamed class surfaces as `Reserved` or `Custom`
    /// accordingly. Either way the number is preserved, because a class this
    /// table has never heard of is still a class the device meant.
    ErrorClass{
    Device = 0,
    Object = 1,
    Property = 2,
    Resources = 3,
    Security = 4,
    Services = 5,
    Vt = 6,
    Communication = 7,
}, u32, 64..=u32::MAX);

generate_custom_enum!(
    /// Error code of a BACnet `Error` PDU (ASHRAE 135 `BACnetErrorCode`).
    ///
    /// Named here are the codes this crate has a reason to distinguish -
    /// notably [`ErrorCode::UnknownObject`] and [`ErrorCode::UnknownProperty`],
    /// which are how a device says a point has gone rather than that something
    /// failed. The standard defines many more; an unnamed one round-trips
    /// through `Reserved` (at or below 255, ASHRAE's range) or `Custom` (above
    /// it, proprietary) with its number intact, so nothing is lost by this
    /// list being partial - and adding a variant is a one-line change that
    /// turns a number a caller was matching by hand into a name.
    ErrorCode{
    Other = 0,
    InvalidDataType = 9,
    InvalidTimeStamp = 14,
    NoSpaceToAddListElement = 19,
    NoSpaceToWriteProperty = 20,
    ObjectDeletionNotPermitted = 23,
    ReadAccessDenied = 27,
    ServiceRequestDenied = 29,
    Timeout = 30,
    UnknownObject = 31,
    UnknownProperty = 32,
    ValueOutOfRange = 37,
    WriteAccessDenied = 40,
    InvalidArrayIndex = 42,
    NotCovProperty = 44,
    OptionalFunctionalityNotSupported = 45,
    DatatypeNotSupported = 47,
    PropertyIsNotAnArray = 50,
    UnknownDevice = 70,
}, u32, 256..=u32::MAX);

use crate::encoding::{
    decode_closing_tag, decode_context_boolean, decode_context_enumerated,
    decode_context_object_id, decode_context_tag, decode_context_unsigned, decode_enumerated,
    decode_object_identifier, decode_opening_tag, decode_tag, decode_unsigned, encode_closing_tag,
    encode_context_boolean, encode_context_enumerated, encode_context_object_id,
    encode_context_real, encode_context_unsigned, encode_enumerated, encode_object_identifier,
    encode_opening_tag, encode_unsigned, is_context_tag, BACnetTag, Result as EncodingResult,
};
use crate::object::{
    ObjectError, ObjectIdentifier, PropertyIdentifier, PropertyValue, Segmentation,
};
use crate::property::{self, decode_property_value, encode_property_value};
use crate::{generate_custom_enum, EncodingError};

/// Special array index value indicating all elements
pub const BACNET_ARRAY_ALL: u32 = 0xFFFFFFFF;

/// Who-Is request (unconfirmed service)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WhoIsRequest {
    /// Low limit of device instance range (optional)
    pub device_instance_range_low_limit: Option<u32>,
    /// High limit of device instance range (optional)
    pub device_instance_range_high_limit: Option<u32>,
}

impl WhoIsRequest {
    /// Create a new Who-Is request for all devices
    pub fn new() -> Self {
        Self {
            device_instance_range_low_limit: None,
            device_instance_range_high_limit: None,
        }
    }

    /// Create a new Who-Is request for a specific device
    pub fn for_device(device_instance: u32) -> Self {
        Self {
            device_instance_range_low_limit: Some(device_instance),
            device_instance_range_high_limit: Some(device_instance),
        }
    }

    /// Create a new Who-Is request for a range of devices
    pub fn for_range(low: u32, high: u32) -> Self {
        Self {
            device_instance_range_low_limit: Some(low),
            device_instance_range_high_limit: Some(high),
        }
    }

    /// Encode the Who-Is request
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        // Both low and high limits must be present together, or both absent
        // This matches bacnet-stack behavior
        if let (Some(low), Some(high)) = (
            self.device_instance_range_low_limit,
            self.device_instance_range_high_limit,
        ) {
            // Context tag 0 - low limit
            let low_bytes = encode_context_unsigned(low, 0)?;
            buffer.extend_from_slice(&low_bytes);

            // Context tag 1 - high limit
            let high_bytes = encode_context_unsigned(high, 1)?;
            buffer.extend_from_slice(&high_bytes);
        }
        // If only one limit is present, encode nothing (broadcast to all)

        Ok(())
    }

    /// Decode a Who-Is request
    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let mut request = WhoIsRequest::new();
        let mut pos = 0;

        // Try to decode context tag 0 (low limit)
        if pos < data.len() {
            match decode_context_unsigned(&data[pos..], 0) {
                Ok((low, consumed)) => {
                    request.device_instance_range_low_limit = Some(low);
                    pos += consumed;

                    // If we have a low limit, a high limit must consume the
                    // remainder of the request.
                    let (high, consumed) =
                        decode_context_unsigned(&data[pos..], 1).map_err(|_| {
                            crate::encoding::EncodingError::InvalidFormat(
                                "Who-Is request has low limit without high limit".to_string(),
                            )
                        })?;
                    pos += consumed;
                    if pos != data.len() {
                        return Err(crate::encoding::EncodingError::InvalidFormat(
                            "Who-Is request contains trailing data".to_string(),
                        ));
                    }
                    request.device_instance_range_high_limit = Some(high);
                }
                Err(_) => {
                    return Err(crate::encoding::EncodingError::InvalidFormat(
                        "Who-Is request contains an invalid device range".to_string(),
                    ));
                }
            }
        }

        Ok(request)
    }

    /// Check if this request matches a device instance
    pub fn matches(&self, device_instance: u32) -> bool {
        match (
            self.device_instance_range_low_limit,
            self.device_instance_range_high_limit,
        ) {
            (None, None) => true, // Matches all devices
            (Some(low), Some(high)) => device_instance >= low && device_instance <= high,
            (Some(low), None) => device_instance >= low,
            (None, Some(high)) => device_instance <= high,
        }
    }
}

/// I-Am response (unconfirmed service)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IAmRequest {
    /// Device object identifier
    pub device_identifier: ObjectIdentifier,
    /// Maximum APDU length accepted
    pub max_apdu_length_accepted: u32,
    /// Segmentation supported
    pub segmentation_supported: Segmentation,
    /// Vendor identifier
    pub vendor_identifier: u16,
}

impl IAmRequest {
    /// Create a new I-Am request
    pub fn new(
        device_identifier: ObjectIdentifier,
        max_apdu_length_accepted: u32,
        segmentation_supported: Segmentation,
        vendor_identifier: u16,
    ) -> Self {
        Self {
            device_identifier,
            max_apdu_length_accepted,
            segmentation_supported,
            vendor_identifier,
        }
    }

    /// Encode the I-Am request
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        // Device identifier (object identifier) - application tag
        encode_object_identifier(buffer, self.device_identifier)?;

        // Maximum APDU length accepted - application tag
        encode_unsigned(buffer, self.max_apdu_length_accepted)?;

        // Segmentation supported - application tag (enumerated)
        encode_enumerated(buffer, self.segmentation_supported as u32);

        // Vendor identifier - application tag
        encode_unsigned(buffer, self.vendor_identifier as u32)?;

        Ok(())
    }

    /// Decode an I-Am request
    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let mut pos = 0;

        // Decode device identifier - application tag
        let (device_identifier, consumed) = decode_object_identifier(&data[pos..])?;
        pos += consumed;

        // Decode max APDU length accepted - application tag
        let (max_apdu_length_accepted, consumed) = decode_unsigned(&data[pos..])?;
        pos += consumed;

        // Decode segmentation supported - application tag (enumerated)
        let (segmentation_supported, consumed) = decode_enumerated(&data[pos..])?;
        pos += consumed;

        // Decode vendor identifier - application tag
        let (vendor_identifier, _consumed) = decode_unsigned(&data[pos..])?;

        Ok(IAmRequest::new(
            device_identifier,
            max_apdu_length_accepted,
            segmentation_supported
                .try_into()
                .map_err(|e: ObjectError| EncodingError::InvalidFormat(e.to_string()))?,
            vendor_identifier as u16,
        ))
    }
}

/// Read Property request (confirmed service)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPropertyRequest {
    /// Object identifier to read from
    pub object_identifier: ObjectIdentifier,
    /// Property identifier to read
    pub property_identifier: PropertyIdentifier,
    /// Property array index (optional)
    pub property_array_index: Option<u32>,
}

impl ReadPropertyRequest {
    /// Create a new Read Property request
    pub fn new(
        object_identifier: ObjectIdentifier,
        property_identifier: PropertyIdentifier,
    ) -> Self {
        Self {
            object_identifier,
            property_identifier,
            property_array_index: None,
        }
    }

    /// Create a new Read Property request with array index
    pub fn with_array_index(
        object_identifier: ObjectIdentifier,
        property_identifier: PropertyIdentifier,
        array_index: u32,
    ) -> Self {
        Self {
            object_identifier,
            property_identifier,
            property_array_index: Some(array_index),
        }
    }

    /// Encode the Read Property request
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        // Object identifier - context tag 0
        let obj_id_bytes = encode_context_object_id(self.object_identifier, 0)?;
        buffer.extend_from_slice(&obj_id_bytes);

        // Property identifier - context tag 1 (as enumerated)
        let prop_id_bytes = encode_context_enumerated(self.property_identifier.into(), 1)?;
        buffer.extend_from_slice(&prop_id_bytes);

        // Property array index - context tag 2 (optional)
        if let Some(array_index) = self.property_array_index {
            let array_bytes = encode_context_unsigned(array_index, 2)?;
            buffer.extend_from_slice(&array_bytes);
        }

        Ok(())
    }

    pub fn decode(buffer: &[u8]) -> EncodingResult<Self> {
        let mut offset = 0;
        let (object_identifier, consumed) = decode_context_object_id(&buffer[offset..], 0)?;
        offset += consumed;
        let (property_identifier, consumed) = decode_context_enumerated(&buffer[offset..], 1)?;
        offset += consumed;

        let property_array_index = if offset < buffer.len() {
            let (array_index, _) = decode_context_unsigned(&buffer[offset..], 2)?;
            Some(array_index)
        } else {
            None
        };

        Ok(Self {
            object_identifier,
            property_identifier: property_identifier.into(),
            property_array_index,
        })
    }
}

/// Read Property response (confirmed service)
#[derive(Debug, Clone)]
pub struct ReadPropertyResponse {
    /// Object identifier that was read
    pub object_identifier: ObjectIdentifier,
    /// Property identifier that was read
    pub property_identifier: PropertyIdentifier,
    /// Property array index (optional)
    pub property_array_index: Option<u32>,
    /// Property value
    pub property_values: Vec<property::PropertyValue>, // Raw encoded property value
}

impl ReadPropertyResponse {
    /// Create a new Read Property response
    pub fn new(
        object_identifier: ObjectIdentifier,
        property_identifier: PropertyIdentifier,
        property_values: Vec<property::PropertyValue>,
    ) -> Self {
        Self {
            object_identifier,
            property_identifier,
            property_array_index: None,
            property_values,
        }
    }

    /// Decode a Read Property response
    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let mut pos = 0;

        // Decode object identifier - context tag 0
        let (object_identifier, consumed) = decode_context_object_id(&data[pos..], 0)?;
        pos += consumed;

        // Decode property identifier - context tag 1
        let (property_identifier, consumed) = decode_context_enumerated(&data[pos..], 1)?;
        pos += consumed;

        // Property array index - context tag 2 (optional)
        let property_array_index = match decode_context_unsigned(&data[pos..], 2) {
            Ok((array_index, consumed)) => {
                pos += consumed;
                if array_index == BACNET_ARRAY_ALL {
                    None
                } else {
                    Some(array_index)
                }
            }
            Err(_) => None,
        };

        pos += decode_opening_tag(&data[pos..], 3)?;

        // Read through to the closing tag and decode by property, rather than
        // taking application-tagged values until something else turns up: a
        // property whose value is a constructed type -- Active_COV_Subscriptions,
        // Recipient_List, a weekly schedule -- carries no application tag at all,
        // and the older loop read it as no values followed by a stray tag.
        let value_end = find_constructed_value_end(data, pos, 3)?;
        let property_values = decode_values_for(property_identifier.into(), &data[pos..value_end])?;
        pos = value_end;

        decode_closing_tag(&data[pos..], 3)?;

        Ok(ReadPropertyResponse {
            object_identifier,
            property_identifier: property_identifier.into(),
            property_array_index,
            property_values,
        })
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        let object_id = encode_context_object_id(self.object_identifier, 0)?;
        buffer.extend_from_slice(&object_id);

        let prop_id = encode_context_enumerated(self.property_identifier.into(), 1)?;
        buffer.extend_from_slice(&prop_id);

        // Property array index - context tag 2 (optional)
        if let Some(array_index) = self.property_array_index {
            let array_bytes = encode_context_unsigned(array_index, 2)?;
            buffer.extend_from_slice(&array_bytes);
        }

        // Property value - context tag 3 (opening tag)
        buffer.push(0x3E); // Context tag 3, opening tag
        for property_value in &self.property_values {
            encode_property_value(property_value, buffer)?;
        }
        buffer.push(0x3F); // Context tag 3, closing tag

        Ok(())
    }
}

/// Write Property request (confirmed service)
#[derive(Debug, Clone)]
pub struct WritePropertyRequest {
    /// Object identifier to write to
    pub object_identifier: ObjectIdentifier,
    /// Property identifier to write
    pub property_identifier: u32,
    /// Property array index (optional)
    pub property_array_index: Option<u32>,
    /// Property value to write
    pub property_value: Vec<u8>, // Raw encoded property value
    /// Priority (optional, 1-16)
    pub priority: Option<u8>,
}

impl WritePropertyRequest {
    /// Create a new Write Property request
    pub fn new(
        object_identifier: ObjectIdentifier,
        property_identifier: u32,
        property_value: Vec<u8>,
    ) -> Self {
        Self {
            object_identifier,
            property_identifier,
            property_array_index: None,
            property_value,
            priority: None,
        }
    }

    /// Create a new Write Property request with priority
    pub fn with_priority(
        object_identifier: ObjectIdentifier,
        property_identifier: u32,
        property_value: Vec<u8>,
        priority: u8,
    ) -> Self {
        Self {
            object_identifier,
            property_identifier,
            property_array_index: None,
            property_value,
            priority: Some(priority),
        }
    }

    /// Create a new Write Property request with array index
    pub fn with_array_index(
        object_identifier: ObjectIdentifier,
        property_identifier: u32,
        array_index: u32,
        property_value: Vec<u8>,
    ) -> Self {
        Self {
            object_identifier,
            property_identifier,
            property_array_index: Some(array_index),
            property_value,
            priority: None,
        }
    }

    /// A request writing `value`, encoded, at any index and priority.
    pub fn of(
        object_identifier: ObjectIdentifier,
        property: PropertyIdentifier,
        property_array_index: Option<u32>,
        value: &PropertyValue,
        priority: Option<u8>,
    ) -> EncodingResult<Self> {
        let mut property_value = Vec::new();
        encode_property_value(value, &mut property_value)?;
        Ok(Self {
            object_identifier,
            property_identifier: property.into(),
            property_array_index,
            property_value,
            priority,
        })
    }

    /// Encode the Write Property request
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        buffer.extend_from_slice(&encode_context_object_id(self.object_identifier, 0)?);
        buffer.extend_from_slice(&encode_context_enumerated(self.property_identifier, 1)?);

        if let Some(array_index) = self.property_array_index {
            buffer.extend_from_slice(&encode_context_unsigned(array_index, 2)?);
        }

        encode_opening_tag(buffer, 3)?;
        buffer.extend_from_slice(&self.property_value);
        encode_closing_tag(buffer, 3)?;

        if let Some(priority) = self.priority {
            buffer.extend_from_slice(&encode_context_unsigned(priority.into(), 4)?);
        }

        Ok(())
    }

    /// Decode a Write Property request
    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let (object_identifier, mut pos) = decode_context_object_id(data, 0)?;

        let (property_identifier, consumed) = decode_context_enumerated(&data[pos..], 1)?;
        pos += consumed;

        // The optional fields are gated on their tag being present, so that a
        // tag that is there but malformed fails the decode instead of being
        // indistinguishable from one that was never sent.
        let property_array_index = if is_context_tag(&data[pos..], 2) {
            let (array_index, consumed) = decode_context_unsigned(&data[pos..], 2)?;
            pos += consumed;
            Some(array_index)
        } else {
            None
        };

        pos += decode_opening_tag(&data[pos..], 3)?;

        // Find the matching closing tag without interpreting bytes inside
        // application values as context tags.
        let value_start = pos;
        let value_end = find_constructed_value_end(data, pos, 3)?;

        let property_value = data[value_start..value_end].to_vec();
        pos = value_end;
        pos += decode_closing_tag(&data[pos..], 3)?;

        let priority = if is_context_tag(&data[pos..], 4) {
            let (priority, _) = decode_context_unsigned(&data[pos..], 4)?;
            Some(u8::try_from(priority).map_err(|_| EncodingError::ValueOutOfRange)?)
        } else {
            None
        };

        Ok(WritePropertyRequest {
            object_identifier,
            property_identifier,
            property_array_index,
            property_value,
            priority,
        })
    }
}

fn find_constructed_value_end(
    data: &[u8],
    mut position: usize,
    outer_tag: u8,
) -> EncodingResult<usize> {
    let mut open_tags = vec![outer_tag];

    while position < data.len() {
        let (tag, length, header_length) = decode_tag(&data[position..])?;
        match tag {
            BACnetTag::Application(_) => {
                let (_, consumed) = decode_property_value(&data[position..])?;
                position += consumed;
            }
            BACnetTag::Opening(tag_number) => {
                open_tags.push(tag_number);
                position += header_length;
            }
            BACnetTag::Closing(tag_number) => {
                if open_tags.pop() != Some(tag_number) {
                    return Err(EncodingError::InvalidTag);
                }
                if open_tags.is_empty() {
                    return Ok(position);
                }
                position += header_length;
            }
            BACnetTag::Context(_) => {
                let end = position
                    .checked_add(header_length)
                    .and_then(|position| position.checked_add(length))
                    .ok_or(EncodingError::InvalidLength)?;
                if end > data.len() {
                    return Err(EncodingError::BufferUnderflow);
                }
                position = end;
            }
        }
    }

    Err(EncodingError::InvalidTag)
}

/// Decode the values of a property, given which property they belong to.
///
/// Application tags alone cannot describe BACnet's constructed datatypes: a
/// `BACnetCOVSubscription` is a sequence of context-tagged fields rather than a
/// value carrying a tag of its own, and nothing in the encoding says which
/// sequence it is. The property identifier is what says how to read it.
///
/// Every complex form falls back to the generic reader, so a device that encodes
/// one differently than expected still yields whatever does parse instead of
/// failing the whole read.
pub(crate) fn decode_values_for(
    property: PropertyIdentifier,
    encoded: &[u8],
) -> EncodingResult<Vec<PropertyValue>> {
    match crate::property::datatype::datatype(property) {
        Some(datatype) if datatype.element() != crate::property::datatype::Element::Any => datatype
            .element()
            .decode_all(encoded)
            .or_else(|_| decode_property_result_values(encoded)),
        _ => decode_property_result_values(encoded),
    }
}

fn decode_property_result_values(data: &[u8]) -> EncodingResult<Vec<PropertyValue>> {
    let mut values = Vec::new();
    let mut position = 0;

    while position < data.len() {
        let (tag, length, header_length) = decode_tag(&data[position..])?;
        match tag {
            BACnetTag::Application(_) => {
                let (value, consumed) = decode_property_value(&data[position..])?;
                position += consumed;
                values.push(value);
            }
            BACnetTag::Closing(_) => return Err(EncodingError::InvalidTag),
            BACnetTag::Opening(tag_number) => {
                let content_start = position
                    .checked_add(header_length)
                    .ok_or(EncodingError::InvalidLength)?;
                let closing = find_constructed_value_end(data, content_start, tag_number)?;
                let (_, _, closing_length) = decode_tag(&data[closing..])?;
                let end = closing
                    .checked_add(closing_length)
                    .ok_or(EncodingError::InvalidLength)?;
                let raw = data
                    .get(position..end)
                    .ok_or(EncodingError::BufferUnderflow)?;
                values.push(PropertyValue::Unknown(raw.to_vec()));
                position = end;
            }
            BACnetTag::Context(_) => {
                let end = position
                    .checked_add(header_length)
                    .and_then(|position| position.checked_add(length))
                    .ok_or(EncodingError::InvalidLength)?;
                let raw = data
                    .get(position..end)
                    .ok_or(EncodingError::BufferUnderflow)?;
                values.push(PropertyValue::Unknown(raw.to_vec()));
                position = end;
            }
        }
    }

    Ok(values)
}

/// WritePropertyMultiple request (confirmed service).
///
/// The device performs the writes in order and stops at the first that fails,
/// naming it in the error: those before it stand.
#[derive(Debug, Clone, PartialEq)]
pub struct WritePropertyMultipleRequest {
    pub write_access_specifications: Vec<WriteAccessSpecification>,
}

/// The writes to one object.
#[derive(Debug, Clone, PartialEq)]
pub struct WriteAccessSpecification {
    pub object_identifier: ObjectIdentifier,
    pub list_of_properties: Vec<PropertyWrite>,
}

/// One write, a BACnetPropertyValue: the property, where in it, the encoded
/// value and the priority.
#[derive(Debug, Clone, PartialEq)]
pub struct PropertyWrite {
    pub property_identifier: PropertyIdentifier,
    pub property_array_index: Option<u32>,
    pub value: Vec<u8>,
    pub priority: Option<u8>,
}

impl WritePropertyMultipleRequest {
    pub fn new(write_access_specifications: Vec<WriteAccessSpecification>) -> Self {
        Self {
            write_access_specifications,
        }
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        for specification in &self.write_access_specifications {
            specification.encode(buffer)?;
        }
        Ok(())
    }

    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let mut write_access_specifications = Vec::new();
        let mut consumed = 0;
        while consumed < data.len() {
            let (specification, length) = WriteAccessSpecification::decode(&data[consumed..])?;
            consumed += length;
            write_access_specifications.push(specification);
        }
        if write_access_specifications.is_empty() {
            return Err(EncodingError::InvalidLength);
        }
        Ok(Self {
            write_access_specifications,
        })
    }

    /// Each write as the WriteProperty that would make it, in order.
    pub fn writes(&self) -> impl Iterator<Item = WritePropertyRequest> + '_ {
        self.write_access_specifications
            .iter()
            .flat_map(|specification| {
                specification
                    .list_of_properties
                    .iter()
                    .map(|write| WritePropertyRequest {
                        object_identifier: specification.object_identifier,
                        property_identifier: write.property_identifier.into(),
                        property_array_index: write.property_array_index,
                        property_value: write.value.clone(),
                        priority: write.priority,
                    })
            })
    }
}

impl WriteAccessSpecification {
    pub fn new(
        object_identifier: ObjectIdentifier,
        list_of_properties: Vec<PropertyWrite>,
    ) -> Self {
        Self {
            object_identifier,
            list_of_properties,
        }
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        buffer.extend_from_slice(&encode_context_object_id(self.object_identifier, 0)?);
        encode_opening_tag(buffer, 1)?;
        for write in &self.list_of_properties {
            write.encode(buffer)?;
        }
        encode_closing_tag(buffer, 1)?;
        Ok(())
    }

    fn decode(data: &[u8]) -> EncodingResult<(Self, usize)> {
        let (object_identifier, mut consumed) = decode_context_object_id(data, 0)?;
        consumed += decode_opening_tag(&data[consumed..], 1)?;
        let mut list_of_properties = Vec::new();
        while !crate::encoding::is_closing_tag(&data[consumed..], 1) {
            let (write, length) = PropertyWrite::decode(&data[consumed..])?;
            consumed += length;
            list_of_properties.push(write);
        }
        consumed += decode_closing_tag(&data[consumed..], 1)?;
        if list_of_properties.is_empty() {
            return Err(EncodingError::InvalidLength);
        }
        Ok((
            Self {
                object_identifier,
                list_of_properties,
            },
            consumed,
        ))
    }
}

impl PropertyWrite {
    /// A write of `value`, encoded.
    pub fn of(
        property_identifier: PropertyIdentifier,
        property_array_index: Option<u32>,
        value: &PropertyValue,
        priority: Option<u8>,
    ) -> EncodingResult<Self> {
        let mut encoded = Vec::new();
        encode_property_value(value, &mut encoded)?;
        Ok(Self {
            property_identifier,
            property_array_index,
            value: encoded,
            priority,
        })
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        buffer.extend_from_slice(&encode_context_enumerated(
            self.property_identifier.into(),
            0,
        )?);
        if let Some(index) = self.property_array_index {
            buffer.extend_from_slice(&encode_context_unsigned(index, 1)?);
        }
        encode_opening_tag(buffer, 2)?;
        buffer.extend_from_slice(&self.value);
        encode_closing_tag(buffer, 2)?;
        if let Some(priority) = self.priority {
            buffer.extend_from_slice(&encode_context_unsigned(priority.into(), 3)?);
        }
        Ok(())
    }

    fn decode(data: &[u8]) -> EncodingResult<(Self, usize)> {
        let (property_identifier, mut consumed) = decode_context_enumerated(data, 0)?;
        let property_array_index = if is_context_tag(&data[consumed..], 1) {
            let (index, length) = decode_context_unsigned(&data[consumed..], 1)?;
            consumed += length;
            Some(index)
        } else {
            None
        };
        consumed += decode_opening_tag(&data[consumed..], 2)?;
        let value_end = find_constructed_value_end(data, consumed, 2)?;
        let value = data[consumed..value_end].to_vec();
        consumed = value_end + decode_closing_tag(&data[value_end..], 2)?;
        let priority = if is_context_tag(&data[consumed..], 3) {
            let (priority, length) = decode_context_unsigned(&data[consumed..], 3)?;
            consumed += length;
            Some(u8::try_from(priority).map_err(|_| EncodingError::ValueOutOfRange)?)
        } else {
            None
        };
        Ok((
            Self {
                property_identifier: property_identifier.into(),
                property_array_index,
                value,
                priority,
            },
            consumed,
        ))
    }
}

/// Read Property Multiple request (confirmed service)
#[derive(Debug, Clone)]
pub struct ReadPropertyMultipleRequest {
    /// List of objects and properties to read
    pub read_access_specifications: Vec<ReadAccessSpecification>,
}

#[derive(Debug, Clone)]
pub struct ReadAccessSpecification {
    /// Object identifier
    pub object_identifier: ObjectIdentifier,
    /// List of properties to read
    pub property_references: Vec<PropertyReference>,
}

#[derive(Debug, Clone)]
pub struct PropertyReference {
    /// Property identifier
    pub property_identifier: PropertyIdentifier,
    /// Property array index (optional)
    pub property_array_index: Option<u32>,
}

impl ReadPropertyMultipleRequest {
    /// Create a new Read Property Multiple request
    pub fn new(read_access_specifications: Vec<ReadAccessSpecification>) -> Self {
        Self {
            read_access_specifications,
        }
    }

    /// Add a read access specification
    pub fn add_specification(&mut self, spec: ReadAccessSpecification) {
        self.read_access_specifications.push(spec);
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        for spec in &self.read_access_specifications {
            spec.encode(buffer)?;
        }

        Ok(())
    }

    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let mut read_access_specifications = Vec::new();
        let mut consumed = 0;

        while consumed < data.len() {
            let (specification, specification_length) =
                ReadAccessSpecification::decode(&data[consumed..])?;
            consumed += specification_length;
            read_access_specifications.push(specification);
        }

        if read_access_specifications.is_empty() {
            return Err(EncodingError::InvalidLength);
        }

        Ok(Self {
            read_access_specifications,
        })
    }
}

impl ReadAccessSpecification {
    /// Create a new read access specification
    pub fn new(
        object_identifier: ObjectIdentifier,
        property_references: Vec<PropertyReference>,
    ) -> Self {
        Self {
            object_identifier,
            property_references,
        }
    }

    /// Add a property reference
    pub fn add_property(&mut self, property_reference: PropertyReference) {
        self.property_references.push(property_reference);
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        // Object identifier - context tag 0
        let object_id_bytes = encode_context_object_id(self.object_identifier, 0)?;
        buffer.extend_from_slice(&object_id_bytes);

        // Property references - context tag 1 (opening tag)
        buffer.push(0x1E); // Context tag 1, opening tag

        for property_ref in &self.property_references {
            property_ref.encode(buffer)?;
        }

        buffer.push(0x1F); // Context tag 1, closing tag

        Ok(())
    }

    fn decode(data: &[u8]) -> EncodingResult<(Self, usize)> {
        let (object_identifier, mut consumed) = decode_context_object_id(data, 0)?;
        consumed += decode_opening_tag(&data[consumed..], 1)?;

        let mut property_references = Vec::new();
        loop {
            if let Ok(closing) = decode_closing_tag(&data[consumed..], 1) {
                consumed += closing;
                break;
            }

            let (property_reference, property_length) =
                PropertyReference::decode(&data[consumed..])?;
            consumed += property_length;
            property_references.push(property_reference);
        }

        if property_references.is_empty() {
            return Err(EncodingError::InvalidLength);
        }

        Ok((
            Self {
                object_identifier,
                property_references,
            },
            consumed,
        ))
    }
}

impl PropertyReference {
    /// Create a new property reference
    pub fn new(property_identifier: PropertyIdentifier) -> Self {
        Self {
            property_identifier,
            property_array_index: None,
        }
    }

    /// Create a new property reference with array index
    pub fn with_array_index(property_identifier: PropertyIdentifier, array_index: u32) -> Self {
        Self {
            property_identifier,
            property_array_index: Some(array_index),
        }
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        let prop_id_bytes = encode_context_enumerated(self.property_identifier.into(), 0)?;
        buffer.extend_from_slice(&prop_id_bytes);

        if let Some(array_index) = self.property_array_index {
            let array_bytes = encode_context_unsigned(array_index, 1)?;
            buffer.extend_from_slice(&array_bytes);
        }

        Ok(())
    }

    fn decode(data: &[u8]) -> EncodingResult<(Self, usize)> {
        let (property_identifier, mut consumed) = decode_context_enumerated(data, 0)?;
        let property_array_index = if consumed < data.len() {
            if is_context_tag(&data[consumed..], 1) {
                let (array_index, array_index_length) =
                    decode_context_unsigned(&data[consumed..], 1)?;
                consumed += array_index_length;
                Some(array_index)
            } else {
                None
            }
        } else {
            None
        };

        Ok((
            Self {
                property_identifier: property_identifier.into(),
                property_array_index,
            },
            consumed,
        ))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadPropertyMultipleResponse {
    pub read_access_results: Vec<ReadAccessResult>,
}

impl ReadPropertyMultipleResponse {
    pub fn new(read_access_results: Vec<ReadAccessResult>) -> Self {
        Self {
            read_access_results,
        }
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        for result in &self.read_access_results {
            result.encode(buffer)?;
        }
        Ok(())
    }

    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let mut read_access_results = Vec::new();

        let mut total_consumed = 0;

        while total_consumed < data.len() {
            let (result, consumed) = ReadAccessResult::decode(&data[total_consumed..])?;
            total_consumed += consumed;
            read_access_results.push(result);
        }

        Ok(Self {
            read_access_results,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadAccessResult {
    pub object_identifier: ObjectIdentifier,
    pub results: Vec<PropertyResult>,
}

impl ReadAccessResult {
    pub fn new(object_identifier: ObjectIdentifier, results: Vec<PropertyResult>) -> Self {
        Self {
            object_identifier,
            results,
        }
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        buffer.extend_from_slice(&encode_context_object_id(self.object_identifier, 0)?);
        crate::encoding::advanced::context::encode_opening_tag(buffer, 1)?;
        for result in &self.results {
            result.encode(buffer)?;
        }
        crate::encoding::advanced::context::encode_closing_tag(buffer, 1)?;
        Ok(())
    }

    pub fn decode(data: &[u8]) -> EncodingResult<(Self, usize)> {
        let mut total_consumed = 0;
        let mut results = Vec::new();
        let (object_id, consumed) = decode_context_object_id(data, 0)?;
        total_consumed += consumed;

        total_consumed += decode_opening_tag(&data[total_consumed..], 1)?;

        loop {
            if let Ok(closing) = decode_closing_tag(&data[total_consumed..], 1) {
                total_consumed += closing;
                break;
            }

            let (result, consumed) = PropertyResult::decode(&data[total_consumed..])?;
            total_consumed += consumed;
            results.push(result);
        }

        Ok((
            Self {
                object_identifier: object_id,
                results,
            },
            total_consumed,
        ))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PropertyResult {
    pub property_identifier: PropertyIdentifier,
    pub array_index: Option<u32>,
    pub value: PropertyResultValue,
}

impl PropertyResult {
    pub fn value(
        property_identifier: PropertyIdentifier,
        array_index: Option<u32>,
        values: Vec<property::PropertyValue>,
    ) -> Self {
        Self {
            property_identifier,
            array_index,
            value: PropertyResultValue::Value(values),
        }
    }

    pub fn error(
        property_identifier: PropertyIdentifier,
        array_index: Option<u32>,
        error_class: u32,
        error_code: u32,
    ) -> Self {
        Self {
            property_identifier,
            array_index,
            value: PropertyResultValue::Error(error_class, error_code),
        }
    }

    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        buffer.extend_from_slice(&encode_context_enumerated(
            self.property_identifier.into(),
            2,
        )?);
        if let Some(array_index) = self.array_index {
            buffer.extend_from_slice(&encode_context_unsigned(array_index, 3)?);
        }

        match &self.value {
            PropertyResultValue::Value(values) => {
                crate::encoding::advanced::context::encode_opening_tag(buffer, 4)?;
                for value in values {
                    crate::property::encode_property_value(value, buffer)?;
                }
                crate::encoding::advanced::context::encode_closing_tag(buffer, 4)?;
            }
            PropertyResultValue::Error(error_class, error_code) => {
                crate::encoding::advanced::context::encode_opening_tag(buffer, 5)?;
                encode_enumerated(buffer, *error_class);
                encode_enumerated(buffer, *error_code);
                crate::encoding::advanced::context::encode_closing_tag(buffer, 5)?;
            }
        }
        Ok(())
    }

    pub fn decode(bytes: &[u8]) -> EncodingResult<(Self, usize)> {
        let (property_identifier, consumed) = decode_context_enumerated(bytes, 2)?;
        let property_identifier = PropertyIdentifier::from(property_identifier);
        let mut total_consumed = consumed;

        let array_index = if is_context_tag(&bytes[total_consumed..], 3) {
            let (index, consumed) = decode_context_unsigned(&bytes[total_consumed..], 3)?;
            total_consumed += consumed;
            Some(index)
        } else {
            None
        };

        let (tag, _, consumed) = decode_tag(&bytes[total_consumed..])?;
        total_consumed += consumed;

        // The value and the error form are alternatives, each bracketed by its
        // own tag, so the closing tag has to match whichever one opened.
        let (value, opened) = match tag {
            BACnetTag::Opening(4) => {
                let value_end = find_constructed_value_end(bytes, total_consumed, 4)?;
                let encoded_values = &bytes[total_consumed..value_end];
                let values = decode_values_for(property_identifier, encoded_values)?;
                total_consumed = value_end;
                (PropertyResultValue::Value(values), 4)
            }
            BACnetTag::Opening(5) => {
                let (error_class, consumed) = decode_enumerated(&bytes[total_consumed..])?;
                total_consumed += consumed;
                let (error_code, consumed) = decode_enumerated(&bytes[total_consumed..])?;
                total_consumed += consumed;
                (PropertyResultValue::Error(error_class, error_code), 5)
            }
            _ => return Err(EncodingError::InvalidTag),
        };

        total_consumed += decode_closing_tag(&bytes[total_consumed..], opened)?;

        // An M4-SNE10502 answers Last_Command_Time with `[4]{} [4]{NULL}`.
        // Fold a repeated value block into the first rather than failing the
        // rest of the reply.
        let mut value = value;
        while let PropertyResultValue::Value(values) = &mut value {
            let Ok(header) = decode_opening_tag(&bytes[total_consumed..], 4) else {
                break;
            };
            let start = total_consumed + header;
            let value_end = find_constructed_value_end(bytes, start, 4)?;
            values.extend(decode_values_for(
                property_identifier,
                &bytes[start..value_end],
            )?);
            total_consumed = value_end + decode_closing_tag(&bytes[value_end..], 4)?;
        }

        Ok((
            Self {
                property_identifier,
                array_index,
                value,
            },
            total_consumed,
        ))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PropertyResultValue {
    Value(Vec<property::PropertyValue>),
    Error(u32, u32),
}

/// Subscribe COV request (confirmed service)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribeCovRequest {
    /// Subscriber process identifier
    pub subscriber_process_identifier: u32,
    /// Monitored object identifier
    pub monitored_object_identifier: ObjectIdentifier,
    /// Issue confirmed notifications
    pub issue_confirmed_notifications: Option<bool>,
    /// Lifetime (seconds, 0 = permanent)
    pub lifetime: Option<u32>,
}

impl SubscribeCovRequest {
    /// Create a new Subscribe COV request
    pub fn new(
        subscriber_process_identifier: u32,
        monitored_object_identifier: ObjectIdentifier,
    ) -> Self {
        Self {
            subscriber_process_identifier,
            monitored_object_identifier,
            issue_confirmed_notifications: None,
            lifetime: None,
        }
    }

    /// Create a new Subscribe COV request with confirmation preference
    pub fn with_confirmation(
        subscriber_process_identifier: u32,
        monitored_object_identifier: ObjectIdentifier,
        issue_confirmed_notifications: bool,
    ) -> Self {
        Self {
            subscriber_process_identifier,
            monitored_object_identifier,
            issue_confirmed_notifications: Some(issue_confirmed_notifications),
            lifetime: None,
        }
    }

    /// A subscription request, with or without an expiry.
    ///
    /// ASHRAE 135 clause 13.14.1.4 requires `issueConfirmedNotifications`
    /// whenever `lifetime` is present, so this takes the flag as a plain `bool`
    /// rather than an option: a request carrying a lifetime but no flag is
    /// neither a valid subscription nor the cancellation form, and there is no
    /// reason to be able to build one. Use [`Self::new`] to cancel.
    pub fn subscribe(
        subscriber_process_identifier: u32,
        monitored_object_identifier: ObjectIdentifier,
        issue_confirmed_notifications: bool,
        lifetime: Option<u32>,
    ) -> Self {
        Self {
            subscriber_process_identifier,
            monitored_object_identifier,
            issue_confirmed_notifications: Some(issue_confirmed_notifications),
            lifetime,
        }
    }

    /// Create a new Subscribe COV request with lifetime
    pub fn with_lifetime(
        subscriber_process_identifier: u32,
        monitored_object_identifier: ObjectIdentifier,
        issue_confirmed_notifications: bool,
        lifetime: u32,
    ) -> Self {
        Self {
            subscriber_process_identifier,
            monitored_object_identifier,
            issue_confirmed_notifications: Some(issue_confirmed_notifications),
            lifetime: Some(lifetime),
        }
    }

    /// Encode the SubscribeCOV service data.
    ///
    /// Both optional fields absent is the BACnet idiom for cancelling a
    /// subscription rather than creating one, so they are only written when set.
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        SubscriptionHeader {
            subscriber_process_identifier: self.subscriber_process_identifier,
            monitored_object_identifier: self.monitored_object_identifier,
            issue_confirmed_notifications: self.issue_confirmed_notifications,
            lifetime: self.lifetime,
        }
        .encode(buffer)
    }

    /// Decode the SubscribeCOV service data.
    ///
    /// A request with neither `issue_confirmed_notifications` nor `lifetime` is a
    /// cancellation; [`Self::is_cancellation`] reports that.
    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let (header, _) = SubscriptionHeader::decode(data)?;

        Ok(Self {
            subscriber_process_identifier: header.subscriber_process_identifier,
            monitored_object_identifier: header.monitored_object_identifier,
            issue_confirmed_notifications: header.issue_confirmed_notifications,
            lifetime: header.lifetime,
        })
    }

    /// Whether this request cancels an existing subscription.
    pub fn is_cancellation(&self) -> bool {
        self.issue_confirmed_notifications.is_none() && self.lifetime.is_none()
    }
}

/// The fields SubscribeCOV and SubscribeCOVProperty open with: who is
/// subscribing, to which object, and the two optional fields whose joint
/// absence marks the request as a cancellation.
struct SubscriptionHeader {
    subscriber_process_identifier: u32,
    monitored_object_identifier: ObjectIdentifier,
    issue_confirmed_notifications: Option<bool>,
    lifetime: Option<u32>,
}

impl SubscriptionHeader {
    fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        buffer.extend_from_slice(&encode_context_unsigned(
            self.subscriber_process_identifier,
            0,
        )?);
        buffer.extend_from_slice(&encode_context_object_id(
            self.monitored_object_identifier,
            1,
        )?);

        if let Some(confirmed) = self.issue_confirmed_notifications {
            encode_context_boolean(buffer, 2, confirmed)?;
        }

        if let Some(lifetime) = self.lifetime {
            buffer.extend_from_slice(&encode_context_unsigned(lifetime, 3)?);
        }

        Ok(())
    }

    fn decode(data: &[u8]) -> EncodingResult<(Self, usize)> {
        let (subscriber_process_identifier, mut offset) = decode_context_unsigned(data, 0)?;
        let (monitored_object_identifier, consumed) = decode_context_object_id(&data[offset..], 1)?;
        offset += consumed;

        let mut issue_confirmed_notifications = None;
        if is_context_tag(&data[offset..], 2) {
            let (confirmed, consumed) = decode_context_boolean(&data[offset..], 2)?;
            issue_confirmed_notifications = Some(confirmed);
            offset += consumed;
        }

        let mut lifetime = None;
        if is_context_tag(&data[offset..], 3) {
            let (value, consumed) = decode_context_unsigned(&data[offset..], 3)?;
            lifetime = Some(value);
            offset += consumed;
        }

        Ok((
            Self {
                subscriber_process_identifier,
                monitored_object_identifier,
                issue_confirmed_notifications,
                lifetime,
            },
            offset,
        ))
    }
}

/// Subscribe COV Property request (confirmed service)
#[derive(Debug, Clone)]
pub struct SubscribeCovPropertyRequest {
    /// Subscriber process identifier
    pub subscriber_process_identifier: u32,
    /// Monitored object identifier
    pub monitored_object_identifier: ObjectIdentifier,
    /// Issue confirmed notifications
    pub issue_confirmed_notifications: Option<bool>,
    /// Lifetime (seconds, 0 = permanent)
    pub lifetime: Option<u32>,
    /// Monitored property reference
    pub monitored_property: PropertyReference,
    /// COV increment (optional)
    pub cov_increment: Option<f32>,
}

impl SubscribeCovPropertyRequest {
    /// Create a new Subscribe COV Property request
    pub fn new(
        subscriber_process_identifier: u32,
        monitored_object_identifier: ObjectIdentifier,
        monitored_property: PropertyReference,
    ) -> Self {
        Self {
            subscriber_process_identifier,
            monitored_object_identifier,
            issue_confirmed_notifications: None,
            lifetime: None,
            monitored_property,
            cov_increment: None,
        }
    }

    /// Set COV increment
    pub fn with_cov_increment(mut self, increment: f32) -> Self {
        self.cov_increment = Some(increment);
        self
    }

    /// Encode the SubscribeCOVProperty service data.
    ///
    /// Laid out as SubscribeCOV with two additions: the monitored property is a
    /// constructed `BACnetPropertyReference` under context tag 4, and an optional
    /// increment follows it as a context-tagged REAL. The property is mandatory
    /// even when cancelling, because it is part of what identifies the
    /// subscription being cancelled.
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        SubscriptionHeader {
            subscriber_process_identifier: self.subscriber_process_identifier,
            monitored_object_identifier: self.monitored_object_identifier,
            issue_confirmed_notifications: self.issue_confirmed_notifications,
            lifetime: self.lifetime,
        }
        .encode(buffer)?;

        encode_opening_tag(buffer, 4)?;
        self.monitored_property.encode(buffer)?;
        encode_closing_tag(buffer, 4)?;

        if let Some(increment) = self.cov_increment {
            encode_context_real(buffer, 5, increment)?;
        }

        Ok(())
    }

    /// Decode the SubscribeCOVProperty service data.
    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let (header, mut offset) = SubscriptionHeader::decode(data)?;

        offset += decode_opening_tag(&data[offset..], 4)?;

        let (monitored_property, consumed) = PropertyReference::decode(&data[offset..])?;
        offset += consumed;

        offset += decode_closing_tag(&data[offset..], 4)?;

        let mut cov_increment = None;
        if offset < data.len() {
            let (tag, length, tag_length) = decode_context_tag(&data[offset..])?;
            if tag != 5 {
                return Err(EncodingError::InvalidTag);
            }
            if length != 4 || data.len() < offset + tag_length + 4 {
                return Err(EncodingError::InvalidLength);
            }
            let bytes = &data[offset + tag_length..offset + tag_length + 4];
            cov_increment = Some(f32::from_be_bytes(
                bytes.try_into().map_err(|_| EncodingError::InvalidLength)?,
            ));
        }

        Ok(Self {
            subscriber_process_identifier: header.subscriber_process_identifier,
            monitored_object_identifier: header.monitored_object_identifier,
            issue_confirmed_notifications: header.issue_confirmed_notifications,
            lifetime: header.lifetime,
            monitored_property,
            cov_increment,
        })
    }

    /// Whether this request cancels an existing subscription.
    pub fn is_cancellation(&self) -> bool {
        self.issue_confirmed_notifications.is_none() && self.lifetime.is_none()
    }
}

/// COV Subscription information
#[derive(Debug, Clone)]
pub struct CovSubscription {
    /// Subscriber process identifier
    pub subscriber_process_identifier: u32,
    /// Subscriber device identifier
    pub subscriber_device_identifier: ObjectIdentifier,
    /// Monitored object identifier
    pub monitored_object_identifier: ObjectIdentifier,
    /// Monitored property (for COV Property subscriptions)
    pub monitored_property: Option<PropertyReference>,
    /// Issue confirmed notifications
    pub issue_confirmed_notifications: bool,
    /// Lifetime (seconds, 0 = permanent)
    pub lifetime: u32,
    /// Remaining time (seconds)
    pub time_remaining: u32,
    /// COV increment (for analog properties)
    pub cov_increment: Option<f32>,
}

impl CovSubscription {
    /// Create a new COV subscription
    pub fn new(
        subscriber_process_identifier: u32,
        subscriber_device_identifier: ObjectIdentifier,
        monitored_object_identifier: ObjectIdentifier,
        lifetime: u32,
    ) -> Self {
        Self {
            subscriber_process_identifier,
            subscriber_device_identifier,
            monitored_object_identifier,
            monitored_property: None,
            issue_confirmed_notifications: false,
            lifetime,
            time_remaining: lifetime,
            cov_increment: None,
        }
    }

    /// Check if subscription has expired
    pub fn is_expired(&self) -> bool {
        self.lifetime > 0 && self.time_remaining == 0
    }

    /// Update time remaining (should be called periodically)
    pub fn update_time(&mut self, elapsed_seconds: u32) {
        if self.lifetime > 0 {
            self.time_remaining = self.time_remaining.saturating_sub(elapsed_seconds);
        }
    }
}

/// COV Subscription manager
#[derive(Debug, Default)]
pub struct CovSubscriptionManager {
    /// List of active subscriptions
    subscriptions: Vec<CovSubscription>,
}

impl CovSubscriptionManager {
    /// Create a new COV subscription manager
    pub fn new() -> Self {
        Self {
            subscriptions: Vec::new(),
        }
    }

    /// Add a new subscription
    pub fn add_subscription(&mut self, subscription: CovSubscription) {
        // Remove any existing subscription for the same object and subscriber
        self.subscriptions.retain(|s| {
            !(s.subscriber_device_identifier == subscription.subscriber_device_identifier
                && s.subscriber_process_identifier == subscription.subscriber_process_identifier
                && s.monitored_object_identifier == subscription.monitored_object_identifier)
        });

        self.subscriptions.push(subscription);
    }

    /// Remove a subscription
    pub fn remove_subscription(
        &mut self,
        subscriber_device: ObjectIdentifier,
        subscriber_process: u32,
        monitored_object: ObjectIdentifier,
    ) {
        self.subscriptions.retain(|s| {
            !(s.subscriber_device_identifier == subscriber_device
                && s.subscriber_process_identifier == subscriber_process
                && s.monitored_object_identifier == monitored_object)
        });
    }

    /// Get all subscriptions for a monitored object
    pub fn get_subscriptions_for_object(
        &self,
        object_id: ObjectIdentifier,
    ) -> Vec<&CovSubscription> {
        self.subscriptions
            .iter()
            .filter(|s| s.monitored_object_identifier == object_id && !s.is_expired())
            .collect()
    }

    /// Remove expired subscriptions
    pub fn cleanup_expired(&mut self) {
        self.subscriptions.retain(|s| !s.is_expired());
    }

    /// Update all subscription timers
    pub fn update_timers(&mut self, elapsed_seconds: u32) {
        for subscription in &mut self.subscriptions {
            subscription.update_time(elapsed_seconds);
        }
    }

    /// Get total number of active subscriptions
    pub fn active_count(&self) -> usize {
        self.subscriptions
            .iter()
            .filter(|s| !s.is_expired())
            .count()
    }
}

/// Atomic Read File request (confirmed service)
#[derive(Debug, Clone)]
pub struct AtomicReadFileRequest {
    /// File object identifier
    pub file_identifier: ObjectIdentifier,
    /// Access method specification
    pub access_method: FileAccessMethod,
}

/// File access method for atomic read/write
#[derive(Debug, Clone)]
pub enum FileAccessMethod {
    /// Stream access - read/write bytes at position
    StreamAccess {
        /// File position to start reading/writing
        file_start_position: i32,
        /// Number of octets to read (for read operations)
        requested_octet_count: u32,
    },
    /// Record access - read/write records
    RecordAccess {
        /// Starting record number
        file_start_record: i32,
        /// Number of records to read (for read operations)
        requested_record_count: u32,
    },
}

impl AtomicReadFileRequest {
    /// Create a new Atomic Read File request with stream access
    pub fn new_stream_access(
        file_identifier: ObjectIdentifier,
        start_position: i32,
        octet_count: u32,
    ) -> Self {
        Self {
            file_identifier,
            access_method: FileAccessMethod::StreamAccess {
                file_start_position: start_position,
                requested_octet_count: octet_count,
            },
        }
    }

    /// Create a new Atomic Read File request with record access
    pub fn new_record_access(
        file_identifier: ObjectIdentifier,
        start_record: i32,
        record_count: u32,
    ) -> Self {
        Self {
            file_identifier,
            access_method: FileAccessMethod::RecordAccess {
                file_start_record: start_record,
                requested_record_count: record_count,
            },
        }
    }

    /// Encode the Atomic Read File request
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        // File identifier - context tag 0
        let file_id: u32 = self.file_identifier.try_into()?;
        buffer.push(0x0C); // Context tag 0, length 4
        buffer.extend_from_slice(&file_id.to_be_bytes());

        // Access method - context tag 1 (opening tag)
        buffer.push(0x1E); // Context tag 1, opening tag

        match &self.access_method {
            FileAccessMethod::StreamAccess {
                file_start_position,
                requested_octet_count,
            } => {
                // Stream access - context tag 0 (opening tag)
                buffer.push(0x0E); // Context tag 0, opening tag

                // File start position - context tag 0
                buffer.push(0x09); // Context tag 0, length 1
                buffer.extend_from_slice(&file_start_position.to_be_bytes());

                // Requested octet count - context tag 1
                buffer.push(0x19); // Context tag 1, length 1
                buffer.extend_from_slice(&requested_octet_count.to_be_bytes());

                buffer.push(0x0F); // Context tag 0, closing tag
            }
            FileAccessMethod::RecordAccess {
                file_start_record,
                requested_record_count,
            } => {
                // Record access - context tag 1 (opening tag)
                buffer.push(0x1E); // Context tag 1, opening tag

                // File start record - context tag 0
                buffer.push(0x09); // Context tag 0, length 1
                buffer.extend_from_slice(&file_start_record.to_be_bytes());

                // Requested record count - context tag 1
                buffer.push(0x19); // Context tag 1, length 1
                buffer.extend_from_slice(&requested_record_count.to_be_bytes());

                buffer.push(0x1F); // Context tag 1, closing tag
            }
        }

        buffer.push(0x1F); // Context tag 1, closing tag

        Ok(())
    }
}

/// Atomic Read File response (confirmed service)
#[derive(Debug, Clone)]
pub struct AtomicReadFileResponse {
    /// End of file flag
    pub end_of_file: bool,
    /// Access method and data
    pub access_method_result: FileAccessMethodResult,
}

/// File access method result for atomic read response
#[derive(Debug, Clone)]
pub enum FileAccessMethodResult {
    /// Stream access result
    StreamAccess {
        /// File position after read
        file_start_position: i32,
        /// File data read
        file_data: Vec<u8>,
    },
    /// Record access result
    RecordAccess {
        /// Starting record number
        file_start_record: i32,
        /// Number of records returned
        record_count: u32,
        /// Record data
        file_record_data: Vec<Vec<u8>>,
    },
}

impl AtomicReadFileResponse {
    /// Create a new stream access response
    pub fn new_stream_access(end_of_file: bool, start_position: i32, data: Vec<u8>) -> Self {
        Self {
            end_of_file,
            access_method_result: FileAccessMethodResult::StreamAccess {
                file_start_position: start_position,
                file_data: data,
            },
        }
    }

    /// Create a new record access response
    pub fn new_record_access(end_of_file: bool, start_record: i32, records: Vec<Vec<u8>>) -> Self {
        let record_count = records.len() as u32;
        Self {
            end_of_file,
            access_method_result: FileAccessMethodResult::RecordAccess {
                file_start_record: start_record,
                record_count,
                file_record_data: records,
            },
        }
    }
}

/// Atomic Write File request (confirmed service)
#[derive(Debug, Clone)]
pub struct AtomicWriteFileRequest {
    /// File object identifier
    pub file_identifier: ObjectIdentifier,
    /// Access method and data
    pub access_method: FileWriteAccessMethod,
}

/// File write access method for atomic write
#[derive(Debug, Clone)]
pub enum FileWriteAccessMethod {
    /// Stream access - write bytes at position
    StreamAccess {
        /// File position to start writing
        file_start_position: i32,
        /// Data to write
        file_data: Vec<u8>,
    },
    /// Record access - write records
    RecordAccess {
        /// Starting record number
        file_start_record: i32,
        /// Number of records to write
        record_count: u32,
        /// Record data to write
        file_record_data: Vec<Vec<u8>>,
    },
}

impl AtomicWriteFileRequest {
    /// Create a new Atomic Write File request with stream access
    pub fn new_stream_access(
        file_identifier: ObjectIdentifier,
        start_position: i32,
        data: Vec<u8>,
    ) -> Self {
        Self {
            file_identifier,
            access_method: FileWriteAccessMethod::StreamAccess {
                file_start_position: start_position,
                file_data: data,
            },
        }
    }

    /// Create a new Atomic Write File request with record access
    pub fn new_record_access(
        file_identifier: ObjectIdentifier,
        start_record: i32,
        records: Vec<Vec<u8>>,
    ) -> Self {
        let record_count = records.len() as u32;
        Self {
            file_identifier,
            access_method: FileWriteAccessMethod::RecordAccess {
                file_start_record: start_record,
                record_count,
                file_record_data: records,
            },
        }
    }

    /// Encode the Atomic Write File request
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        // File identifier - context tag 0
        let file_id: u32 = self.file_identifier.try_into()?;
        buffer.push(0x0C); // Context tag 0, length 4
        buffer.extend_from_slice(&file_id.to_be_bytes());

        // Access method - context tag 1 (opening tag)
        buffer.push(0x1E); // Context tag 1, opening tag

        match &self.access_method {
            FileWriteAccessMethod::StreamAccess {
                file_start_position,
                file_data,
            } => {
                // Stream access - context tag 0 (opening tag)
                buffer.push(0x0E); // Context tag 0, opening tag

                // File start position - context tag 0
                buffer.push(0x09); // Context tag 0, length 1
                buffer.extend_from_slice(&file_start_position.to_be_bytes());

                // File data - context tag 1 (opening tag)
                buffer.push(0x1E); // Context tag 1, opening tag
                buffer.extend_from_slice(file_data);
                buffer.push(0x1F); // Context tag 1, closing tag

                buffer.push(0x0F); // Context tag 0, closing tag
            }
            FileWriteAccessMethod::RecordAccess {
                file_start_record,
                record_count: _,
                file_record_data,
            } => {
                // Record access - context tag 1 (opening tag)
                buffer.push(0x1E); // Context tag 1, opening tag

                // File start record - context tag 0
                buffer.push(0x09); // Context tag 0, length 1
                buffer.extend_from_slice(&file_start_record.to_be_bytes());

                // Record count - context tag 1
                let record_count = file_record_data.len() as u32;
                buffer.push(0x19); // Context tag 1, length 1
                buffer.extend_from_slice(&record_count.to_be_bytes());

                // File record data - context tag 2 (opening tag)
                buffer.push(0x2E); // Context tag 2, opening tag
                for record in file_record_data {
                    // Each record as octet string
                    buffer.push(0x65); // Application tag 6 (OctetString), length depends on record size
                    buffer.push(record.len() as u8);
                    buffer.extend_from_slice(record);
                }
                buffer.push(0x2F); // Context tag 2, closing tag

                buffer.push(0x1F); // Context tag 1, closing tag
            }
        }

        buffer.push(0x1F); // Context tag 1, closing tag

        Ok(())
    }
}

/// Atomic Write File response (confirmed service)
#[derive(Debug, Clone)]
pub struct AtomicWriteFileResponse {
    /// File start position (for stream access) or start record (for record access)
    pub file_start_position: i32,
}

/// Time Synchronization request (unconfirmed service)
#[derive(Debug, Clone)]
pub struct TimeSynchronizationRequest {
    /// Date and time to synchronize to
    pub date_time: BacnetDateTime,
}

/// UTC Time Synchronization request (unconfirmed service)
#[derive(Debug, Clone)]
pub struct UtcTimeSynchronizationRequest {
    /// UTC date and time to synchronize to
    pub utc_date_time: BacnetDateTime,
}

/// BACnet Date and Time structure
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BacnetDateTime {
    /// Date component
    pub date: crate::object::Date,
    /// Time component
    pub time: crate::object::Time,
}

impl BacnetDateTime {
    /// Create a new BACnet DateTime from Date and Time components
    pub fn new(date: crate::object::Date, time: crate::object::Time) -> Self {
        Self { date, time }
    }

    /// Create from current system time (requires std feature)
    #[cfg(feature = "std")]
    pub fn now() -> Self {
        use chrono::{Datelike, Local, Timelike};

        let now = Local::now();
        let year = now.year() as u16;
        let month = now.month() as u8;
        let day = now.day() as u8;
        let weekday = now.weekday().number_from_monday() as u8; // BACnet uses 1=Monday
        let hour = now.hour() as u8;
        let minute = now.minute() as u8;
        let second = now.second() as u8;
        let hundredths = (now.nanosecond() / 10_000_000) as u8;

        let date = crate::object::Date {
            year,
            month,
            day,
            weekday,
        };
        let time = crate::object::Time {
            hour,
            minute,
            second,
            hundredths,
        };
        Self::new(date, time)
    }

    /// Create unspecified time (all 255 values)
    pub fn unspecified() -> Self {
        Self {
            date: crate::object::Date {
                year: 255,
                month: 255,
                day: 255,
                weekday: 255,
            },
            time: crate::object::Time {
                hour: 255,
                minute: 255,
                second: 255,
                hundredths: 255,
            },
        }
    }

    /// Check if this datetime is unspecified
    pub fn is_unspecified(&self) -> bool {
        self.date.year == 255
            && self.date.month == 255
            && self.date.day == 255
            && self.date.weekday == 255
            && self.time.hour == 255
            && self.time.minute == 255
            && self.time.second == 255
            && self.time.hundredths == 255
    }

    /// Encode BACnet DateTime
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        use crate::encoding::{encode_date, encode_time};

        // Encode date
        encode_date(
            buffer,
            self.date.year,
            self.date.month,
            self.date.day,
            self.date.weekday,
        )?;

        // Encode time
        encode_time(
            buffer,
            self.time.hour,
            self.time.minute,
            self.time.second,
            self.time.hundredths,
        )?;

        Ok(())
    }

    /// Decode BACnet DateTime
    pub fn decode(data: &[u8]) -> EncodingResult<(Self, usize)> {
        use crate::encoding::{decode_date, decode_time};

        // Decode date (4 bytes)
        let ((year, month, day, weekday), consumed_date) = decode_date(data)?;

        // Decode time (4 bytes)
        let ((hour, minute, second, hundredths), consumed_time) =
            decode_time(&data[consumed_date..])?;

        let datetime = BacnetDateTime {
            date: crate::object::Date {
                year,
                month,
                day,
                weekday,
            },
            time: crate::object::Time {
                hour,
                minute,
                second,
                hundredths,
            },
        };

        Ok((datetime, consumed_date + consumed_time))
    }
}

impl TimeSynchronizationRequest {
    /// Create a new Time Synchronization request
    pub fn new(date_time: BacnetDateTime) -> Self {
        Self { date_time }
    }

    /// Create Time Synchronization request with current time
    #[cfg(feature = "std")]
    pub fn now() -> Self {
        Self::new(BacnetDateTime::now())
    }

    /// Encode the Time Synchronization request
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        self.date_time.encode(buffer)
    }

    /// Decode a Time Synchronization request
    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let (date_time, _consumed) = BacnetDateTime::decode(data)?;
        Ok(Self::new(date_time))
    }
}

impl UtcTimeSynchronizationRequest {
    /// Create a new UTC Time Synchronization request
    pub fn new(utc_date_time: BacnetDateTime) -> Self {
        Self { utc_date_time }
    }

    /// Create UTC Time Synchronization request with current UTC time
    #[cfg(feature = "std")]
    pub fn now() -> Self {
        use chrono::{Datelike, Timelike, Utc};

        let now = Utc::now();
        let year = now.year() as u16;
        let month = now.month() as u8;
        let day = now.day() as u8;
        let weekday = now.weekday().number_from_monday() as u8;
        let hour = now.hour() as u8;
        let minute = now.minute() as u8;
        let second = now.second() as u8;
        let hundredths = (now.nanosecond() / 10_000_000) as u8;

        let date = crate::object::Date {
            year,
            month,
            day,
            weekday,
        };
        let time = crate::object::Time {
            hour,
            minute,
            second,
            hundredths,
        };
        let utc_date_time = BacnetDateTime::new(date, time);
        Self::new(utc_date_time)
    }

    /// Encode the UTC Time Synchronization request
    pub fn encode(&self, buffer: &mut Vec<u8>) -> EncodingResult<()> {
        self.utc_date_time.encode(buffer)
    }

    /// Decode a UTC Time Synchronization request
    pub fn decode(data: &[u8]) -> EncodingResult<Self> {
        let (utc_date_time, _consumed) = BacnetDateTime::decode(data)?;
        Ok(Self::new(utc_date_time))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_property_multiple_request_round_trips() {
        let schedule = ObjectIdentifier::new(ObjectType::Schedule, 4);
        let request = WritePropertyMultipleRequest::new(vec![WriteAccessSpecification::new(
            schedule,
            vec![
                PropertyWrite::of(
                    PropertyIdentifier::ScheduleDefault,
                    None,
                    &PropertyValue::Enumerated(0),
                    None,
                )
                .unwrap(),
                PropertyWrite::of(
                    PropertyIdentifier::WeeklySchedule,
                    Some(2),
                    &PropertyValue::DailySchedule(crate::property::DailyScheduleValue {
                        time_values: vec![],
                    }),
                    Some(9),
                )
                .unwrap(),
            ],
        )]);
        let mut encoded = Vec::new();
        request.encode(&mut encoded).unwrap();

        assert_eq!(
            WritePropertyMultipleRequest::decode(&encoded).unwrap(),
            request
        );
        let writes: Vec<_> = request.writes().collect();
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[1].property_array_index, Some(2));
        assert_eq!(writes[1].priority, Some(9));
    }
    use crate::object::{ObjectIdentifier, ObjectType};
    use crate::property::{
        BacnetAddress, CovSubscriptionValue, ObjectPropertyReference, Recipient, RecipientProcess,
    };

    #[test]
    fn test_whois_request() {
        // Test Who-Is for all devices
        let whois_all = WhoIsRequest::new();
        assert!(whois_all.matches(123));
        assert!(whois_all.matches(456));

        // Test Who-Is for specific device
        let whois_specific = WhoIsRequest::for_device(123);
        assert!(whois_specific.matches(123));
        assert!(!whois_specific.matches(124));

        // Test Who-Is for range
        let whois_range = WhoIsRequest::for_range(100, 200);
        assert!(whois_range.matches(150));
        assert!(!whois_range.matches(50));
        assert!(!whois_range.matches(250));
    }

    #[test]
    fn test_whois_encoding() {
        let mut buffer = Vec::new();

        // Test encoding Who-Is for all devices
        let whois_all = WhoIsRequest::new();
        whois_all.encode(&mut buffer).unwrap();
        assert_eq!(buffer.len(), 0); // No parameters for all devices

        // Test encoding Who-Is for specific device
        buffer.clear();
        let whois_specific = WhoIsRequest::for_device(123);
        whois_specific.encode(&mut buffer).unwrap();
        assert!(!buffer.is_empty());

        // Test decoding
        let decoded = WhoIsRequest::decode(&buffer).unwrap();
        assert_eq!(decoded, whois_specific);

        assert!(WhoIsRequest::decode(&[0x09, 100]).is_err());
        assert!(WhoIsRequest::decode(&[0x09, 100, 0x19, 200, 0x00]).is_err());
        assert!(WhoIsRequest::decode(&[0x00]).is_err());
    }

    #[test]
    fn test_iam_request() {
        let device_id = ObjectIdentifier::new(ObjectType::Device, 123);
        let iam = IAmRequest::new(device_id, 1476, Segmentation::Both, 999);

        assert_eq!(iam.device_identifier.instance, 123);
        assert_eq!(iam.max_apdu_length_accepted, 1476);
        assert_eq!(iam.vendor_identifier, 999);
    }

    #[test]
    fn test_read_property_request() {
        let object_id = ObjectIdentifier::new(ObjectType::AnalogInput, 1);
        let read_prop = ReadPropertyRequest::new(object_id, PropertyIdentifier::PresentValue); // Present Value

        assert_eq!(read_prop.object_identifier.instance, 1);
        assert_eq!(
            read_prop.property_identifier,
            PropertyIdentifier::PresentValue
        );
        assert_eq!(read_prop.property_array_index, None);

        let read_prop_array =
            ReadPropertyRequest::with_array_index(object_id, PropertyIdentifier::PresentValue, 0);
        assert_eq!(read_prop_array.property_array_index, Some(0));
    }

    #[test]
    fn test_write_property_request() {
        let object_id = ObjectIdentifier::new(ObjectType::AnalogOutput, 1);
        let property_value = vec![0x44, 0x42, 0x20, 0x00, 0x00]; // Real 40.0
        let write_prop = WritePropertyRequest::new(object_id, 85, property_value.clone());

        assert_eq!(write_prop.object_identifier.instance, 1);
        assert_eq!(write_prop.property_identifier, 85);
        assert_eq!(write_prop.property_value, property_value);
        assert_eq!(write_prop.priority, None);

        // Test with priority
        let write_prop_priority =
            WritePropertyRequest::with_priority(object_id, 85, property_value.clone(), 8);
        assert_eq!(write_prop_priority.priority, Some(8));

        // Test encoding/decoding
        let mut buffer = Vec::new();
        write_prop.encode(&mut buffer).unwrap();
        assert!(!buffer.is_empty());

        let decoded = WritePropertyRequest::decode(&buffer).unwrap();
        assert_eq!(decoded.object_identifier.instance, 1);
        assert_eq!(decoded.property_identifier, 85);
        assert_eq!(decoded.property_value, property_value);

        // Context encoding must preserve identifiers and array indexes that do
        // not fit in the one-byte forms.
        let mut extended = WritePropertyRequest::with_array_index(
            object_id,
            u32::from(PropertyIdentifier::PropertyList),
            300,
            property_value,
        );
        extended.priority = Some(16);
        let mut buffer = Vec::new();
        extended.encode(&mut buffer).unwrap();
        let decoded = WritePropertyRequest::decode(&buffer).unwrap();
        assert_eq!(
            decoded.property_identifier,
            u32::from(PropertyIdentifier::PropertyList)
        );
        assert_eq!(decoded.property_array_index, Some(300));
        assert_eq!(decoded.priority, Some(16));
    }

    #[test]
    fn write_property_value_may_contain_a_closing_tag_byte() {
        let object_id = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
        let mut encoded_value = Vec::new();
        crate::encoding::encode_real(&mut encoded_value, 1.0).unwrap();
        assert!(encoded_value.contains(&0x3F));

        let request = WritePropertyRequest::with_priority(
            object_id,
            PropertyIdentifier::PresentValue.into(),
            encoded_value.clone(),
            8,
        );
        let mut encoded_request = Vec::new();
        request.encode(&mut encoded_request).unwrap();

        let decoded = WritePropertyRequest::decode(&encoded_request).unwrap();
        assert_eq!(decoded.property_value, encoded_value);
        assert_eq!(decoded.priority, Some(8));
    }

    #[test]
    fn test_read_property_multiple_request() {
        let object_id1 = ObjectIdentifier::new(ObjectType::AnalogInput, 1);
        let object_id2 = ObjectIdentifier::new(ObjectType::BinaryInput, 2);

        let prop_ref1 = PropertyReference::new(PropertyIdentifier::PresentValue); // Present Value
        let prop_ref2 = PropertyReference::new(PropertyIdentifier::ObjectName); // Object Name
        let prop_ref3 = PropertyReference::with_array_index(PropertyIdentifier::PriorityArray, 8); // Priority Array[8]

        let spec1 = ReadAccessSpecification::new(object_id1, vec![prop_ref1, prop_ref2]);
        let spec2 = ReadAccessSpecification::new(object_id2, vec![prop_ref3]);

        let rpm_request = ReadPropertyMultipleRequest::new(vec![spec1, spec2]);

        assert_eq!(rpm_request.read_access_specifications.len(), 2);
        assert_eq!(
            rpm_request.read_access_specifications[0]
                .property_references
                .len(),
            2
        );
        assert_eq!(
            rpm_request.read_access_specifications[1]
                .property_references
                .len(),
            1
        );
        assert_eq!(
            rpm_request.read_access_specifications[1].property_references[0].property_array_index,
            Some(8)
        );

        let mut encoded = Vec::new();
        rpm_request.encode(&mut encoded).unwrap();
        let decoded = ReadPropertyMultipleRequest::decode(&encoded).unwrap();
        assert_eq!(decoded.read_access_specifications.len(), 2);
        assert_eq!(
            decoded.read_access_specifications[0].object_identifier,
            object_id1
        );
        assert_eq!(
            decoded.read_access_specifications[0].property_references[1].property_identifier,
            PropertyIdentifier::ObjectName
        );
        assert_eq!(
            decoded.read_access_specifications[1].property_references[0].property_array_index,
            Some(8)
        );
    }

    #[test]
    fn test_read_property_multiple_response_roundtrip() {
        let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
        let response = ReadPropertyMultipleResponse::new(vec![ReadAccessResult::new(
            object,
            vec![
                PropertyResult::value(
                    PropertyIdentifier::PresentValue,
                    None,
                    vec![property::PropertyValue::Real(21.5)],
                ),
                PropertyResult::error(PropertyIdentifier::Description, None, 2, 32),
                PropertyResult::value(
                    PropertyIdentifier::PriorityArray,
                    Some(0),
                    vec![property::PropertyValue::Unsigned(16)],
                ),
            ],
        )]);

        let mut encoded = Vec::new();
        response.encode(&mut encoded).unwrap();
        assert_eq!(
            ReadPropertyMultipleResponse::decode(&encoded).unwrap(),
            response
        );
    }

    #[test]
    fn rpm_response_preserves_unknown_constructed_values_and_continues() {
        let object = ObjectIdentifier::new(ObjectType::Device, 1234);
        let constructed = vec![
            0x0E, // context 0 opening
            0x19, 0x2A, // context 1 primitive
            0x2E, // context 2 opening
            0x21, 0x07, // application unsigned
            0x2F, // context 2 closing
            0x0F, // context 0 closing
        ];
        let response = ReadPropertyMultipleResponse::new(vec![ReadAccessResult::new(
            object,
            vec![
                PropertyResult::value(
                    PropertyIdentifier::ActiveCovSubscriptions,
                    None,
                    vec![PropertyValue::Unknown(constructed.clone())],
                ),
                PropertyResult::value(
                    PropertyIdentifier::VendorIdentifier,
                    None,
                    vec![PropertyValue::Unsigned(710)],
                ),
            ],
        )]);

        let mut encoded = Vec::new();
        response.encode(&mut encoded).unwrap();
        let decoded = ReadPropertyMultipleResponse::decode(&encoded).unwrap();

        assert_eq!(decoded, response);
        assert_eq!(
            decoded.read_access_results[0].results[0].value,
            PropertyResultValue::Value(vec![PropertyValue::Unknown(constructed)])
        );
        assert_eq!(
            decoded.read_access_results[0].results[1].value,
            PropertyResultValue::Value(vec![PropertyValue::Unsigned(710)])
        );
    }

    /// ReadPropertyMultiple already read constructed values; plain ReadProperty
    /// took application-tagged values until something else turned up, which for a
    /// property that is entirely context-tagged is nothing at all -- so the
    /// closing tag it then found was the sequence's own first tag, and the whole
    /// read failed. A client asking for one property got less than one asking for
    /// several.
    #[test]
    fn a_read_property_response_decodes_a_constructed_value() {
        let subscription = CovSubscriptionValue {
            recipient: RecipientProcess {
                recipient: Recipient::Address(BacnetAddress {
                    network: 0,
                    mac_address: vec![192, 168, 6, 1, 0xBA, 0xC0],
                }),
                process_identifier: 777,
            },
            monitored_property: ObjectPropertyReference {
                object_identifier: ObjectIdentifier::new(ObjectType::AnalogValue, 1),
                property_identifier: PropertyIdentifier::PresentValue,
                array_index: None,
            },
            issue_confirmed_notifications: false,
            time_remaining: 240,
            cov_increment: Some(0.5),
        };
        let response = ReadPropertyResponse::new(
            ObjectIdentifier::new(ObjectType::Device, 1234),
            PropertyIdentifier::ActiveCovSubscriptions,
            vec![PropertyValue::CovSubscription(subscription.clone())],
        );

        let mut encoded = Vec::new();
        response.encode(&mut encoded).unwrap();
        let decoded = ReadPropertyResponse::decode(&encoded).unwrap();

        assert_eq!(
            decoded.property_values,
            vec![PropertyValue::CovSubscription(subscription)]
        );
    }

    /// The ordinary case, which the same path now serves.
    #[test]
    fn a_read_property_response_still_decodes_application_tagged_values() {
        let response = ReadPropertyResponse::new(
            ObjectIdentifier::new(ObjectType::AnalogValue, 1),
            PropertyIdentifier::PresentValue,
            vec![PropertyValue::Real(21.5)],
        );

        let mut encoded = Vec::new();
        response.encode(&mut encoded).unwrap();

        assert_eq!(
            ReadPropertyResponse::decode(&encoded)
                .unwrap()
                .property_values,
            vec![PropertyValue::Real(21.5)]
        );
    }

    #[test]
    fn rpm_response_rejects_unbalanced_constructed_values() {
        let object = ObjectIdentifier::new(ObjectType::Device, 1234);
        let response = ReadPropertyMultipleResponse::new(vec![ReadAccessResult::new(
            object,
            vec![PropertyResult::value(
                PropertyIdentifier::ActiveCovSubscriptions,
                None,
                vec![PropertyValue::Unknown(vec![
                    0x0E, // context 0 opening without its closing tag
                    0x21, 0x07,
                ])],
            )],
        )]);

        let mut encoded = Vec::new();
        response.encode(&mut encoded).unwrap();

        assert!(matches!(
            ReadPropertyMultipleResponse::decode(&encoded),
            Err(EncodingError::InvalidTag)
        ));
    }

    #[test]
    fn test_subscribe_cov_request() {
        let object_id = ObjectIdentifier::new(ObjectType::AnalogInput, 1);
        let cov_req = SubscribeCovRequest::new(123, object_id);

        assert_eq!(cov_req.subscriber_process_identifier, 123);
        assert_eq!(cov_req.monitored_object_identifier.instance, 1);
        assert_eq!(cov_req.issue_confirmed_notifications, None);
        assert_eq!(cov_req.lifetime, None);

        // Test with confirmation
        let cov_confirmed = SubscribeCovRequest::with_confirmation(123, object_id, true);
        assert_eq!(cov_confirmed.issue_confirmed_notifications, Some(true));

        // Test with lifetime
        let cov_lifetime = SubscribeCovRequest::with_lifetime(123, object_id, true, 3600);
        assert_eq!(cov_lifetime.issue_confirmed_notifications, Some(true));
        assert_eq!(cov_lifetime.lifetime, Some(3600));

        // Test encoding
        let mut buffer = Vec::new();
        cov_req.encode(&mut buffer).unwrap();
        assert!(!buffer.is_empty());
    }

    /// Clause 13.14.1.4 requires issueConfirmedNotifications whenever a lifetime
    /// is present. A request carrying only the lifetime is neither a valid
    /// subscription nor the cancellation form, so devices are free to reject it;
    /// `subscribe` takes a plain bool so that combination cannot be expressed.
    #[test]
    fn subscribe_always_states_the_confirmation_flag() {
        let object_id = ObjectIdentifier::new(ObjectType::AnalogInput, 1);

        for lifetime in [None, Some(0), Some(3600)] {
            let request = SubscribeCovRequest::subscribe(123, object_id, true, lifetime);
            assert_eq!(
                request.issue_confirmed_notifications,
                Some(true),
                "lifetime {lifetime:?}"
            );
            assert_eq!(request.lifetime, lifetime);
            assert!(!request.is_cancellation(), "lifetime {lifetime:?}");
        }
    }

    #[test]
    fn a_subscription_and_a_cancellation_round_trip_differently() {
        let object_id = ObjectIdentifier::new(ObjectType::AnalogInput, 1);
        let subscribe = SubscribeCovRequest::subscribe(123, object_id, false, Some(600));
        let cancel = SubscribeCovRequest::new(123, object_id);

        for request in [&subscribe, &cancel] {
            let mut encoded = Vec::new();
            request.encode(&mut encoded).expect("encode");
            assert_eq!(
                &SubscribeCovRequest::decode(&encoded).expect("decode"),
                request
            );
        }

        assert!(!subscribe.is_cancellation());
        assert!(cancel.is_cancellation());
    }

    fn subscribe_cov_property_request() -> SubscribeCovPropertyRequest {
        let mut request = SubscribeCovPropertyRequest::new(
            777,
            ObjectIdentifier::new(ObjectType::MultiStateValue, 1),
            PropertyReference::new(PropertyIdentifier::PresentValue),
        );
        request.issue_confirmed_notifications = Some(false);
        request.lifetime = Some(600);
        request
    }

    /// The property reference is constructed, so it needs the opening and closing
    /// tag 4 around it. A subscriber that sends the bare reference — or a device
    /// that expects one — is off by two octets and decodes garbage.
    #[test]
    fn subscribe_cov_property_wraps_the_reference_in_context_tag_4() {
        let request = subscribe_cov_property_request().with_cov_increment(0.5);
        let mut encoded = Vec::new();
        request.encode(&mut encoded).unwrap();

        assert_eq!(
            &encoded[encoded.len() - 9..],
            &[0x4E, 0x09, 0x55, 0x4F, 0x5C, 0x3F, 0x00, 0x00, 0x00],
            "opening tag 4, present-value, closing tag 4, then the REAL increment"
        );
    }

    #[test]
    fn subscribe_cov_property_survives_a_round_trip() {
        let request = subscribe_cov_property_request().with_cov_increment(0.5);
        let mut encoded = Vec::new();
        request.encode(&mut encoded).unwrap();

        let decoded = SubscribeCovPropertyRequest::decode(&encoded).unwrap();
        assert_eq!(decoded.subscriber_process_identifier, 777);
        assert_eq!(
            decoded.monitored_object_identifier,
            ObjectIdentifier::new(ObjectType::MultiStateValue, 1)
        );
        assert_eq!(decoded.issue_confirmed_notifications, Some(false));
        assert_eq!(decoded.lifetime, Some(600));
        assert_eq!(
            decoded.monitored_property.property_identifier,
            PropertyIdentifier::PresentValue
        );
        assert_eq!(decoded.monitored_property.property_array_index, None);
        assert_eq!(decoded.cov_increment, Some(0.5));
        assert!(!decoded.is_cancellation());
    }

    /// Neither optional field present is the cancellation form, and the property
    /// still has to survive it: it is part of what identifies the subscription
    /// being cancelled.
    #[test]
    fn subscribe_cov_property_decodes_the_cancellation_form() {
        let request = SubscribeCovPropertyRequest::new(
            777,
            ObjectIdentifier::new(ObjectType::MultiStateValue, 1),
            PropertyReference::new(PropertyIdentifier::PresentValue),
        );
        let mut encoded = Vec::new();
        request.encode(&mut encoded).unwrap();

        let decoded = SubscribeCovPropertyRequest::decode(&encoded).unwrap();
        assert!(decoded.is_cancellation());
        assert_eq!(
            decoded.monitored_property.property_identifier,
            PropertyIdentifier::PresentValue
        );
        assert_eq!(decoded.cov_increment, None);
    }

    #[test]
    fn subscribe_cov_property_carries_an_array_index() {
        let mut request = subscribe_cov_property_request();
        request.monitored_property =
            PropertyReference::with_array_index(PropertyIdentifier::PriorityArray, 3);
        let mut encoded = Vec::new();
        request.encode(&mut encoded).unwrap();

        let decoded = SubscribeCovPropertyRequest::decode(&encoded).unwrap();
        assert_eq!(decoded.monitored_property.property_array_index, Some(3));
    }

    #[test]
    fn test_cov_subscription_manager() {
        let mut manager = CovSubscriptionManager::new();

        let device_id = ObjectIdentifier::new(ObjectType::Device, 1);
        let object_id = ObjectIdentifier::new(ObjectType::AnalogInput, 1);

        let subscription = CovSubscription::new(123, device_id, object_id, 3600);
        manager.add_subscription(subscription);

        assert_eq!(manager.active_count(), 1);

        let subscriptions = manager.get_subscriptions_for_object(object_id);
        assert_eq!(subscriptions.len(), 1);
        assert_eq!(subscriptions[0].subscriber_process_identifier, 123);

        // Test time updates
        manager.update_timers(1800); // 30 minutes
        let subscriptions = manager.get_subscriptions_for_object(object_id);
        assert_eq!(subscriptions[0].time_remaining, 1800);

        // Test expiration
        manager.update_timers(1800); // Another 30 minutes
        assert_eq!(manager.active_count(), 0);

        manager.cleanup_expired();
        assert_eq!(manager.subscriptions.len(), 0);
    }

    #[test]
    fn test_atomic_read_file_request() {
        let file_id = ObjectIdentifier::new(ObjectType::File, 1);

        // Test stream access
        let read_stream = AtomicReadFileRequest::new_stream_access(file_id, 0, 1024);
        match &read_stream.access_method {
            FileAccessMethod::StreamAccess {
                file_start_position,
                requested_octet_count,
            } => {
                assert_eq!(*file_start_position, 0);
                assert_eq!(*requested_octet_count, 1024);
            }
            _ => panic!("Expected StreamAccess"),
        }

        // Test record access
        let read_record = AtomicReadFileRequest::new_record_access(file_id, 5, 10);
        match &read_record.access_method {
            FileAccessMethod::RecordAccess {
                file_start_record,
                requested_record_count,
            } => {
                assert_eq!(*file_start_record, 5);
                assert_eq!(*requested_record_count, 10);
            }
            _ => panic!("Expected RecordAccess"),
        }

        // Test encoding
        let mut buffer = Vec::new();
        read_stream.encode(&mut buffer).unwrap();
        assert!(!buffer.is_empty());
    }

    #[test]
    fn test_atomic_read_file_response() {
        // Test stream access response
        let data = vec![1, 2, 3, 4, 5];
        let response_stream = AtomicReadFileResponse::new_stream_access(false, 0, data.clone());
        assert!(!response_stream.end_of_file);

        match &response_stream.access_method_result {
            FileAccessMethodResult::StreamAccess {
                file_start_position,
                file_data,
            } => {
                assert_eq!(*file_start_position, 0);
                assert_eq!(*file_data, data);
            }
            _ => panic!("Expected StreamAccess result"),
        }

        // Test record access response
        let records = vec![vec![1, 2], vec![3, 4], vec![5, 6]];
        let response_record = AtomicReadFileResponse::new_record_access(true, 10, records.clone());
        assert!(response_record.end_of_file);

        match &response_record.access_method_result {
            FileAccessMethodResult::RecordAccess {
                file_start_record,
                record_count,
                file_record_data,
            } => {
                assert_eq!(*file_start_record, 10);
                assert_eq!(*record_count, 3);
                assert_eq!(*file_record_data, records);
            }
            _ => panic!("Expected RecordAccess result"),
        }
    }

    #[test]
    fn test_atomic_write_file_request() {
        let file_id = ObjectIdentifier::new(ObjectType::File, 1);

        // Test stream access
        let data = vec![65, 66, 67, 68]; // "ABCD"
        let write_stream = AtomicWriteFileRequest::new_stream_access(file_id, 100, data.clone());
        match &write_stream.access_method {
            FileWriteAccessMethod::StreamAccess {
                file_start_position,
                file_data,
            } => {
                assert_eq!(*file_start_position, 100);
                assert_eq!(*file_data, data);
            }
            _ => panic!("Expected StreamAccess"),
        }

        // Test record access
        let records = vec![
            b"Record 1".to_vec(),
            b"Record 2".to_vec(),
            b"Record 3".to_vec(),
        ];
        let write_record = AtomicWriteFileRequest::new_record_access(file_id, 5, records.clone());
        match &write_record.access_method {
            FileWriteAccessMethod::RecordAccess {
                file_start_record,
                record_count,
                file_record_data,
            } => {
                assert_eq!(*file_start_record, 5);
                assert_eq!(*record_count, 3);
                assert_eq!(*file_record_data, records);
            }
            _ => panic!("Expected RecordAccess"),
        }

        // Test encoding
        let mut buffer = Vec::new();
        write_stream.encode(&mut buffer).unwrap();
        assert!(!buffer.is_empty());
    }

    #[test]
    fn test_atomic_write_file_response() {
        let response = AtomicWriteFileResponse {
            file_start_position: 150,
        };
        assert_eq!(response.file_start_position, 150);
    }

    #[test]
    fn test_bacnet_datetime() {
        // Test creating specific datetime
        let date = crate::object::Date {
            year: 2024,
            month: 3,
            day: 15,
            weekday: 5,
        };
        let time = crate::object::Time {
            hour: 14,
            minute: 30,
            second: 45,
            hundredths: 50,
        };
        let datetime = BacnetDateTime::new(date, time);
        assert_eq!(datetime.date.year, 2024);
        assert_eq!(datetime.date.month, 3);
        assert_eq!(datetime.date.day, 15);
        assert_eq!(datetime.date.weekday, 5); // Friday
        assert_eq!(datetime.time.hour, 14);
        assert_eq!(datetime.time.minute, 30);
        assert_eq!(datetime.time.second, 45);
        assert_eq!(datetime.time.hundredths, 50);

        // Test unspecified datetime
        let unspecified = BacnetDateTime::unspecified();
        assert!(unspecified.is_unspecified());
        assert_eq!(unspecified.date.year, 255);
        assert_eq!(unspecified.time.hour, 255);

        // Test encoding/decoding
        let mut buffer = Vec::new();
        datetime.encode(&mut buffer).unwrap();
        assert_eq!(buffer.len(), 10); // 1 byte tag + 4 bytes date + 1 byte tag + 4 bytes time

        let (decoded, consumed) = BacnetDateTime::decode(&buffer).unwrap();
        assert_eq!(consumed, 10);
        assert_eq!(decoded, datetime);
    }

    #[test]
    fn test_time_synchronization_request() {
        let date = crate::object::Date {
            year: 2024,
            month: 6,
            day: 20,
            weekday: 4,
        };
        let time = crate::object::Time {
            hour: 10,
            minute: 15,
            second: 30,
            hundredths: 25,
        };
        let datetime = BacnetDateTime::new(date, time);
        let time_sync = TimeSynchronizationRequest::new(datetime);

        assert_eq!(time_sync.date_time, datetime);

        // Test encoding/decoding
        let mut buffer = Vec::new();
        time_sync.encode(&mut buffer).unwrap();
        assert_eq!(buffer.len(), 10);

        let decoded = TimeSynchronizationRequest::decode(&buffer).unwrap();
        assert_eq!(decoded.date_time, datetime);
    }

    #[test]
    fn test_utc_time_synchronization_request() {
        let date = crate::object::Date {
            year: 2024,
            month: 6,
            day: 20,
            weekday: 4,
        };
        let time = crate::object::Time {
            hour: 18,
            minute: 45,
            second: 15,
            hundredths: 75,
        };
        let utc_datetime = BacnetDateTime::new(date, time);
        let utc_sync = UtcTimeSynchronizationRequest::new(utc_datetime);

        assert_eq!(utc_sync.utc_date_time, utc_datetime);

        // Test encoding/decoding
        let mut buffer = Vec::new();
        utc_sync.encode(&mut buffer).unwrap();
        assert_eq!(buffer.len(), 10);

        let decoded = UtcTimeSynchronizationRequest::decode(&buffer).unwrap();
        assert_eq!(decoded.utc_date_time, utc_datetime);
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_time_synchronization_now() {
        // Test creating time sync with current time
        let now_sync = TimeSynchronizationRequest::now();
        assert!(!now_sync.date_time.is_unspecified());

        let utc_now_sync = UtcTimeSynchronizationRequest::now();
        assert!(!utc_now_sync.utc_date_time.is_unspecified());

        // The current time should be reasonable
        assert!(now_sync.date_time.date.year >= 2024);
        assert!(now_sync.date_time.date.month >= 1 && now_sync.date_time.date.month <= 12);
        assert!(now_sync.date_time.date.day >= 1 && now_sync.date_time.date.day <= 31);
        assert!(now_sync.date_time.time.hour <= 23);
        assert!(now_sync.date_time.time.minute <= 59);
        assert!(now_sync.date_time.time.second <= 59);
        assert!(now_sync.date_time.time.hundredths <= 99);
    }

    #[test]
    fn test_read_property_multiple_response() {
        let data = [
            0xc, 0x0, 0x80, 0x75, 0x3b, 0x1e, 0x29, 0x4b, 0x4e, 0xc4, 0x0, 0x80, 0x75, 0x3b, 0x4f,
            0x29, 0x4d, 0x4e, 0x75, 0xc, 0x0, 0x48, 0x53, 0x31, 0x43, 0x75, 0x72, 0x76, 0x65, 0x5f,
            0x59, 0x33, 0x4f, 0x29, 0x4f, 0x4e, 0x91, 0x2, 0x4f, 0x29, 0x55, 0x4e, 0x44, 0x42,
            0x6c, 0x0, 0x0, 0x4f, 0x29, 0x6f, 0x4e, 0x82, 0x4, 0x0, 0x4f, 0x29, 0x24, 0x4e, 0x91,
            0x0, 0x4f, 0x29, 0x51, 0x4e, 0x10, 0x4f, 0x29, 0x75, 0x4e, 0x91, 0x3e, 0x4f, 0x29,
            0x1c, 0x4e, 0x75, 0x43, 0x0, 0x53, 0x65, 0x74, 0x70, 0x6f, 0x69, 0x6e, 0x74, 0x20,
            0x66, 0x6f, 0x72, 0x20, 0x74, 0x68, 0x69, 0x72, 0x64, 0x20, 0x63, 0x75, 0x72, 0x76,
            0x65, 0x70, 0x6f, 0x69, 0x6e, 0x74, 0x20, 0x66, 0x6f, 0x72, 0x20, 0x6f, 0x75, 0x74,
            0x64, 0x6f, 0x6f, 0x72, 0x20, 0x63, 0x6f, 0x6d, 0x70, 0x65, 0x6e, 0x73, 0x61, 0x74,
            0x65, 0x64, 0x20, 0x73, 0x65, 0x74, 0x70, 0x6f, 0x69, 0x6e, 0x74, 0x20, 0x48, 0x53,
            0x31, 0x4f, 0x29, 0x67, 0x4e, 0x91, 0x0, 0x4f, 0x1f,
        ];

        let response = ReadPropertyMultipleResponse::decode(&data).unwrap();
        assert_eq!(response.read_access_results.len(), 1);

        let result = &response.read_access_results[0];
        assert_eq!(
            result.object_identifier,
            ObjectIdentifier::new(ObjectType::AnalogValue, 30011)
        );
        assert_eq!(result.results.len(), 10);
        assert_eq!(
            result.results[0].property_identifier,
            PropertyIdentifier::ObjectIdentifier
        );
        assert_eq!(
            result.results[0].value,
            PropertyResultValue::Value(vec![property::PropertyValue::ObjectIdentifier(
                ObjectIdentifier::new(ObjectType::AnalogValue, 30011)
            )])
        );
        assert_eq!(
            result.results[1].property_identifier,
            PropertyIdentifier::ObjectName
        );
        assert_eq!(
            result.results[1].value,
            PropertyResultValue::Value(vec![property::PropertyValue::CharacterString(
                "HS1Curve_Y3".to_string()
            )])
        );
        assert_eq!(
            result.results[2].property_identifier,
            PropertyIdentifier::ObjectType
        );
        assert_eq!(
            result.results[2].value,
            PropertyResultValue::Value(vec![property::PropertyValue::Enumerated(
                ObjectType::AnalogValue.into()
            )])
        );
        assert_eq!(
            result.results[3].property_identifier,
            PropertyIdentifier::PresentValue
        );
        assert_eq!(
            result.results[3].value,
            PropertyResultValue::Value(vec![property::PropertyValue::Real(59.0)])
        );
        assert_eq!(
            result.results[4].property_identifier,
            PropertyIdentifier::StatusFlags
        );
        assert_eq!(
            result.results[4].value,
            PropertyResultValue::Value(vec![property::PropertyValue::BitString(vec![
                false, false, false, false
            ])])
        );
        assert_eq!(
            result.results[5].property_identifier,
            PropertyIdentifier::EventState
        );
        assert_eq!(
            result.results[5].value,
            PropertyResultValue::Value(vec![property::PropertyValue::Enumerated(0)])
        );
        assert_eq!(
            result.results[6].property_identifier,
            PropertyIdentifier::OutOfService
        );
        assert_eq!(
            result.results[6].value,
            PropertyResultValue::Value(vec![property::PropertyValue::Boolean(false)])
        );
        assert_eq!(
            result.results[7].property_identifier,
            PropertyIdentifier::Units
        );
        assert_eq!(
            result.results[7].value,
            PropertyResultValue::Value(vec![property::PropertyValue::Enumerated(62)])
        );
        assert_eq!(
            result.results[8].property_identifier,
            PropertyIdentifier::Description
        );
        assert_eq!(
            result.results[8].value,
            PropertyResultValue::Value(vec![property::PropertyValue::CharacterString(
                "Setpoint for third curvepoint for outdoor compensated setpoint HS1".to_string()
            )])
        );
        assert_eq!(
            result.results[9].property_identifier,
            PropertyIdentifier::Reliability
        );
        assert_eq!(
            result.results[9].value,
            PropertyResultValue::Value(vec![property::PropertyValue::Enumerated(0)])
        );
    }

    #[test]
    fn test_read_property_response() {
        let data = [
            0xc, 0x2, 0x0, 0xa, 0x50, 0x19, 0x4d, 0x3e, 0x75, 0xf, 0x0, 0x43, 0x6f, 0x72, 0x72,
            0x69, 0x67, 0x6f, 0x48, 0x65, 0x61, 0x74, 0x69, 0x6e, 0x67, 0x3f,
        ];

        let response = ReadPropertyResponse::decode(&data).unwrap();

        assert_eq!(
            response.object_identifier,
            ObjectIdentifier::new(ObjectType::Device, 2640)
        );
        assert_eq!(response.property_identifier, PropertyIdentifier::ObjectName);
        assert_eq!(response.property_array_index, None);
        assert_eq!(response.property_values.len(), 1);
        assert_eq!(
            response.property_values[0],
            property::PropertyValue::CharacterString("CorrigoHeating".to_string())
        );

        let mut encoded = Vec::new();
        response.encode(&mut encoded).unwrap();
        assert_eq!(encoded.len(), data.len());
        assert_eq!(encoded, data);
    }

    /// A code the enum names and a code it does not must both survive the
    /// trip to a number and back. The gateway above this crate keys decisions
    /// on these - "the point is gone" versus "the device is busy" - and a code
    /// flattened to `Other` on the way through would answer the wrong one.
    #[test]
    fn an_error_code_round_trips_whether_or_not_it_is_named() {
        for code in [0_u32, 31, 32, 70, 99, 255, 256, 4242] {
            assert_eq!(
                u32::from(ErrorCode::from(code)),
                code,
                "error code {code} did not survive the round trip"
            );
        }
        assert_eq!(ErrorCode::from(31), ErrorCode::UnknownObject);
        assert_eq!(ErrorCode::from(32), ErrorCode::UnknownProperty);
    }

    #[test]
    fn an_error_class_round_trips_whether_or_not_it_is_named() {
        for class in [0_u32, 2, 7, 8, 63, 64, 9000] {
            assert_eq!(u32::from(ErrorClass::from(class)), class);
        }
        assert_eq!(ErrorClass::from(1), ErrorClass::Object);
        assert_eq!(ErrorClass::from(2), ErrorClass::Property);
    }

    /// Two different unnamed codes must not compare equal just because
    /// neither has a variant - they are different refusals.
    #[test]
    fn two_unnamed_codes_are_not_the_same_code() {
        assert_ne!(ErrorCode::from(200), ErrorCode::from(201));
    }

    #[test]
    fn a_repeated_value_block_is_folded_into_its_property() {
        // Trimmed from an M4-SNE10502 reply: Last_Command_Time as `[4]{}
        // [4]{NULL}`, then an unknown-property error for 430.
        let data = [
            0x0c, 0x00, 0xad, 0xd2, 0x1f, 0x1e, 0x2a, 0x01, 0xb0, 0x4e, 0x4f, 0x4e, 0x00, 0x4f,
            0x2a, 0x01, 0xae, 0x5e, 0x91, 0x02, 0x91, 0x20, 0x5f, 0x1f,
        ];

        let response = ReadPropertyMultipleResponse::decode(&data).unwrap();
        let results = &response.read_access_results[0].results;
        assert_eq!(results.len(), 2);
        assert_eq!(
            results[0].value,
            PropertyResultValue::Value(vec![property::PropertyValue::Null])
        );
        assert_eq!(results[1].value, PropertyResultValue::Error(2, 32));
    }
}
