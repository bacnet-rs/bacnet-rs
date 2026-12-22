//! End-to-end tests for the client's confirmed-request path (ReadProperty /
//! WriteProperty) over loopback.
//!
//! Each test spins up a tiny in-process "device" that receives one confirmed
//! request, extracts its invoke ID, and replies with a frame the test builds
//! using the crate's own encoders. This exercises the real
//! `send_confirmed_request` transaction path: invoke-ID allocation, the
//! BVLC/NPDU/APDU framing, the ComplexAck / SimpleAck / Error handling, and the
//! reassembly of segmented ComplexAcks, and the segmentation of large requests.

#![cfg(feature = "std")]

use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;

use bacnet_rs::{
    app::{
        segmentation::{
            plan_complex_ack, AckOutcome, ComplexAckPlan, ResponseLimits, Segment, SegmentAck,
            SegmentReceiver,
        },
        Apdu, MaxSegments,
    },
    client::{
        BacnetClient, BacnetTarget, ClientError, DeviceCapabilities, DeviceInfo, WriteOutcome,
    },
    network::Npdu,
    object::{ObjectIdentifier, ObjectType, PropertyIdentifier, Segmentation},
    property::{encode_property_value, PropertyValue},
    service::{AbortReason, ConfirmedServiceChoice, ReadPropertyResponse, WritePropertyRequest},
};

/// Extract the invoke ID and service choice from a received confirmed-request
/// frame (BVLC + NPDU + APDU).
fn parse_confirmed_request(frame: &[u8]) -> (u8, ConfirmedServiceChoice) {
    let (_npdu, npdu_len) = Npdu::decode(&frame[4..]).expect("decode NPDU");
    let apdu = Apdu::decode(&frame[4 + npdu_len..]).expect("decode APDU");
    match apdu {
        Apdu::ConfirmedRequest {
            invoke_id,
            service_choice,
            ..
        } => (invoke_id, service_choice),
        other => panic!("expected ConfirmedRequest, got {other:?}"),
    }
}

/// Wrap a response APDU in NPDU + BVLC (Original-Unicast-NPDU) framing.
fn wrap_response(apdu: Apdu) -> Vec<u8> {
    let mut message = Npdu::new().encode();
    message.extend_from_slice(&apdu.encode());

    let mut frame = vec![0x81, 0x0A, 0x00, 0x00];
    frame.extend_from_slice(&message);
    let len = frame.len() as u16;
    frame[2] = (len >> 8) as u8;
    frame[3] = (len & 0xFF) as u8;
    frame
}

/// Spawn a one-shot loopback device: it waits for a single confirmed request
/// and replies with `make_response(invoke_id, service_choice)`. Returns the
/// device's address.
fn spawn_device<F>(make_response: F) -> SocketAddr
where
    F: FnOnce(u8, ConfirmedServiceChoice) -> Apdu + Send + 'static,
{
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind device");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap();

    thread::spawn(move || {
        let mut buf = [0u8; 1500];
        if let Ok((len, src)) = socket.recv_from(&mut buf) {
            let (invoke_id, service_choice) = parse_confirmed_request(&buf[..len]);
            let frame = wrap_response(make_response(invoke_id, service_choice));
            socket.send_to(&frame, src).expect("send response");
        }
    });

    addr
}

/// Like [`spawn_device`] but answers every confirmed request until the peer
/// goes idle (1s with no request), calling `make_response` for each. Used for
/// flows that issue several requests, e.g. write then a polled read-back.
fn spawn_device_loop<F>(mut make_response: F) -> SocketAddr
where
    F: FnMut(u8, ConfirmedServiceChoice) -> Apdu + Send + 'static,
{
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind device");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let addr = socket.local_addr().unwrap();

    thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((len, src)) = socket.recv_from(&mut buf) {
            let (invoke_id, service_choice) = parse_confirmed_request(&buf[..len]);
            let frame = wrap_response(make_response(invoke_id, service_choice));
            socket.send_to(&frame, src).expect("send response");
        }
    });

    addr
}

/// Build a ComplexAck carrying a ReadProperty response with a single value.
fn read_property_ack(invoke_id: u8, object: ObjectIdentifier, value: PropertyValue) -> Apdu {
    let response = ReadPropertyResponse::new(object, PropertyIdentifier::PresentValue, vec![value]);
    let mut service_data = Vec::new();
    response.encode(&mut service_data).expect("encode response");
    Apdu::ComplexAck {
        segmented: false,
        more_follows: false,
        invoke_id,
        sequence_number: None,
        proposed_window_size: None,
        service_choice: ConfirmedServiceChoice::ReadProperty,
        service_data,
    }
}

fn test_client() -> BacnetClient {
    BacnetClient::builder()
        .local_addr("127.0.0.1")
        .timeout(Duration::from_secs(3))
        .build()
        .expect("build client")
}

#[test]
fn read_property_decodes_complex_ack() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);

    let addr = spawn_device(move |invoke_id, _service_choice| {
        let response = ReadPropertyResponse::new(
            object,
            PropertyIdentifier::PresentValue,
            vec![PropertyValue::Real(72.5)],
        );
        let mut service_data = Vec::new();
        response.encode(&mut service_data).expect("encode response");

        Apdu::ComplexAck {
            segmented: false,
            more_follows: false,
            invoke_id,
            sequence_number: None,
            proposed_window_size: None,
            service_choice: ConfirmedServiceChoice::ReadProperty,
            service_data,
        }
    });

    let values = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect("read should succeed");

    assert_eq!(values, vec![PropertyValue::Real(72.5)]);
}

#[test]
fn read_property_surfaces_error_pdu() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 99);

    // Error class 1 (object), code 32 (unknown-object) for example.
    let addr = spawn_device(|invoke_id, _service_choice| Apdu::Error {
        invoke_id,
        service_choice: ConfirmedServiceChoice::ReadProperty,
        error_class: 1,
        error_code: 32,
    });

    let err = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect_err("device returned an error PDU");

    assert!(
        matches!(err, ClientError::PropertyError { class: 1, code: 32 }),
        "expected PropertyError(1, 32), got {err:?}"
    );
}

#[test]
fn write_property_accepts_simple_ack() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);

    let addr = spawn_device(|invoke_id, _service_choice| Apdu::SimpleAck {
        invoke_id,
        service_choice: ConfirmedServiceChoice::WriteProperty as u8,
    });

    test_client()
        .write_property(
            addr,
            object,
            PropertyIdentifier::PresentValue,
            &PropertyValue::Real(50.0),
            Some(8),
        )
        .expect("write should be acknowledged");
}

#[test]
fn write_property_verified_confirms_when_readback_matches() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);

    // Two requests: WriteProperty -> SimpleAck, then ReadProperty -> the value
    // we just wrote, so the verify succeeds.
    let addr = spawn_device_loop(move |invoke_id, service_choice| match service_choice {
        ConfirmedServiceChoice::WriteProperty => Apdu::SimpleAck {
            invoke_id,
            service_choice: ConfirmedServiceChoice::WriteProperty as u8,
        },
        ConfirmedServiceChoice::ReadProperty => {
            read_property_ack(invoke_id, object, PropertyValue::Real(3.0))
        }
        other => panic!("unexpected service {other:?}"),
    });

    let outcome = test_client()
        .write_property_verified(
            addr,
            object,
            PropertyIdentifier::PresentValue,
            &PropertyValue::Real(3.0),
            Some(8),
        )
        .expect("write+verify should not error");

    assert_eq!(outcome, WriteOutcome::Verified);
}

#[test]
fn write_property_verified_reports_not_effective_when_overridden() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 4);

    // Device accepts the write (SimpleAck) but the read-back still reports the
    // old value 2.0 — e.g. a higher-priority slot is winning.
    let addr = spawn_device_loop(move |invoke_id, service_choice| match service_choice {
        ConfirmedServiceChoice::WriteProperty => Apdu::SimpleAck {
            invoke_id,
            service_choice: ConfirmedServiceChoice::WriteProperty as u8,
        },
        ConfirmedServiceChoice::ReadProperty => {
            read_property_ack(invoke_id, object, PropertyValue::Real(2.0))
        }
        other => panic!("unexpected service {other:?}"),
    });

    let outcome = test_client()
        .write_property_verified(
            addr,
            object,
            PropertyIdentifier::PresentValue,
            &PropertyValue::Real(3.0),
            Some(8),
        )
        .expect("write+verify should not error");

    assert_eq!(
        outcome,
        WriteOutcome::NotEffective {
            read_back: PropertyValue::Real(2.0)
        }
    );
}

// ---------------------------------------------------------------------------
// Segmented ComplexAck
// ---------------------------------------------------------------------------

/// What a [`spawn_segmenting_device`] thread observed, returned when it exits.
struct SegmentedExchange {
    /// The confirmed request as the client sent it.
    request: Apdu,
    /// Every APDU the client sent afterwards, in order.
    replies: Vec<Apdu>,
}

fn decode_apdu(frame: &[u8]) -> Apdu {
    let (_npdu, npdu_len) = Npdu::decode(&frame[4..]).expect("decode NPDU");
    Apdu::decode(&frame[4 + npdu_len..]).expect("decode APDU")
}

/// Spawn a loopback device that answers one confirmed request with
/// `service_data` split into segments of `segment_size` octets.
///
/// It behaves like a real sender: after the first segment it waits for the
/// SegmentACK, then sends one window at a time, restarting after whatever
/// sequence number each acknowledgment reports. A segment whose index is in
/// `drop_once` is skipped the first time it is due, simulating a lost packet.
/// The device stops at the first Abort from the client.
fn spawn_segmenting_device(
    service_data: Vec<u8>,
    segment_size: usize,
    proposed_window_size: u8,
    mut drop_once: Vec<usize>,
) -> (SocketAddr, thread::JoinHandle<SegmentedExchange>) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind device");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap();

    let handle = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let (len, client) = socket.recv_from(&mut buf).expect("receive request");
        let request = decode_apdu(&buf[..len]);
        let invoke_id = match &request {
            Apdu::ConfirmedRequest { invoke_id, .. } => *invoke_id,
            other => panic!("expected ConfirmedRequest, got {other:?}"),
        };

        let chunks: Vec<&[u8]> = service_data.chunks(segment_size).collect();
        let send_segment = |index: usize| {
            let apdu = Apdu::ComplexAck {
                segmented: true,
                more_follows: index + 1 < chunks.len(),
                invoke_id,
                sequence_number: Some(index as u8),
                proposed_window_size: Some(proposed_window_size),
                service_choice: ConfirmedServiceChoice::ReadProperty,
                service_data: chunks[index].to_vec(),
            };
            socket
                .send_to(&wrap_response(apdu), client)
                .expect("send segment");
        };

        let mut replies = Vec::new();
        send_segment(0);

        loop {
            let (len, _) = socket.recv_from(&mut buf).expect("receive SegmentACK");
            let reply = decode_apdu(&buf[..len]);
            replies.push(reply.clone());
            let (next, window) = match reply {
                Apdu::SegmentAck {
                    sequence_number,
                    window_size,
                    ..
                } => (sequence_number as usize + 1, window_size as usize),
                _ => break,
            };
            if next >= chunks.len() {
                break;
            }
            for index in next..(next + window).min(chunks.len()) {
                if let Some(position) = drop_once.iter().position(|&dropped| dropped == index) {
                    drop_once.remove(position);
                    continue;
                }
                send_segment(index);
            }
        }

        SegmentedExchange { request, replies }
    });

    (addr, handle)
}

/// Encoded ReadProperty response carrying `count` Real values: large enough to
/// need many small segments.
fn large_read_property_response(
    object: ObjectIdentifier,
    count: usize,
) -> (Vec<u8>, Vec<PropertyValue>) {
    let values: Vec<PropertyValue> = (0..count).map(|i| PropertyValue::Real(i as f32)).collect();
    let response =
        ReadPropertyResponse::new(object, PropertyIdentifier::PresentValue, values.clone());
    let mut service_data = Vec::new();
    response.encode(&mut service_data).expect("encode response");
    (service_data, values)
}

fn ack(negative: bool, invoke_id: u8, sequence_number: u8, window_size: u8) -> Vec<u8> {
    Apdu::SegmentAck {
        negative,
        server: false,
        invoke_id,
        sequence_number,
        window_size,
    }
    .encode()
}

#[test]
fn read_property_reassembles_segmented_complex_ack() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
    let (service_data, values) = large_read_property_response(object, 100);
    // 100 Reals are 500 octets of values plus the response header.
    let segment_count = service_data.len().div_ceil(40);
    assert!(segment_count > 8, "payload should span several windows");

    let (addr, device) = spawn_segmenting_device(service_data, 40, 4, Vec::new());

    let read = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect("segmented read should succeed");
    assert_eq!(read, values);

    let exchange = device.join().expect("device thread");
    let invoke_id = match exchange.request {
        Apdu::ConfirmedRequest {
            segmented_response_accepted,
            max_segments,
            invoke_id,
            ..
        } => {
            assert!(segmented_response_accepted);
            assert_eq!(max_segments, bacnet_rs::app::MaxSegments::SixtyFour);
            invoke_id
        }
        other => panic!("expected ConfirmedRequest, got {other:?}"),
    };

    // One ack for the first segment, one per window of four, one for the
    // final segment - all positive, all granting the proposed window of 4.
    let last = (segment_count - 1) as u8;
    let mut expected = vec![ack(false, invoke_id, 0, 4)];
    let mut sequence = 4u8;
    while sequence < last {
        expected.push(ack(false, invoke_id, sequence, 4));
        sequence += 4;
    }
    expected.push(ack(false, invoke_id, last, 4));

    let actual: Vec<Vec<u8>> = exchange.replies.iter().map(Apdu::encode).collect();
    assert_eq!(actual, expected);
}

#[test]
fn read_property_recovers_from_lost_segment() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 2);
    let (service_data, values) = large_read_property_response(object, 100);

    // Segment 3 is lost on its first transmission; segment 4 then arrives out
    // of order and must be reported with a negative ack for segment 2.
    let (addr, device) = spawn_segmenting_device(service_data, 40, 4, vec![3]);

    let read = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect("read should survive a lost segment");
    assert_eq!(read, values);

    let exchange = device.join().expect("device thread");
    let negative_acks: Vec<u8> = exchange
        .replies
        .iter()
        .filter_map(|reply| match reply {
            Apdu::SegmentAck {
                negative: true,
                sequence_number,
                ..
            } => Some(*sequence_number),
            _ => None,
        })
        .collect();
    assert_eq!(negative_acks, vec![2]);
}

#[test]
fn read_property_limits_window_to_its_own_maximum() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 3);
    let (service_data, values) = large_read_property_response(object, 100);

    // The device proposes the protocol maximum; the client grants less.
    let (addr, device) = spawn_segmenting_device(service_data, 20, 127, Vec::new());

    let read = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect("segmented read should succeed");
    assert_eq!(read, values);

    let exchange = device.join().expect("device thread");
    match exchange.replies.first() {
        Some(Apdu::SegmentAck { window_size, .. }) => assert_eq!(*window_size, 16),
        other => panic!("expected SegmentAck, got {other:?}"),
    }
}

#[test]
fn configured_window_size_is_granted_to_the_device() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 3);
    let (service_data, values) = large_read_property_response(object, 100);

    let (addr, device) = spawn_segmenting_device(service_data, 20, 127, Vec::new());

    let client = BacnetClient::builder()
        .local_addr("127.0.0.1")
        .timeout(Duration::from_secs(3))
        .window_size(4)
        .build()
        .expect("build client");
    let read = client
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect("segmented read should succeed");
    assert_eq!(read, values);

    let exchange = device.join().expect("device thread");
    assert!(!exchange.replies.is_empty());
    for reply in &exchange.replies {
        match reply {
            Apdu::SegmentAck { window_size, .. } => assert_eq!(*window_size, 4),
            other => panic!("expected SegmentAck, got {other:?}"),
        }
    }
}

#[test]
fn configured_segment_limit_is_advertised_and_enforced() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 5);
    let (service_data, values) = large_read_property_response(object, 100);
    // More than 16 segments, fewer than the default limit of 64.
    let segment_count = service_data.len().div_ceil(20);
    assert!(segment_count > 16 && segment_count < 64);

    // The default client takes the response...
    let (addr, device) = spawn_segmenting_device(service_data.clone(), 20, 16, Vec::new());
    let read = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect("segmented read should succeed");
    assert_eq!(read, values);
    device.join().expect("device thread");

    // ...and one configured for 16 segments aborts it.
    let (addr, device) = spawn_segmenting_device(service_data, 20, 16, Vec::new());
    let client = BacnetClient::builder()
        .local_addr("127.0.0.1")
        .timeout(Duration::from_secs(3))
        .max_segments_accepted(MaxSegments::Sixteen)
        .build()
        .expect("build client");
    let err = client
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect_err("a response over the configured limit must abort");
    assert!(
        matches!(err, ClientError::Abort(AbortReason::BufferOverflow)),
        "expected Abort(BufferOverflow), got {err:?}"
    );

    let exchange = device.join().expect("device thread");
    match exchange.request {
        Apdu::ConfirmedRequest { max_segments, .. } => {
            assert_eq!(max_segments, MaxSegments::Sixteen)
        }
        other => panic!("expected ConfirmedRequest, got {other:?}"),
    }
}

#[test]
fn read_property_aborts_on_invalid_window_size() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 4);
    let (service_data, _) = large_read_property_response(object, 100);

    // A proposed window size of 0 is outside the legal range 1..=127.
    let (addr, device) = spawn_segmenting_device(service_data, 40, 0, Vec::new());

    let err = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect_err("an invalid window size must abort the transfer");
    assert!(
        matches!(err, ClientError::Abort(AbortReason::WindowSizeOutOfRange)),
        "expected Abort(WindowSizeOutOfRange), got {err:?}"
    );

    // The device was told, as a client-originated Abort.
    let exchange = device.join().expect("device thread");
    match exchange.replies.as_slice() {
        [Apdu::Abort {
            server,
            abort_reason,
            ..
        }] => {
            assert!(!server);
            assert_eq!(*abort_reason, AbortReason::WindowSizeOutOfRange);
        }
        other => panic!("expected a single Abort, got {other:?}"),
    }
}

#[test]
fn read_property_aborts_when_response_has_too_many_segments() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 5);
    let (service_data, _) = large_read_property_response(object, 100);
    // Far more than the 64 segments the client advertises.
    assert!(service_data.len().div_ceil(4) > 64);

    let (addr, device) = spawn_segmenting_device(service_data, 4, 16, Vec::new());

    let err = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect_err("an oversized response must abort the transfer");
    assert!(
        matches!(err, ClientError::Abort(AbortReason::BufferOverflow)),
        "expected Abort(BufferOverflow), got {err:?}"
    );

    let exchange = device.join().expect("device thread");
    assert!(matches!(
        exchange.replies.last(),
        Some(Apdu::Abort {
            abort_reason: AbortReason::BufferOverflow,
            ..
        })
    ));
}

// ---------------------------------------------------------------------------
// Segmented Confirmed-Request
// ---------------------------------------------------------------------------

/// What a [`spawn_reassembling_device`] thread received.
struct ReceivedRequest {
    /// The request's service data, reassembled from its segments.
    service_data: Vec<u8>,
    /// Number of request segments that arrived, retransmissions included.
    segments_seen: usize,
    /// Size of the largest request APDU, in octets.
    largest_apdu: usize,
}

/// Spawn a loopback device that accepts one segmented confirmed request,
/// acknowledging it with windows of `window_size`, and answers the completed
/// request with a SimpleAck. The first `ignore` datagrams are dropped
/// unanswered, simulating lost packets.
fn spawn_reassembling_device(
    window_size: u8,
    mut ignore: usize,
) -> (SocketAddr, thread::JoinHandle<ReceivedRequest>) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind device");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap();

    let handle = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let mut receiver: Option<SegmentReceiver> = None;
        let mut segments_seen = 0;
        let mut largest_apdu = 0;

        loop {
            let (len, client) = socket.recv_from(&mut buf).expect("receive segment");
            if ignore > 0 {
                ignore -= 1;
                continue;
            }

            let (_npdu, npdu_len) = Npdu::decode(&buf[4..len]).expect("decode NPDU");
            largest_apdu = largest_apdu.max(len - 4 - npdu_len);
            let (invoke_id, service_choice, segment_fields, data) = match decode_apdu(&buf[..len]) {
                Apdu::ConfirmedRequest {
                    segmented: true,
                    more_follows,
                    invoke_id,
                    sequence_number: Some(sequence_number),
                    proposed_window_size: Some(proposed_window_size),
                    service_choice,
                    service_data,
                    ..
                } => (
                    invoke_id,
                    service_choice,
                    (sequence_number, proposed_window_size, more_follows),
                    service_data,
                ),
                other => panic!("expected a segmented ConfirmedRequest, got {other:?}"),
            };
            segments_seen += 1;

            let segment = Segment {
                sequence_number: segment_fields.0,
                proposed_window_size: segment_fields.1,
                more_follows: segment_fields.2,
                data: &data,
            };
            let received = match receiver.as_mut() {
                Some(active) => active.receive(segment).expect("receive segment"),
                None => {
                    let (started, received) = SegmentReceiver::start(segment, window_size, 1000)
                        .expect("start reassembly");
                    receiver = Some(started);
                    received
                }
            };

            if let Some(ack) = received.ack {
                socket
                    .send_to(&wrap_response(ack.to_apdu(invoke_id, true)), client)
                    .expect("send SegmentACK");
            }
            if received.complete {
                let simple_ack = Apdu::SimpleAck {
                    invoke_id,
                    service_choice: service_choice as u8,
                };
                socket
                    .send_to(&wrap_response(simple_ack), client)
                    .expect("send SimpleAck");
                break;
            }
        }

        ReceivedRequest {
            service_data: receiver.and_then(SegmentReceiver::into_data).unwrap(),
            segments_seen,
            largest_apdu,
        }
    });

    (addr, handle)
}

/// A value whose WriteProperty request is far larger than a 50-octet APDU.
fn large_value() -> PropertyValue {
    PropertyValue::OctetString((0..300u32).map(|i| (i % 256) as u8).collect())
}

/// A target that accepts only 50-octet APDUs.
fn small_apdu_target(addr: SocketAddr, segmentation: Segmentation) -> BacnetTarget {
    BacnetTarget::new(addr).with_capabilities(50, segmentation)
}

/// A bound socket that never answers, standing in for an unresponsive device.
fn silent_device() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind device");
    let addr = socket.local_addr().unwrap();
    (socket, addr)
}

#[test]
fn write_property_segments_request_larger_than_device_max_apdu() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
    let value = large_value();
    let (addr, device) = spawn_reassembling_device(4, 0);

    test_client()
        .write_property(
            small_apdu_target(addr, Segmentation::Both),
            object,
            PropertyIdentifier::PresentValue,
            &value,
            None,
        )
        .expect("segmented write should be acknowledged");

    let received = device.join().expect("device thread");
    // 44 octets of service data per segment for a ~300 octet request.
    assert!(
        received.segments_seen >= 7,
        "{} segments",
        received.segments_seen
    );
    assert!(
        received.largest_apdu <= 50,
        "{} octets",
        received.largest_apdu
    );

    let request = WritePropertyRequest::decode(&received.service_data).expect("decode request");
    let mut expected_value = Vec::new();
    encode_property_value(&value, &mut expected_value).unwrap();
    assert_eq!(request.object_identifier, object);
    assert_eq!(request.property_value, expected_value);
}

#[test]
fn segmented_request_is_retransmitted_when_unacknowledged() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 2);
    // The device misses the first transmission of the first segment.
    let (addr, device) = spawn_reassembling_device(4, 1);

    let client = BacnetClient::builder()
        .local_addr("127.0.0.1")
        .segment_timeout(Duration::from_millis(300))
        .retries(1)
        .build()
        .expect("build client");

    client
        .write_property(
            small_apdu_target(addr, Segmentation::Receive),
            object,
            PropertyIdentifier::PresentValue,
            &large_value(),
            None,
        )
        .expect("write should succeed after one retransmission");

    device.join().expect("device thread");
}

#[test]
fn segmented_request_times_out_after_retries() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 3);
    let (socket, addr) = silent_device();

    let client = BacnetClient::builder()
        .local_addr("127.0.0.1")
        .segment_timeout(Duration::from_millis(150))
        .retries(2)
        .build()
        .expect("build client");

    let err = client
        .write_property(
            small_apdu_target(addr, Segmentation::Both),
            object,
            PropertyIdentifier::PresentValue,
            &large_value(),
            None,
        )
        .expect_err("an unresponsive device must time out");
    assert!(matches!(err, ClientError::Timeout), "got {err:?}");

    // The first segment went out three times: once, then two retries.
    socket.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 1500];
    let mut transmissions = 0;
    while socket.recv_from(&mut buf).is_ok() {
        transmissions += 1;
    }
    assert_eq!(transmissions, 3);
}

#[test]
fn oversized_request_fails_when_device_cannot_receive_segments() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 4);
    let (socket, addr) = silent_device();

    for segmentation in [Segmentation::NoSegmentation, Segmentation::Transmit] {
        let err = test_client()
            .write_property(
                small_apdu_target(addr, segmentation),
                object,
                PropertyIdentifier::PresentValue,
                &large_value(),
                None,
            )
            .expect_err("request cannot be delivered");
        assert!(
            matches!(err, ClientError::RequestTooLarge { max_apdu: 50, size } if size > 300),
            "got {err:?}"
        );
    }

    // Nothing was put on the wire.
    socket.set_nonblocking(true).unwrap();
    assert!(socket.recv_from(&mut [0u8; 1500]).is_err());
}

#[test]
fn request_that_fits_is_sent_unsegmented_despite_known_capabilities() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 5);
    let addr = spawn_device(move |invoke_id, _service_choice| {
        read_property_ack(invoke_id, object, PropertyValue::Real(1.5))
    });

    // spawn_device panics on anything but a plain confirmed request it can
    // answer in one go, so success here means the request was not segmented.
    let values = test_client()
        .read_property(
            small_apdu_target(addr, Segmentation::NoSegmentation),
            object,
            PropertyIdentifier::PresentValue,
        )
        .expect("small request should succeed");
    assert_eq!(values, vec![PropertyValue::Real(1.5)]);
}

#[test]
fn response_before_request_is_acknowledged_aborts_transaction() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 6);
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind device");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap();

    // The device answers the first segment with a SimpleAck instead of a
    // SegmentACK, then reports what the client sent next.
    let device = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let (len, client) = socket.recv_from(&mut buf).expect("receive segment");
        let invoke_id = match decode_apdu(&buf[..len]) {
            Apdu::ConfirmedRequest { invoke_id, .. } => invoke_id,
            other => panic!("expected ConfirmedRequest, got {other:?}"),
        };
        let simple_ack = Apdu::SimpleAck {
            invoke_id,
            service_choice: ConfirmedServiceChoice::WriteProperty as u8,
        };
        socket.send_to(&wrap_response(simple_ack), client).unwrap();

        let (len, _) = socket.recv_from(&mut buf).expect("receive Abort");
        decode_apdu(&buf[..len])
    });

    let err = test_client()
        .write_property(
            small_apdu_target(addr, Segmentation::Both),
            object,
            PropertyIdentifier::PresentValue,
            &large_value(),
            None,
        )
        .expect_err("an out-of-sequence response must abort");
    assert!(
        matches!(err, ClientError::Abort(AbortReason::InvalidApduInThisState)),
        "got {err:?}"
    );

    match device.join().expect("device thread") {
        Apdu::Abort {
            server,
            abort_reason,
            ..
        } => {
            assert!(!server);
            assert_eq!(abort_reason, AbortReason::InvalidApduInThisState);
        }
        other => panic!("expected Abort, got {other:?}"),
    }
}

#[test]
fn target_from_device_info_carries_capabilities() {
    let info = DeviceInfo {
        device_id: 1,
        address: "192.0.2.1:47808".parse().unwrap(),
        route: None,
        vendor_id: 0,
        vendor_name: String::new(),
        max_apdu: 480,
        segmentation: Segmentation::Both,
    };
    assert_eq!(
        info.target().capabilities,
        Some(DeviceCapabilities {
            max_apdu: 480,
            segmentation: Segmentation::Both,
            max_segments_accepted: None,
        })
    );
    assert_eq!(BacnetTarget::new(info.address).capabilities, None);
}

fn device_info(address: SocketAddr, segmentation: Segmentation) -> DeviceInfo {
    DeviceInfo {
        device_id: 1234,
        address,
        route: None,
        vendor_id: 0,
        vendor_name: String::new(),
        max_apdu: 50,
        segmentation,
    }
}

#[test]
fn request_needing_more_segments_than_device_accepts_is_not_sent() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 6);
    let (socket, addr) = silent_device();

    // The ~300 octet request needs 7 segments of 44 octets.
    let err = test_client()
        .write_property(
            small_apdu_target(addr, Segmentation::Both).with_max_segments_accepted(4),
            object,
            PropertyIdentifier::PresentValue,
            &large_value(),
            None,
        )
        .expect_err("request cannot be delivered");
    assert!(
        matches!(
            err,
            ClientError::TooManySegments {
                segments: 7..,
                max_segments: 4
            }
        ),
        "got {err:?}"
    );

    // Nothing was put on the wire.
    socket.set_nonblocking(true).unwrap();
    assert!(socket.recv_from(&mut [0u8; 1500]).is_err());
}

#[test]
fn request_within_device_segment_limit_is_segmented() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 7);
    let (addr, device) = spawn_reassembling_device(4, 0);

    test_client()
        .write_property(
            small_apdu_target(addr, Segmentation::Both).with_max_segments_accepted(16),
            object,
            PropertyIdentifier::PresentValue,
            &large_value(),
            None,
        )
        .expect("segmented write should be acknowledged");

    let received = device.join().expect("device thread");
    assert!(received.segments_seen <= 16);
}

#[test]
fn resolve_target_reads_max_segments_accepted() {
    let device_object = ObjectIdentifier::new(ObjectType::Device, 1234);
    let addr = spawn_device(move |invoke_id, service_choice| {
        assert_eq!(service_choice, ConfirmedServiceChoice::ReadProperty);
        let response = ReadPropertyResponse::new(
            device_object,
            PropertyIdentifier::MaxSegmentsAccepted,
            vec![PropertyValue::Unsigned(8)],
        );
        let mut service_data = Vec::new();
        response.encode(&mut service_data).expect("encode response");
        Apdu::ComplexAck {
            segmented: false,
            more_follows: false,
            invoke_id,
            sequence_number: None,
            proposed_window_size: None,
            service_choice: ConfirmedServiceChoice::ReadProperty,
            service_data,
        }
    });

    let target = test_client()
        .resolve_target(&device_info(addr, Segmentation::Both))
        .expect("resolve target");
    assert_eq!(
        target.capabilities,
        Some(DeviceCapabilities {
            max_apdu: 50,
            segmentation: Segmentation::Both,
            max_segments_accepted: Some(8),
        })
    );
}

#[test]
fn resolve_target_leaves_limit_unknown_when_property_is_missing() {
    // Error class 2 (property), code 32 (unknown-property).
    let addr = spawn_device(|invoke_id, _service_choice| Apdu::Error {
        invoke_id,
        service_choice: ConfirmedServiceChoice::ReadProperty,
        error_class: 2,
        error_code: 32,
    });

    let info = device_info(addr, Segmentation::Receive);
    let target = test_client().resolve_target(&info).expect("resolve target");
    assert_eq!(target, info.target());
}

#[test]
fn resolve_target_does_not_ask_a_device_that_cannot_receive_segments() {
    let (socket, addr) = silent_device();

    for segmentation in [Segmentation::NoSegmentation, Segmentation::Transmit] {
        let info = device_info(addr, segmentation);
        let target = test_client().resolve_target(&info).expect("resolve target");
        assert_eq!(target, info.target());
    }

    socket.set_nonblocking(true).unwrap();
    assert!(socket.recv_from(&mut [0u8; 1500]).is_err());
}

// ---------------------------------------------------------------------------
// Server-side response segmentation
// ---------------------------------------------------------------------------

/// A device assembled from the library's server-side pieces returns a large
/// response to the real client: `ResponseLimits` reads what the client
/// accepts, `plan_complex_ack` decides to segment, and the resulting
/// `SegmentSender` is driven by the client's SegmentACKs.
#[test]
fn server_side_planner_delivers_segmented_response_to_client() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 7);
    let (service_data, values) = large_read_property_response(object, 100);

    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind device");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap();

    let device = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let (len, client) = socket.recv_from(&mut buf).expect("receive request");
        let request = decode_apdu(&buf[..len]);
        let invoke_id = match &request {
            Apdu::ConfirmedRequest { invoke_id, .. } => *invoke_id,
            other => panic!("expected ConfirmedRequest, got {other:?}"),
        };

        // This device can only transmit 50-octet APDUs.
        let limits = ResponseLimits::from_request(&request, 50).expect("request limits");
        let mut sender = match plan_complex_ack(service_data, limits, 8).expect("plan response") {
            ComplexAckPlan::Segmented(sender) => sender,
            ComplexAckPlan::Unsegmented(_) => panic!("response should need segmenting"),
        };
        let segment_count = sender.segment_count();

        loop {
            for segment in sender.window() {
                let apdu = Apdu::ComplexAck {
                    segmented: true,
                    more_follows: segment.more_follows,
                    invoke_id,
                    sequence_number: Some(segment.sequence_number),
                    proposed_window_size: Some(segment.proposed_window_size),
                    service_choice: ConfirmedServiceChoice::ReadProperty,
                    service_data: segment.data.to_vec(),
                };
                let frame = wrap_response(apdu);
                assert!(frame.len() - 6 <= 50, "APDU exceeds the device limit");
                socket.send_to(&frame, client).expect("send segment");
            }

            let (len, _) = socket.recv_from(&mut buf).expect("receive SegmentACK");
            let ack = match decode_apdu(&buf[..len]) {
                Apdu::SegmentAck {
                    negative,
                    server: false,
                    sequence_number,
                    window_size,
                    ..
                } => SegmentAck {
                    negative,
                    sequence_number,
                    window_size,
                },
                other => panic!("expected a client SegmentAck, got {other:?}"),
            };
            if sender.acknowledge(ack).expect("valid ack") == AckOutcome::Complete {
                break;
            }
        }

        segment_count
    });

    let read = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect("segmented read should succeed");
    assert_eq!(read, values);

    let segment_count = device.join().expect("device thread");
    assert!(segment_count > 8, "{segment_count} segments");
}

// ---------------------------------------------------------------------------
// Transaction state machine details (Clause 5.4.4)
// ---------------------------------------------------------------------------

/// A device socket with a generous read timeout, for hand-scripted exchanges.
fn scripted_device() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind device");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap();
    (socket, addr)
}

/// One segment of a segmented ReadProperty ComplexAck.
fn response_segment(invoke_id: u8, sequence_number: u8, more_follows: bool, data: &[u8]) -> Apdu {
    Apdu::ComplexAck {
        segmented: true,
        more_follows,
        invoke_id,
        sequence_number: Some(sequence_number),
        proposed_window_size: Some(4),
        service_choice: ConfirmedServiceChoice::ReadProperty,
        service_data: data.to_vec(),
    }
}

/// AWAIT_CONFIRMATION, TimeoutUnsegmented: a request that gets no response is
/// sent again, with the same invoke ID.
#[test]
fn unanswered_request_is_retried() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
    let (socket, addr) = scripted_device();

    let device = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        // The first transmission is lost; only the second is answered.
        let (len, _) = socket.recv_from(&mut buf).expect("first transmission");
        let (first_id, _) = parse_confirmed_request(&buf[..len]);
        let (len, client) = socket.recv_from(&mut buf).expect("retransmission");
        let (second_id, _) = parse_confirmed_request(&buf[..len]);

        let ack = read_property_ack(second_id, object, PropertyValue::Real(4.5));
        socket.send_to(&wrap_response(ack), client).unwrap();
        (first_id, second_id)
    });

    let client = BacnetClient::builder()
        .local_addr("127.0.0.1")
        .timeout(Duration::from_millis(300))
        .retries(1)
        .build()
        .expect("build client");
    let values = client
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect("the retransmission should be answered");
    assert_eq!(values, vec![PropertyValue::Real(4.5)]);

    let (first_id, second_id) = device.join().expect("device thread");
    assert_eq!(first_id, second_id, "a retry keeps its invoke ID");
}

/// FinalTimeout: the request is sent once plus the configured retries.
#[test]
fn unanswered_request_times_out_after_retries() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
    let (socket, addr) = silent_device();

    let client = BacnetClient::builder()
        .local_addr("127.0.0.1")
        .timeout(Duration::from_millis(150))
        .retries(2)
        .build()
        .expect("build client");
    let err = client
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect_err("an unresponsive device must time out");
    assert!(matches!(err, ClientError::Timeout), "got {err:?}");

    socket.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 1500];
    let mut transmissions = 0;
    while socket.recv_from(&mut buf).is_ok() {
        transmissions += 1;
    }
    assert_eq!(transmissions, 3);
}

/// SEGMENTED_REQUEST with SentAllSegments: once every segment has been sent,
/// the response is accepted even though the final SegmentACK never arrived.
#[test]
fn response_is_accepted_when_final_segment_ack_is_lost() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
    let (socket, addr) = scripted_device();

    let device = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let mut receiver: Option<SegmentReceiver> = None;
        loop {
            let (len, client) = socket.recv_from(&mut buf).expect("receive segment");
            let (invoke_id, segment_fields, data) = match decode_apdu(&buf[..len]) {
                Apdu::ConfirmedRequest {
                    more_follows,
                    invoke_id,
                    sequence_number: Some(sequence_number),
                    proposed_window_size: Some(proposed_window_size),
                    service_data,
                    ..
                } => (
                    invoke_id,
                    (sequence_number, proposed_window_size, more_follows),
                    service_data,
                ),
                other => panic!("expected a request segment, got {other:?}"),
            };
            let segment = Segment {
                sequence_number: segment_fields.0,
                proposed_window_size: segment_fields.1,
                more_follows: segment_fields.2,
                data: &data,
            };
            let received = match receiver.as_mut() {
                Some(active) => active.receive(segment).unwrap(),
                None => {
                    let (started, received) = SegmentReceiver::start(segment, 16, 1000).unwrap();
                    receiver = Some(started);
                    received
                }
            };

            if received.complete {
                // The final SegmentACK is "lost": answer straight away.
                let simple_ack = Apdu::SimpleAck {
                    invoke_id,
                    service_choice: ConfirmedServiceChoice::WriteProperty as u8,
                };
                socket.send_to(&wrap_response(simple_ack), client).unwrap();
                break;
            }
            if let Some(ack) = received.ack {
                socket
                    .send_to(&wrap_response(ack.to_apdu(invoke_id, true)), client)
                    .unwrap();
            }
        }
    });

    test_client()
        .write_property(
            small_apdu_target(addr, Segmentation::Both),
            object,
            PropertyIdentifier::PresentValue,
            &large_value(),
            None,
        )
        .expect("the response completes the transaction without the last SegmentACK");
    device.join().expect("device thread");
}

/// SEGMENTED_CONF, UnexpectedPDU_Received: anything but a further segment or
/// an Abort ends a segmented response with an Abort from the client.
#[test]
fn unexpected_pdu_during_segmented_response_aborts() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
    let (socket, addr) = scripted_device();

    let device = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let (len, client) = socket.recv_from(&mut buf).expect("receive request");
        let (invoke_id, _) = parse_confirmed_request(&buf[..len]);

        let first = response_segment(invoke_id, 0, true, &[1, 2, 3]);
        socket.send_to(&wrap_response(first), client).unwrap();
        let (len, _) = socket.recv_from(&mut buf).expect("receive SegmentACK");
        assert!(matches!(decode_apdu(&buf[..len]), Apdu::SegmentAck { .. }));

        // A SimpleAck in the middle of the segmented response.
        let simple_ack = Apdu::SimpleAck {
            invoke_id,
            service_choice: ConfirmedServiceChoice::ReadProperty as u8,
        };
        socket.send_to(&wrap_response(simple_ack), client).unwrap();

        let (len, _) = socket.recv_from(&mut buf).expect("receive Abort");
        decode_apdu(&buf[..len])
    });

    let err = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect_err("the transaction must be aborted");
    assert!(
        matches!(err, ClientError::Abort(AbortReason::InvalidApduInThisState)),
        "got {err:?}"
    );

    match device.join().expect("device thread") {
        Apdu::Abort {
            server,
            abort_reason,
            ..
        } => {
            assert!(!server);
            assert_eq!(abort_reason, AbortReason::InvalidApduInThisState);
        }
        other => panic!("expected Abort, got {other:?}"),
    }
}

/// SEGMENTED_CONF, DuplicateSegmentReceived: a repeat of a segment already
/// received in the current window is dropped without any acknowledgment.
#[test]
fn duplicate_response_segment_is_dropped_silently() {
    let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
    let (service_data, values) = large_read_property_response(object, 20);
    let (socket, addr) = scripted_device();

    let device = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let (len, client) = socket.recv_from(&mut buf).expect("receive request");
        let (invoke_id, _) = parse_confirmed_request(&buf[..len]);

        // Five segments; the window of four closes with the last one.
        let size = service_data.len().div_ceil(5);
        let chunks: Vec<&[u8]> = service_data.chunks(size).collect();
        assert_eq!(chunks.len(), 5);
        let send = |index: usize| {
            let apdu = response_segment(invoke_id, index as u8, index < 4, chunks[index]);
            socket.send_to(&wrap_response(apdu), client).unwrap();
        };

        send(0);
        let (len, _) = socket.recv_from(&mut buf).expect("ack of first segment");
        let mut replies = vec![decode_apdu(&buf[..len])];

        // Segment 2 goes out twice.
        for index in [1, 2, 2, 3, 4] {
            send(index);
        }
        let (len, _) = socket.recv_from(&mut buf).expect("final ack");
        replies.push(decode_apdu(&buf[..len]));

        // Nothing else was sent in between or afterwards.
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert!(
            socket.recv_from(&mut buf).is_err(),
            "unexpected extra reply"
        );
        (invoke_id, replies)
    });

    let read = test_client()
        .read_property(addr, object, PropertyIdentifier::PresentValue)
        .expect("the duplicate must not disturb the transfer");
    assert_eq!(read, values);

    let (invoke_id, replies) = device.join().expect("device thread");
    let actual: Vec<Vec<u8>> = replies.iter().map(Apdu::encode).collect();
    assert_eq!(
        actual,
        vec![ack(false, invoke_id, 0, 4), ack(false, invoke_id, 4, 4)]
    );
}
