//! End-to-end tests for the client's confirmed-request path (ReadProperty /
//! WriteProperty) over loopback.
//!
//! Each test spins up a tiny in-process "device" that receives one confirmed
//! request, extracts its invoke ID, and replies with a frame the test builds
//! using the crate's own encoders. This exercises the real
//! `send_confirmed_request` transaction path: invoke-ID allocation, the
//! BVLC/NPDU/APDU framing, the ComplexAck / SimpleAck / Error handling, and the
//! reassembly of segmented ComplexAcks.

#![cfg(feature = "std")]

use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;

use bacnet_rs::{
    app::Apdu,
    client::{BacnetClient, ClientError, WriteOutcome},
    network::Npdu,
    object::{ObjectIdentifier, ObjectType, PropertyIdentifier},
    property::PropertyValue,
    service::{AbortReason, ConfirmedServiceChoice, ReadPropertyResponse},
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
