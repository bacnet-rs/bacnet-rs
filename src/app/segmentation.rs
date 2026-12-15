//! Segmented message transfer (ASHRAE 135 clause 5.2 - 5.4).
//!
//! A message too large for one APDU is sent as a series of segments, each
//! carrying an 8-bit sequence number that wraps modulo 256. The receiver
//! acknowledges segments in groups (a *window*) with SegmentACK PDUs rather
//! than one by one.
//!
//! This module holds the protocol logic only. It performs no I/O and keeps no
//! timers: the caller feeds it decoded segments, transmits the SegmentACKs it
//! asks for, and is responsible for abandoning a transfer when no segment
//! arrives within the segment timeout (four times `APDU_Segment_Timeout` on
//! the receiving side).
//!
//! [`SegmentReceiver`] implements the receiving half, used by a client for a
//! segmented ComplexACK (state `SEGMENTED_CONF`) and by a server for a
//! segmented Confirmed-Request (state `SEGMENTED_REQUEST`). The rules are the
//! same in both roles.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use super::Apdu;
use crate::service::AbortReason;

/// Largest window size the protocol allows.
pub const MAX_WINDOW_SIZE: u8 = 127;

/// The segmentation fields and payload of one received segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment<'a> {
    /// Sequence number of this segment (modulo 256).
    pub sequence_number: u8,
    /// Window size proposed by the sender. Only the value in the first
    /// segment is used.
    pub proposed_window_size: u8,
    /// Whether further segments follow this one.
    pub more_follows: bool,
    /// The portion of the service data carried by this segment.
    pub data: &'a [u8],
}

/// A SegmentACK the receiver needs transmitted to the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentAck {
    /// `true` when the acknowledgment reports a segment received out of order.
    pub negative: bool,
    /// Sequence number of the last segment received in order.
    pub sequence_number: u8,
    /// The window size the receiver is granting.
    pub window_size: u8,
}

impl SegmentAck {
    /// Build the SegmentACK PDU for this acknowledgment.
    ///
    /// `server` is `true` when the acknowledging device is the server of the
    /// transaction (it is receiving a segmented request) and `false` when it
    /// is the client (receiving a segmented ComplexACK).
    pub fn to_apdu(&self, invoke_id: u8, server: bool) -> Apdu {
        Apdu::SegmentAck {
            negative: self.negative,
            server,
            invoke_id,
            sequence_number: self.sequence_number,
            window_size: self.window_size,
        }
    }
}

/// What the caller must do after handing a segment to a [`SegmentReceiver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    /// A SegmentACK to transmit, if this segment calls for one.
    pub ack: Option<SegmentAck>,
    /// `true` once the final segment has been received; the reassembled data
    /// is then available from [`SegmentReceiver::into_data`].
    pub complete: bool,
}

/// Receiving half of a segmented transfer: reassembles the segments of one
/// message and decides when to acknowledge them.
///
/// Create one with [`SegmentReceiver::start`] from the first segment, then pass
/// every later segment of the same transaction to
/// [`receive`](SegmentReceiver::receive). An `Err` from either carries the
/// reason to put in an Abort PDU; the transfer is then over.
#[derive(Debug, Clone)]
pub struct SegmentReceiver {
    /// Window size granted to the sender (1..=127).
    actual_window_size: u8,
    /// Sequence number of the last segment acknowledged.
    initial_sequence_number: u8,
    /// Sequence number of the last segment received in order.
    last_sequence_number: u8,
    /// Number of segments stored so far.
    segments_received: usize,
    /// Most segments this receiver will store.
    max_segments: usize,
    /// Service data reassembled so far.
    data: Vec<u8>,
    /// Set once the final segment has been stored.
    complete: bool,
}

impl SegmentReceiver {
    /// Begin a transfer from its first segment.
    ///
    /// `window_size` is the largest window this device is willing to grant;
    /// the window actually used is the smaller of it and the sender's
    /// proposal. `max_segments` bounds how many segments will be stored.
    ///
    /// The returned [`Received`] always carries the acknowledgment of the
    /// first segment, which tells the sender the granted window size.
    ///
    /// # Errors
    ///
    /// - [`AbortReason::InvalidApduInThisState`] if the segment is not number 0.
    /// - [`AbortReason::WindowSizeOutOfRange`] if the proposed window size is
    ///   not in 1..=127.
    /// - [`AbortReason::BufferOverflow`] if `max_segments` cannot hold the
    ///   message.
    pub fn start(
        first: Segment<'_>,
        window_size: u8,
        max_segments: usize,
    ) -> Result<(Self, Received), AbortReason> {
        if first.sequence_number != 0 {
            return Err(AbortReason::InvalidApduInThisState);
        }
        if !(1..=MAX_WINDOW_SIZE).contains(&first.proposed_window_size) {
            return Err(AbortReason::WindowSizeOutOfRange);
        }
        if max_segments == 0 || (first.more_follows && max_segments == 1) {
            return Err(AbortReason::BufferOverflow);
        }

        let actual_window_size = first
            .proposed_window_size
            .min(window_size.clamp(1, MAX_WINDOW_SIZE));

        let receiver = Self {
            actual_window_size,
            initial_sequence_number: 0,
            last_sequence_number: 0,
            segments_received: 1,
            max_segments,
            data: first.data.to_vec(),
            complete: !first.more_follows,
        };
        let received = Received {
            ack: Some(receiver.ack(false)),
            complete: receiver.complete,
        };
        Ok((receiver, received))
    }

    /// Process a segment that follows the first one.
    ///
    /// # Errors
    ///
    /// [`AbortReason::BufferOverflow`] if the message has more segments than
    /// this receiver was created to accept.
    pub fn receive(&mut self, segment: Segment<'_>) -> Result<Received, AbortReason> {
        // The sender repeats its last segments when our final acknowledgment
        // was lost; acknowledge again without storing anything.
        if self.complete {
            return Ok(Received {
                ack: Some(self.ack(false)),
                complete: true,
            });
        }

        if segment.sequence_number != self.last_sequence_number.wrapping_add(1) {
            // Not the segment we are waiting for. Either way the sender is
            // told where we are and restarts its window from there; only a
            // genuine gap is reported as a negative acknowledgment.
            let negative = !self.is_duplicate(segment.sequence_number);
            self.initial_sequence_number = self.last_sequence_number;
            return Ok(Received {
                ack: Some(self.ack(negative)),
                complete: false,
            });
        }

        if self.segments_received >= self.max_segments {
            return Err(AbortReason::BufferOverflow);
        }
        self.data.extend_from_slice(segment.data);
        self.segments_received += 1;
        self.last_sequence_number = segment.sequence_number;

        let end_of_window = segment.sequence_number
            == self
                .initial_sequence_number
                .wrapping_add(self.actual_window_size);

        let ack = if !segment.more_follows {
            self.complete = true;
            Some(self.ack(false))
        } else if end_of_window {
            self.initial_sequence_number = self.last_sequence_number;
            Some(self.ack(false))
        } else {
            None
        };

        Ok(Received {
            ack,
            complete: self.complete,
        })
    }

    /// The window size granted to the sender.
    pub fn window_size(&self) -> u8 {
        self.actual_window_size
    }

    /// Whether the final segment has been received.
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Number of segments stored so far.
    pub fn segments_received(&self) -> usize {
        self.segments_received
    }

    /// The reassembled service data, or `None` if the transfer is not complete.
    pub fn into_data(self) -> Option<Vec<u8>> {
        self.complete.then_some(self.data)
    }

    fn ack(&self, negative: bool) -> SegmentAck {
        SegmentAck {
            negative,
            sequence_number: self.last_sequence_number,
            window_size: self.actual_window_size,
        }
    }

    /// Whether `sequence_number` repeats a segment already received in the
    /// current window, or one from the window just acknowledged (the
    /// standard's `DuplicateInWindow`).
    fn is_duplicate(&self, sequence_number: u8) -> bool {
        let first = self.initial_sequence_number.wrapping_add(1);
        let received_count = self.last_sequence_number.wrapping_sub(first);

        if received_count > self.actual_window_size {
            false
        } else if sequence_number.wrapping_sub(first) <= received_count {
            true
        } else {
            received_count == 0 && first.wrapping_sub(sequence_number) <= self.actual_window_size
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "std"))]
    use alloc::vec;

    fn segment(sequence_number: u8, more_follows: bool, data: &[u8]) -> Segment<'_> {
        Segment {
            sequence_number,
            proposed_window_size: 4,
            more_follows,
            data,
        }
    }

    fn positive(sequence_number: u8, window_size: u8) -> Option<SegmentAck> {
        Some(SegmentAck {
            negative: false,
            sequence_number,
            window_size,
        })
    }

    fn negative(sequence_number: u8, window_size: u8) -> Option<SegmentAck> {
        Some(SegmentAck {
            negative: true,
            sequence_number,
            window_size,
        })
    }

    #[test]
    fn first_segment_is_acknowledged_with_granted_window() {
        let (receiver, received) = SegmentReceiver::start(segment(0, true, &[1]), 16, 64).unwrap();
        // Sender proposed 4, we would allow 16: the smaller wins.
        assert_eq!(receiver.window_size(), 4);
        assert_eq!(received.ack, positive(0, 4));
        assert!(!received.complete);

        let (receiver, received) = SegmentReceiver::start(segment(0, true, &[1]), 2, 64).unwrap();
        assert_eq!(receiver.window_size(), 2);
        assert_eq!(received.ack, positive(0, 2));
    }

    #[test]
    fn own_window_size_is_clamped_to_valid_range() {
        let mut first = segment(0, true, &[]);
        first.proposed_window_size = 127;

        let (receiver, _) = SegmentReceiver::start(first, 0, 64).unwrap();
        assert_eq!(receiver.window_size(), 1);
        let (receiver, _) = SegmentReceiver::start(first, 255, 64).unwrap();
        assert_eq!(receiver.window_size(), 127);
    }

    #[test]
    fn acknowledges_once_per_window_and_on_final_segment() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[0]), 4, 64).unwrap();

        // Segments 1-3 fill the window silently; segment 4 closes it.
        for seq in 1..=3u8 {
            let received = receiver.receive(segment(seq, true, &[seq])).unwrap();
            assert_eq!(received.ack, None);
        }
        let received = receiver.receive(segment(4, true, &[4])).unwrap();
        assert_eq!(received.ack, positive(4, 4));

        // Next window: 5-7 silent, then the final segment is always acked.
        for seq in 5..=6u8 {
            assert_eq!(
                receiver.receive(segment(seq, true, &[seq])).unwrap().ack,
                None
            );
        }
        let received = receiver.receive(segment(7, false, &[7])).unwrap();
        assert_eq!(received.ack, positive(7, 4));
        assert!(received.complete);
        assert_eq!(receiver.segments_received(), 8);
        assert_eq!(receiver.into_data(), Some(vec![0, 1, 2, 3, 4, 5, 6, 7]));
    }

    #[test]
    fn window_of_one_acknowledges_every_segment() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[]), 1, 64).unwrap();
        assert_eq!(
            receiver.receive(segment(1, true, &[])).unwrap().ack,
            positive(1, 1)
        );
        assert_eq!(
            receiver.receive(segment(2, true, &[])).unwrap().ack,
            positive(2, 1)
        );
    }

    #[test]
    fn single_segment_message_completes_immediately() {
        let (receiver, received) =
            SegmentReceiver::start(segment(0, false, &[9, 8]), 4, 64).unwrap();
        assert!(received.complete);
        assert_eq!(received.ack, positive(0, 4));
        assert_eq!(receiver.into_data(), Some(vec![9, 8]));
    }

    #[test]
    fn incomplete_transfer_yields_no_data() {
        let (receiver, _) = SegmentReceiver::start(segment(0, true, &[1]), 4, 64).unwrap();
        assert!(!receiver.is_complete());
        assert_eq!(receiver.into_data(), None);
    }

    #[test]
    fn gap_is_reported_with_negative_ack_and_data_is_not_stored() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[0]), 4, 64).unwrap();
        receiver.receive(segment(1, true, &[1])).unwrap();

        // Segment 2 was lost; 3 arrives.
        let received = receiver.receive(segment(3, true, &[3])).unwrap();
        assert_eq!(received.ack, negative(1, 4));

        // The sender restarts from 2, and the window is counted from 1 again:
        // 2, 3, 4 silent, 5 closes it.
        assert_eq!(receiver.receive(segment(2, true, &[2])).unwrap().ack, None);
        assert_eq!(receiver.receive(segment(3, true, &[3])).unwrap().ack, None);
        assert_eq!(receiver.receive(segment(4, true, &[4])).unwrap().ack, None);
        assert_eq!(
            receiver.receive(segment(5, false, &[5])).unwrap().ack,
            positive(5, 4)
        );
        assert_eq!(receiver.into_data(), Some(vec![0, 1, 2, 3, 4, 5]));
    }

    #[test]
    fn duplicate_in_current_window_gets_positive_ack() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[0]), 4, 64).unwrap();
        receiver.receive(segment(1, true, &[1])).unwrap();
        receiver.receive(segment(2, true, &[2])).unwrap();

        let received = receiver.receive(segment(1, true, &[0xFF])).unwrap();
        assert_eq!(received.ack, positive(2, 4));

        receiver.receive(segment(3, false, &[3])).unwrap();
        // The duplicate's payload was discarded.
        assert_eq!(receiver.into_data(), Some(vec![0, 1, 2, 3]));
    }

    #[test]
    fn duplicate_from_previous_window_gets_positive_ack() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[]), 4, 64).unwrap();
        for seq in 1..=4u8 {
            receiver.receive(segment(seq, true, &[])).unwrap();
        }
        // Window 1-4 was acknowledged; 5 opens the next one.
        receiver.receive(segment(5, true, &[])).unwrap();

        // The sender missed our ack and repeats segment 3.
        let received = receiver.receive(segment(3, true, &[])).unwrap();
        assert_eq!(received.ack, positive(5, 4));
    }

    #[test]
    fn sequence_numbers_wrap_modulo_256() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[0]), 4, 1000).unwrap();
        let mut expected = vec![0u8];

        for index in 1..600usize {
            let seq = index as u8;
            let last = index == 599;
            let received = receiver.receive(segment(seq, !last, &[seq])).unwrap();
            expected.push(seq);

            // Acks fall on every fourth segment regardless of the wrap.
            if last || index % 4 == 0 {
                assert_eq!(received.ack, positive(seq, 4), "segment {index}");
            } else {
                assert_eq!(received.ack, None, "segment {index}");
            }
            assert_eq!(received.complete, last);
        }

        assert_eq!(receiver.segments_received(), 600);
        assert_eq!(receiver.into_data(), Some(expected));
    }

    #[test]
    fn repeated_final_segment_is_acknowledged_again() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[0]), 4, 64).unwrap();
        receiver.receive(segment(1, false, &[1])).unwrap();

        let received = receiver.receive(segment(1, false, &[1])).unwrap();
        assert_eq!(received.ack, positive(1, 4));
        assert!(received.complete);
        assert_eq!(receiver.into_data(), Some(vec![0, 1]));
    }

    #[test]
    fn first_segment_must_be_number_zero() {
        let result = SegmentReceiver::start(segment(1, true, &[]), 4, 64);
        assert_eq!(result.unwrap_err(), AbortReason::InvalidApduInThisState);
    }

    #[test]
    fn proposed_window_size_out_of_range_aborts() {
        for proposed in [0u8, 128, 255] {
            let mut first = segment(0, true, &[]);
            first.proposed_window_size = proposed;
            let result = SegmentReceiver::start(first, 4, 64);
            assert_eq!(result.unwrap_err(), AbortReason::WindowSizeOutOfRange);
        }
    }

    #[test]
    fn exceeding_max_segments_aborts_with_buffer_overflow() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[]), 4, 2).unwrap();
        receiver.receive(segment(1, true, &[])).unwrap();
        let result = receiver.receive(segment(2, true, &[]));
        assert_eq!(result.unwrap_err(), AbortReason::BufferOverflow);

        // A message that announces more segments cannot fit in a limit of one.
        let result = SegmentReceiver::start(segment(0, true, &[]), 4, 1);
        assert_eq!(result.unwrap_err(), AbortReason::BufferOverflow);
        assert!(SegmentReceiver::start(segment(0, false, &[]), 4, 1).is_ok());
    }

    #[test]
    fn segment_ack_converts_to_apdu() {
        let ack = SegmentAck {
            negative: true,
            sequence_number: 9,
            window_size: 4,
        };
        assert_eq!(ack.to_apdu(42, false).encode(), [0x42, 42, 9, 4]);
        assert_eq!(ack.to_apdu(42, true).encode(), [0x43, 42, 9, 4]);
    }
}
