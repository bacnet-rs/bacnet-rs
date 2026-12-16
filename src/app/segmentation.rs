//! Segmented message transfer (ANSI/ASHRAE 135-2024 Clauses 5.2 - 5.4).
//!
//! A message too large for one APDU is sent as a series of segments, each
//! carrying an 8-bit sequence number that wraps modulo 256. The receiver
//! acknowledges segments in groups (a *window*) with SegmentACK PDUs rather
//! than one by one.
//!
//! This module holds the protocol logic only. It performs no I/O and keeps no
//! timers: the caller feeds it decoded segments, transmits the SegmentACKs it
//! asks for, and is responsible for abandoning a transfer when no segment
//! arrives within `Twait_for_seg`, four times `APDU_Segment_Timeout`.
//!
//! [`SegmentReceiver`] implements the receiving half, used by a client for a
//! segmented ComplexACK (state `SEGMENTED_CONF`) and by a server for a
//! segmented Confirmed-Request (state `SEGMENTED_REQUEST`). The rules are the
//! same in both roles.
//!
//! [`SegmentSender`] implements the sending half, used by a client for a
//! segmented Confirmed-Request (state `SEGMENTED_REQUEST`) and by a server for
//! a segmented ComplexACK (state `SEGMENTED_RESPONSE`). Here the caller
//! transmits the segments it is handed, passes in each SegmentACK that
//! arrives, and calls [`SegmentSender::retry`] when `APDU_Segment_Timeout`
//! passes without one.
//!
//! [`plan_complex_ack`] is the server's decision of how to return a response:
//! in one ComplexACK, in segments, or not at all because the client cannot
//! take it.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use super::{Apdu, MaxSegments};
use crate::service::AbortReason;

/// Largest window size the protocol allows.
pub const MAX_WINDOW_SIZE: u8 = 127;

/// Octets of header in each segment of a segmented Confirmed-Request: PDU
/// type and flags, max-segments/max-APDU, invoke ID, sequence number, proposed
/// window size and service choice. The rest of the APDU carries service data.
pub const CONFIRMED_REQUEST_SEGMENT_HEADER_LEN: usize = 6;

/// Octets of header in each segment of a segmented ComplexACK: PDU type and
/// flags, invoke ID, sequence number, proposed window size and service choice.
pub const COMPLEX_ACK_SEGMENT_HEADER_LEN: usize = 5;

/// Octets of header in an unsegmented ComplexACK: PDU type and flags, invoke
/// ID and service choice.
pub const COMPLEX_ACK_HEADER_LEN: usize = 3;

/// The segmentation fields and payload of one segment, received or to be sent.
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
    /// Duplicates dropped without a reply since the last acknowledgment.
    duplicate_count: u8,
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
            duplicate_count: 0,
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
    /// A segment that is not the next one expected is discarded. If it repeats
    /// one already received in the current window it is dropped without a
    /// reply, until as many duplicates as the window holds have arrived; then,
    /// and for any other out-of-order segment, a negative acknowledgment names
    /// the last segment received in order.
    ///
    /// Once the transfer is complete, any further segment is answered with a
    /// repeat of the final acknowledgment, as a server does while it prepares
    /// its response (Clause 5.4.5.3, DuplicateSegmentReceived).
    ///
    /// # Errors
    ///
    /// [`AbortReason::BufferOverflow`] if the message has more segments than
    /// this receiver was created to accept.
    pub fn receive(&mut self, segment: Segment<'_>) -> Result<Received, AbortReason> {
        if self.complete {
            return Ok(Received {
                ack: Some(self.ack(false)),
                complete: true,
            });
        }

        if segment.sequence_number != self.last_sequence_number.wrapping_add(1) {
            // DuplicateSegmentReceived: Ndup, the number of duplicates dropped
            // silently per window, equals the window size.
            if self.is_duplicate(segment.sequence_number)
                && self.duplicate_count < self.actual_window_size
            {
                self.duplicate_count += 1;
                return Ok(Received {
                    ack: None,
                    complete: false,
                });
            }

            // TooManyDuplicateSegmentsReceived or SegmentReceivedOutOfOrder.
            // The sender restarts after the segment named here, so the window
            // is counted from it again. (For too many duplicates the client
            // state machine omits that reset while the server's has it; the
            // server's wording is followed in both roles.)
            self.initial_sequence_number = self.last_sequence_number;
            self.duplicate_count = 0;
            return Ok(Received {
                ack: Some(self.ack(true)),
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
            // The final segment is always acknowledged.
            self.complete = true;
            self.initial_sequence_number = self.last_sequence_number;
            Some(self.ack(false))
        } else if end_of_window {
            self.initial_sequence_number = self.last_sequence_number;
            self.duplicate_count = 0;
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

    /// The standard's `DuplicateInWindow` (Clause 5.4.2.2): whether
    /// `sequence_number` repeats a segment already received in the current,
    /// still incomplete window.
    fn is_duplicate(&self, sequence_number: u8) -> bool {
        // Segments received in order since the last acknowledgment.
        let received_count = self
            .last_sequence_number
            .wrapping_sub(self.initial_sequence_number);

        received_count != 0
            && sequence_number.wrapping_sub(self.initial_sequence_number) <= received_count
    }
}

/// What the caller must do after handing a SegmentACK to a [`SegmentSender`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckOutcome {
    /// The acknowledgment covered nothing new (a duplicate, or one for a
    /// segment that is not outstanding). Restart the segment timer and keep
    /// waiting; do not retransmit.
    Ignored,
    /// Segments were acknowledged and more remain. Transmit the segments now
    /// returned by [`SegmentSender::window`] and restart the segment timer.
    Advanced,
    /// Every segment has been acknowledged; the transfer is finished.
    Complete,
}

/// Sending half of a segmented transfer: splits one message into segments and
/// decides which of them to transmit as acknowledgments arrive.
///
/// After [`new`](SegmentSender::new), transmit the segments in
/// [`window`](SegmentSender::window) (initially just the first one) and wait
/// for a SegmentACK. Pass each one to
/// [`acknowledge`](SegmentSender::acknowledge) and act on the [`AckOutcome`].
/// If the segment timer expires first, call [`retry`](SegmentSender::retry).
#[derive(Debug, Clone)]
pub struct SegmentSender {
    /// The complete service data being transferred.
    data: Vec<u8>,
    /// Service data octets carried by every segment but the last.
    segment_size: usize,
    /// Total number of segments.
    segment_count: usize,
    /// Window size this sender proposes in each segment.
    proposed_window_size: u8,
    /// Window size currently granted by the receiver.
    actual_window_size: u8,
    /// Number of segments acknowledged so far; also the index of the first
    /// segment of the current window.
    acknowledged: usize,
    /// Number of segments in the current window, i.e. sent and unacknowledged.
    in_flight: usize,
    /// Consecutive timeouts since the last acknowledgment that made progress.
    retry_count: u8,
}

impl SegmentSender {
    /// Prepare to send `data` in segments of at most `segment_size` octets.
    ///
    /// `segment_size` is the service data per segment: the largest APDU the
    /// receiver accepts minus [`CONFIRMED_REQUEST_SEGMENT_HEADER_LEN`] or
    /// [`COMPLEX_ACK_SEGMENT_HEADER_LEN`]. `proposed_window_size` is clamped
    /// to 1..=127. `max_segments` is the receiver's limit, if it stated one.
    ///
    /// # Errors
    ///
    /// [`AbortReason::ApduTooLong`] if `segment_size` is zero or the message
    /// needs more than `max_segments` segments. That is the reason a client
    /// reports for a request it cannot send (Clause 5.4.4.1, CannotSend); a
    /// server uses [`plan_complex_ack`], which reports the reason the standard
    /// gives for responses.
    pub fn new(
        data: Vec<u8>,
        segment_size: usize,
        proposed_window_size: u8,
        max_segments: Option<usize>,
    ) -> Result<Self, AbortReason> {
        if segment_size == 0 {
            return Err(AbortReason::ApduTooLong);
        }
        // An empty message still occupies one (empty) segment.
        let segment_count = data.len().div_ceil(segment_size).max(1);
        if max_segments.is_some_and(|limit| segment_count > limit) {
            return Err(AbortReason::ApduTooLong);
        }

        Ok(Self {
            data,
            segment_size,
            segment_count,
            proposed_window_size: proposed_window_size.clamp(1, MAX_WINDOW_SIZE),
            // Until the receiver grants a window, only the first segment may
            // be outstanding.
            actual_window_size: 1,
            acknowledged: 0,
            in_flight: 1,
            retry_count: 0,
        })
    }

    /// The segments of the current window, in order: those to transmit after
    /// construction, after [`AckOutcome::Advanced`], or after a successful
    /// [`retry`](SegmentSender::retry). Empty once the transfer is complete.
    pub fn window(&self) -> impl Iterator<Item = Segment<'_>> + '_ {
        (self.acknowledged..self.acknowledged + self.in_flight).map(|index| self.segment(index))
    }

    /// Process a SegmentACK from the receiver. A negative acknowledgment is
    /// handled like a positive one: either way it reports the last segment
    /// received in order.
    ///
    /// # Errors
    ///
    /// [`AbortReason::WindowSizeOutOfRange`] if the acknowledgment grants a
    /// window size outside 1..=127. The standard requires that range of the
    /// receiver (Clause 20.1.6.5) but does not say what a sender does when it
    /// is violated; aborting is this implementation's choice.
    pub fn acknowledge(&mut self, ack: SegmentAck) -> Result<AckOutcome, AbortReason> {
        if !(1..=MAX_WINDOW_SIZE).contains(&ack.window_size) {
            return Err(AbortReason::WindowSizeOutOfRange);
        }
        if self.is_complete() {
            return Ok(AckOutcome::Complete);
        }

        // Sequence numbers wrap, so the acknowledged segment is located by
        // its distance from the start of the window.
        let offset = ack.sequence_number.wrapping_sub(self.acknowledged as u8) as usize;
        if offset >= self.in_flight {
            return Ok(AckOutcome::Ignored);
        }

        self.acknowledged += offset + 1;
        self.actual_window_size = ack.window_size.min(self.proposed_window_size);
        self.retry_count = 0;
        self.in_flight =
            (self.actual_window_size as usize).min(self.segment_count - self.acknowledged);

        Ok(if self.is_complete() {
            AckOutcome::Complete
        } else {
            AckOutcome::Advanced
        })
    }

    /// Record that the segment timer expired with no useful acknowledgment.
    ///
    /// Returns `true` if the caller should retransmit
    /// [`window`](SegmentSender::window) and wait again, or `false` if
    /// `max_retries` (the device's `Number_Of_APDU_Retries`) retransmissions
    /// have already gone unanswered and the transfer must be abandoned.
    pub fn retry(&mut self, max_retries: u8) -> bool {
        if self.is_complete() || self.retry_count >= max_retries {
            return false;
        }
        self.retry_count += 1;
        true
    }

    /// The standard's `SentAllSegments`: whether the current window reaches
    /// the final segment, so that once the caller has transmitted
    /// [`window`](SegmentSender::window) every segment has been sent at least
    /// once.
    ///
    /// A client must accept the server's response from that point on, even if
    /// the acknowledgment of the final segment never arrives (Clause 5.4.4.2).
    pub fn sent_all_segments(&self) -> bool {
        self.acknowledged + self.in_flight == self.segment_count
    }

    /// Whether every segment has been acknowledged.
    pub fn is_complete(&self) -> bool {
        self.acknowledged == self.segment_count
    }

    /// Total number of segments in the message.
    pub fn segment_count(&self) -> usize {
        self.segment_count
    }

    /// Number of segments the receiver has acknowledged.
    pub fn segments_acknowledged(&self) -> usize {
        self.acknowledged
    }

    /// The window size currently granted by the receiver (1 until the first
    /// acknowledgment arrives).
    pub fn window_size(&self) -> u8 {
        self.actual_window_size
    }

    fn segment(&self, index: usize) -> Segment<'_> {
        let start = (index * self.segment_size).min(self.data.len());
        let end = (start + self.segment_size).min(self.data.len());
        Segment {
            sequence_number: index as u8,
            proposed_window_size: self.proposed_window_size,
            more_follows: index + 1 < self.segment_count,
            data: &self.data[start..end],
        }
    }
}

/// What a client will accept as the response to one confirmed request, taken
/// from the header of that request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseLimits {
    /// Whether the client accepts a segmented response.
    pub segmented_response_accepted: bool,
    /// The most segments the client accepts.
    pub max_segments: MaxSegments,
    /// The largest APDU that may be sent to the client, in octets.
    pub max_apdu: usize,
}

impl ResponseLimits {
    /// Read the limits from a Confirmed-Request, or `None` for any other PDU.
    ///
    /// `local_max_apdu` is the largest APDU this device can transmit; the
    /// resulting [`max_apdu`](Self::max_apdu) is the smaller of it and the
    /// client's max-APDU-length-accepted. A device that cannot transmit
    /// segments should clear
    /// [`segmented_response_accepted`](Self::segmented_response_accepted) on
    /// the result.
    pub fn from_request(request: &Apdu, local_max_apdu: usize) -> Option<Self> {
        match request {
            Apdu::ConfirmedRequest {
                segmented_response_accepted,
                max_segments,
                max_response_size,
                ..
            } => Some(Self {
                segmented_response_accepted: *segmented_response_accepted,
                max_segments: *max_segments,
                max_apdu: max_response_size.size().min(local_max_apdu),
            }),
            _ => None,
        }
    }
}

/// How a server delivers the response to a confirmed request.
#[derive(Debug, Clone)]
pub enum ComplexAckPlan {
    /// The response fits in a single ComplexACK carrying this service data.
    Unsegmented(Vec<u8>),
    /// The response must be sent as a segmented ComplexACK, driven by this
    /// sender.
    Segmented(SegmentSender),
}

/// Decide how to return `service_data` to a client with the given `limits`.
///
/// `window_size` is the window the server proposes if it has to segment.
///
/// # Errors
///
/// The reason to send in an Abort PDU instead of the response:
/// - [`AbortReason::SegmentationNotSupported`] if the response needs
///   segmenting and the client does not accept segmented responses.
/// - [`AbortReason::BufferOverflow`] if it needs more segments than the client
///   accepts.
///
/// These are the reasons of Clause 5.4.5.3, CannotSendSegmentedComplexACK.
pub fn plan_complex_ack(
    service_data: Vec<u8>,
    limits: ResponseLimits,
    window_size: u8,
) -> Result<ComplexAckPlan, AbortReason> {
    if COMPLEX_ACK_HEADER_LEN + service_data.len() <= limits.max_apdu {
        return Ok(ComplexAckPlan::Unsegmented(service_data));
    }
    if !limits.segmented_response_accepted {
        return Err(AbortReason::SegmentationNotSupported);
    }

    let segment_size = limits
        .max_apdu
        .saturating_sub(COMPLEX_ACK_SEGMENT_HEADER_LEN);
    SegmentSender::new(
        service_data,
        segment_size,
        window_size,
        limits.max_segments.limit(),
    )
    .map(ComplexAckPlan::Segmented)
    .map_err(|_| AbortReason::BufferOverflow)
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
    fn duplicate_in_window_matches_the_standards_examples() {
        // Clause 5.4.2.2, with ActualWindowSize 4: one segment received (1)
        // since the last acknowledgment (0).
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[]), 4, 64).unwrap();
        receiver.receive(segment(1, true, &[])).unwrap();

        assert!(receiver.is_duplicate(0));
        assert!(receiver.is_duplicate(1));
        assert!(!receiver.is_duplicate(2));
        assert!(!receiver.is_duplicate(3));
    }

    #[test]
    fn nothing_is_a_duplicate_before_the_window_has_a_segment() {
        // receivedCount is zero: step (2) of DuplicateInWindow.
        let (receiver, _) = SegmentReceiver::start(segment(0, true, &[]), 4, 64).unwrap();
        for seq in [0u8, 1, 2, 255] {
            assert!(!receiver.is_duplicate(seq));
        }
    }

    #[test]
    fn duplicate_in_current_window_is_dropped_silently() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[0]), 4, 64).unwrap();
        receiver.receive(segment(1, true, &[1])).unwrap();
        receiver.receive(segment(2, true, &[2])).unwrap();

        // No acknowledgment: the window is not complete yet.
        let received = receiver.receive(segment(1, true, &[0xFF])).unwrap();
        assert_eq!(received.ack, None);
        assert!(!received.complete);

        // The window still closes where it would have: 0 + 4.
        assert_eq!(receiver.receive(segment(3, true, &[3])).unwrap().ack, None);
        assert_eq!(
            receiver.receive(segment(4, false, &[4])).unwrap().ack,
            positive(4, 4)
        );
        // The duplicate's payload was discarded.
        assert_eq!(receiver.into_data(), Some(vec![0, 1, 2, 3, 4]));
    }

    #[test]
    fn too_many_duplicates_get_a_negative_ack() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[]), 3, 64).unwrap();
        receiver.receive(segment(1, true, &[])).unwrap();
        receiver.receive(segment(2, true, &[])).unwrap();

        // Ndup equals the window size: three duplicates are dropped silently.
        for _ in 0..3 {
            assert_eq!(receiver.receive(segment(1, true, &[])).unwrap().ack, None);
        }
        // The fourth is answered, and the count starts again.
        assert_eq!(
            receiver.receive(segment(1, true, &[])).unwrap().ack,
            negative(2, 3)
        );

        // The window is now counted from 2, so it closes at 5.
        assert_eq!(receiver.receive(segment(3, true, &[])).unwrap().ack, None);
        assert_eq!(receiver.receive(segment(4, true, &[])).unwrap().ack, None);
        assert_eq!(
            receiver.receive(segment(5, true, &[])).unwrap().ack,
            positive(5, 3)
        );
    }

    #[test]
    fn duplicate_count_restarts_with_each_window() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[]), 2, 64).unwrap();
        receiver.receive(segment(1, true, &[])).unwrap();
        // Two duplicates use up the allowance of this window...
        assert_eq!(receiver.receive(segment(1, true, &[])).unwrap().ack, None);
        assert_eq!(receiver.receive(segment(1, true, &[])).unwrap().ack, None);
        // ...which is closed by segment 2.
        assert_eq!(
            receiver.receive(segment(2, true, &[])).unwrap().ack,
            positive(2, 2)
        );

        // The next window has its own allowance.
        receiver.receive(segment(3, true, &[])).unwrap();
        assert_eq!(receiver.receive(segment(3, true, &[])).unwrap().ack, None);
    }

    #[test]
    fn segment_from_an_acknowledged_window_gets_a_negative_ack() {
        let (mut receiver, _) = SegmentReceiver::start(segment(0, true, &[]), 4, 64).unwrap();
        for seq in 1..=4u8 {
            receiver.receive(segment(seq, true, &[])).unwrap();
        }
        // Window 1-4 was acknowledged; 5 opens the next one.
        receiver.receive(segment(5, true, &[])).unwrap();

        // The sender missed our ack and repeats segment 3. That is outside
        // the current window, so it is reported with where we are.
        let received = receiver.receive(segment(3, true, &[])).unwrap();
        assert_eq!(received.ack, negative(5, 4));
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

    // --- SegmentSender ---------------------------------------------------

    fn sequence_numbers(sender: &SegmentSender) -> Vec<u8> {
        sender.window().map(|s| s.sequence_number).collect()
    }

    fn ack_for(sequence_number: u8, window_size: u8) -> SegmentAck {
        SegmentAck {
            negative: false,
            sequence_number,
            window_size,
        }
    }

    #[test]
    fn sender_splits_data_into_segments() {
        let sender = SegmentSender::new((0..10).collect(), 4, 8, None).unwrap();
        assert_eq!(sender.segment_count(), 3);

        let first: Vec<Segment<'_>> = sender.window().collect();
        assert_eq!(
            first,
            vec![Segment {
                sequence_number: 0,
                proposed_window_size: 8,
                more_follows: true,
                data: &[0, 1, 2, 3],
            }]
        );
    }

    #[test]
    fn sender_sends_only_first_segment_until_window_is_granted() {
        let mut sender = SegmentSender::new(vec![0; 100], 10, 8, None).unwrap();
        assert_eq!(sender.window_size(), 1);
        assert_eq!(sequence_numbers(&sender), vec![0]);

        // The receiver grants 4: the next window is segments 1-4.
        assert_eq!(sender.acknowledge(ack_for(0, 4)), Ok(AckOutcome::Advanced));
        assert_eq!(sender.window_size(), 4);
        assert_eq!(sequence_numbers(&sender), vec![1, 2, 3, 4]);

        assert_eq!(sender.acknowledge(ack_for(4, 4)), Ok(AckOutcome::Advanced));
        assert_eq!(sequence_numbers(&sender), vec![5, 6, 7, 8]);

        // The last window is short, and its final segment clears more-follows.
        assert_eq!(sender.acknowledge(ack_for(8, 4)), Ok(AckOutcome::Advanced));
        let last: Vec<Segment<'_>> = sender.window().collect();
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].sequence_number, 9);
        assert!(!last[0].more_follows);

        assert_eq!(sender.acknowledge(ack_for(9, 4)), Ok(AckOutcome::Complete));
        assert!(sender.is_complete());
        assert_eq!(sender.window().count(), 0);
    }

    #[test]
    fn sender_reports_when_all_segments_have_been_sent() {
        // Ten segments, window of four.
        let mut sender = SegmentSender::new(vec![0; 100], 10, 4, None).unwrap();
        assert!(!sender.sent_all_segments());
        sender.acknowledge(ack_for(0, 4)).unwrap(); // window 1-4
        assert!(!sender.sent_all_segments());
        sender.acknowledge(ack_for(4, 4)).unwrap(); // window 5-8
        assert!(!sender.sent_all_segments());
        sender.acknowledge(ack_for(8, 4)).unwrap(); // window 9
        assert!(sender.sent_all_segments());
        assert!(!sender.is_complete());
        sender.acknowledge(ack_for(9, 4)).unwrap();
        assert!(sender.sent_all_segments());

        // A single-segment message is all sent from the start.
        assert!(SegmentSender::new(vec![0; 5], 10, 4, None)
            .unwrap()
            .sent_all_segments());
    }

    #[test]
    fn sender_resumes_after_partially_acknowledged_window() {
        let mut sender = SegmentSender::new(vec![0; 100], 10, 4, None).unwrap();
        sender.acknowledge(ack_for(0, 4)).unwrap();
        assert_eq!(sequence_numbers(&sender), vec![1, 2, 3, 4]);

        // Segment 3 was lost: the receiver reports 2 with a negative ack.
        let nak = SegmentAck {
            negative: true,
            sequence_number: 2,
            window_size: 4,
        };
        assert_eq!(sender.acknowledge(nak), Ok(AckOutcome::Advanced));
        assert_eq!(sender.segments_acknowledged(), 3);
        assert_eq!(sequence_numbers(&sender), vec![3, 4, 5, 6]);
    }

    #[test]
    fn sender_ignores_acks_outside_the_window() {
        let mut sender = SegmentSender::new(vec![0; 100], 10, 4, None).unwrap();
        sender.acknowledge(ack_for(0, 4)).unwrap();
        sender.acknowledge(ack_for(4, 4)).unwrap();
        assert_eq!(sequence_numbers(&sender), vec![5, 6, 7, 8]);

        // A repeat of an earlier ack, and one for a segment not yet sent.
        assert_eq!(sender.acknowledge(ack_for(4, 4)), Ok(AckOutcome::Ignored));
        assert_eq!(sender.acknowledge(ack_for(9, 4)), Ok(AckOutcome::Ignored));
        assert_eq!(sequence_numbers(&sender), vec![5, 6, 7, 8]);
    }

    #[test]
    fn sender_never_exceeds_its_proposed_window() {
        let mut sender = SegmentSender::new(vec![0; 100], 10, 2, None).unwrap();
        // A receiver must not grant more than was proposed; if it does, the
        // sender keeps to its own proposal.
        sender.acknowledge(ack_for(0, 16)).unwrap();
        assert_eq!(sender.window_size(), 2);
        assert_eq!(sequence_numbers(&sender), vec![1, 2]);
    }

    #[test]
    fn sender_rejects_out_of_range_window_in_ack() {
        for window in [0u8, 128] {
            let mut sender = SegmentSender::new(vec![0; 100], 10, 4, None).unwrap();
            assert_eq!(
                sender.acknowledge(ack_for(0, window)),
                Err(AbortReason::WindowSizeOutOfRange)
            );
        }
    }

    #[test]
    fn sender_retries_are_bounded_and_reset_by_progress() {
        let mut sender = SegmentSender::new(vec![0; 100], 10, 4, None).unwrap();

        assert!(sender.retry(2));
        assert!(sender.retry(2));
        assert!(!sender.retry(2));
        // A retry retransmits the same window.
        assert_eq!(sequence_numbers(&sender), vec![0]);

        // Progress clears the count; an ignored ack does not.
        sender.acknowledge(ack_for(0, 4)).unwrap();
        assert!(sender.retry(2));
        assert_eq!(sender.acknowledge(ack_for(0, 4)), Ok(AckOutcome::Ignored));
        assert!(sender.retry(2));
        assert!(!sender.retry(2));

        assert!(!SegmentSender::new(vec![0; 10], 10, 4, None)
            .unwrap()
            .retry(0));
    }

    #[test]
    fn sender_enforces_segment_limit() {
        // 100 octets in tens is exactly 10 segments.
        assert!(SegmentSender::new(vec![0; 100], 10, 4, Some(10)).is_ok());
        assert_eq!(
            SegmentSender::new(vec![0; 101], 10, 4, Some(10)).unwrap_err(),
            AbortReason::ApduTooLong
        );
        assert_eq!(
            SegmentSender::new(vec![0; 10], 0, 4, None).unwrap_err(),
            AbortReason::ApduTooLong
        );
    }

    #[test]
    fn sender_clamps_proposed_window_size() {
        let sender = SegmentSender::new(vec![0; 10], 10, 0, None).unwrap();
        assert_eq!(sender.window().next().unwrap().proposed_window_size, 1);
        let sender = SegmentSender::new(vec![0; 10], 10, 200, None).unwrap();
        assert_eq!(sender.window().next().unwrap().proposed_window_size, 127);
    }

    #[test]
    fn sender_handles_empty_and_single_segment_messages() {
        let mut sender = SegmentSender::new(Vec::new(), 10, 4, None).unwrap();
        let only: Vec<Segment<'_>> = sender.window().collect();
        assert_eq!(only.len(), 1);
        assert!(only[0].data.is_empty());
        assert!(!only[0].more_follows);
        assert_eq!(sender.acknowledge(ack_for(0, 4)), Ok(AckOutcome::Complete));
        // Further acks are harmless.
        assert_eq!(sender.acknowledge(ack_for(0, 4)), Ok(AckOutcome::Complete));
    }

    /// Run a sender against a receiver over a lossy link. `lost` lists
    /// transmissions to drop, counted from 0 across the whole transfer.
    /// Returns the reassembled data and the number of sender timeouts.
    fn transfer(
        data: &[u8],
        segment_size: usize,
        sender_window: u8,
        receiver_window: u8,
        lost: &[usize],
    ) -> (Vec<u8>, usize) {
        let mut sender =
            SegmentSender::new(data.to_vec(), segment_size, sender_window, None).unwrap();
        let mut receiver: Option<SegmentReceiver> = None;
        let mut transmissions = 0usize;
        let mut timeouts = 0usize;

        while !sender.is_complete() {
            // Deliver the current window, collecting whatever the receiver
            // wants acknowledged.
            let mut acks = Vec::new();
            for segment in sender.window() {
                let dropped = lost.contains(&transmissions);
                transmissions += 1;
                if dropped {
                    continue;
                }
                let received = match receiver.as_mut() {
                    Some(active) => active.receive(segment).unwrap(),
                    None => {
                        let (started, received) =
                            SegmentReceiver::start(segment, receiver_window, usize::MAX).unwrap();
                        receiver = Some(started);
                        received
                    }
                };
                acks.extend(received.ack);
            }

            let mut progressed = false;
            for ack in acks {
                if sender.acknowledge(ack).unwrap() != AckOutcome::Ignored {
                    progressed = true;
                    // The window moved; later acks of this round are stale.
                    break;
                }
            }
            if !progressed {
                timeouts += 1;
                assert!(sender.retry(3), "transfer stalled");
            }
        }

        let receiver = receiver.expect("receiver was started");
        assert!(receiver.is_complete());
        (receiver.into_data().unwrap(), timeouts)
    }

    #[test]
    fn sender_and_receiver_complete_a_clean_transfer() {
        let data: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
        let (received, timeouts) = transfer(&data, 7, 16, 4, &[]);
        assert_eq!(received, data);
        assert_eq!(timeouts, 0);
    }

    #[test]
    fn sender_and_receiver_wrap_sequence_numbers_together() {
        // 3000 single-octet segments: the sequence number wraps eleven times.
        let data: Vec<u8> = (0..3000u32).map(|i| (i % 253) as u8).collect();
        let (received, timeouts) = transfer(&data, 1, 127, 127, &[]);
        assert_eq!(received, data);
        assert_eq!(timeouts, 0);
    }

    #[test]
    fn sender_and_receiver_recover_from_losses() {
        let data: Vec<u8> = (0..500u32).map(|i| (i % 249) as u8).collect();

        // The very first segment, a mid-window segment, the last segment of a
        // window (so no ack is produced), and a retransmission.
        for lost in [
            vec![0],
            vec![3],
            vec![4],
            vec![2, 5, 6],
            vec![0, 1],
            vec![10, 11, 12, 13],
        ] {
            let (received, _) = transfer(&data, 10, 4, 4, &lost);
            assert_eq!(received, data, "lost transmissions {lost:?}");
        }
    }

    // --- plan_complex_ack ------------------------------------------------

    use crate::app::MaxApduSize;
    use crate::service::ConfirmedServiceChoice;

    fn limits(accepted: bool, max_segments: MaxSegments, max_apdu: usize) -> ResponseLimits {
        ResponseLimits {
            segmented_response_accepted: accepted,
            max_segments,
            max_apdu,
        }
    }

    #[test]
    fn response_that_fits_is_unsegmented() {
        // 47 octets of service data plus the 3-octet header is exactly 50.
        let plan = plan_complex_ack(vec![7; 47], limits(false, MaxSegments::Unspecified, 50), 4);
        match plan {
            Ok(ComplexAckPlan::Unsegmented(data)) => assert_eq!(data, vec![7; 47]),
            other => panic!("expected Unsegmented, got {other:?}"),
        }
    }

    #[test]
    fn oversized_response_is_segmented_to_fit_the_client() {
        // One octet too many for a single APDU.
        let plan = plan_complex_ack(vec![7; 48], limits(true, MaxSegments::Two, 50), 4);
        let sender = match plan {
            Ok(ComplexAckPlan::Segmented(sender)) => sender,
            other => panic!("expected Segmented, got {other:?}"),
        };
        // 45 octets of service data fit beside the 5-octet segment header.
        assert_eq!(sender.segment_count(), 2);
        let first = sender.window().next().unwrap();
        assert_eq!(first.data.len(), 45);
        assert_eq!(first.proposed_window_size, 4);
    }

    #[test]
    fn oversized_response_aborts_when_client_refuses_segments() {
        let plan = plan_complex_ack(vec![7; 48], limits(false, MaxSegments::SixtyFour, 50), 4);
        assert_eq!(plan.unwrap_err(), AbortReason::SegmentationNotSupported);
    }

    #[test]
    fn response_needing_too_many_segments_aborts() {
        // 45 octets per segment: 180 octets is exactly four segments.
        let four = limits(true, MaxSegments::Four, 50);
        assert!(plan_complex_ack(vec![7; 180], four, 4).is_ok());
        assert_eq!(
            plan_complex_ack(vec![7; 181], four, 4).unwrap_err(),
            AbortReason::BufferOverflow
        );

        // A client that states no bound is not limited.
        for unbounded in [MaxSegments::Unspecified, MaxSegments::GreaterThan64] {
            let plan = plan_complex_ack(vec![7; 45 * 500], limits(true, unbounded, 50), 4);
            assert!(matches!(plan, Ok(ComplexAckPlan::Segmented(_))));
        }
    }

    #[test]
    fn response_limits_are_read_from_the_request_header() {
        let request = Apdu::ConfirmedRequest {
            segmented: false,
            more_follows: false,
            segmented_response_accepted: true,
            max_segments: MaxSegments::Sixteen,
            max_response_size: MaxApduSize::Up480,
            invoke_id: 1,
            sequence_number: None,
            proposed_window_size: None,
            service_choice: ConfirmedServiceChoice::ReadProperty,
            service_data: Vec::new(),
        };

        assert_eq!(
            ResponseLimits::from_request(&request, 1476),
            Some(limits(true, MaxSegments::Sixteen, 480))
        );
        // The server's own limit applies when it is the smaller one.
        assert_eq!(
            ResponseLimits::from_request(&request, 206).map(|l| l.max_apdu),
            Some(206)
        );

        let not_a_request = Apdu::SimpleAck {
            invoke_id: 1,
            service_choice: 15,
        };
        assert_eq!(ResponseLimits::from_request(&not_a_request, 1476), None);
    }
}
