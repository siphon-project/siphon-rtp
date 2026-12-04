//! A frame a source sends again in a later packet (RFC 4867 §4.3.2 / §8.1 `max-red`) is decoded
//! once for the cross-codec seats, whether the source speaks the room's codec or is a cross-codec
//! seat itself: each listener hears what a stream that never repeated a frame sounds like.
#![cfg(feature = "amr")]

use super::transcode::{add_cross, add_same, config_for, fan_out, pcma, pcmu_room, tone_stream};
use super::*;
use siphon_rtp_codec::factory::{AmrParams, CodecSpec};

/// 16 kHz AMR-WB, octet-aligned, the peer declaring `max-red`.
fn amr_wb(payload_type: u8) -> CodecSpec {
    CodecSpec::new(payload_type, "AMR-WB", 16_000, 1, 20).with_amr_params(Some(AmrParams {
        octet_align: Some(true),
        max_red: Some(40),
        ..AmrParams::default()
    }))
}

/// One RTP packet of the stream as its source sends it: `(sequence, timestamp, payload)`.
type Sent = (u16, u32, Vec<u8>);

/// RFC 4867 §4.4 octet-aligned payloads of one frame each, joined: the CMR octet of the first, a
/// ToC octet a frame (F set on all but the last), then the frames' bits.
fn join(frames: &[&Vec<u8>]) -> Vec<u8> {
    let mut payload = vec![frames[0][0]];
    for (index, frame) in frames.iter().enumerate() {
        let more = if index + 1 < frames.len() { 0x80 } else { 0 };
        payload.push(frame[1] | more);
    }
    for frame in frames {
        payload.extend_from_slice(&frame[2..]);
    }
    payload
}

const BASE: u32 = 64_000;

/// The stream that repeats nothing: frame `n` alone at `BASE + n * 320`.
fn plain(frames: &[Vec<u8>]) -> Vec<Sent> {
    frames
        .iter()
        .enumerate()
        .map(|(n, frame)| (100 + n as u16, BASE + n as u32 * 320, frame.clone()))
        .collect()
}

/// The stream with redundancy: packet `n` carries frame `n - 1` again ahead of frame `n`, at the
/// timestamp of its first frame (RFC 3550 §5.1).
fn redundant(frames: &[Vec<u8>]) -> Vec<Sent> {
    (0..frames.len())
        .map(|n| match n.checked_sub(1) {
            None => (100, BASE, frames[0].clone()),
            Some(previous) => (
                100 + n as u16,
                BASE + previous as u32 * 320,
                join(&[&frames[previous], &frames[n]]),
            ),
        })
        .collect()
}

/// Send `stream` from the seat on endpoint 1 and return what each endpoint was sent, in order.
fn hear(room: &mut ForwardRoom, payload_type: u8, stream: &[Sent]) -> HashMap<u64, Vec<Vec<u8>>> {
    hear_headers(room, payload_type, stream)
        .into_iter()
        .map(|(endpoint, sent)| (endpoint, sent.into_iter().map(|sent| sent.2).collect()))
        .collect()
}

/// [`hear`] with the sequence number and timestamp each packet went out under.
fn hear_headers(
    room: &mut ForwardRoom,
    payload_type: u8,
    stream: &[Sent],
) -> HashMap<u64, Vec<Sent>> {
    let mut heard: HashMap<u64, Vec<Sent>> = HashMap::new();
    for (index, (sequence, timestamp, payload)) in stream.iter().enumerate() {
        let packet = rx(
            1,
            20_000 * (index as u64 + 1),
            rtp(payload_type, *sequence, *timestamp, 0x1111_1111, payload),
        );
        for (endpoint, datagram) in fan_out(room, &packet) {
            let (_, _, sequence, timestamp, _, payload) = parsed(&datagram);
            heard
                .entry(endpoint)
                .or_default()
                .push((sequence, timestamp, payload));
        }
    }
    heard
}

/// A PCMU room whose source (seat 1) is a cross-codec AMR-WB seat, heard by a PCMU seat (2) and a
/// PCMA seat (3).
fn cross_source_room() -> ForwardRoom {
    let mut room = pcmu_room();
    add_cross(&mut room, config_for(1, 104), &amr_wb(104));
    add_same(&mut room, config_for(2, 0));
    add_cross(&mut room, config_for(3, 8), &pcma());
    room.set_source(Some("seat-1")).unwrap();
    room
}

/// The room's codec is AMR-WB: the source (seat 1) and a same-codec seat (2) are in it, a PCMA seat
/// (3) is not.
fn room_codec_source_room() -> ForwardRoom {
    let mut room = amr_wb_room();
    add_same(&mut room, config_for(1, AMR_WB_PAYLOAD_TYPE));
    add_same(&mut room, config_for(2, AMR_WB_PAYLOAD_TYPE));
    add_cross(&mut room, config_for(3, 8), &pcma());
    room.set_source(Some("seat-1")).unwrap();
    room
}

#[test]
fn a_cross_codec_source_repeating_frames_is_decoded_once_for_every_listener() {
    let frames = tone_stream(&amr_wb(104), 8);
    let mut with_repeats = cross_source_room();
    let mut without = cross_source_room();
    let heard = hear(&mut with_repeats, 104, &redundant(&frames));
    let reference = hear(&mut without, 104, &plain(&frames));
    assert_eq!(
        heard[&2].len(),
        8,
        "one packet a new frame, not a second for each repeat"
    );
    assert_eq!(
        heard[&2], reference[&2],
        "PCMU listener: the audio of the stream with no repeats"
    );
    assert_eq!(heard[&3], reference[&3], "PCMA listener: the same");
    assert_eq!(with_repeats.transcode_stats().decodes, 8);
    assert_eq!(with_repeats.transcode_stats().dropped, 0);
}

#[test]
fn a_cross_codec_source_packet_with_nothing_new_is_not_forwarded_and_not_a_failure() {
    let frames = tone_stream(&amr_wb(104), 4);
    let mut room = cross_source_room();
    let mut stream = redundant(&frames);
    // the last packet again under a new sequence number: every frame of it was decoded already
    let (sequence, timestamp, payload) = stream[3].clone();
    stream.push((sequence + 1, timestamp, payload));
    let heard = hear(&mut room, 104, &stream);
    assert_eq!(heard[&2].len(), 4);
    assert_eq!(heard[&3].len(), 4);
    assert_eq!(
        room.transcode_stats().dropped,
        0,
        "a repeat is not a transcode failure"
    );
    assert_eq!(room.seat_stats("seat-1").unwrap().transcode_dropped, 0);
}

#[test]
fn a_room_codec_source_repeating_frames_is_decoded_once_for_a_cross_codec_listener() {
    let frames = tone_stream(&amr_wb(96), 8);
    let mut with_repeats = room_codec_source_room();
    let mut without = room_codec_source_room();
    let repeats = redundant(&frames);
    let heard = hear(&mut with_repeats, AMR_WB_PAYLOAD_TYPE, &repeats);
    let reference = hear(&mut without, AMR_WB_PAYLOAD_TYPE, &plain(&frames));
    assert_eq!(heard[&3].len(), 8);
    assert_eq!(
        heard[&3], reference[&3],
        "PCMA listener: the audio of the stream with no repeats"
    );
    let sent_as_they_came: Vec<Vec<u8>> = repeats.iter().map(|sent| sent.2.clone()).collect();
    assert_eq!(
        heard[&2], sent_as_they_came,
        "a seat in the room's codec is sent the packets as they came, repeats included"
    );
    assert_eq!(with_repeats.transcode_stats().dropped, 0);
}

fn headers(heard: &[Sent]) -> Vec<(u16, u32)> {
    heard.iter().map(|sent| (sent.0, sent.1)).collect()
}

/// The timestamps a listener sees are those of a stream with no repeats: the audio a packet adds
/// after its skipped repeats is stamped at its own time, packet timestamp plus the frames skipped,
/// not at the packet's (RFC 3550 §5.1: the timestamp is the sampling instant of the first octet).
#[test]
fn a_cross_codec_source_stamps_the_new_audio_after_the_skipped_repeats() {
    let frames = tone_stream(&amr_wb(104), 8);
    let mut with_repeats = cross_source_room();
    let mut without = cross_source_room();
    let heard = hear_headers(&mut with_repeats, 104, &redundant(&frames));
    let reference = hear_headers(&mut without, 104, &plain(&frames));
    for endpoint in [2, 3] {
        assert_eq!(
            headers(&heard[&endpoint]),
            headers(&reference[&endpoint]),
            "endpoint {endpoint}"
        );
        assert!(headers(&heard[&endpoint])
            .windows(2)
            .all(|pair| pair[1].1.wrapping_sub(pair[0].1) == 160));
    }
}

#[test]
fn a_room_codec_source_stamps_the_new_audio_after_the_skipped_repeats_for_a_cross_codec_listener() {
    let frames = tone_stream(&amr_wb(96), 8);
    let mut with_repeats = room_codec_source_room();
    let mut without = room_codec_source_room();
    let heard = hear_headers(&mut with_repeats, AMR_WB_PAYLOAD_TYPE, &redundant(&frames));
    let reference = hear_headers(&mut without, AMR_WB_PAYLOAD_TYPE, &plain(&frames));
    assert_eq!(headers(&heard[&3]), headers(&reference[&3]));
    assert!(headers(&heard[&3])
        .windows(2)
        .all(|pair| pair[1].1.wrapping_sub(pair[0].1) == 160));
}

/// 100 `[A]`, 101 `[A]` again, 102 `[B]`: the packet with nothing new is not sent, and the stream
/// the listener sees has no hole where it was, which would read as a loss that never happened.
fn suppressed_packet_stream(frames: &[Vec<u8>]) -> Vec<Sent> {
    vec![
        (100, BASE, frames[0].clone()),
        (101, BASE, frames[0].clone()),
        (102, BASE + 320, frames[1].clone()),
    ]
}

#[test]
fn a_cross_codec_source_packet_with_nothing_new_leaves_no_sequence_gap() {
    let frames = tone_stream(&amr_wb(104), 2);
    let mut room = cross_source_room();
    let heard = hear_headers(&mut room, 104, &suppressed_packet_stream(&frames));
    for endpoint in [2, 3] {
        let sequences: Vec<u16> = heard[&endpoint].iter().map(|sent| sent.0).collect();
        assert_eq!(sequences.len(), 2, "endpoint {endpoint}");
        assert_eq!(
            sequences[1],
            sequences[0].wrapping_add(1),
            "endpoint {endpoint}"
        );
    }
    assert_eq!(room.transcode_stats().concealed, 0);
}

#[test]
fn a_room_codec_source_packet_with_nothing_new_leaves_no_sequence_gap_for_a_cross_codec_listener() {
    let frames = tone_stream(&amr_wb(96), 2);
    let mut room = room_codec_source_room();
    let heard = hear_headers(
        &mut room,
        AMR_WB_PAYLOAD_TYPE,
        &suppressed_packet_stream(&frames),
    );
    let sequences: Vec<u16> = heard[&3].iter().map(|sent| sent.0).collect();
    assert_eq!(sequences.len(), 2);
    assert_eq!(sequences[1], sequences[0].wrapping_add(1));
    assert_eq!(room.transcode_stats().concealed, 0);
}
