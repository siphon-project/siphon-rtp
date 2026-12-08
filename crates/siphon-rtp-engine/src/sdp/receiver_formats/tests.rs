#![cfg(test)]
//! Renumbering a presented SDP to the numbers its receiver has agreed (RFC 3264 §8.3.2), table-driven.
//! The expected text is written out, never produced by the code under test.

use super::*;

/// An audio-only SDP body around `media`, the `m=audio` line and its attributes.
fn sdp(media: &str) -> String {
    format!("v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n{media}")
}

fn agreed(payload_type: u8, encoding: &str, clock_rate: u32) -> AgreedFormat {
    AgreedFormat {
        payload_type,
        encoding: encoding.into(),
        clock_rate,
        channels: 1,
    }
}

/// A caller's SDP: PCMU, PCMA and an event stream on 96.
fn caller() -> String {
    sdp(
        "m=audio 4000 RTP/AVP 0 8 96\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n\
         a=rtpmap:96 telephone-event/8000\r\na=fmtp:96 0-15\r\na=ptime:20\r\n",
    )
}

#[test]
fn an_empty_agreement_leaves_the_sdp_byte_identical() {
    let input = caller();
    let out = renumber_to_receiver(&input, &[]).unwrap();
    assert_eq!(out.sdp, input);
    assert!(out.changes.is_empty());
}

#[test]
fn an_agreement_on_the_same_numbers_is_an_identity_map() {
    let input = caller();
    let out = renumber_to_receiver(
        &input,
        &[
            agreed(0, "PCMU", 8000),
            agreed(8, "PCMA", 8000),
            agreed(96, "telephone-event", 8000),
        ],
    )
    .unwrap();
    assert_eq!(out.sdp, input, "nothing moved, so nothing is rewritten");
    assert!(out.changes.is_empty());
}

#[test]
fn a_telephone_event_on_96_is_presented_on_the_receivers_101() {
    let out = renumber_to_receiver(
        &caller(),
        &[
            agreed(0, "PCMU", 8000),
            agreed(101, "telephone-event", 8000),
        ],
    )
    .unwrap();
    let expected = sdp(
        "m=audio 4000 RTP/AVP 0 8 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n\
         a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\n",
    );
    assert_eq!(out.sdp, expected);
    assert_eq!(out.changes, [(96, 101)]);
}

#[test]
fn a_static_number_agreed_at_its_static_number_does_not_move() {
    // PCMU and PCMA sit on 0 and 8 in both dialogs; only the event moves.
    let out = renumber_to_receiver(
        &caller(),
        &[
            agreed(0, "PCMU", 8000),
            agreed(8, "PCMA", 8000),
            agreed(97, "telephone-event", 8000),
        ],
    )
    .unwrap();
    assert!(out.sdp.contains("m=audio 4000 RTP/AVP 0 8 97\r\n"));
    assert!(out.sdp.contains("a=rtpmap:0 PCMU/8000\r\n"));
    assert!(out.sdp.contains("a=rtpmap:8 PCMA/8000\r\n"));
    assert_eq!(out.changes, [(96, 97)]);
}

#[test]
fn a_static_number_the_receiver_never_agreed_keeps_its_number() {
    // The receiver agreed PCMU only; PCMA is new to it and static, so it stays on 8.
    let out = renumber_to_receiver(&caller(), &[agreed(0, "PCMU", 8000)]).unwrap();
    assert_eq!(out.sdp, caller());
    assert!(out.changes.is_empty());
}

#[test]
fn a_codec_new_to_the_receiver_that_collides_takes_a_free_number() {
    // The caller carries AMR-WB on 101 and its event on 96. The receiver agreed the event on 101 and
    // has never seen AMR-WB: the event takes 101, so AMR-WB cannot keep it and takes the lowest free
    // dynamic number, 96, which the event just left. The two swap in one pass.
    let input = sdp(
        "m=audio 4000 RTP/AVP 101 96\r\na=rtpmap:101 AMR-WB/16000\r\n\
         a=fmtp:101 mode-change-capability=2\r\na=rtpmap:96 telephone-event/8000\r\n",
    );
    let out = renumber_to_receiver(
        &input,
        &[
            agreed(0, "PCMU", 8000),
            agreed(101, "telephone-event", 8000),
        ],
    )
    .unwrap();
    let expected = sdp(
        "m=audio 4000 RTP/AVP 96 101\r\na=rtpmap:96 AMR-WB/16000\r\n\
         a=fmtp:96 mode-change-capability=2\r\na=rtpmap:101 telephone-event/8000\r\n",
    );
    assert_eq!(out.sdp, expected);
    assert_eq!(out.changes, [(101, 96), (96, 101)]);
}

#[test]
fn a_new_codec_avoids_every_agreed_number_not_only_the_ones_in_the_sdp() {
    // The receiver holds 96 and 97 for formats this SDP does not carry; AMR-WB collides on 101 and
    // must not be handed either of them.
    let input = sdp("m=audio 4000 RTP/AVP 101\r\na=rtpmap:101 AMR-WB/16000\r\n");
    let out = renumber_to_receiver(
        &input,
        &[
            agreed(96, "EVS", 16000),
            agreed(97, "AMR", 8000),
            agreed(101, "telephone-event", 8000),
        ],
    )
    .unwrap();
    assert!(out.sdp.contains("m=audio 4000 RTP/AVP 98\r\n"));
    assert!(out.sdp.contains("a=rtpmap:98 AMR-WB/16000\r\n"));
    assert_eq!(out.changes, [(101, 98)]);
}

#[test]
fn a_new_codec_keeps_its_number_when_the_receiver_does_not_hold_it() {
    let input =
        sdp("m=audio 4000 RTP/AVP 0 97\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:97 AMR-WB/16000\r\n");
    let out = renumber_to_receiver(&input, &[agreed(0, "PCMU", 8000)]).unwrap();
    assert_eq!(out.sdp, input);
    assert!(out.changes.is_empty());
}

#[test]
fn fmtp_and_rtcp_feedback_follow_their_payload_type() {
    let input = sdp(
        "m=audio 4000 RTP/AVPF 96 97\r\na=rtpmap:96 AMR-WB/16000\r\n\
         a=fmtp:96 octet-align=1;mode-set=2\r\na=rtcp-fb:96 nack\r\na=rtcp-fb:* ccm tmmbr\r\n\
         a=rtpmap:97 telephone-event/8000\r\na=fmtp:97 0-15\r\na=rtcp-fb:97 nack\r\n",
    );
    let out = renumber_to_receiver(
        &input,
        &[
            agreed(104, "amr-wb", 16000),
            agreed(105, "telephone-event", 8000),
        ],
    )
    .unwrap();
    let expected = sdp(
        "m=audio 4000 RTP/AVPF 104 105\r\na=rtpmap:104 AMR-WB/16000\r\n\
         a=fmtp:104 octet-align=1;mode-set=2\r\na=rtcp-fb:104 nack\r\na=rtcp-fb:* ccm tmmbr\r\n\
         a=rtpmap:105 telephone-event/8000\r\na=fmtp:105 0-15\r\na=rtcp-fb:105 nack\r\n",
    );
    assert_eq!(out.sdp, expected);
    assert_eq!(out.changes, [(96, 104), (97, 105)]);
}

#[test]
fn a_telephone_event_is_matched_per_clock_rate() {
    let input = sdp(
        "m=audio 4000 RTP/AVP 96 97 98 99\r\na=rtpmap:96 AMR-WB/16000\r\n\
         a=rtpmap:97 AMR/8000\r\na=rtpmap:98 telephone-event/16000\r\n\
         a=rtpmap:99 telephone-event/8000\r\n",
    );
    let out = renumber_to_receiver(
        &input,
        &[
            agreed(96, "AMR-WB", 16000),
            agreed(97, "AMR", 8000),
            agreed(100, "telephone-event", 8000),
            agreed(101, "telephone-event", 16000),
        ],
    )
    .unwrap();
    assert!(out.sdp.contains("m=audio 4000 RTP/AVP 96 97 101 100\r\n"));
    assert!(out.sdp.contains("a=rtpmap:101 telephone-event/16000\r\n"));
    assert!(out.sdp.contains("a=rtpmap:100 telephone-event/8000\r\n"));
    assert_eq!(out.changes, [(98, 101), (99, 100)]);
}

#[test]
fn two_formats_of_one_name_take_the_receivers_numbers_in_order() {
    // The octet-aligned and bandwidth-efficient twins of AMR-WB share an encoding name.
    let input = sdp("m=audio 4000 RTP/AVP 96 97\r\na=rtpmap:96 AMR-WB/16000\r\n\
         a=fmtp:96 octet-align=0\r\na=rtpmap:97 AMR-WB/16000\r\na=fmtp:97 octet-align=1\r\n");
    let out = renumber_to_receiver(
        &input,
        &[agreed(110, "AMR-WB", 16000), agreed(111, "AMR-WB", 16000)],
    )
    .unwrap();
    assert!(out.sdp.contains("m=audio 4000 RTP/AVP 110 111\r\n"));
    assert!(out.sdp.contains("a=fmtp:110 octet-align=0\r\n"));
    assert!(out.sdp.contains("a=fmtp:111 octet-align=1\r\n"));
}

#[test]
fn the_channel_count_tells_formats_apart() {
    let input = sdp("m=audio 4000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\n");
    let mono = AgreedFormat {
        channels: 1,
        ..agreed(100, "opus", 48000)
    };
    let stereo = AgreedFormat {
        channels: 2,
        ..agreed(102, "opus", 48000)
    };
    let out = renumber_to_receiver(&input, &[mono, stereo]).unwrap();
    assert!(out.sdp.contains("m=audio 4000 RTP/AVP 102\r\n"));
    assert!(out.sdp.contains("a=rtpmap:102 opus/48000/2\r\n"));
}

#[test]
fn only_the_first_audio_section_and_its_own_attributes_are_touched() {
    let input = sdp(
        "m=audio 4000 RTP/AVP 96\r\na=rtpmap:96 telephone-event/8000\r\n\
         m=audio 4002 RTP/AVP 96\r\na=rtpmap:96 telephone-event/8000\r\n\
         m=video 4004 RTP/AVP 96\r\na=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack\r\n",
    );
    let out = renumber_to_receiver(&input, &[agreed(101, "telephone-event", 8000)]).unwrap();
    let expected = sdp(
        "m=audio 4000 RTP/AVP 101\r\na=rtpmap:101 telephone-event/8000\r\n\
         m=audio 4002 RTP/AVP 96\r\na=rtpmap:96 telephone-event/8000\r\n\
         m=video 4004 RTP/AVP 96\r\na=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack\r\n",
    );
    assert_eq!(out.sdp, expected);
}

#[test]
fn bare_line_feeds_and_a_missing_final_newline_survive() {
    let input = "v=0\no=- 1 1 IN IP4 192.0.2.10\ns=-\nc=IN IP4 192.0.2.10\nt=0 0\n\
                 m=audio 4000 RTP/AVP 96\na=rtpmap:96 telephone-event/8000\na=fmtp:96 0-15";
    let out = renumber_to_receiver(input, &[agreed(101, "telephone-event", 8000)]).unwrap();
    let expected = "v=0\no=- 1 1 IN IP4 192.0.2.10\ns=-\nc=IN IP4 192.0.2.10\nt=0 0\n\
                    m=audio 4000 RTP/AVP 101\na=rtpmap:101 telephone-event/8000\na=fmtp:101 0-15";
    assert_eq!(out.sdp, expected);
}

#[test]
fn an_sdp_without_audio_is_returned_as_it_is() {
    let input = sdp("m=video 4004 RTP/AVP 96\r\na=rtpmap:96 VP8/90000\r\n");
    let out = renumber_to_receiver(&input, &[agreed(101, "telephone-event", 8000)]).unwrap();
    assert_eq!(out.sdp, input);
}

#[test]
fn a_receiver_table_that_is_not_one_is_refused() {
    let result = renumber_to_receiver(&caller(), &[agreed(200, "PCMU", 8000)]);
    assert!(matches!(result, Err(SdpError::ReceiverFormats(_))));
}

#[test]
fn a_colliding_format_with_no_dynamic_number_left_is_refused_not_duplicated() {
    // The receiver holds every dynamic number, so a format it never saw has nowhere to go.
    let table: Vec<AgreedFormat> = (96..=127)
        .map(|number| agreed(number, &format!("X-{number}"), 8000))
        .collect();
    let input = sdp("m=audio 4000 RTP/AVP 100\r\na=rtpmap:100 AMR-WB/16000\r\n");
    assert_eq!(
        renumber_to_receiver(&input, &table),
        Err(SdpError::NoFreePayloadType)
    );
}
