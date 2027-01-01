//! Criterion perf gate for the SRTP/SRTCP per-packet hot path. `cargo bench -p siphon-rtp-srtp`.
//!
//! This is the per-channel relay cost a *secure* leg pays that a plaintext leg does not: AES-CM
//! encrypt of the payload + HMAC-SHA1-80 over `header || ciphertext || ROC` (RFC 3711 §3.3, §4).
//! Output buffers are caller-owned and reused across iterations — the protect/unprotect path must
//! not allocate per packet, so the bench pre-sizes `out` and never lets it regrow.
//!
//! Benched paths:
//!   - `srtp_protect_160` / `srtp_unprotect_160` — one G.711 frame (12-byte header + 160-byte
//!     payload, 20 ms @ 8 kHz): the dominant cost, run at 50 packets/s per stream per direction.
//!     `protect` also runs the send-window check that refuses a repeated (SSRC, index) (RFC 3711 §9.1), so
//!     each iteration carries a fresh sequence number; measured +3 % against the unchecked sender.
//!   - `srtp_unprotect_160_mki` — the same frame from a peer whose key signalled a 4-byte MKI
//!     (RFC 3711 §3.1): the extra cost is locating and comparing the field ahead of the tag.
//!   - `srtcp_protect` / `srtcp_unprotect` — a compound RTCP SR (RFC 3711 §3.4): explicit index,
//!     8-byte header in the clear; runs at RTCP rate, not media rate, but on the same datapath.
//!   - `srtcp_gcm_protect` / `srtcp_gcm_unprotect` — the same SR under `AEAD_AES_128_GCM`
//!     (RFC 7714 §9, MCPTT floor control): encrypted form, 4-octet MKI.
//!   - `secure_leg_protect_rtp` / `secure_leg_unprotect_rtp` — the full leg path incl. the RFC 5761
//!     RTP/RTCP demux dispatch, i.e. what the bridge adapter actually calls per packet.
//!   - `srtp_authenticates_160` / `srtp_authenticates_160_forged` — the read-only check a later ICE
//!     nomination's probe costs on a keyed leg (replay window and HMAC on a copy of the stream state,
//!     nothing decrypted or recorded): what a probe from a proposed source spends, authentic or not,
//!     at most `ICE_MOVE_PROBES_PER_PROPOSAL` times per proposal.
//!   - `srtp_context_new` — per-leg key setup (three RFC 3711 §4.3 KDF derives); call-setup cost,
//!     not per-packet, but tracked so a KDF regression can't hide behind the media benches.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_srtp::leg::SecureLeg;
use siphon_rtp_srtp::sdes::{Mki, SrtpKeyMaterial};
use siphon_rtp_srtp::srtcp::SrtcpContext;
use siphon_rtp_srtp::srtcp_gcm::{FloorMasterKey, SendIndex, SrtcpGcmContext};
use siphon_rtp_srtp::{kdf::MASTER_SALT_LEN, SrtpContext, MASTER_KEY_LEN};

/// A test master key (`0x11` repeated) — fixed, not subscriber data.
const MASTER_KEY: [u8; MASTER_KEY_LEN] = [0x11; MASTER_KEY_LEN];
/// A test master salt (`0x22` repeated).
const MASTER_SALT: [u8; MASTER_SALT_LEN] = [0x22; MASTER_SALT_LEN];

/// Ring length for the unprotect benches. Anti-replay (RFC 3711 §3.3.2) rejects a re-delivered index,
/// so an unprotect bench can't re-decrypt one sealed packet forever. Instead we seal a ring of
/// consecutively-sequenced packets and unprotect them in order (a monotone index stream the replay
/// window slides over — never a replay), resetting the receiver once per cycle so the ring repeats.
/// 128 stays comfortably L1-resident (~23 KB) and puts the once-per-cycle key setup well under 1 % of
/// the timed cost. NOTE: this restructure means the three unprotect benches must be re-baselined
/// against their pre-anti-replay numbers.
const RING_LEN: usize = 128;

fn srtp_context() -> SrtpContext {
    SrtpContext::new(&MASTER_KEY, &MASTER_SALT)
}

fn srtcp_context() -> SrtcpContext {
    SrtcpContext::new(&MASTER_KEY, &MASTER_SALT)
}

/// A G.711 µ-law RTP packet: 12-byte header (V2, PT0, given seq/SSRC) + 160-byte payload.
fn rtp_packet(seq: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // timestamp
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0xABu8; 160]);
    packet
}

/// A compound RTCP sender report: V2, PT=200 (SR), 4-byte header + sender SSRC + 20-byte sender info.
fn rtcp_packet(ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 200, 0x00, 0x06];
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0x5Au8; 20]); // NTP/RTP timestamps + packet/octet counts
    packet
}

fn bench_srtp(criterion: &mut Criterion) {
    let plain = rtp_packet(0x1234, 0x0102_0304);

    criterion.bench_function("srtp_protect_160", |bencher| {
        let mut context = srtp_context();
        let mut out = Vec::with_capacity(256);
        // A fresh sequence number per packet: the sender refuses an index it has already sent
        // (RFC 3711 §9.1), so a repeated packet would time the refusal. The increment is in the
        // measurement on purpose; it is two bytes.
        let mut packet = plain.clone();
        let mut sequence = 0x1234u16;
        bencher.iter(|| {
            sequence = sequence.wrapping_add(1);
            packet[2..4].copy_from_slice(&sequence.to_be_bytes());
            context
                .protect(black_box(&packet), &mut out)
                .expect("protect");
            black_box(out.len())
        });
    });

    criterion.bench_function("srtp_unprotect_160", |bencher| {
        // A monotone ring of sealed packets (see RING_LEN): the timed body is a single steady-state
        // unprotect; the receiver is reset once per cycle so no index is ever replayed.
        let mut sender = srtp_context();
        let ring: Vec<Vec<u8>> = (0..RING_LEN)
            .map(|seq| {
                let mut sealed = Vec::with_capacity(256);
                sender
                    .protect(&rtp_packet(seq as u16, 0x0102_0304), &mut sealed)
                    .expect("seed protect");
                sealed
            })
            .collect();
        let mut receiver = srtp_context();
        let mut out = Vec::with_capacity(256);
        let mut index = 0usize;
        bencher.iter(|| {
            if index == 0 {
                receiver = srtp_context(); // fresh replay window so the ring repeats
            }
            receiver
                .unprotect(black_box(&ring[index]), &mut out)
                .expect("unprotect");
            index = if index + 1 == RING_LEN { 0 } else { index + 1 };
            black_box(out.len())
        });
    });

    criterion.bench_function("srtp_unprotect_160_mki", |bencher| {
        let key = SrtpKeyMaterial {
            master_key: MASTER_KEY,
            master_salt: MASTER_SALT,
            mki: Some(Mki::new(1, 4).expect("mki")),
        };
        let mut sender = SrtpContext::from_key_material(&key);
        let ring: Vec<Vec<u8>> = (0..RING_LEN)
            .map(|seq| {
                let mut sealed = Vec::with_capacity(256);
                sender
                    .protect(&rtp_packet(seq as u16, 0x0102_0304), &mut sealed)
                    .expect("seed protect");
                sealed
            })
            .collect();
        let mut receiver = SrtpContext::from_key_material(&key);
        let mut out = Vec::with_capacity(256);
        let mut index = 0usize;
        bencher.iter(|| {
            if index == 0 {
                receiver = SrtpContext::from_key_material(&key);
            }
            receiver
                .unprotect(black_box(&ring[index]), &mut out)
                .expect("unprotect");
            index = if index + 1 == RING_LEN { 0 } else { index + 1 };
            black_box(out.len())
        });
    });
}

fn bench_authenticates(criterion: &mut Criterion) {
    let mut sender = srtp_context();
    let mut sealed = Vec::with_capacity(256);
    sender
        .protect(&rtp_packet(0x1234, 0x0102_0304), &mut sealed)
        .expect("protect");
    let mut forged = sealed.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0x01;
    // Nothing is recorded, so the one sealed packet can be checked again and again.
    let receiver = srtp_context();
    assert!(receiver.authenticates(&sealed));
    assert!(!receiver.authenticates(&forged));
    criterion.bench_function("srtp_authenticates_160", |bencher| {
        bencher.iter(|| black_box(receiver.authenticates(black_box(&sealed))));
    });
    criterion.bench_function("srtp_authenticates_160_forged", |bencher| {
        bencher.iter(|| black_box(receiver.authenticates(black_box(&forged))));
    });
}

fn bench_srtcp(criterion: &mut Criterion) {
    let plain = rtcp_packet(0x0A0B_0C0D);

    criterion.bench_function("srtcp_protect", |bencher| {
        let mut context = srtcp_context();
        let mut out = Vec::with_capacity(256);
        bencher.iter(|| {
            context
                .protect(black_box(&plain), &mut out)
                .expect("protect");
            black_box(out.len())
        });
    });

    criterion.bench_function("srtcp_unprotect", |bencher| {
        // A monotone ring of sealed SRTCP packets (the sender's index auto-increments); the receiver
        // is reset once per cycle so no explicit SRTCP index is ever replayed.
        let mut sender = srtcp_context();
        let ring: Vec<Vec<u8>> = (0..RING_LEN)
            .map(|_| {
                let mut sealed = Vec::with_capacity(256);
                sender.protect(&plain, &mut sealed).expect("seed protect");
                sealed
            })
            .collect();
        let mut receiver = srtcp_context();
        let mut out = Vec::with_capacity(256);
        let mut index = 0usize;
        bencher.iter(|| {
            if index == 0 {
                receiver = srtcp_context(); // fresh replay window so the ring repeats
            }
            receiver
                .unprotect(black_box(&ring[index]), &mut out)
                .expect("unprotect");
            index = if index + 1 == RING_LEN { 0 } else { index + 1 };
            black_box(out.len())
        });
    });
}

fn bench_secure_leg(criterion: &mut Criterion) {
    let local = SrtpKeyMaterial::from_inline_bytes(&[0xAA; 30]).expect("30 bytes");
    let remote = SrtpKeyMaterial::from_inline_bytes(&[0xBB; 30]).expect("30 bytes");
    let plain = rtp_packet(0x2000, 0x1111_1111);

    criterion.bench_function("secure_leg_protect_rtp", |bencher| {
        let mut leg = SecureLeg::new(&local, &remote);
        let mut out = Vec::with_capacity(256);
        let mut packet = plain.clone();
        let mut sequence = 0x2000u16;
        bencher.iter(|| {
            sequence = sequence.wrapping_add(1);
            packet[2..4].copy_from_slice(&sequence.to_be_bytes());
            let kind = leg.protect(black_box(&packet), &mut out).expect("protect");
            black_box(kind)
        });
    });

    criterion.bench_function("secure_leg_unprotect_rtp", |bencher| {
        // The peer encrypts inbound media with the remote key; the leg decrypts it with the same. Same
        // replay-safe monotone ring as the SRTP bench, resetting the whole leg once per cycle.
        let mut peer = SrtpContext::from_key_material(&remote);
        let ring: Vec<Vec<u8>> = (0..RING_LEN)
            .map(|seq| {
                let mut sealed = Vec::with_capacity(256);
                peer.protect(&rtp_packet(seq as u16, 0x1111_1111), &mut sealed)
                    .expect("seed protect");
                sealed
            })
            .collect();
        let mut leg = SecureLeg::new(&local, &remote);
        let mut out = Vec::with_capacity(256);
        let mut index = 0usize;
        bencher.iter(|| {
            if index == 0 {
                leg = SecureLeg::new(&local, &remote); // fresh replay window so the ring repeats
            }
            let kind = leg
                .unprotect(black_box(&ring[index]), &mut out)
                .expect("unprotect");
            index = if index + 1 == RING_LEN { 0 } else { index + 1 };
            black_box(kind)
        });
    });
}

/// The per-packet cost a **transcrypt** bridge pays: one `unprotect` under the sending party's leg
/// followed by one `protect` under the receiving party's, which is what a call between two SDES
/// parties runs for every datagram in each direction. Benched as the pair rather than inferred from
/// the two one-sided numbers, so the intermediate buffer handling is inside the measurement.
fn bench_transcrypt(criterion: &mut Criterion) {
    let (a_local, a_remote) = (
        SrtpKeyMaterial::from_inline_bytes(&[0xA1; 30]).expect("30 bytes"),
        SrtpKeyMaterial::from_inline_bytes(&[0xA2; 30]).expect("30 bytes"),
    );
    let (b_local, b_remote) = (
        SrtpKeyMaterial::from_inline_bytes(&[0xB1; 30]).expect("30 bytes"),
        SrtpKeyMaterial::from_inline_bytes(&[0xB2; 30]).expect("30 bytes"),
    );

    criterion.bench_function("secure_leg_transcrypt_rtp", |bencher| {
        // Party A seals into the same replay-safe monotone ring the unprotect benches use; the
        // engine then decrypts with A's leg and re-encrypts with B's.
        let mut peer = SrtpContext::from_key_material(&a_remote);
        let ring: Vec<Vec<u8>> = (0..RING_LEN)
            .map(|seq| {
                let mut sealed = Vec::with_capacity(256);
                peer.protect(&rtp_packet(seq as u16, 0x1111_1111), &mut sealed)
                    .expect("seed protect");
                sealed
            })
            .collect();
        let mut near = SecureLeg::new(&a_local, &a_remote);
        let mut far = SecureLeg::new(&b_local, &b_remote);
        let mut plain = Vec::with_capacity(256);
        let mut sealed = Vec::with_capacity(256);
        let mut index = 0usize;
        bencher.iter(|| {
            if index == 0 {
                near = SecureLeg::new(&a_local, &a_remote); // fresh replay window so the ring repeats
                far = SecureLeg::new(&b_local, &b_remote); // and a fresh send window, for the same
            }
            near.unprotect(black_box(&ring[index]), &mut plain)
                .expect("ingress decrypt");
            let kind = far.protect(&plain, &mut sealed).expect("egress encrypt");
            index = if index + 1 == RING_LEN { 0 } else { index + 1 };
            black_box(kind)
        });
    });
}

fn bench_setup(criterion: &mut Criterion) {
    criterion.bench_function("srtp_context_new", |bencher| {
        bencher.iter(|| {
            let context = SrtpContext::new(black_box(&MASTER_KEY), black_box(&MASTER_SALT));
            black_box(context)
        });
    });
}

/// A floor-control GCM key (RFC 7714 SRTCP, 4-octet MKI): fixed test material, not subscriber data.
fn gcm_key() -> FloorMasterKey {
    FloorMasterKey {
        mki: 0x0000_0001,
        master_key: MASTER_KEY,
        master_salt: MASTER_SALT,
    }
}

fn bench_srtcp_gcm(criterion: &mut Criterion) {
    let plain = rtcp_packet(0x0A0B_0C0D);

    criterion.bench_function("srtcp_gcm_protect", |bencher| {
        let mut context = SrtcpGcmContext::new(&[gcm_key()]).expect("context");
        let mut out = Vec::with_capacity(256);
        bencher.iter(|| {
            context
                .protect(black_box(&plain), true, &mut out)
                .expect("protect");
            black_box(out.len())
        });
    });

    // The engine-wide ledger counter every send draws its index from: an atomic load and an add.
    criterion.bench_function("srtcp_gcm_send_index_take", |bencher| {
        let counter = SendIndex::new();
        bencher.iter(|| black_box(counter.take()));
    });

    // The same with a lease (after the controller took a ledger checkpoint): the limit is the one load
    // the take reads either way, so a lease should cost nothing extra.
    criterion.bench_function("srtcp_gcm_send_index_take_leased", |bencher| {
        let counter = SendIndex::new();
        counter.lease_to(1 << 30);
        bencher.iter(|| black_box(counter.take()));
    });

    criterion.bench_function("srtcp_gcm_protect_leased", |bencher| {
        let shared = SendIndex::new();
        shared.lease_to(1 << 30);
        let mut context =
            SrtcpGcmContext::with_counters(&[gcm_key()], |_| shared.clone()).expect("context");
        let mut out = Vec::with_capacity(256);
        bencher.iter(|| {
            context
                .protect(black_box(&plain), true, &mut out)
                .expect("protect");
            black_box(out.len())
        });
    });

    criterion.bench_function("srtcp_gcm_unprotect", |bencher| {
        // Same monotone-ring shape as `srtcp_unprotect`: the replay window never sees a repeat.
        let mut sender = SrtcpGcmContext::new(&[gcm_key()]).expect("context");
        let ring: Vec<Vec<u8>> = (0..RING_LEN)
            .map(|_| {
                let mut sealed = Vec::with_capacity(256);
                sender
                    .protect(&plain, true, &mut sealed)
                    .expect("seed protect");
                sealed
            })
            .collect();
        let mut receiver = SrtcpGcmContext::new(&[gcm_key()]).expect("context");
        let mut out = Vec::with_capacity(256);
        let mut index = 0usize;
        bencher.iter(|| {
            if index == 0 {
                receiver = SrtcpGcmContext::new(&[gcm_key()]).expect("context");
            }
            receiver
                .unprotect(black_box(&ring[index]), &mut out)
                .expect("unprotect");
            index = if index + 1 == RING_LEN { 0 } else { index + 1 };
            black_box(out.len())
        });
    });
}

criterion_group!(
    benches,
    bench_srtp,
    bench_authenticates,
    bench_srtcp,
    bench_srtcp_gcm,
    bench_secure_leg,
    bench_transcrypt,
    bench_setup
);
criterion_main!(benches);
