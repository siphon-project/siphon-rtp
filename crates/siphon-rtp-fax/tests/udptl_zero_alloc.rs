//! The T.38 receive and send paths run once per UDPTL datagram of a fax call, so they must do **zero
//! per-datagram heap allocation** (a performance invariant): decoding borrows from the datagram, the
//! receiver delivers slices of it, the HDLC assembler fills the one buffer it allocated up front, the
//! T.30 parsers borrow from the frame, and the sender reuses its redundancy history buffers once they
//! have grown to the largest IFP packet sent. A counting global allocator proves a tight loop over
//! both paths allocates nothing after warm-up. Mirrors the dsp crate's `tone_detect_zero_alloc`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use siphon_rtp_fax::t30::{FcdFrame, Fcf, Frame};
use siphon_rtp_fax::{
    DataField, DataRate, FieldType, HdlcAssembler, HdlcEvent, IfpPacket, MessageType, Syntax,
    UdptlPacket, UdptlReceiver, UdptlSender,
};

/// A pass-through allocator that counts allocations, so a test can assert a hot loop made none.
struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    // Only the measuring thread arms counting, so the libtest harness's own background allocations
    // never land in the window. `const`-initialised so reading it in `alloc` never allocates.
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: every call delegates straight to the system allocator; we only bump a relaxed counter, and
// only when the current thread has armed counting.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.with(Cell::get) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

#[test]
fn receive_and_send_paths_make_no_heap_allocation() {
    // An ECM FCD frame: address, control, FCF, frame number 0, then 252 octets of T.4 data.
    let mut frame = [0x5au8; 256];
    frame[..4].copy_from_slice(&[0xFF, 0xC0, 0x60, 0x00]);
    let fields = [
        DataField {
            field_type: FieldType::HdlcData,
            data: Some(&frame),
        },
        DataField {
            field_type: FieldType::HdlcFcsOk,
            data: None,
        },
    ];
    let mut ifp = Vec::with_capacity(512);
    let mut datagram = Vec::with_capacity(1500);
    let mut sender = UdptlSender::new(2, 1400);
    let mut receiver = UdptlReceiver::new();
    let mut assembler = HdlcAssembler::new();
    let mut octets = 0usize;

    let round = |sender: &mut UdptlSender,
                 receiver: &mut UdptlReceiver,
                 assembler: &mut HdlcAssembler,
                 ifp: &mut Vec<u8>,
                 datagram: &mut Vec<u8>,
                 drop_this_one: bool| {
        ifp.clear();
        datagram.clear();
        IfpPacket::encode(
            MessageType::Data(DataRate::V17At14400),
            &fields,
            Syntax::Syntax2002,
            ifp,
        )
        .expect("encodes");
        sender.encode(ifp, datagram).expect("encodes");
        // Every third datagram is "lost", so the recovery path runs inside the window too.
        if drop_this_one {
            return 0;
        }
        let packet = UdptlPacket::decode(datagram).expect("decodes");
        let mut seen = 0;
        receiver.receive(&packet, |_, primary| {
            let decoded = IfpPacket::decode(primary, Syntax::Syntax2002).expect("decodes");
            for field in decoded.fields() {
                if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                    let frame = Frame::parse(octets).expect("parses");
                    assert_eq!(frame.fcf, Fcf::Fcd);
                    seen += FcdFrame::parse(frame.fif).expect("parses").data.len();
                }
            }
        });
        seen
    };

    // Warm up: the sender's history buffers grow to the IFP size here, once.
    for index in 0..8 {
        octets += round(
            &mut sender,
            &mut receiver,
            &mut assembler,
            &mut ifp,
            &mut datagram,
            index % 3 == 2,
        );
    }

    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for index in 0..3000 {
        octets += round(
            &mut sender,
            &mut receiver,
            &mut assembler,
            &mut ifp,
            &mut datagram,
            index % 3 == 2,
        );
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));

    assert!(octets > 0, "the loop delivered data");
    assert_eq!(
        after,
        before,
        "the T.38 and T.30 receive paths allocated {} times across 3000 datagrams (must be zero)",
        after - before
    );
}
