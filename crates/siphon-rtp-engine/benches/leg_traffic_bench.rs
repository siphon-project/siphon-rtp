//! Criterion perf gate for the **counting of a borrowing leg's media**: what the media actor of a phone
//! call on a data-only association adds per packet, to the packet it receives and to the one it sends.
//!
//! The actor compares the datagram's endpoint with the borrowed one, then adds to atomic counters
//! (`LegTraffic`): no allocation, no lock. A call that borrows nothing pays the `None` check alone.
//!
//! - `not_borrowing` - the check an ordinary call pays per packet.
//! - `borrowing_receive_and_send` - one datagram counted in and one counted out, as the leg's media
//!   crosses the actor in each direction.
//!
//! `cargo bench -p siphon-rtp --bench leg_traffic_bench`.

use std::sync::Arc;

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_datapath::EndpointId;
use siphon_rtp_engine::leg_traffic::LegTraffic;

fn counting(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("borrowed_leg_counting");
    let none: Option<(EndpointId, Arc<LegTraffic>)> = None;
    group.bench_function("not_borrowing", |bencher| {
        bencher.iter(|| {
            black_box(
                black_box(&none)
                    .as_ref()
                    .is_some_and(|(endpoint, _)| endpoint.0 == 7),
            )
        });
    });
    let traffic = Arc::new(LegTraffic::default());
    group.bench_function("borrowing_receive_and_send", |bencher| {
        bencher.iter(|| {
            let traffic = black_box(&traffic);
            traffic.count_in(black_box(182));
            traffic.count_accepted();
            traffic.count_out(black_box(182));
        });
    });
    group.finish();
}

criterion_group!(benches, counting);
criterion_main!(benches);
