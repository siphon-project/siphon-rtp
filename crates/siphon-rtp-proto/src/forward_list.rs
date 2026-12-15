//! The answer to [`Command::ForwardList`](crate::Command::ForwardList): the forwarding rooms and
//! seats of the calling controller.

use serde::{Deserialize, Serialize};

/// One forwarding room in a [`CmdResult::ForwardList`](crate::CmdResult::ForwardList) answer: the seats of the calling client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardListRoom {
    /// The room's id.
    pub conference_id: String,
    /// The seats of the calling client in this room.
    pub seats: Vec<ForwardListSeat>,
}

/// One seat in a [`ForwardListRoom`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardListSeat {
    /// The seat's `from_tag`.
    pub from_tag: String,
    /// The seat was offered (`forward_offer`) and has not been answered yet.
    pub pending: bool,
    /// Whole seconds since the seat last received anything (RTP, RTCP or floor control), the
    /// quantity `forward_seat_inactive` measures; for a pending seat, since it was offered.
    pub idle_secs: u64,
}
