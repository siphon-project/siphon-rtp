//! How each party of a secure call is keyed.
//!
//! The hold, the release, a re-offer answered while held and a conference seat all need to know, per
//! party, whether the engine keys it at all, with SDES keys exchanged in the SDP (RFC 4568), or with
//! a DTLS-SRTP association it terminates on that party's leg (RFC 5764 §4.1). They read it here, from
//! one table, instead of each asking "is the DTLS party A?". Nothing below assumes a call has at most
//! one DTLS party: a call keyed by DTLS on both legs holds two associations, each on its own leg's
//! endpoint, each judged against the certificate its own peer presents (RFC 8842 §3.1), and each
//! keying the actor's directions for its own party.

use std::sync::{Arc, Mutex};

use siphon_rtp_datapath::{Datapath, EndpointId};
use siphon_rtp_srtp::leg::SecureLeg;

use crate::dtls_bridge::KeyedParty;
use crate::media_pipeline::MediaControl;
use crate::sdp::Fingerprint;

use super::super::{Engine, Party, PipelineKind};

/// How the engine keys one party's SRTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::engine) enum Keying {
    /// Plain RTP: the engine holds no key for this party.
    Plain,
    /// SDES-SRTP: the keys were exchanged in the SDP (RFC 4568).
    Sdes,
    /// DTLS-SRTP: the keys come from an association the engine terminates on the party's leg
    /// (RFC 5764 §4.2).
    Dtls,
}

impl Keying {
    /// One leg's keying from what its call records: SDES keys the engine holds for it (`sdes`), and
    /// whether its party is keyed by a DTLS handshake the engine terminates (`dtls`), which is what
    /// moves the leg's keys whenever it is set.
    pub(in crate::engine) fn of_leg(sdes: bool, dtls: bool) -> Self {
        if dtls {
            Self::Dtls
        } else if sdes {
            Self::Sdes
        } else {
            Self::Plain
        }
    }

    pub(in crate::engine) fn is_dtls(self) -> bool {
        self == Self::Dtls
    }

    pub(in crate::engine) fn is_secure(self) -> bool {
        self != Self::Plain
    }
}

/// How the engine keys each of a call's two parties: A (near) and B (far).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::engine) struct PartyKeying {
    pub(in crate::engine) near: Keying,
    pub(in crate::engine) far: Keying,
}

impl PartyKeying {
    pub(in crate::engine) fn of(self, party: Party) -> Keying {
        match party {
            Party::Near => self.near,
            Party::Far => self.far,
        }
    }

    /// The parties keyed by a DTLS association, A first.
    pub(in crate::engine) fn dtls_parties(self) -> impl Iterator<Item = Party> {
        [Party::Near, Party::Far]
            .into_iter()
            .filter(move |party| self.of(*party).is_dtls())
    }

    /// The DTLS party of a call that has exactly one association: the shape of a one-association
    /// bridge, whose other side is plain or SDES. `None` with no association or with two.
    pub(in crate::engine) fn sole_dtls_party(self) -> Option<Party> {
        let mut parties = self.dtls_parties();
        let party = parties.next()?;
        parties.next().is_none().then_some(party)
    }

    /// The party across a one-association call's DTLS party, when the engine keys it by SDES: the
    /// transcrypted kinds, whose SDES leg moves with the call's media whole (RFC 3711 §3.3.1).
    pub(in crate::engine) fn sdes_peer_of_dtls(self) -> Option<Party> {
        let peer = self.sole_dtls_party()?.other();
        (self.of(peer) == Keying::Sdes).then_some(peer)
    }
}

impl PipelineKind {
    /// How a secure kind keys each party; `None` for a kind on which the engine keys no one (a plain
    /// relay or transcode, a WebSocket takeover, a seat, a data-only call). A crypto bridge and its
    /// held twin key the parties alike: holding moves the legs, it never re-keys them.
    pub(in crate::engine) fn party_keying(self) -> Option<PartyKeying> {
        use Keying::{Dtls, Plain, Sdes};
        let (near, far) = match self {
            Self::Srtp | Self::SrtpMedia => (Plain, Sdes),
            Self::SrtpOfferer | Self::SrtpOffererMedia => (Sdes, Plain),
            Self::SrtpTranscrypt | Self::SrtpTranscryptMedia => (Sdes, Sdes),
            Self::Dtls | Self::DtlsMedia => (Plain, Dtls),
            Self::DtlsOfferer | Self::DtlsOffererMedia => (Dtls, Plain),
            Self::DtlsOffererTranscrypt | Self::DtlsOffererTranscryptMedia => (Dtls, Sdes),
            Self::DtlsTranscrypt | Self::DtlsTranscryptMedia => (Sdes, Dtls),
            // One association per leg, each keyed against its own party's certificate.
            Self::DtlsBoth | Self::DtlsBothMedia => (Dtls, Dtls),
            Self::Passthrough
            | Self::Media
            | Self::Ws
            | Self::Seated
            | Self::DataOnly
            | Self::Joined
            | Self::Lent => return None,
        };
        Some(PartyKeying { near, far })
    }
}

impl Party {
    pub(in crate::engine) fn other(self) -> Self {
        match self {
            Self::Near => Self::Far,
            Self::Far => Self::Near,
        }
    }

    /// The side of the actor a DTLS key delivered for this party keys.
    pub(in crate::engine) fn keyed_party(self) -> KeyedParty {
        match self {
            Self::Near => KeyedParty::Caller,
            Self::Far => KeyedParty::Callee,
        }
    }

    /// The control that hands this party's DTLS-derived leg to the actor, which opens the party's
    /// directions once their other leg is keyed too (RFC 5764 §4.2).
    pub(in crate::engine) fn attach_dtls_leg(self, leg: Arc<Mutex<SecureLeg>>) -> MediaControl {
        match self {
            Self::Near => MediaControl::AttachCallerSecureLeg { leg },
            Self::Far => MediaControl::AttachSecureLeg { leg },
        }
    }
}

/// What an answer presents: B's fingerprint (the answer's own) and A's (the one the call's near DTLS
/// keying holds), as the answer passes them.
pub(in crate::engine) type Presented<'a> = (Option<&'a Fingerprint>, Option<&'a Fingerprint>);

/// One DTLS party of a call, resolved against its legs.
#[derive(Clone, Copy, Debug)]
pub(in crate::engine) struct DtlsParty<'a> {
    pub(in crate::engine) party: Party,
    /// The endpoint the party's association runs on: its own leg's RTP endpoint.
    pub(in crate::engine) endpoint: EndpointId,
    /// The certificate fingerprint the answer presents for this party, when it presents one.
    pub(in crate::engine) presented: Option<&'a Fingerprint>,
}

/// Each DTLS party of a call keyed as `keying`, on `(near, far)` RTP endpoints, with the fingerprint
/// the answer presents for it.
pub(in crate::engine) fn dtls_parties(
    keying: PartyKeying,
    (near, far): (EndpointId, EndpointId),
    (from_b, from_a): Presented<'_>,
) -> impl Iterator<Item = DtlsParty<'_>> {
    keying.dtls_parties().map(move |party| match party {
        Party::Near => DtlsParty {
            party,
            endpoint: near,
            presented: from_a,
        },
        Party::Far => DtlsParty {
            party,
            endpoint: far,
            presented: from_b,
        },
    })
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Whether any DTLS party of a call keyed as `keying` is presented a certificate other than the
    /// one its association authenticated: RFC 8842 §3.1 makes that a new association, which a call
    /// held in the actor cannot keep. Each party is judged on its own leg, against its own peer.
    pub(in crate::engine) fn dtls_rekeyed(
        &self,
        keying: PartyKeying,
        endpoints: (EndpointId, EndpointId),
        presented: Presented<'_>,
    ) -> bool {
        let dtls = self.dtls_bridge();
        dtls_parties(keying, endpoints, presented).any(|party| {
            let differs = party.presented.is_some_and(|fingerprint| {
                dtls.fingerprint_differs(
                    party.endpoint,
                    &fingerprint.hash_function,
                    &fingerprint.bytes,
                )
            });
            if differs {
                tracing::debug!(
                    target: "siphon_rtp::media",
                    party = party.party.label(),
                    "a DTLS party presents a certificate other than its association's"
                );
            }
            differs
        })
    }
}

#[cfg(test)]
mod tests {
    use siphon_rtp_srtp::sdes::SrtpKeyMaterial;

    use super::*;

    const ALL_KINDS: [PipelineKind; 23] = [
        PipelineKind::Passthrough,
        PipelineKind::Srtp,
        PipelineKind::SrtpOfferer,
        PipelineKind::SrtpTranscrypt,
        PipelineKind::Media,
        PipelineKind::SrtpMedia,
        PipelineKind::SrtpTranscryptMedia,
        PipelineKind::SrtpOffererMedia,
        PipelineKind::Ws,
        PipelineKind::Dtls,
        PipelineKind::DtlsMedia,
        PipelineKind::DtlsOfferer,
        PipelineKind::DtlsOffererMedia,
        PipelineKind::DtlsOffererTranscrypt,
        PipelineKind::DtlsOffererTranscryptMedia,
        PipelineKind::DtlsTranscrypt,
        PipelineKind::DtlsTranscryptMedia,
        PipelineKind::DtlsBoth,
        PipelineKind::DtlsBothMedia,
        PipelineKind::Seated,
        PipelineKind::DataOnly,
        PipelineKind::Joined,
        PipelineKind::Lent,
    ];

    fn keying(near: Keying, far: Keying) -> Option<PartyKeying> {
        Some(PartyKeying { near, far })
    }

    fn fingerprint(byte: u8) -> Fingerprint {
        Fingerprint {
            hash_function: "sha-256".to_string(),
            bytes: vec![byte; 32],
        }
    }

    fn leg() -> Arc<Mutex<SecureLeg>> {
        let key = SrtpKeyMaterial::from_inline_bytes(&[3; 30]).expect("key");
        Arc::new(Mutex::new(SecureLeg::new(&key, &key)))
    }

    #[test]
    fn each_secure_kind_keys_each_party_as_its_documentation_says() {
        use Keying::{Dtls, Plain, Sdes};
        let expected = |kind: PipelineKind| match kind {
            PipelineKind::Srtp | PipelineKind::SrtpMedia => keying(Plain, Sdes),
            PipelineKind::SrtpOfferer | PipelineKind::SrtpOffererMedia => keying(Sdes, Plain),
            PipelineKind::SrtpTranscrypt | PipelineKind::SrtpTranscryptMedia => keying(Sdes, Sdes),
            PipelineKind::Dtls | PipelineKind::DtlsMedia => keying(Plain, Dtls),
            PipelineKind::DtlsOfferer | PipelineKind::DtlsOffererMedia => keying(Dtls, Plain),
            PipelineKind::DtlsOffererTranscrypt | PipelineKind::DtlsOffererTranscryptMedia => {
                keying(Dtls, Sdes)
            }
            PipelineKind::DtlsTranscrypt | PipelineKind::DtlsTranscryptMedia => keying(Sdes, Dtls),
            PipelineKind::DtlsBoth | PipelineKind::DtlsBothMedia => keying(Dtls, Dtls),
            PipelineKind::Passthrough
            | PipelineKind::Media
            | PipelineKind::Ws
            | PipelineKind::Seated
            | PipelineKind::DataOnly
            | PipelineKind::Joined
            | PipelineKind::Lent => None,
        };
        for kind in ALL_KINDS {
            assert_eq!(kind.party_keying(), expected(kind), "{kind:?}");
        }
    }

    #[test]
    fn a_bridge_and_its_held_twin_key_the_parties_alike() {
        for kind in ALL_KINDS {
            if let Some(twin) = kind.held_twin() {
                assert_eq!(kind.party_keying(), twin.party_keying(), "{kind:?}");
            }
        }
    }

    #[test]
    fn a_kind_with_one_dtls_party_has_it_as_its_sole_one() {
        for kind in ALL_KINDS {
            let Some(keying) = kind.party_keying() else {
                continue;
            };
            let parties: Vec<Party> = keying.dtls_parties().collect();
            if matches!(kind, PipelineKind::DtlsBoth | PipelineKind::DtlsBothMedia) {
                assert_eq!(parties, vec![Party::Near, Party::Far]);
                assert_eq!(keying.sole_dtls_party(), None);
                continue;
            }
            assert!(parties.len() <= 1, "{kind:?}");
            assert_eq!(
                keying.sole_dtls_party(),
                parties.first().copied(),
                "{kind:?}"
            );
            if kind.is_crypto_bridge() && !parties.is_empty() {
                assert_eq!(kind.sole_dtls_party().ok(), parties.first().copied());
            }
        }
        assert!(PipelineKind::SrtpTranscrypt
            .sole_dtls_party()
            .is_err_and(|reason| reason.contains("no single DTLS party")));
        assert_eq!(
            PipelineKind::DtlsOfferer
                .party_keying()
                .and_then(PartyKeying::sole_dtls_party),
            Some(Party::Near)
        );
        assert_eq!(
            PipelineKind::DtlsTranscrypt
                .party_keying()
                .and_then(PartyKeying::sole_dtls_party),
            Some(Party::Far)
        );
    }

    #[test]
    fn a_call_with_dtls_on_both_parties_lists_both_and_has_no_sole_one() {
        let both = PartyKeying {
            near: Keying::Dtls,
            far: Keying::Dtls,
        };
        assert_eq!(
            both.dtls_parties().collect::<Vec<_>>(),
            vec![Party::Near, Party::Far]
        );
        assert_eq!(both.sole_dtls_party(), None);
        let none = PartyKeying {
            near: Keying::Sdes,
            far: Keying::Plain,
        };
        assert_eq!(none.dtls_parties().count(), 0);
        assert_eq!(none.sole_dtls_party(), None);
    }

    #[test]
    fn keying_of_a_party_reads_its_own_side() {
        let keying = PartyKeying {
            near: Keying::Dtls,
            far: Keying::Sdes,
        };
        assert_eq!(keying.of(Party::Near), Keying::Dtls);
        assert_eq!(keying.of(Party::Far), Keying::Sdes);
        assert!(Keying::Dtls.is_dtls());
        assert!(!Keying::Sdes.is_dtls());
        assert!(!Keying::Plain.is_dtls());
        assert!(Keying::Sdes.is_secure() && Keying::Dtls.is_secure());
        assert!(!Keying::Plain.is_secure());
    }

    #[test]
    fn a_leg_keyed_by_dtls_is_dtls_whatever_else_it_records() {
        assert_eq!(Keying::of_leg(false, false), Keying::Plain);
        assert_eq!(Keying::of_leg(true, false), Keying::Sdes);
        assert_eq!(Keying::of_leg(false, true), Keying::Dtls);
        assert_eq!(Keying::of_leg(true, true), Keying::Dtls);
        // What a seat recorded before: secure when either is set, DTLS when the handshake is.
        for (sdes, dtls) in [(false, false), (true, false), (false, true), (true, true)] {
            let keying = Keying::of_leg(sdes, dtls);
            assert_eq!(keying.is_secure(), sdes || dtls);
            assert_eq!(keying.is_dtls(), dtls);
        }
    }

    #[test]
    fn only_a_transcrypted_dtls_kind_has_an_sdes_peer_across_its_association() {
        let peer =
            |kind: PipelineKind| kind.party_keying().and_then(PartyKeying::sdes_peer_of_dtls);
        assert_eq!(peer(PipelineKind::DtlsOffererTranscrypt), Some(Party::Far));
        assert_eq!(peer(PipelineKind::DtlsTranscrypt), Some(Party::Near));
        assert_eq!(
            peer(PipelineKind::DtlsOffererTranscryptMedia),
            Some(Party::Far)
        );
        for kind in [
            PipelineKind::Dtls,
            PipelineKind::DtlsOfferer,
            PipelineKind::DtlsMedia,
            PipelineKind::SrtpTranscrypt,
            PipelineKind::Passthrough,
        ] {
            assert_eq!(peer(kind), None, "{kind:?}");
        }
        let both = PartyKeying {
            near: Keying::Dtls,
            far: Keying::Dtls,
        };
        assert_eq!(both.sdes_peer_of_dtls(), None);
    }

    #[test]
    fn the_other_party_of_each_is_the_opposite_leg() {
        assert_eq!(Party::Near.other(), Party::Far);
        assert_eq!(Party::Far.other(), Party::Near);
    }

    #[test]
    fn a_dtls_party_keys_the_actor_for_its_own_side() {
        assert_eq!(Party::Near.keyed_party(), KeyedParty::Caller);
        assert_eq!(Party::Far.keyed_party(), KeyedParty::Callee);
        assert!(matches!(
            Party::Near.attach_dtls_leg(leg()),
            MediaControl::AttachCallerSecureLeg { .. }
        ));
        assert!(matches!(
            Party::Far.attach_dtls_leg(leg()),
            MediaControl::AttachSecureLeg { .. }
        ));
    }

    #[test]
    fn each_dtls_party_is_checked_against_the_fingerprint_its_own_party_presents() {
        let (from_b, from_a) = (fingerprint(0xB0), fingerprint(0xA0));
        let (near, far) = (EndpointId(10), EndpointId(20));
        let presented = (Some(&from_b), Some(&from_a));

        let callee = PipelineKind::Dtls.party_keying().expect("secure");
        let parties: Vec<DtlsParty<'_>> = dtls_parties(callee, (near, far), presented).collect();
        assert_eq!(parties.len(), 1);
        assert_eq!(parties[0].party, Party::Far);
        assert_eq!(parties[0].endpoint, far);
        assert_eq!(parties[0].presented, Some(&from_b));

        let caller = PipelineKind::DtlsOffererTranscrypt
            .party_keying()
            .expect("secure");
        let parties: Vec<DtlsParty<'_>> = dtls_parties(caller, (near, far), presented).collect();
        assert_eq!(parties.len(), 1);
        assert_eq!(parties[0].party, Party::Near);
        assert_eq!(parties[0].endpoint, near);
        assert_eq!(parties[0].presented, Some(&from_a));

        // Both parties on DTLS: two associations, each on its own leg, each with its own peer.
        let both = PartyKeying {
            near: Keying::Dtls,
            far: Keying::Dtls,
        };
        let parties: Vec<DtlsParty<'_>> = dtls_parties(both, (near, far), presented).collect();
        assert_eq!(parties.len(), 2);
        assert_eq!(
            (parties[0].party, parties[0].endpoint, parties[0].presented),
            (Party::Near, near, Some(&from_a))
        );
        assert_eq!(
            (parties[1].party, parties[1].endpoint, parties[1].presented),
            (Party::Far, far, Some(&from_b))
        );

        let sdes = PipelineKind::SrtpTranscrypt.party_keying().expect("secure");
        assert_eq!(dtls_parties(sdes, (near, far), presented).count(), 0);
    }

    #[test]
    fn an_answer_without_a_fingerprint_for_a_party_presents_none_for_it() {
        let both = PartyKeying {
            near: Keying::Dtls,
            far: Keying::Dtls,
        };
        let from_b = fingerprint(0xB0);
        let parties: Vec<DtlsParty<'_>> =
            dtls_parties(both, (EndpointId(1), EndpointId(2)), (Some(&from_b), None)).collect();
        assert_eq!(parties[0].presented, None);
        assert_eq!(parties[1].presented, Some(&from_b));
    }
}
