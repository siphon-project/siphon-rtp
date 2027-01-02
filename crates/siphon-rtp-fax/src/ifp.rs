//! The T.38 Internet Facsimile Protocol packet (`IFPPacket`, ITU-T T.38 (11/2015) Annex A).
//!
//! ```text
//! IFPPacket ::= SEQUENCE { type-of-msg Type-of-msg, data-field Data-Field OPTIONAL }
//! Type-of-msg ::= CHOICE { t30-indicator ENUMERATED {...}, t30-data ENUMERATED {...} }
//! Data-Field ::= SEQUENCE OF SEQUENCE {
//!     field-type ENUMERATED {...}, field-data OCTET STRING (SIZE(1..65535)) OPTIONAL }
//! ```
//!
//! # Two syntaxes on the wire
//!
//! T.38 ASN.1 versions 0 and 1 use the 1998 module (Annex A.2), versions 2 and later the 2002 module
//! (Annex A.1) (T.38 §5, "ITU-T T.38 ASN.1 version numbers"). They differ in one place that changes
//! the bits: the 1998 `field-type` has **no extension marker**, so it is a bare 3-bit index, where the
//! 2002 one is preceded by an extension bit (X.691 §14.2 vs §14.3). Decoding a 1998 packet with the
//! 2002 rules misreads every data field, so the syntax is a parameter of every call, chosen from the
//! negotiated `T38FaxVersion` with [`Syntax::for_version`].
//!
//! The extension values (V.8 / V.34 / V.33 indicators and rates, `cm-message`, `jm-message`,
//! `ci-message`, `v34rate`) exist only in the 2002 module. The `t30-indicator` and `t30-data`
//! enumerations are extensible in both modules, so a 1998 decoder reads an extension index without
//! error and reports it as [`Indicator::Extension`] / [`DataRate::Extension`]: it is syntactically valid
//! and the terminal simply does not act on it.
//!
//! # Decoding allocates nothing
//!
//! [`IfpPacket::decode`] validates the whole encoding up front, then hands out field data as slices of
//! the input through the [`DataFields`] iterator, which re-reads the already validated fields.

use crate::error::FaxCodecError;
use crate::per::{BitReader, BitWriter};

/// Which T.38 ASN.1 module the packets of a session use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syntax {
    /// T.38 (1998), Annex A.2: ASN.1 versions 0 and 1.
    Syntax1998,
    /// T.38 (2002), Annex A.1: ASN.1 versions 2, 3 and 4.
    Syntax2002,
}

impl Syntax {
    /// The syntax of a negotiated `T38FaxVersion` (T.38 §5 table: 0 and 1 are the 1998 syntax, 2 and
    /// later the 2002 syntax). An absent version attribute means version 0 (T.38 §5).
    #[must_use]
    pub fn for_version(version: u8) -> Self {
        if version >= 2 {
            Self::Syntax2002
        } else {
            Self::Syntax1998
        }
    }
}

/// Declares an enumeration with a root list and a 2002-only extension list, the wire index of each
/// value, and its ASN.1 name.
macro_rules! t38_enumeration {
    (
        $(#[$meta:meta])*
        $name:ident, $what:literal,
        root { $($root:ident = $root_name:literal),+ $(,)? }
        extension { $($extension:ident = $extension_name:literal),* $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $(
                #[doc = concat!("`", $root_name, "`")]
                $root,
            )+
            $(
                #[doc = concat!("`", $extension_name, "` (2002 syntax extension)")]
                $extension,
            )*
            /// An extension index this implementation does not define (a later T.38 edition's value,
            /// or any extension index under the 1998 syntax). Carried so a decoder can skip it.
            Extension(u8),
        }

        impl $name {
            const ROOT: &'static [$name] = &[$($name::$root),+];
            const EXTENSIONS: &'static [$name] = &[$($name::$extension),*];
            const WHAT: &'static str = $what;

            /// The ASN.1 name of the value.
            #[must_use]
            pub fn asn1_name(self) -> &'static str {
                match self {
                    $($name::$root => $root_name,)+
                    $($name::$extension => $extension_name,)*
                    $name::Extension(_) => "unknown extension",
                }
            }

            /// `(is_extension, index)` on the wire.
            fn wire_index(self) -> (bool, u8) {
                if let Some(index) = Self::ROOT.iter().position(|value| *value == self) {
                    // The root lists are far shorter than 256.
                    return (false, index as u8);
                }
                if let Some(index) = Self::EXTENSIONS.iter().position(|value| *value == self) {
                    return (true, index as u8);
                }
                match self {
                    $name::Extension(index) => (true, index),
                    _ => (true, u8::MAX),
                }
            }

            fn from_root(index: u8) -> Result<Self, FaxCodecError> {
                Self::ROOT
                    .get(usize::from(index))
                    .copied()
                    .ok_or(FaxCodecError::InvalidIndex { what: Self::WHAT, index })
            }

            fn from_extension(index: u8, syntax: Syntax) -> Self {
                match syntax {
                    Syntax::Syntax2002 => Self::EXTENSIONS
                        .get(usize::from(index))
                        .copied()
                        .unwrap_or($name::Extension(index)),
                    Syntax::Syntax1998 => $name::Extension(index),
                }
            }
        }
    };
}

t38_enumeration! {
    /// A `t30-indicator`: a signal with no data that one side is now sending (T.38 §7.3).
    Indicator, "t30-indicator",
    root {
        NoSignal = "no-signal",
        Cng = "cng",
        Ced = "ced",
        V21Preamble = "v21-preamble",
        V27Training2400 = "v27-2400-training",
        V27Training4800 = "v27-4800-training",
        V29Training7200 = "v29-7200-training",
        V29Training9600 = "v29-9600-training",
        V17ShortTraining7200 = "v17-7200-short-training",
        V17LongTraining7200 = "v17-7200-long-training",
        V17ShortTraining9600 = "v17-9600-short-training",
        V17LongTraining9600 = "v17-9600-long-training",
        V17ShortTraining12000 = "v17-12000-short-training",
        V17LongTraining12000 = "v17-12000-long-training",
        V17ShortTraining14400 = "v17-14400-short-training",
        V17LongTraining14400 = "v17-14400-long-training",
    }
    extension {
        V8Ansam = "v8-ansam",
        V8Signal = "v8-signal",
        V34ControlChannel1200 = "v34-cntl-channel-1200",
        V34PrimaryChannel = "v34-pri-channel",
        V34ControlChannelRetrain = "v34-CC-retrain",
        V33Training12000 = "v33-12000-training",
        V33Training14400 = "v33-14400-training",
    }
}

t38_enumeration! {
    /// A `t30-data` modulation: which modem the data fields of this packet were carried on.
    DataRate, "t30-data",
    root {
        V21 = "v21",
        V27At2400 = "v27-2400",
        V27At4800 = "v27-4800",
        V29At7200 = "v29-7200",
        V29At9600 = "v29-9600",
        V17At7200 = "v17-7200",
        V17At9600 = "v17-9600",
        V17At12000 = "v17-12000",
        V17At14400 = "v17-14400",
    }
    extension {
        V8 = "v8",
        V34PrimaryRate = "v34-pri-rate",
        V34ControlChannel1200 = "v34-CC-1200",
        V34PrimaryChannel = "v34-pri-ch",
        V33At12000 = "v33-12000",
        V33At14400 = "v33-14400",
    }
}

t38_enumeration! {
    /// A data field's `field-type`: what its octets are, and whether the signal ends with it.
    FieldType, "field-type",
    root {
        HdlcData = "hdlc-data",
        HdlcSignalEnd = "hdlc-sig-end",
        HdlcFcsOk = "hdlc-fcs-OK",
        HdlcFcsBad = "hdlc-fcs-BAD",
        HdlcFcsOkSignalEnd = "hdlc-fcs-OK-sig-end",
        HdlcFcsBadSignalEnd = "hdlc-fcs-BAD-sig-end",
        T4NonEcmData = "t4-non-ecm-data",
        T4NonEcmSignalEnd = "t4-non-ecm-sig-end",
    }
    extension {
        CmMessage = "cm-message",
        JmMessage = "jm-message",
        CiMessage = "ci-message",
        V34Rate = "v34rate",
    }
}

/// The `type-of-msg` of an IFP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    /// `t30-indicator`.
    Indicator(Indicator),
    /// `t30-data`.
    Data(DataRate),
}

/// One element of a `data-field`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataField<'a> {
    /// `field-type`.
    pub field_type: FieldType,
    /// `field-data`, 1 to 65535 octets when present.
    pub data: Option<&'a [u8]>,
}

/// A decoded IFP packet, borrowing its field data from the encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfpPacket<'a> {
    /// `type-of-msg`.
    pub message: MessageType,
    fields: DataFields<'a>,
}

/// The validated `data-field` elements of a decoded [`IfpPacket`], in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataFields<'a> {
    bytes: &'a [u8],
    /// Bit position of the next element.
    position: usize,
    /// Elements not yet yielded.
    remaining: usize,
    syntax: Syntax,
}

impl<'a> DataFields<'a> {
    const EMPTY: DataFields<'static> = DataFields {
        bytes: &[],
        position: 0,
        remaining: 0,
        syntax: Syntax::Syntax2002,
    };
}

impl<'a> Iterator for DataFields<'a> {
    type Item = DataField<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let mut reader = BitReader::at(self.bytes, self.position);
        // Validated by `IfpPacket::decode`, so this cannot fail; stop rather than panic if it ever did.
        let field = decode_field(&mut reader, self.syntax).ok()?;
        self.position = reader.position();
        self.remaining -= 1;
        Some(field)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for DataFields<'_> {}

impl<'a> IfpPacket<'a> {
    /// Decode one complete IFP packet encoding (the contents of a UDPTL primary or secondary).
    ///
    /// # Errors
    /// Any deviation from the Annex A syntax under `syntax`: truncation, an undefined root index,
    /// non-zero padding, trailing octets, or a construct this codec refuses (see [`FaxCodecError`]).
    pub fn decode(bytes: &'a [u8], syntax: Syntax) -> Result<Self, FaxCodecError> {
        let mut reader = BitReader::new(bytes);
        // X.691 §19.2: one OPTIONAL component, so a one-bit preamble.
        let has_data_field = reader.bit()?;
        // X.691 §23: a two-alternative CHOICE without extension, a one-bit index.
        let message = if reader.bit()? {
            MessageType::Data(decode_enumerated(
                &mut reader,
                4,
                syntax,
                DataRate::from_root,
                DataRate::from_extension,
            )?)
        } else {
            MessageType::Indicator(decode_enumerated(
                &mut reader,
                4,
                syntax,
                Indicator::from_root,
                Indicator::from_extension,
            )?)
        };
        let fields = if has_data_field {
            // X.691 §20.6: an unconstrained SEQUENCE OF takes an unconstrained length determinant.
            let count = reader.length()?;
            let position = reader.position();
            for _ in 0..count {
                decode_field(&mut reader, syntax)?;
            }
            DataFields {
                bytes,
                position,
                remaining: count,
                syntax,
            }
        } else {
            DataFields::EMPTY
        };
        reader.finish()?;
        Ok(Self { message, fields })
    }

    /// The packet's data fields, in order. Empty when `data-field` is absent.
    #[must_use]
    pub fn fields(&self) -> DataFields<'a> {
        self.fields
    }

    /// Encode an IFP packet, appending its complete encoding to `out`. An empty `fields` slice
    /// leaves `data-field` absent.
    ///
    /// On error nothing is appended.
    ///
    /// # Errors
    /// [`FaxCodecError::NotInSyntax`] for a value the 1998 syntax does not define,
    /// [`FaxCodecError::FieldDataLength`] for empty field data, and
    /// [`FaxCodecError::TooManyElements`] for more than 16383 fields.
    pub fn encode(
        message: MessageType,
        fields: &[DataField<'_>],
        syntax: Syntax,
        out: &mut Vec<u8>,
    ) -> Result<(), FaxCodecError> {
        let start = out.len();
        let result = encode_into(message, fields, syntax, out);
        if result.is_err() {
            out.truncate(start);
        }
        result
    }
}

fn encode_into(
    message: MessageType,
    fields: &[DataField<'_>],
    syntax: Syntax,
    out: &mut Vec<u8>,
) -> Result<(), FaxCodecError> {
    let start = out.len();
    let mut writer = BitWriter::new(out);
    writer.bit(!fields.is_empty());
    match message {
        MessageType::Indicator(indicator) => {
            writer.bit(false);
            let (extension, index) = indicator.wire_index();
            encode_extensible(
                &mut writer,
                extension,
                index,
                4,
                syntax,
                indicator.asn1_name(),
            )?;
        }
        MessageType::Data(rate) => {
            writer.bit(true);
            let (extension, index) = rate.wire_index();
            encode_extensible(&mut writer, extension, index, 4, syntax, rate.asn1_name())?;
        }
    }
    if !fields.is_empty() {
        writer.length(fields.len())?;
        for field in fields {
            encode_field(&mut writer, field, syntax)?;
        }
    }
    writer.finish(start);
    Ok(())
}

/// An extensible ENUMERATED (X.691 §14.3): the extension bit, then either the root index in a
/// constrained bit-field or the extension index as a normally small number.
fn encode_extensible(
    writer: &mut BitWriter<'_>,
    extension: bool,
    index: u8,
    root_bits: u32,
    syntax: Syntax,
    name: &'static str,
) -> Result<(), FaxCodecError> {
    if extension && (syntax == Syntax::Syntax1998 || index > 63) {
        return Err(FaxCodecError::NotInSyntax(name));
    }
    writer.bit(extension);
    if extension {
        writer.normally_small(index);
    } else {
        writer.bits(index, root_bits);
    }
    Ok(())
}

fn encode_field(
    writer: &mut BitWriter<'_>,
    field: &DataField<'_>,
    syntax: Syntax,
) -> Result<(), FaxCodecError> {
    if let Some(data) = field.data {
        if data.is_empty() || data.len() > usize::from(u16::MAX) {
            return Err(FaxCodecError::FieldDataLength(data.len()));
        }
    }
    // X.691 §19.2: `field-data` is the one OPTIONAL component.
    writer.bit(field.data.is_some());
    let (extension, index) = field.field_type.wire_index();
    match syntax {
        // T.38 Annex A.2: no extension marker on the 1998 `field-type`, a bare 3-bit index (§14.2).
        Syntax::Syntax1998 => {
            if extension {
                return Err(FaxCodecError::NotInSyntax(field.field_type.asn1_name()));
            }
            writer.bits(index, 3);
        }
        Syntax::Syntax2002 => {
            encode_extensible(
                writer,
                extension,
                index,
                3,
                syntax,
                field.field_type.asn1_name(),
            )?;
        }
    }
    if let Some(data) = field.data {
        // X.691 §11.9.3.3 / §11.5.7.3: SIZE(1..65535) is a constrained length with ub < 64K and a
        // range of 65535, so it is a two-octet aligned field holding (length - 1).
        writer.two_octets((data.len() - 1) as u16);
        writer.octets(data);
    }
    Ok(())
}

fn decode_enumerated<T>(
    reader: &mut BitReader<'_>,
    root_bits: u32,
    syntax: Syntax,
    from_root: fn(u8) -> Result<T, FaxCodecError>,
    from_extension: fn(u8, Syntax) -> T,
) -> Result<T, FaxCodecError> {
    if reader.bit()? {
        Ok(from_extension(reader.normally_small()?, syntax))
    } else {
        from_root(reader.bits(root_bits)?)
    }
}

fn decode_field<'a>(
    reader: &mut BitReader<'a>,
    syntax: Syntax,
) -> Result<DataField<'a>, FaxCodecError> {
    let has_data = reader.bit()?;
    let field_type = match syntax {
        Syntax::Syntax1998 => FieldType::from_root(reader.bits(3)?)?,
        Syntax::Syntax2002 => decode_enumerated(
            reader,
            3,
            syntax,
            FieldType::from_root,
            FieldType::from_extension,
        )?,
    };
    let data = if has_data {
        let length = usize::from(reader.two_octets()?) + 1;
        Some(reader.octets(length)?)
    } else {
        None
    };
    Ok(DataField { field_type, data })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(message: MessageType, fields: &[DataField<'_>], syntax: Syntax) -> Vec<u8> {
        let mut out = Vec::new();
        IfpPacket::encode(message, fields, syntax, &mut out).expect("encodes");
        out
    }

    fn field(field_type: FieldType, data: Option<&[u8]>) -> DataField<'_> {
        DataField { field_type, data }
    }

    // Known-answer vectors, bit-laid by hand from T.38 Annex A under X.691 ALIGNED PER, then wrapped
    // in a UDPTL datagram and dissected by Wireshark 4.6.4 (`text2pcap -u`, then
    // `tshark -d udp.port==5000,t38 -V`), which read each back as the value named in its test with
    // no malformed or warning expert info. 2002 vectors were dissected with
    // `-o t38.use_pre_corrigendum_asn1_specification:FALSE`, 1998 ones with `:TRUE`. The HDLC
    // payload is a real T.30 CFR frame (`ff c8 21`: address, final-frame control, FCF) so that
    // Wireshark's T.30 layer reassembles and names it too, rather than flagging a nonsense frame.

    #[test]
    fn indicator_cng_is_one_octet() {
        // data-field absent (0), t30-indicator (0), no extension (0), index 1 in 4 bits, 1 pad bit.
        let bytes = encode(
            MessageType::Indicator(Indicator::Cng),
            &[],
            Syntax::Syntax2002,
        );
        assert_eq!(bytes, [0x02]);
    }

    #[test]
    fn indicator_v21_preamble_and_v17_14400_long_training() {
        assert_eq!(
            encode(
                MessageType::Indicator(Indicator::V21Preamble),
                &[],
                Syntax::Syntax2002
            ),
            [0x06]
        );
        assert_eq!(
            encode(
                MessageType::Indicator(Indicator::V17LongTraining14400),
                &[],
                Syntax::Syntax1998
            ),
            [0x1e]
        );
    }

    #[test]
    fn extension_indicator_v8_ansam_takes_a_normally_small_index() {
        // 0, 0, extension bit 1, normally small: 0 then 000000 -> 10 bits, padded to two octets.
        assert_eq!(
            encode(
                MessageType::Indicator(Indicator::V8Ansam),
                &[],
                Syntax::Syntax2002
            ),
            [0x20, 0x00]
        );
    }

    /// A T.30 CFR frame as T.38 carries it (§7.1.2: first transmitted bit in the MSB): address
    /// 0xFF, control 0xC8 (final frame), FCF 0x21 (CFR). Wireshark's T.30 dissector names it.
    const CFR: [u8; 3] = [0xff, 0xc8, 0x21];

    #[test]
    fn hdlc_frame_with_a_closing_fcs_field_2002() {
        // 1 (data-field), 1 (t30-data), 0 (root), 0000 (v21), pad -> 0xC0; count 2 -> 0x02;
        // element 1: 1 (data), 0 (root), 000 (hdlc-data), pad -> 0x80, length-1 = 0x0002, ff c8 21;
        // element 2: 0 (no data), 0 (root), 100 (hdlc-fcs-OK-sig-end), pad -> 0x20.
        let fields = [
            field(FieldType::HdlcData, Some(&CFR)),
            field(FieldType::HdlcFcsOkSignalEnd, None),
        ];
        let bytes = encode(
            MessageType::Data(DataRate::V21),
            &fields,
            Syntax::Syntax2002,
        );
        assert_eq!(
            bytes,
            [0xc0, 0x02, 0x80, 0x00, 0x02, 0xff, 0xc8, 0x21, 0x20]
        );
    }

    #[test]
    fn the_same_frame_in_the_1998_syntax_has_no_field_type_extension_bit() {
        // Element 2 becomes 0 (no data), 100 -> 0100 0000 = 0x40: the one octet where the syntaxes
        // differ, and why decoding with the wrong one misreads every data field.
        let fields = [
            field(FieldType::HdlcData, Some(&CFR)),
            field(FieldType::HdlcFcsOkSignalEnd, None),
        ];
        let bytes = encode(
            MessageType::Data(DataRate::V21),
            &fields,
            Syntax::Syntax1998,
        );
        assert_eq!(
            bytes,
            [0xc0, 0x02, 0x80, 0x00, 0x02, 0xff, 0xc8, 0x21, 0x40]
        );
    }

    #[test]
    fn data_less_fields_pack_into_shared_octets_without_alignment() {
        // The usual close of a frame sent in an earlier packet: hdlc-fcs-OK (010) then hdlc-sig-end
        // (001), neither with data.
        let fields = [
            field(FieldType::HdlcFcsOk, None),
            field(FieldType::HdlcSignalEnd, None),
        ];
        let bytes = encode(
            MessageType::Data(DataRate::V21),
            &fields,
            Syntax::Syntax2002,
        );
        // 0xC0 (v21 message); count 2; then 00010 00001 in consecutive bits:
        // 0001 0000 | 01 + pad -> 0x10 0x40.
        assert_eq!(bytes, [0xc0, 0x02, 0x10, 0x40]);
    }

    #[test]
    fn extension_field_type_cm_message_2002() {
        // Message: 1 (data-field), 1 (t30-data), 1 (extension), normally small 0 000000 (v8), pad
        // -> 0xE0 0x00; count 1; field: 1 (data), 1 (extension), normally small 0 000000
        // (cm-message), pad -> 0xC0 0x00; length-1 0x0000; 0x55.
        let fields = [field(FieldType::CmMessage, Some(&[0x55]))];
        let bytes = encode(MessageType::Data(DataRate::V8), &fields, Syntax::Syntax2002);
        assert_eq!(bytes, [0xe0, 0x00, 0x01, 0xc0, 0x00, 0x00, 0x00, 0x55]);
    }

    #[test]
    fn long_field_data_uses_the_two_octet_length_minus_one() {
        let data = [0xa5u8; 300];
        let fields = [field(FieldType::T4NonEcmData, Some(&data))];
        let bytes = encode(
            MessageType::Data(DataRate::V17At14400),
            &fields,
            Syntax::Syntax2002,
        );
        // 1, 1, 0, 1000 (v17-14400), pad -> 0xD0; count 1; 1, 0, 110 (t4-non-ecm-data), pad -> 0xB0;
        // 299 = 0x012B.
        assert_eq!(&bytes[..5], [0xd0, 0x01, 0xb0, 0x01, 0x2b]);
        assert_eq!(bytes.len(), 5 + 300);
        let decoded = IfpPacket::decode(&bytes, Syntax::Syntax2002).expect("decodes");
        assert_eq!(
            decoded.fields().next().and_then(|field| field.data),
            Some(&data[..])
        );
    }

    #[test]
    fn every_vector_decodes_back_to_what_was_encoded() {
        let data = [0x13u8, 0x37];
        let cases: Vec<(MessageType, Vec<DataField<'_>>, Syntax)> = vec![
            (
                MessageType::Indicator(Indicator::NoSignal),
                vec![],
                Syntax::Syntax1998,
            ),
            (
                MessageType::Indicator(Indicator::V33Training14400),
                vec![],
                Syntax::Syntax2002,
            ),
            (
                MessageType::Data(DataRate::V27At4800),
                vec![
                    field(FieldType::HdlcData, Some(&data)),
                    field(FieldType::HdlcFcsBad, None),
                    field(FieldType::HdlcSignalEnd, None),
                ],
                Syntax::Syntax1998,
            ),
            (
                MessageType::Data(DataRate::V34PrimaryRate),
                vec![field(FieldType::V34Rate, Some(&data))],
                Syntax::Syntax2002,
            ),
        ];
        for (message, fields, syntax) in cases {
            let bytes = encode(message, &fields, syntax);
            let decoded = IfpPacket::decode(&bytes, syntax).expect("decodes");
            assert_eq!(decoded.message, message);
            assert!(decoded.fields().eq(fields.iter().copied()), "{bytes:02x?}");
        }
    }

    #[test]
    fn extension_values_cannot_be_encoded_in_the_1998_syntax() {
        let mut out = vec![0xaa];
        assert_eq!(
            IfpPacket::encode(
                MessageType::Indicator(Indicator::V8Signal),
                &[],
                Syntax::Syntax1998,
                &mut out
            ),
            Err(FaxCodecError::NotInSyntax("v8-signal"))
        );
        assert_eq!(
            IfpPacket::encode(
                MessageType::Data(DataRate::V21),
                &[field(FieldType::CiMessage, Some(&[1]))],
                Syntax::Syntax1998,
                &mut out
            ),
            Err(FaxCodecError::NotInSyntax("ci-message"))
        );
        assert_eq!(out, [0xaa], "a failed encode appends nothing");
    }

    #[test]
    fn empty_field_data_is_refused() {
        let mut out = Vec::new();
        assert_eq!(
            IfpPacket::encode(
                MessageType::Data(DataRate::V21),
                &[field(FieldType::HdlcData, Some(&[]))],
                Syntax::Syntax2002,
                &mut out
            ),
            Err(FaxCodecError::FieldDataLength(0))
        );
        assert!(out.is_empty());
    }

    #[test]
    fn an_extension_index_under_the_1998_syntax_decodes_as_unknown() {
        // The 2002 v8-ansam encoding read by a 1998 peer: still valid, just undefined there.
        let decoded = IfpPacket::decode(&[0x20, 0x00], Syntax::Syntax1998).expect("decodes");
        assert_eq!(
            decoded.message,
            MessageType::Indicator(Indicator::Extension(0))
        );
        let decoded = IfpPacket::decode(&[0x20, 0x00], Syntax::Syntax2002).expect("decodes");
        assert_eq!(decoded.message, MessageType::Indicator(Indicator::V8Ansam));
    }

    #[test]
    fn an_undefined_t30_data_root_index_is_an_error() {
        // 0, 1, 0, 1001 (index 9: t30-data has only 9 root values), pad.
        assert_eq!(
            IfpPacket::decode(&[0x52], Syntax::Syntax2002),
            Err(FaxCodecError::InvalidIndex {
                what: "t30-data",
                index: 9
            })
        );
    }

    #[test]
    fn decoding_a_2002_frame_as_1998_silently_misreads_the_field_type() {
        // Why the syntax must follow the negotiated version: read as 1998, element 2's extension
        // bit (0) becomes the high bit of a 3-bit index, 0|10 = hdlc-fcs-OK, and the stray low bit
        // falls into the zero padding, so the decode *succeeds* with the end-of-signal lost.
        let frame_2002 = [0xc0, 0x02, 0x80, 0x00, 0x02, 0xff, 0xc8, 0x21, 0x20];
        let misread = IfpPacket::decode(&frame_2002, Syntax::Syntax1998).expect("decodes");
        assert_eq!(
            misread.fields().nth(1).map(|field| field.field_type),
            Some(FieldType::HdlcFcsOk)
        );
    }

    #[test]
    fn truncated_padded_and_trailing_encodings_are_rejected() {
        let frame = [0xc0, 0x02, 0x80, 0x00, 0x02, 0xff, 0xc8, 0x21, 0x20];
        for cut in 1..frame.len() {
            assert!(
                IfpPacket::decode(&frame[..cut], Syntax::Syntax2002).is_err(),
                "cut at {cut}"
            );
        }
        assert_eq!(
            IfpPacket::decode(&[0x03], Syntax::Syntax2002),
            Err(FaxCodecError::NonZeroPadding)
        );
        assert_eq!(
            IfpPacket::decode(&[0x02, 0x00], Syntax::Syntax2002),
            Err(FaxCodecError::TrailingOctets(1))
        );
    }

    #[test]
    fn version_maps_to_syntax_per_t38_clause_5() {
        assert_eq!(Syntax::for_version(0), Syntax::Syntax1998);
        assert_eq!(Syntax::for_version(1), Syntax::Syntax1998);
        assert_eq!(Syntax::for_version(2), Syntax::Syntax2002);
        assert_eq!(Syntax::for_version(3), Syntax::Syntax2002);
        assert_eq!(Syntax::for_version(4), Syntax::Syntax2002);
    }

    #[test]
    fn asn1_names_match_annex_a() {
        assert_eq!(
            Indicator::V34ControlChannelRetrain.asn1_name(),
            "v34-CC-retrain"
        );
        assert_eq!(DataRate::V34ControlChannel1200.asn1_name(), "v34-CC-1200");
        assert_eq!(
            FieldType::HdlcFcsBadSignalEnd.asn1_name(),
            "hdlc-fcs-BAD-sig-end"
        );
        assert_eq!(FieldType::Extension(9).asn1_name(), "unknown extension");
    }

    #[test]
    fn error_messages_name_the_problem() {
        assert_eq!(
            FaxCodecError::NotInSyntax("v8-ansam").to_string(),
            "v8-ansam is not defined in the negotiated T.38 syntax"
        );
        assert_eq!(
            FaxCodecError::FieldDataLength(0).to_string(),
            "field-data must be 1 to 65535 octets, got 0"
        );
    }
}
