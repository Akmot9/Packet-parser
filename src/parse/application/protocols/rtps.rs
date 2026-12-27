// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! RTPS, Real-Time Publish-Subscribe (OMG DDSI-RTPS 2.5) : le protocole
//! filaire de DDS, middleware des architectures de combat recentes (NGVA,
//! GVA, systemes navals) et de ROS 2. Successeur de GIOP/MIOP dans ce
//! role.
//!
//! Un message tient dans un datagramme UDP, qui en porte un le plus
//! souvent, parfois plusieurs ([`RtpsPacket::messages`]). Il est fait d'un
//! en-tete de 20 octets (magic
//! `RTPS`, ou `RTPX` chez RTI, version, vendorId, guidPrefix) puis des
//! sous-messages qui le pavent exactement, chacun introduit par son
//! identifiant, ses flags (dont l'ordre d'octets de ses champs) et
//! `octetsToNextHeader`. Le decodeur decoupe les sous-messages, identifie
//! leur type et expose, en valeurs typees, les identifiants d'entite,
//! numeros de sequence, compteurs et horodatages des types de la
//! specification, et les champs du HEADER_EXTENSION de la 2.5 (longueur du
//! message, horodatage d'emission, extensions, somme de controle non
//! verifiee) ; la ParameterList du HEADER_EXTENSION reste en octets. La
//! couche DDS des DATA (QoS en ligne, encapsulation, decouverte SPDP et
//! SEDP) se decode a la demande, voir [`dds`] ; les donnees d'un type
//! utilisateur restent des octets.
//! Un identifiant hors de la table de la 2.5, de DDS Security et de la
//! plage vendeur refuse le message, la ou le §8.3.4.1 demande de l'ignorer
//! et de continuer : c'est la signature de la sonde. RTI Connext emet aussi des
//! « pings » de seize octets (`RTPS`, version, vendorId, `NDDSPING`), que
//! tshark compte comme du RTPS : [`RtpsPacket::Ping`].
//!
//! Le magic et le pavage exact donnent une garde a cout constant puis une
//! signature forte : la sonde est aveugle (sans port), ce que les ports
//! unicast aleatoires de Cyclone DDS et Connext Micro imposent.

use std::convert::TryFrom;

pub mod dds;

use crate::{
    checks::application::rtps::{
        DATA_FLAG_DATA, DATA_FLAG_INLINE_QOS, DATA_FLAG_KEY, HEADER_EXTENSION_FLAG_LENGTH,
        HEADER_EXTENSION_FLAG_PARAMETERS, HEADER_EXTENSION_FLAG_TIMESTAMP,
        HEADER_EXTENSION_FLAG_UEXTENSION4, HEADER_EXTENSION_FLAG_WEXTENSION8, RTPS_FLAG_ENDIANNESS,
        RTPS_HEADER_LENGTH, RTPS_PING_LENGTH, RTPS_PING_TEXT, RTPS_SUBMESSAGE_HEADER_LENGTH,
        SUBMESSAGE_ACKNACK, SUBMESSAGE_DATA, SUBMESSAGE_DATA_FRAG, SUBMESSAGE_GAP,
        SUBMESSAGE_HEADER_EXTENSION, SUBMESSAGE_HEARTBEAT, SUBMESSAGE_HEARTBEAT_FRAG,
        SUBMESSAGE_INFO_DST, SUBMESSAGE_INFO_REPLY, SUBMESSAGE_INFO_REPLY_IP4, SUBMESSAGE_INFO_SRC,
        SUBMESSAGE_INFO_TS, SUBMESSAGE_NACK_FRAG, SUBMESSAGE_PAD, SUBMESSAGE_SEC_BODY,
        SUBMESSAGE_SEC_POSTFIX, SUBMESSAGE_SEC_PREFIX, SUBMESSAGE_SRTPS_POSTFIX,
        SUBMESSAGE_SRTPS_PREFIX, bitmap_length, ensure_len, extract_magic, extract_message_end,
        extract_version, header_extension_checksum_length, header_extension_fixed_length,
        read_sequence_number, read_u16, read_u32, submessage_body_length, validate_body_length,
        validate_submessage_id,
    },
    errors::application::rtps::RtpsParseError,
    parse::application::protocols::bounded_capacity,
};

/// En-tete d'un message RTPS (DDSI-RTPS 2.5, §9.4.4).
///
/// ```mermaid
/// ---
/// title: RtpsHeader
/// ---
/// packet-beta
/// 0-31: "magic 'RTPS'"
/// 32-39: "version major u8"
/// 40-47: "version minor u8"
/// 48-63: "vendorId u16"
/// 64-159: "guidPrefix 12 octets"
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RtpsHeader {
    /// `RTPS`, ou `RTPX` (variante de RTI Connext).
    pub magic: [u8; 4],
    pub version_major: u8,
    pub version_minor: u8,
    /// Deux octets, `0x0101` pour RTI Connext, `0x0110` pour Cyclone DDS...
    pub vendor_id: u16,
    pub guid_prefix: [u8; 12],
}

/// Type d'un sous-message, d'apres son identifiant (§9.4.5.1.1 ; DDS
/// Security 1.1 §7.3.6.2 pour les `Secure*` ; 0x80 a 0xff pour les
/// vendeurs). `HeaderExtension` (0x00, DDSI-RTPS 2.5) est en fin d'enum,
/// ajoutee apres la 11.6.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubmessageKind {
    Pad,
    AckNack,
    Heartbeat,
    Gap,
    InfoTimestamp,
    InfoSource,
    InfoReplyIp4,
    InfoDestination,
    InfoReply,
    NackFrag,
    HeartbeatFrag,
    Data,
    DataFrag,
    SecureBody,
    SecurePrefix,
    SecurePostfix,
    SecureRtpsPrefix,
    SecureRtpsPostfix,
    VendorSpecific(u8),
    /// HEADER_EXTENSION (0x00, §9.4.5.2) : messageLength, horodatage
    /// d'emission, extensions, somme de controle, parametres.
    HeaderExtension,
}

impl SubmessageKind {
    fn from_id(id: u8) -> Self {
        match id {
            SUBMESSAGE_HEADER_EXTENSION => Self::HeaderExtension,
            SUBMESSAGE_PAD => Self::Pad,
            SUBMESSAGE_ACKNACK => Self::AckNack,
            SUBMESSAGE_HEARTBEAT => Self::Heartbeat,
            SUBMESSAGE_GAP => Self::Gap,
            SUBMESSAGE_INFO_TS => Self::InfoTimestamp,
            SUBMESSAGE_INFO_SRC => Self::InfoSource,
            SUBMESSAGE_INFO_REPLY_IP4 => Self::InfoReplyIp4,
            SUBMESSAGE_INFO_DST => Self::InfoDestination,
            SUBMESSAGE_INFO_REPLY => Self::InfoReply,
            SUBMESSAGE_NACK_FRAG => Self::NackFrag,
            SUBMESSAGE_HEARTBEAT_FRAG => Self::HeartbeatFrag,
            SUBMESSAGE_DATA => Self::Data,
            SUBMESSAGE_DATA_FRAG => Self::DataFrag,
            SUBMESSAGE_SEC_BODY => Self::SecureBody,
            SUBMESSAGE_SEC_PREFIX => Self::SecurePrefix,
            SUBMESSAGE_SEC_POSTFIX => Self::SecurePostfix,
            SUBMESSAGE_SRTPS_PREFIX => Self::SecureRtpsPrefix,
            SUBMESSAGE_SRTPS_POSTFIX => Self::SecureRtpsPostfix,
            other => Self::VendorSpecific(other),
        }
    }
}

/// Un `Time_t` (§9.3.2) : secondes et fraction de seconde en 2^-32 s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RtpsTime {
    pub seconds: u32,
    pub fraction: u32,
}

/// Somme de controle du message portee par le HEADER_EXTENSION (§9.4.2.15,
/// Table 9.8), lue en grand-boutiste quel que soit le flag E, et non
/// verifiee par le decodeur.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RtpsChecksum {
    /// Flag C2 seul.
    Crc32c(u32),
    /// Flag C1 seul.
    Crc64Xz(u64),
    /// Flags C1 et C2.
    Md5([u8; 16]),
}

/// Les champs du HEADER_EXTENSION (DDSI-RTPS 2.5 §8.3.7.3 et §9.4.5.2),
/// chacun present selon un flag, dans l'ordre du fil : messageLength (L),
/// rtpsSendTimestamp (T), uExtension4 (U), wExtension8 (W), la somme de
/// controle (C1, C2), puis une ParameterList (P) qui occupe le reste du
/// corps, voir [`RtpsSubmessage::header_extension_parameters`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RtpsHeaderExtension {
    /// Longueur du message entier, en-tete compris : celle du datagramme
    /// (§9.5), ce que le decodeur verifie.
    pub message_length: Option<u32>,
    pub send_timestamp: Option<RtpsTime>,
    pub u_extension: Option<[u8; 4]>,
    pub w_extension: Option<[u8; 8]>,
    pub checksum: Option<RtpsChecksum>,
    /// Flag P : une ParameterList suit la partie fixe.
    pub parameters: bool,
}

/// Les champs typees d'un sous-message, selon son type (§9.4.5). Les
/// identifiants d'entite sont les quatre octets `EntityId_t` tels quels,
/// `0x000003c2` pour le writer des publications par exemple.
/// `HeaderExtension` est en fin d'enum, ajoutee apres la 11.6.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubmessageDetails {
    Data {
        reader_id: u32,
        writer_id: u32,
        writer_sequence_number: i64,
        /// Flag Q : des QoS en ligne precedent les donnees.
        inline_qos: bool,
        /// Flag D : le corps porte des donnees serialisees.
        serialized_payload: bool,
        /// Flag K : le corps porte une cle serialisee.
        serialized_key: bool,
    },
    DataFrag {
        reader_id: u32,
        writer_id: u32,
        writer_sequence_number: i64,
        fragment_starting_number: u32,
        fragments_in_submessage: u16,
        fragment_size: u16,
        sample_size: u32,
    },
    Heartbeat {
        reader_id: u32,
        writer_id: u32,
        first_sequence_number: i64,
        last_sequence_number: i64,
        count: u32,
    },
    AckNack {
        reader_id: u32,
        writer_id: u32,
        /// Base du `SequenceNumberSet` acquitte.
        bitmap_base: i64,
        num_bits: u32,
        count: u32,
        /// Flag F : reponse finale, le reader n'attend rien de plus.
        final_flag: bool,
    },
    Gap {
        reader_id: u32,
        writer_id: u32,
        gap_start: i64,
        gap_list_base: i64,
        num_bits: u32,
    },
    HeartbeatFrag {
        reader_id: u32,
        writer_id: u32,
        writer_sequence_number: i64,
        last_fragment_number: u32,
        count: u32,
    },
    NackFrag {
        reader_id: u32,
        writer_id: u32,
        writer_sequence_number: i64,
        fragment_number_base: u32,
        num_bits: u32,
        count: u32,
    },
    /// `None` quand le flag I invalide l'horodatage.
    InfoTimestamp {
        timestamp: Option<RtpsTime>,
    },
    InfoDestination {
        guid_prefix: [u8; 12],
    },
    InfoSource {
        version_major: u8,
        version_minor: u8,
        vendor_id: u16,
        guid_prefix: [u8; 12],
    },
    /// PAD, INFO_REPLY, INFO_REPLY_IP4, DDS Security et sous-messages
    /// vendeur : corps non interprete.
    Opaque,
    HeaderExtension(RtpsHeaderExtension),
}

/// Un sous-message : son en-tete et son corps, zero-copie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RtpsSubmessage<'a> {
    pub kind: SubmessageKind,
    pub id: u8,
    pub flags: u8,
    /// Flag E : les champs du corps sont en petit-boutiste.
    pub little_endian: bool,
    /// `octetsToNextHeader` tel que porte par le wire : la longueur du
    /// corps, ou zero pour un dernier sous-message qui s'etend jusqu'a la
    /// fin du message (et pour un PAD ou un INFO_TS sans corps).
    pub octets_to_next_header: u16,
    /// Le corps, apres les quatre octets d'en-tete.
    pub body: &'a [u8],
    pub details: SubmessageDetails,
}

impl<'a> RtpsSubmessage<'a> {
    /// La ParameterList d'un HEADER_EXTENSION dont le flag P est leve
    /// (§9.4.2.11), telle quelle : les parametres restent en octets, et le
    /// PID_SENTINEL final est facultatif ici. `None` pour tout autre
    /// sous-message, ou sans le flag.
    pub fn header_extension_parameters(&self) -> Option<&'a [u8]> {
        match self.details {
            SubmessageDetails::HeaderExtension(extension) if extension.parameters => {
                self.body.get(header_extension_fixed_length(self.flags)..)
            }
            _ => None,
        }
    }
}

/// Un message RTPS : l'en-tete et ses sous-messages, dans l'ordre du wire.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RtpsMessage<'a> {
    pub header: RtpsHeader,
    pub submessages: Vec<RtpsSubmessage<'a>>,
    rest: &'a [u8],
}

impl<'a> RtpsMessage<'a> {
    /// Les octets du datagramme qui suivent ce message : un autre message,
    /// ou rien. Seul un message dont le HEADER_EXTENSION annonce la longueur
    /// peut etre suivi d'un autre.
    pub fn rest(&self) -> &'a [u8] {
        self.rest
    }
}

/// « Ping » RTI Connext : seize octets, magic, version, vendorId et le
/// texte `NDDSPING`, envoyes sur les ports de metatrafic pour sonder un
/// participant. Hors specification, mais present sur tout reseau RTI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RtpsPing {
    pub magic: [u8; 4],
    pub version_major: u8,
    pub version_minor: u8,
    pub vendor_id: u16,
    /// `NDDSPING`.
    pub text: [u8; 8],
}

/// Un datagramme RTPS : un message, ou un ping RTI.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RtpsPacket<'a> {
    Message(RtpsMessage<'a>),
    Ping(RtpsPing),
}

impl<'a> RtpsPacket<'a> {
    pub fn vendor_id(&self) -> u16 {
        match self {
            Self::Message(message) => message.header.vendor_id,
            Self::Ping(ping) => ping.vendor_id,
        }
    }

    /// `(major, minor)`.
    pub fn version(&self) -> (u8, u8) {
        match self {
            Self::Message(message) => (message.header.version_major, message.header.version_minor),
            Self::Ping(ping) => (ping.version_major, ping.version_minor),
        }
    }

    /// Le message, `None` pour un ping.
    pub fn message(&self) -> Option<&RtpsMessage<'a>> {
        match self {
            Self::Message(message) => Some(message),
            Self::Ping(_) => None,
        }
    }

    /// Les messages d'un datagramme, dans l'ordre. Un datagramme en porte
    /// un, sauf quand le HEADER_EXTENSION d'un message annonce sa longueur :
    /// un autre peut alors le suivre ([`RtpsMessage::rest`]). L'iterateur
    /// s'arrete apres la premiere erreur.
    pub fn messages(payload: &'a [u8]) -> RtpsMessages<'a> {
        RtpsMessages { rest: payload }
    }

    /// Sonde : des messages bien formes qui pavent le datagramme.
    pub(crate) fn is_datagram_match(payload: &'a [u8]) -> bool {
        if payload.is_empty() {
            return false;
        }
        // Le parcours de [`RtpsPacket::messages`], sans garder les
        // sous-messages : apres un ping, rien ne suit.
        let mut rest = payload;
        while !rest.is_empty() {
            rest = match walk_message(rest, |_| {}) {
                Ok(Walked::Message { end, .. }) => &rest[end..],
                Ok(Walked::Ping(_)) => &[],
                Err(_) => return false,
            };
        }
        true
    }
}

/// Iterateur sur les messages d'un datagramme ([`RtpsPacket::messages`]).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RtpsMessages<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for RtpsMessages<'a> {
    type Item = Result<RtpsPacket<'a>, RtpsParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let packet = RtpsPacket::try_from(self.rest);
        // Apres une erreur ou un ping, rien ne suit.
        self.rest = match &packet {
            Ok(RtpsPacket::Message(message)) => message.rest,
            _ => &[],
        };
        Some(packet)
    }
}

impl<'a> TryFrom<&'a [u8]> for RtpsPacket<'a> {
    type Error = RtpsParseError;

    fn try_from(payload: &'a [u8]) -> Result<Self, Self::Error> {
        let mut submessages = Vec::new();
        let walked = walk_message(payload, |submessage| {
            // Reserve au premier sous-message : un datagramme refuse avant
            // lui n'alloue rien.
            if submessages.is_empty() {
                submessages.reserve_exact(bounded_capacity(
                    payload.len() / RTPS_SUBMESSAGE_HEADER_LENGTH,
                    payload.len() - RTPS_HEADER_LENGTH,
                    RTPS_SUBMESSAGE_HEADER_LENGTH,
                ));
            }
            submessages.push(submessage);
        })?;
        Ok(match walked {
            Walked::Ping(ping) => RtpsPacket::Ping(ping),
            Walked::Message { header, end } => RtpsPacket::Message(RtpsMessage {
                header,
                submessages,
                rest: &payload[end..],
            }),
        })
    }
}

/// Ce que rend [`walk_message`] : un ping, ou l'en-tete d'un message et
/// l'offset ou il finit.
enum Walked {
    Ping(RtpsPing),
    Message { header: RtpsHeader, end: usize },
}

/// Le parcours d'un message RTPS, commun au decodeur et a la sonde : memes
/// controles, dans le meme ordre. Chaque sous-message passe a `sink` : le
/// decodeur les garde, la sonde les jette et n'alloue rien.
fn walk_message<'a>(
    payload: &'a [u8],
    mut sink: impl FnMut(RtpsSubmessage<'a>),
) -> Result<Walked, RtpsParseError> {
    if payload.len() == RTPS_PING_LENGTH && payload[8..] == RTPS_PING_TEXT {
        let magic = extract_magic(payload)?;
        let (version_major, version_minor) = extract_version(payload[4], payload[5])?;
        return Ok(Walked::Ping(RtpsPing {
            magic,
            version_major,
            version_minor,
            vendor_id: u16::from_be_bytes([payload[6], payload[7]]),
            text: RTPS_PING_TEXT,
        }));
    }
    ensure_len(payload, RTPS_HEADER_LENGTH)?;
    let magic = extract_magic(payload)?;
    let (version_major, version_minor) = extract_version(payload[4], payload[5])?;
    let header = RtpsHeader {
        magic,
        version_major,
        version_minor,
        vendor_id: u16::from_be_bytes([payload[6], payload[7]]),
        guid_prefix: payload[8..20].try_into().unwrap_or([0; 12]),
    };

    let mut has_submessage = false;
    // La fin du message : celle du datagramme, tant qu'un
    // HEADER_EXTENSION n'en annonce pas une autre.
    let mut end = payload.len();
    let mut offset = RTPS_HEADER_LENGTH;
    while offset < end {
        let (submessage, consumed) = parse_submessage(&payload[..end], offset)?;
        // Le HEADER_EXTENSION suit immediatement l'en-tete (§8.3.3.2).
        // Son messageLength, s'il est la, finit le message : a la fin du
        // datagramme, ou devant le message suivant (#383).
        if let SubmessageDetails::HeaderExtension(extension) = submessage.details {
            if offset != RTPS_HEADER_LENGTH {
                return Err(RtpsParseError::MisplacedHeaderExtension { offset });
            }
            if let Some(declared) = extension.message_length {
                end = extract_message_end(declared, offset + consumed, payload)?;
            }
        }
        sink(submessage);
        has_submessage = true;
        offset += consumed;
    }
    if !has_submessage {
        return Err(RtpsParseError::NoSubmessage);
    }
    Ok(Walked::Message { header, end })
}

/// Decoupe le sous-message qui commence a `offset` ; rend le sous-message
/// et le nombre d'octets consommes, en-tete compris.
fn parse_submessage(
    payload: &[u8],
    offset: usize,
) -> Result<(RtpsSubmessage<'_>, usize), RtpsParseError> {
    let rest = &payload[offset..];
    ensure_len(rest, RTPS_SUBMESSAGE_HEADER_LENGTH).map_err(|_| RtpsParseError::Truncated {
        expected: offset + RTPS_SUBMESSAGE_HEADER_LENGTH,
        actual: payload.len(),
    })?;
    let id = validate_submessage_id(rest[0], offset)?;
    let flags = rest[1];
    let little_endian = flags & RTPS_FLAG_ENDIANNESS != 0;
    let declared = read_u16([rest[2], rest[3]], little_endian);
    let available = rest.len() - RTPS_SUBMESSAGE_HEADER_LENGTH;
    let body_len = submessage_body_length(id, offset, declared, available)?;
    let body = &rest[RTPS_SUBMESSAGE_HEADER_LENGTH..RTPS_SUBMESSAGE_HEADER_LENGTH + body_len];
    let details = submessage_details(id, flags, little_endian, body, offset)?;
    Ok((
        RtpsSubmessage {
            kind: SubmessageKind::from_id(id),
            id,
            flags,
            little_endian,
            octets_to_next_header: declared,
            body,
            details,
        },
        RTPS_SUBMESSAGE_HEADER_LENGTH + body_len,
    ))
}

/// Les champs d'un HEADER_EXTENSION (§9.4.5.2) que ses flags annoncent, dans
/// l'ordre du fil ; la somme de controle en grand-boutiste quel que soit E
/// (Table 9.8) ; la ParameterList, s'il y en a une, occupe le reste. `body`
/// porte au moins `header_extension_fixed_length(flags)` octets.
fn header_extension(flags: u8, little_endian: bool, body: &[u8]) -> RtpsHeaderExtension {
    let mut cursor = 0;
    let mut field = |len: usize| {
        let start = cursor;
        cursor += len;
        &body[start..start + len]
    };
    let message_length = (flags & HEADER_EXTENSION_FLAG_LENGTH != 0)
        .then(|| read_u32(field(4).try_into().unwrap_or([0; 4]), little_endian));
    let send_timestamp = (flags & HEADER_EXTENSION_FLAG_TIMESTAMP != 0).then(|| {
        let seconds = read_u32(field(4).try_into().unwrap_or([0; 4]), little_endian);
        let fraction = read_u32(field(4).try_into().unwrap_or([0; 4]), little_endian);
        RtpsTime { seconds, fraction }
    });
    let u_extension = (flags & HEADER_EXTENSION_FLAG_UEXTENSION4 != 0)
        .then(|| field(4).try_into().unwrap_or([0; 4]));
    let w_extension = (flags & HEADER_EXTENSION_FLAG_WEXTENSION8 != 0)
        .then(|| field(8).try_into().unwrap_or([0; 8]));
    let checksum = match header_extension_checksum_length(flags) {
        4 => Some(RtpsChecksum::Crc32c(u32::from_be_bytes(
            field(4).try_into().unwrap_or([0; 4]),
        ))),
        8 => Some(RtpsChecksum::Crc64Xz(u64::from_be_bytes(
            field(8).try_into().unwrap_or([0; 8]),
        ))),
        16 => Some(RtpsChecksum::Md5(field(16).try_into().unwrap_or([0; 16]))),
        _ => None,
    };
    RtpsHeaderExtension {
        message_length,
        send_timestamp,
        u_extension,
        w_extension,
        checksum,
        parameters: flags & HEADER_EXTENSION_FLAG_PARAMETERS != 0,
    }
}

/// Les champs typees d'un corps, apres verification de sa longueur
/// minimale pour le type (§9.4.5.2, HEADER_EXTENSION, a §9.4.5.15,
/// INFO_REPLY_IP4).
fn submessage_details(
    id: u8,
    flags: u8,
    little_endian: bool,
    body: &[u8],
    offset: usize,
) -> Result<SubmessageDetails, RtpsParseError> {
    let at = |start: usize| -> [u8; 4] {
        [
            body[start],
            body[start + 1],
            body[start + 2],
            body[start + 3],
        ]
    };
    let u32_at = |start: usize| read_u32(at(start), little_endian);
    let entity_at = |start: usize| u32::from_be_bytes(at(start));
    let sn_at = |start: usize| {
        read_sequence_number(
            [
                body[start],
                body[start + 1],
                body[start + 2],
                body[start + 3],
                body[start + 4],
                body[start + 5],
                body[start + 6],
                body[start + 7],
            ],
            little_endian,
        )
    };
    let needs = |expected: usize| validate_body_length(id, offset, expected, body.len());

    Ok(match id {
        SUBMESSAGE_HEADER_EXTENSION => {
            needs(header_extension_fixed_length(flags))?;
            SubmessageDetails::HeaderExtension(header_extension(flags, little_endian, body))
        }
        SUBMESSAGE_DATA => {
            // extraFlags u16, octetsToInlineQos u16, readerId, writerId, writerSN.
            needs(20)?;
            SubmessageDetails::Data {
                reader_id: entity_at(4),
                writer_id: entity_at(8),
                writer_sequence_number: sn_at(12),
                inline_qos: flags & DATA_FLAG_INLINE_QOS != 0,
                serialized_payload: flags & DATA_FLAG_DATA != 0,
                serialized_key: flags & DATA_FLAG_KEY != 0,
            }
        }
        SUBMESSAGE_DATA_FRAG => {
            // ... puis fragmentStartingNum u32, fragmentsInSubmessage u16,
            // fragmentSize u16, sampleSize u32.
            needs(32)?;
            SubmessageDetails::DataFrag {
                reader_id: entity_at(4),
                writer_id: entity_at(8),
                writer_sequence_number: sn_at(12),
                fragment_starting_number: u32_at(20),
                fragments_in_submessage: read_u16([body[24], body[25]], little_endian),
                fragment_size: read_u16([body[26], body[27]], little_endian),
                sample_size: u32_at(28),
            }
        }
        SUBMESSAGE_HEARTBEAT => {
            needs(28)?;
            SubmessageDetails::Heartbeat {
                reader_id: entity_at(0),
                writer_id: entity_at(4),
                first_sequence_number: sn_at(8),
                last_sequence_number: sn_at(16),
                count: u32_at(24),
            }
        }
        SUBMESSAGE_ACKNACK => {
            // readerId, writerId, SequenceNumberSet (base, numBits, bitmap), count.
            needs(24)?;
            let num_bits = u32_at(16);
            let bitmap = bitmap_length(num_bits);
            needs(24 + bitmap)?;
            SubmessageDetails::AckNack {
                reader_id: entity_at(0),
                writer_id: entity_at(4),
                bitmap_base: sn_at(8),
                num_bits,
                count: u32_at(20 + bitmap),
                final_flag: flags & 0x02 != 0,
            }
        }
        SUBMESSAGE_GAP => {
            // readerId, writerId, gapStart, gapList (base, numBits, bitmap).
            needs(28)?;
            let num_bits = u32_at(24);
            needs(28 + bitmap_length(num_bits))?;
            SubmessageDetails::Gap {
                reader_id: entity_at(0),
                writer_id: entity_at(4),
                gap_start: sn_at(8),
                gap_list_base: sn_at(16),
                num_bits,
            }
        }
        SUBMESSAGE_HEARTBEAT_FRAG => {
            // readerId, writerId, writerSN, lastFragmentNum, count.
            needs(24)?;
            SubmessageDetails::HeartbeatFrag {
                reader_id: entity_at(0),
                writer_id: entity_at(4),
                writer_sequence_number: sn_at(8),
                last_fragment_number: u32_at(16),
                count: u32_at(20),
            }
        }
        SUBMESSAGE_NACK_FRAG => {
            // readerId, writerId, writerSN, FragmentNumberSet (base, numBits,
            // bitmap), count.
            needs(28)?;
            let num_bits = u32_at(20);
            let bitmap = bitmap_length(num_bits);
            needs(28 + bitmap)?;
            SubmessageDetails::NackFrag {
                reader_id: entity_at(0),
                writer_id: entity_at(4),
                writer_sequence_number: sn_at(8),
                fragment_number_base: u32_at(16),
                num_bits,
                count: u32_at(24 + bitmap),
            }
        }
        SUBMESSAGE_INFO_TS => {
            // Flag I : pas d'horodatage.
            if flags & 0x02 != 0 {
                SubmessageDetails::InfoTimestamp { timestamp: None }
            } else {
                needs(8)?;
                SubmessageDetails::InfoTimestamp {
                    timestamp: Some(RtpsTime {
                        seconds: u32_at(0),
                        fraction: u32_at(4),
                    }),
                }
            }
        }
        SUBMESSAGE_INFO_DST => {
            needs(12)?;
            SubmessageDetails::InfoDestination {
                guid_prefix: body[..12].try_into().unwrap_or([0; 12]),
            }
        }
        SUBMESSAGE_INFO_SRC => {
            // unused u32, version, vendorId, guidPrefix.
            needs(20)?;
            SubmessageDetails::InfoSource {
                version_major: body[4],
                version_minor: body[5],
                vendor_id: u16::from_be_bytes([body[6], body[7]]),
                guid_prefix: body[8..20].try_into().unwrap_or([0; 12]),
            }
        }
        SUBMESSAGE_INFO_REPLY_IP4 => {
            // unicastLocator (adresse 4, port 4), multicast optionnel.
            needs(8)?;
            SubmessageDetails::Opaque
        }
        SUBMESSAGE_INFO_REPLY => {
            // LocatorList : au moins son compteur.
            needs(4)?;
            SubmessageDetails::Opaque
        }
        _ => SubmessageDetails::Opaque,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trame 1 de pcaps_exemple/protocols/rtps/wireshark_6449_opendds_messenger.pcap
    /// (OpenDDS vers 239.255.0.1:7401) : INFO_TS puis DATA dont
    /// octetsToNextHeader vaut zero (dernier sous-message, jusqu'a la fin).
    const OPENDDS_FRAME_1: &str = concat!(
        "525450530201010301030000000000000000000109010800ed58934e4ed4d2d4150b000000001000",
        "0000000000000102ffffffff000000007100040000000000010000000001000063000000"
    );

    /// Trame 9 de pcaps_exemple/protocols/rtps/talker-listener-rtps.pcapng
    /// (Cyclone DDS, ROS 2, boucle locale) : INFO_DST, INFO_TS, DATA, HEARTBEAT.
    const CYCLONE_FRAME_9: &str = concat!(
        "525450530201011054a61001319843eca3669a350e010c005ab810011636c7d51895c54e09010800",
        "b7eee960f395406e1505300000001000000200c7000200c200000000010000000001000054a61001",
        "319843eca3669a3500000001010000000000000007011c00000200c7000200c20000000001000000",
        "000000000100000002000000"
    );

    /// Trame 8 de la meme capture : INFO_DST puis trois ACKNACK, le dernier
    /// avec un bitmap d'un mot.
    const CYCLONE_FRAME_8: &str = concat!(
        "52545053020101105ab810011636c7d51895c54e0e010c0054a61001319843eca3669a3506031800",
        "000003c7000003c20000000001000000000000000100000006031800000004c7000004c200000000",
        "01000000000000000100000006031c00000200c7000200c2000000000100000001000000000000800",
        "1000000"
    );

    /// Trame 1 de pcaps_exemple/protocols/rtps/rtps.pcap (nDPI, RTI Connext
    /// en boucle locale 7410) : le ping RTI, seize octets.
    const RTI_PING: &str = "52545053020101014e44445350494e47";

    /// Trame 2 de pcaps_exemple/protocols/rtps/RTPS_Discovery.pcapng : magic
    /// `RTPX`, INFO_TS puis DATA de 876 octets — seul l'en-tete est garde
    /// ici, le DATA est reduit a son minimum (octets synthetiques).
    const RTPX_HEADER: &str = "52545058020101010a4601a700008c3800000002";

    /// #186 : message synthetique RTPS 2.5 (vendorId eProsima) ouvert par un
    /// HEADER_EXTENSION en petit-boutiste, flags L, T et C2 (0x27) :
    /// messageLength 72, horodatage 2024-10-17 05:26:24.25 UTC, CRC-32C
    /// 0xf6a73582 (que tshark 4.6.6 juge « correct » avec
    /// `rtps.enable_rtps_checksum_check`), puis un DATA.
    const HEADER_EXTENSION_L_T_CRC32C: &str = concat!(
        "525450530205010f010faabbccddeeff00112233002710004800000000a0106700000040f6a73582",
        "15051c000000100000000000000001020000000001000000000100002a000000"
    );
    /// Le meme DATA derriere un HEADER_EXTENSION en grand-boutiste, flags U,
    /// W, C1 et C2 (0x78) : uExtension4, wExtension8 et MD5.
    const HEADER_EXTENSION_U_W_MD5: &str = concat!(
        "525450530205010f010faabbccddeeff001122330078001c0a0b0c0d1011121314151617",
        "000102030405060708090a0b0c0d0e0f",
        "15051c000000100000000000000001020000000001000000000100002a000000"
    );
    /// Flag P seul (0x81) : une ParameterList d'un parametre vendeur
    /// (PID 0x8001, quatre octets) et son PID_SENTINEL.
    const HEADER_EXTENSION_PARAMETERS: &str = concat!(
        "525450530205010f010faabbccddeeff0011223300810c0001800400aabbccdd01000000",
        "15051c000000100000000000000001020000000001000000000100002a000000"
    );
    /// Flags L et C1 (0x43) : messageLength 68 et CRC-64/XZ.
    const HEADER_EXTENSION_L_CRC64: &str = concat!(
        "525450530205010f010faabbccddeeff0011223300430c00440000000102030405060708",
        "15051c000000100000000000000001020000000001000000000100002a000000"
    );

    fn message(hex: &str) -> (Vec<u8>, RtpsMessage<'static>) {
        let bytes: &'static [u8] = Box::leak(hex::decode(hex).unwrap().into_boxed_slice());
        match RtpsPacket::try_from(bytes).expect("message RTPS") {
            RtpsPacket::Message(message) => (bytes.to_vec(), message),
            other => panic!("ping inattendu : {other:?}"),
        }
    }

    #[test]
    fn test_header_extension_of_rtps_2_5_is_decoded() {
        let (_, msg) = message(HEADER_EXTENSION_L_T_CRC32C);
        assert_eq!(msg.header.version_minor, 5);
        assert_eq!(msg.header.vendor_id, 0x010f);
        assert_eq!(msg.submessages.len(), 2);
        let extension = &msg.submessages[0];
        assert_eq!(extension.kind, SubmessageKind::HeaderExtension);
        assert_eq!((extension.id, extension.flags), (0x00, 0x27));
        assert!(extension.little_endian);
        assert_eq!(extension.octets_to_next_header, 16);
        assert_eq!(extension.body.len(), 16);
        assert_eq!(
            extension.details,
            SubmessageDetails::HeaderExtension(RtpsHeaderExtension {
                message_length: Some(72),
                send_timestamp: Some(RtpsTime {
                    seconds: 0x6710_a000,
                    fraction: 0x4000_0000,
                }),
                u_extension: None,
                w_extension: None,
                checksum: Some(RtpsChecksum::Crc32c(0xf6a7_3582)),
                parameters: false,
            })
        );
        assert_eq!(extension.header_extension_parameters(), None);
        let data = &msg.submessages[1];
        assert_eq!(data.kind, SubmessageKind::Data);
        std::assert_matches!(
            data.details,
            SubmessageDetails::Data {
                writer_id: 0x0000_0102,
                writer_sequence_number: 1,
                ..
            }
        );

        let (_, msg) = message(HEADER_EXTENSION_U_W_MD5);
        let extension = &msg.submessages[0];
        assert!(!extension.little_endian);
        assert_eq!(extension.octets_to_next_header, 28);
        assert_eq!(
            extension.details,
            SubmessageDetails::HeaderExtension(RtpsHeaderExtension {
                message_length: None,
                send_timestamp: None,
                u_extension: Some([0x0a, 0x0b, 0x0c, 0x0d]),
                w_extension: Some([0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]),
                checksum: Some(RtpsChecksum::Md5([
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
                ])),
                parameters: false,
            })
        );
        assert_eq!(msg.submessages[1].kind, SubmessageKind::Data);

        let (_, msg) = message(HEADER_EXTENSION_PARAMETERS);
        let extension = &msg.submessages[0];
        let SubmessageDetails::HeaderExtension(details) = extension.details else {
            panic!("HEADER_EXTENSION attendu");
        };
        assert!(details.parameters);
        assert_eq!((details.message_length, details.checksum), (None, None));
        assert_eq!(
            extension.header_extension_parameters(),
            Some(
                &[
                    0x01, 0x80, 0x04, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x00, 0x00, 0x00
                ][..]
            )
        );
        assert_eq!(msg.submessages[1].kind, SubmessageKind::Data);

        let (_, msg) = message(HEADER_EXTENSION_L_CRC64);
        assert_eq!(
            msg.submessages[0].details,
            SubmessageDetails::HeaderExtension(RtpsHeaderExtension {
                message_length: Some(68),
                send_timestamp: None,
                u_extension: None,
                w_extension: None,
                checksum: Some(RtpsChecksum::Crc64Xz(0x0102_0304_0506_0708)),
                parameters: false,
            })
        );

        // Et la sonde aveugle etiquette le datagramme RTPS.
        let bytes = hex::decode(HEADER_EXTENSION_L_T_CRC32C).unwrap();
        let transport = crate::parse::transport::Transport {
            protocol: crate::parse::transport::protocols::TransportProtocol::Udp,
            source_port: Some(7400),
            destination_port: Some(7400),
            payload: Some(bytes.as_slice()),
            details: None,
        };
        assert_eq!(
            crate::parse::dispatch::classify(&transport, &[]).map(|a| a.protocol.label()),
            Some("RTPS")
        );
    }

    /// Synthetique : le message reel a HEADER_EXTENSION, deux fois dans le
    /// meme datagramme, ce que RTI Connext 7.5 emet et que le corpus ne
    /// montre pas (#383). Le `messageLength` du premier dit ou il finit.
    #[test]
    fn test_messages_packed_in_one_datagram() {
        let one = hex::decode(HEADER_EXTENSION_L_T_CRC32C).unwrap();
        assert_eq!(one.len(), 72);
        let mut two = one.clone();
        two.extend(&one);

        let RtpsPacket::Message(first) = RtpsPacket::try_from(two.as_slice()).unwrap() else {
            panic!("pas un message");
        };
        assert_eq!(first.rest(), one.as_slice());
        let alone = RtpsPacket::try_from(one.as_slice()).unwrap();
        assert_eq!(
            alone.message().map(|m| &m.submessages),
            Some(&first.submessages)
        );
        assert_eq!(alone.message().map(RtpsMessage::rest), Some(&[][..]));

        let messages: Vec<_> = RtpsPacket::messages(&two)
            .collect::<Result<_, _>>()
            .expect("deux messages");
        assert_eq!(messages.len(), 2);
        assert!(RtpsPacket::is_datagram_match(&two));
        assert_eq!(RtpsPacket::messages(&one).count(), 1);

        // Ce qui suit le premier message doit etre un message : un en-tete
        // entier, ouvert par le magic.
        let mismatch = |bytes: &[u8]| RtpsParseError::HeaderExtensionLengthMismatch {
            declared: 72,
            actual: bytes.len(),
        };
        let mut trailing = one.clone();
        trailing.extend(&one[..19]);
        assert_eq!(
            RtpsPacket::try_from(trailing.as_slice()),
            Err(mismatch(&trailing))
        );
        let mut garbage = two.clone();
        garbage[72] = b'X';
        assert_eq!(
            RtpsPacket::try_from(garbage.as_slice()),
            Err(mismatch(&garbage))
        );
        // Un second message faux : le premier se lit, la sonde refuse.
        let mut broken = two.clone();
        broken[72 + 20] = 0x7f;
        assert!(RtpsPacket::try_from(broken.as_slice()).is_ok());
        let results: Vec<_> = RtpsPacket::messages(&broken).collect();
        assert_eq!(results.len(), 2);
        assert!(results[0].is_ok() && results[1].is_err());
        assert!(!RtpsPacket::is_datagram_match(&broken));
        assert!(!RtpsPacket::is_datagram_match(&[]));
    }

    #[test]
    fn test_header_extension_validity() {
        let bytes = hex::decode(HEADER_EXTENSION_L_T_CRC32C).unwrap();
        // Un corps trop court d'un octet pour les champs que les flags
        // annoncent.
        let mut short = bytes.clone();
        short[22] = 15;
        short.remove(39);
        assert_eq!(
            RtpsPacket::try_from(short.as_slice()),
            Err(RtpsParseError::SubmessageTooShort {
                id: 0x00,
                offset: 20,
                expected: 16,
                actual: 15,
            })
        );
        // Un messageLength qui n'est pas la longueur du datagramme.
        let mut mismatch = bytes.clone();
        mismatch[24] = 71;
        assert_eq!(
            RtpsPacket::try_from(mismatch.as_slice()),
            Err(RtpsParseError::HeaderExtensionLengthMismatch {
                declared: 71,
                actual: 72,
            })
        );
        // Un HEADER_EXTENSION en deuxieme position, apres un INFO_TS (tshark
        // 4.6.6 ne s'en plaint pas).
        let mut misplaced = bytes[..20].to_vec();
        misplaced.extend_from_slice(&hex::decode("0901080000a0106700000040").unwrap());
        misplaced.extend_from_slice(&bytes[20..]);
        misplaced[24 + 12] = 84;
        assert_eq!(
            RtpsPacket::try_from(misplaced.as_slice()),
            Err(RtpsParseError::MisplacedHeaderExtension { offset: 32 })
        );
        // Les autres identifiants hors table restent reserves.
        let mut reserved = bytes.clone();
        reserved[20] = 0x05;
        assert_eq!(
            RtpsPacket::try_from(reserved.as_slice()),
            Err(RtpsParseError::ReservedSubmessageId {
                id: 0x05,
                offset: 20,
            })
        );
    }

    #[test]
    fn test_decodes_opendds_data_to_the_end_of_the_message() {
        let (bytes, message) = message(OPENDDS_FRAME_1);
        assert_eq!(message.header.magic, *b"RTPS");
        assert_eq!(message.header.version_major, 2);
        assert_eq!(message.header.version_minor, 1);
        assert_eq!(message.header.vendor_id, 0x0103);
        assert_eq!(
            message.header.guid_prefix,
            [0x01, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]
        );
        assert_eq!(message.submessages.len(), 2);
        let info_ts = &message.submessages[0];
        assert_eq!(info_ts.kind, SubmessageKind::InfoTimestamp);
        assert!(info_ts.little_endian);
        assert_eq!(info_ts.octets_to_next_header, 8);
        assert_eq!(
            info_ts.details,
            SubmessageDetails::InfoTimestamp {
                timestamp: Some(RtpsTime {
                    seconds: 0x4e93_58ed, // 2011-10-10 20:43:25 UTC
                    fraction: 0xd4d2_d44e,
                })
            }
        );
        let data = &message.submessages[1];
        assert_eq!(data.kind, SubmessageKind::Data);
        assert_eq!(data.flags, 0x0b);
        assert_eq!(data.octets_to_next_header, 0);
        assert_eq!(data.body.len(), bytes.len() - 20 - 12 - 4);
        assert_eq!(
            data.details,
            SubmessageDetails::Data {
                reader_id: 0,
                writer_id: 0x0000_0102,
                writer_sequence_number: -1 << 32, // 18446744069414584320 chez tshark
                inline_qos: true,
                serialized_payload: false,
                serialized_key: true,
            }
        );
    }

    #[test]
    fn test_decodes_cyclone_discovery_against_tshark() {
        let (_, message) = message(CYCLONE_FRAME_9);
        assert_eq!(message.header.vendor_id, 0x0110);
        let kinds: Vec<SubmessageKind> = message.submessages.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            [
                SubmessageKind::InfoDestination,
                SubmessageKind::InfoTimestamp,
                SubmessageKind::Data,
                SubmessageKind::Heartbeat,
            ]
        );
        let lengths: Vec<usize> = message.submessages.iter().map(|s| s.body.len()).collect();
        assert_eq!(lengths, [12, 8, 48, 28]);
        assert_eq!(
            message.submessages[0].details,
            SubmessageDetails::InfoDestination {
                guid_prefix: [
                    0x5a, 0xb8, 0x10, 0x01, 0x16, 0x36, 0xc7, 0xd5, 0x18, 0x95, 0xc5, 0x4e
                ]
            }
        );
        assert_eq!(
            message.submessages[2].details,
            SubmessageDetails::Data {
                reader_id: 0x0002_00c7,
                writer_id: 0x0002_00c2,
                writer_sequence_number: 1,
                inline_qos: false,
                serialized_payload: true,
                serialized_key: false,
            }
        );
        assert_eq!(
            message.submessages[3].details,
            SubmessageDetails::Heartbeat {
                reader_id: 0x0002_00c7,
                writer_id: 0x0002_00c2,
                first_sequence_number: 1,
                last_sequence_number: 1,
                count: 2,
            }
        );
    }

    #[test]
    fn test_decodes_acknack_bitmaps() {
        let (_, message) = message(CYCLONE_FRAME_8);
        assert_eq!(message.submessages.len(), 4);
        assert_eq!(
            message.submessages[1].details,
            SubmessageDetails::AckNack {
                reader_id: 0x0000_03c7,
                writer_id: 0x0000_03c2,
                bitmap_base: 1,
                num_bits: 0,
                count: 1,
                final_flag: true,
            }
        );
        assert_eq!(
            message.submessages[3].details,
            SubmessageDetails::AckNack {
                reader_id: 0x0002_00c7,
                writer_id: 0x0002_00c2,
                bitmap_base: 1,
                num_bits: 1,
                count: 1,
                final_flag: true,
            }
        );
        assert_eq!(message.submessages[3].body.len(), 28);
    }

    #[test]
    fn test_decodes_the_rti_ping_and_the_rtpx_magic() {
        let bytes = hex::decode(RTI_PING).unwrap();
        let packet = RtpsPacket::try_from(bytes.as_slice()).expect("ping RTI");
        assert_eq!(
            packet,
            RtpsPacket::Ping(RtpsPing {
                magic: *b"RTPS",
                version_major: 2,
                version_minor: 1,
                vendor_id: 0x0101,
                text: *b"NDDSPING",
            })
        );
        assert_eq!(packet.vendor_id(), 0x0101);
        assert_eq!(packet.version(), (2, 1));
        assert!(packet.message().is_none());
        // Seize octets sans le texte : un en-tete tronque, pas un ping.
        let mut other = bytes.clone();
        other[8] = b'X';
        assert_eq!(
            RtpsPacket::try_from(other.as_slice()),
            Err(RtpsParseError::Truncated {
                expected: 20,
                actual: 16
            })
        );

        // RTPX : l'en-tete reel de la trame 2 de RTPS_Discovery.pcapng puis
        // un DATA minimal de 20 octets (synthetique).
        let mut rtpx = hex::decode(RTPX_HEADER).unwrap();
        rtpx.extend_from_slice(&[0x15, 0x01, 0x14, 0x00]);
        rtpx.extend_from_slice(&[0; 20]);
        let RtpsPacket::Message(message) = RtpsPacket::try_from(rtpx.as_slice()).expect("RTPX")
        else {
            panic!("message attendu");
        };
        assert_eq!(message.header.magic, *b"RTPX");
        assert_eq!(message.header.vendor_id, 0x0101);
        assert_eq!(message.submessages.len(), 1);
        assert_eq!(message.submessages[0].kind, SubmessageKind::Data);
    }

    #[test]
    fn test_rejects_bad_magic_version_and_empty_messages() {
        let mut bytes = hex::decode(CYCLONE_FRAME_9).unwrap();
        assert_eq!(
            RtpsPacket::try_from(&bytes[..20]),
            Err(RtpsParseError::NoSubmessage)
        );
        std::assert_matches!(
            RtpsPacket::try_from(&bytes[..10]),
            Err(RtpsParseError::Truncated {
                expected: 20,
                actual: 10
            })
        );
        bytes[4] = 1;
        assert_eq!(
            RtpsPacket::try_from(bytes.as_slice()),
            Err(RtpsParseError::UnsupportedVersion { major: 1, minor: 1 })
        );
        bytes[4] = 2;
        bytes[0] = b'G';
        assert_eq!(
            RtpsPacket::try_from(bytes.as_slice()),
            Err(RtpsParseError::InvalidMagic(*b"GTPS"))
        );
    }

    #[test]
    fn test_rejects_submessages_that_do_not_tile_the_message() {
        let bytes = hex::decode(CYCLONE_FRAME_9).unwrap();
        // INFO_DST annonce 12 octets : en declarer 200 deborde.
        let mut overflow = bytes.clone();
        overflow[22] = 200;
        assert_eq!(
            RtpsPacket::try_from(overflow.as_slice()),
            Err(RtpsParseError::SubmessageOverflow {
                id: 0x0e,
                offset: 20,
                declared: 200,
                available: bytes.len() - 24,
            })
        );
        // Un octet de trop apres le dernier sous-message : en-tete tronque.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            RtpsPacket::try_from(trailing.as_slice()),
            Err(RtpsParseError::Truncated {
                expected: bytes.len() + 4,
                actual: bytes.len() + 1,
            })
        );
        // Identifiant reserve.
        let mut reserved = bytes.clone();
        reserved[20] = 0x02;
        assert_eq!(
            RtpsPacket::try_from(reserved.as_slice()),
            Err(RtpsParseError::ReservedSubmessageId {
                id: 0x02,
                offset: 20
            })
        );
        // HEARTBEAT de 20 octets au lieu de 28.
        let mut short = bytes[..bytes.len() - 8].to_vec();
        short[bytes.len() - 32 + 2] = 20;
        assert_eq!(
            RtpsPacket::try_from(short.as_slice()),
            Err(RtpsParseError::SubmessageTooShort {
                id: 0x07,
                offset: bytes.len() - 32,
                expected: 28,
                actual: 20,
            })
        );
    }

    /// Octets synthetiques : INFO_TS sans horodatage (flag I,
    /// octetsToNextHeader nul), PAD, puis un sous-message vendeur en
    /// grand-boutiste.
    #[test]
    fn test_empty_info_ts_pad_and_vendor_submessages() {
        let mut bytes = hex::decode(CYCLONE_FRAME_9).unwrap()[..20].to_vec();
        bytes.extend_from_slice(&[0x09, 0x02, 0x00, 0x00]);
        bytes.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]);
        bytes.extend_from_slice(&[0x80, 0x00, 0x00, 0x03, 0xaa, 0xbb, 0xcc]);
        let RtpsPacket::Message(message) =
            RtpsPacket::try_from(bytes.as_slice()).expect("synthetique")
        else {
            panic!("message attendu");
        };
        let kinds: Vec<SubmessageKind> = message.submessages.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            [
                SubmessageKind::InfoTimestamp,
                SubmessageKind::Pad,
                SubmessageKind::VendorSpecific(0x80),
            ]
        );
        assert_eq!(
            message.submessages[0].details,
            SubmessageDetails::InfoTimestamp { timestamp: None }
        );
        assert!(message.submessages[1].body.is_empty());
        let vendor = &message.submessages[2];
        assert!(!vendor.little_endian);
        assert_eq!(vendor.body, &[0xaa, 0xbb, 0xcc]);
        assert_eq!(vendor.details, SubmessageDetails::Opaque);
    }
}
