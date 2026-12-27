// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! EAPOL, EAP over LAN (IEEE 802.1X) : l'authentification d'un port
//! Ethernet ou d'une station Wi-Fi, et l'accord de cles de MACsec (MKA).
//! La trame voyage directement sur Ethernet (EtherType `0x888E`), sans IP
//! ni transport : elle se decode dans la couche internet, comme LLDP, GOOSE
//! et PTP.
//!
//! L'en-tete tient en quatre octets : version du protocole, type de paquet
//! et longueur du corps. Le corps est emprunte a la trame ; ce qui le suit
//! est le bourrage d'une trame Ethernet courte. Seul l'en-tete EAP
//! (RFC 3748) d'un EAPOL-EAP est lu, a la demande ([`EapolFrame::eap`]) :
//! les corps d'EAPOL-Key et d'EAPOL-MKA restent des octets.

use std::convert::TryFrom;

use crate::errors::internet::eapol::EapolParseError;

/// Type de paquet EAPOL (IEEE 802.1X-2020, tableau 11-3).
///
/// Une valeur que la norme ne nomme pas est gardee telle quelle dans
/// [`Unknown`](Self::Unknown) : la trame n'est pas refusee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EapolPacketType {
    /// EAPOL-EAP (0) : le corps est un paquet EAP.
    EapPacket,
    /// EAPOL-Start (1).
    Start,
    /// EAPOL-Logoff (2).
    Logoff,
    /// EAPOL-Key (3).
    Key,
    /// EAPOL-Encapsulated-ASF-Alert (4).
    EncapsulatedAsfAlert,
    /// EAPOL-MKA (5) : accord de cles de MACsec.
    Mka,
    /// EAPOL-Announcement (Generic) (6).
    AnnouncementGeneric,
    /// EAPOL-Announcement (Specific) (7).
    AnnouncementSpecific,
    /// EAPOL-Announcement-Req (8).
    AnnouncementReq,
    /// Valeur sans nom dans la norme.
    Unknown(u8),
}

impl EapolPacketType {
    /// La valeur de l'octet de type.
    pub const fn value(self) -> u8 {
        match self {
            Self::EapPacket => 0,
            Self::Start => 1,
            Self::Logoff => 2,
            Self::Key => 3,
            Self::EncapsulatedAsfAlert => 4,
            Self::Mka => 5,
            Self::AnnouncementGeneric => 6,
            Self::AnnouncementSpecific => 7,
            Self::AnnouncementReq => 8,
            Self::Unknown(value) => value,
        }
    }

    /// Le nom du type, `None` pour une valeur que la norme ne nomme pas.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::EapPacket => "EAP-Packet",
            Self::Start => "Start",
            Self::Logoff => "Logoff",
            Self::Key => "Key",
            Self::EncapsulatedAsfAlert => "Encapsulated-ASF-Alert",
            Self::Mka => "MKA",
            Self::AnnouncementGeneric => "Announcement (Generic)",
            Self::AnnouncementSpecific => "Announcement (Specific)",
            Self::AnnouncementReq => "Announcement-Req",
            Self::Unknown(_) => return None,
        })
    }
}

impl From<u8> for EapolPacketType {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::EapPacket,
            1 => Self::Start,
            2 => Self::Logoff,
            3 => Self::Key,
            4 => Self::EncapsulatedAsfAlert,
            5 => Self::Mka,
            6 => Self::AnnouncementGeneric,
            7 => Self::AnnouncementSpecific,
            8 => Self::AnnouncementReq,
            other => Self::Unknown(other),
        }
    }
}

/// Code d'un paquet EAP (RFC 3748 §4 ; Initiate et Finish : RFC 6696).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EapCode {
    /// Request (1).
    Request,
    /// Response (2).
    Response,
    /// Success (3).
    Success,
    /// Failure (4).
    Failure,
    /// Initiate (5).
    Initiate,
    /// Finish (6).
    Finish,
    /// Code hors du registre.
    Unknown(u8),
}

impl EapCode {
    /// La valeur de l'octet de code.
    pub const fn value(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Response => 2,
            Self::Success => 3,
            Self::Failure => 4,
            Self::Initiate => 5,
            Self::Finish => 6,
            Self::Unknown(value) => value,
        }
    }
}

impl From<u8> for EapCode {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::Request,
            2 => Self::Response,
            3 => Self::Success,
            4 => Self::Failure,
            5 => Self::Initiate,
            6 => Self::Finish,
            other => Self::Unknown(other),
        }
    }
}

/// L'en-tete d'un paquet EAP (RFC 3748 §4), lu a la demande dans le corps
/// d'un EAPOL-EAP par [`EapolFrame::eap`].
///
/// ```mermaid
/// ---
/// title: EapHeader
/// ---
/// packet-beta
/// 0-7: "Code u8"
/// 8-15: "Identifier u8"
/// 16-31: "Length u16"
/// 32-39: "Type u8 (Request, Response, Initiate, Finish)"
/// 40-63: "Type-Data (variable)"
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct EapHeader<'a> {
    pub code: EapCode,
    /// Apparie une reponse a sa requete.
    pub identifier: u8,
    /// Longueur du paquet EAP, en-tete compris.
    pub length: u16,
    /// L'octet de type qui suit l'en-tete, `None` pour Success, Failure et
    /// un code hors du registre. Pour une requete et une reponse, le type de
    /// methode (registre IANA « Method Types » : 1 Identity, 13 EAP-TLS,
    /// 21 EAP-TTLS, 25 PEAP...). Pour Initiate et Finish, le type ERP de la
    /// RFC 6696 §5.3 (1 Re-auth-Start, 2 Re-auth).
    pub method_type: Option<u8>,
    /// Ce qui suit l'en-tete, et le type de methode quand il y en a un,
    /// jusqu'a la longueur annoncee.
    pub data: &'a [u8],
}

/// Une trame EAPOL (IEEE 802.1X §11.3) : son en-tete et son corps, emprunte
/// a la trame.
///
/// ```mermaid
/// ---
/// title: EapolFrame
/// ---
/// packet-beta
/// 0-7: "Protocol Version u8"
/// 8-15: "Packet Type u8"
/// 16-31: "Packet Body Length u16"
/// 32-63: "Packet Body (variable)"
/// 64-95: "Ethernet padding (variable)"
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct EapolFrame<'a> {
    /// Version du protocole : 1 (802.1X-2001), 2 (802.1X-2004),
    /// 3 (802.1X-2010 et suivantes). Aucune valeur n'est refusee.
    pub version: u8,
    pub packet_type: EapolPacketType,
    /// Longueur annoncee du corps, en octets.
    pub body_length: u16,
    /// Le corps, de `body_length` octets.
    pub body: &'a [u8],
    /// Ce qui suit le corps : le bourrage d'une trame Ethernet courte.
    pub padding: &'a [u8],
}

impl<'a> EapolFrame<'a> {
    /// L'en-tete EAP du corps d'un EAPOL-EAP ; `None` pour tout autre type
    /// de paquet.
    ///
    /// Le decodage est fait a l'appel, pas par `try_from` : une trame EAPOL
    /// dont le corps EAP est incoherent reste une trame EAPOL. Les octets du
    /// corps au-dela de la longueur EAP sont ignores, comme le veut la
    /// RFC 3748 §4.
    pub fn eap(&self) -> Option<Result<EapHeader<'a>, EapolParseError>> {
        match self.packet_type {
            EapolPacketType::EapPacket => Some(checks::extract_eap_header(self.body)),
            _ => None,
        }
    }
}

impl<'a> TryFrom<&'a [u8]> for EapolFrame<'a> {
    type Error = EapolParseError;

    fn try_from(packet: &'a [u8]) -> Result<Self, Self::Error> {
        let (header, after_header) = checks::split_header(packet)?;
        let version = header[0];
        let packet_type = EapolPacketType::from(header[1]);
        let body_length = u16::from_be_bytes([header[2], header[3]]);
        let (body, padding) = checks::split_body(after_header, body_length)?;

        Ok(EapolFrame {
            version,
            packet_type,
            body_length,
            body,
            padding,
        })
    }
}

mod checks {
    use super::{EapCode, EapHeader};
    use crate::errors::internet::eapol::EapolParseError;

    /// En-tete EAPOL : version, type, longueur du corps.
    pub(super) const EAPOL_HEADER_LENGTH: usize = 4;
    /// En-tete EAP : code, identifiant, longueur.
    pub(super) const EAP_HEADER_LENGTH: usize = 4;

    /// L'en-tete EAPOL et ce qui le suit.
    pub(super) fn split_header(
        packet: &[u8],
    ) -> Result<(&[u8; EAPOL_HEADER_LENGTH], &[u8]), EapolParseError> {
        packet
            .split_first_chunk::<EAPOL_HEADER_LENGTH>()
            .ok_or(EapolParseError::TruncatedHeader {
                expected: EAPOL_HEADER_LENGTH,
                actual: packet.len(),
            })
    }

    /// Le corps annonce et le bourrage qui le suit.
    pub(super) fn split_body(
        after_header: &[u8],
        body_length: u16,
    ) -> Result<(&[u8], &[u8]), EapolParseError> {
        let declared = usize::from(body_length);
        after_header
            .split_at_checked(declared)
            .ok_or(EapolParseError::BodyOverflow {
                declared,
                available: after_header.len(),
            })
    }

    /// L'en-tete EAP d'un corps d'EAPOL-EAP : la longueur EAP couvre au
    /// moins l'en-tete (et l'octet de type des quatre codes qui en portent
    /// un) et ne depasse pas le corps.
    pub(super) fn extract_eap_header(body: &[u8]) -> Result<EapHeader<'_>, EapolParseError> {
        let (header, _) = body.split_first_chunk::<EAP_HEADER_LENGTH>().ok_or(
            EapolParseError::TruncatedEapHeader {
                expected: EAP_HEADER_LENGTH,
                actual: body.len(),
            },
        )?;
        let code = EapCode::from(header[0]);
        let length = u16::from_be_bytes([header[2], header[3]]);
        // RFC 3748 §4.1 : Request et Response portent un type de methode.
        // RFC 6696 §5.3 : Initiate et Finish portent un type ERP au meme
        // octet. Success et Failure s'arretent a la longueur (§4.2).
        let has_method_type = matches!(
            code,
            EapCode::Request | EapCode::Response | EapCode::Initiate | EapCode::Finish
        );
        let minimum = EAP_HEADER_LENGTH + usize::from(has_method_type);
        if body.len() < minimum {
            return Err(EapolParseError::TruncatedEapHeader {
                expected: minimum,
                actual: body.len(),
            });
        }
        let packet = body
            .get(..usize::from(length))
            .filter(|packet| packet.len() >= minimum)
            .ok_or(EapolParseError::InvalidEapLength {
                length,
                minimum,
                available: body.len(),
            })?;
        let (method_type, data) = if has_method_type {
            (Some(packet[EAP_HEADER_LENGTH]), &packet[minimum..])
        } else {
            (None, &packet[minimum..])
        };
        Ok(EapHeader {
            code,
            identifier: header[1],
            length,
            method_type,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(hex_bytes: &str) -> Vec<u8> {
        hex::decode(hex_bytes).expect("hex valide")
    }

    /// `protocols/eapol/wireshark_15982_eap-tls-frag.pcap`, trame 2, apres
    /// l'EtherType : la reponse d'identite d'un `wpa_supplicant` de test.
    const RESPONSE_IDENTITY: &str = "0100000d0267000d017465737475736572";
    /// Meme capture, trame 3 : la requete EAP-TTLS (type 21) de `hostapd`.
    const REQUEST_TTLS: &str = "02000006016800061520";
    /// Meme capture, trame 13 : EAP Success, sans type de methode.
    const SUCCESS: &str = "02000004036c0004";
    /// Synthetique : EAPOL-Logoff en version 1, corps vide. Aucune capture
    /// du depot n'en porte (voir `pcaps_exemple/protocols/eapol/SOURCE.md`).
    const LOGOFF: &str = "01020000";
    /// `protocols/eapol/eapol-mka.pcap`, trame 2 : EAPOL-MKA d'un commutateur
    /// Cisco, corps de 84 octets.
    const MKA: &str = concat!(
        "030500540100f03ca80c0deece04000a373f563a4922788f277128f9000000010080c201",
        "9001000000000000000000000000000000000000000000000000000000000000ff000010",
        "8b1f3c430f24e096e93efdffca50bd53",
    );

    #[test]
    fn test_eap_response_identity() {
        let payload = decode(RESPONSE_IDENTITY);
        let frame = EapolFrame::try_from(payload.as_slice()).expect("EAPOL");
        assert_eq!(
            (frame.version, frame.packet_type, frame.body_length),
            (1, EapolPacketType::EapPacket, 13)
        );
        assert_eq!(frame.body, &payload[4..]);
        assert!(frame.padding.is_empty());
        let eap = frame.eap().expect("EAPOL-EAP").expect("en-tete EAP");
        assert_eq!(
            (eap.code, eap.identifier, eap.length, eap.method_type),
            (EapCode::Response, 0x67, 13, Some(1))
        );
        assert_eq!(eap.data, b"testuser");
    }

    #[test]
    fn test_eap_request_and_success() {
        let payload = decode(REQUEST_TTLS);
        let frame = EapolFrame::try_from(payload.as_slice()).expect("EAPOL");
        assert_eq!(frame.version, 2);
        let eap = frame.eap().expect("EAPOL-EAP").expect("en-tete EAP");
        assert_eq!(
            (eap.code, eap.identifier, eap.length, eap.method_type),
            (EapCode::Request, 0x68, 6, Some(21))
        );
        assert_eq!(eap.data, &[0x20]);

        let payload = decode(SUCCESS);
        let frame = EapolFrame::try_from(payload.as_slice()).expect("EAPOL");
        let eap = frame.eap().expect("EAPOL-EAP").expect("en-tete EAP");
        assert_eq!(
            (eap.code, eap.identifier, eap.length, eap.method_type),
            (EapCode::Success, 0x6c, 4, None)
        );
        assert!(eap.data.is_empty());
    }

    #[test]
    fn test_logoff_and_mka_keep_a_borrowed_body() {
        let payload = decode(LOGOFF);
        let frame = EapolFrame::try_from(payload.as_slice()).expect("EAPOL");
        assert_eq!(
            (frame.version, frame.packet_type, frame.body_length),
            (1, EapolPacketType::Logoff, 0)
        );
        assert!(frame.body.is_empty() && frame.eap().is_none());

        let payload = decode(MKA);
        let frame = EapolFrame::try_from(payload.as_slice()).expect("EAPOL");
        assert_eq!(
            (frame.version, frame.packet_type, frame.body_length),
            (3, EapolPacketType::Mka, 84)
        );
        assert_eq!(frame.body.as_ptr(), payload[4..].as_ptr());
        assert_eq!(frame.body.len(), 84);
        assert!(frame.eap().is_none());
    }

    /// Synthetique : le bourrage d'une trame de 60 octets suit le corps.
    #[test]
    fn test_ethernet_padding_is_accepted() {
        let mut payload = decode(SUCCESS);
        payload.resize(46, 0);
        let frame = EapolFrame::try_from(payload.as_slice()).expect("bourrage");
        assert_eq!(frame.body, &[0x03, 0x6c, 0x00, 0x04]);
        assert_eq!(frame.padding.len(), 38);
        // EAPOL-Start dont le corps est vide : tout le reste est du bourrage.
        let mut start = vec![0x01, 0x01, 0x00, 0x00];
        start.resize(46, 0);
        let frame = EapolFrame::try_from(start.as_slice()).expect("Start");
        assert_eq!(frame.packet_type, EapolPacketType::Start);
        assert!(frame.body.is_empty());
        assert_eq!(frame.padding.len(), 42);
    }

    /// Synthetique : troncatures de l'en-tete et du corps.
    #[test]
    fn test_truncated_header_and_body_overflow() {
        for length in 0..4 {
            assert_eq!(
                EapolFrame::try_from(&[0x03, 0x05, 0x00, 0x54][..length]),
                Err(EapolParseError::TruncatedHeader {
                    expected: 4,
                    actual: length
                })
            );
        }
        let payload = decode(MKA);
        assert_eq!(
            EapolFrame::try_from(&payload[..payload.len() - 1]),
            Err(EapolParseError::BodyOverflow {
                declared: 84,
                available: 83
            })
        );
        // La plus grande longueur annoncable, sans corps.
        assert_eq!(
            EapolFrame::try_from(&[0x03, 0x05, 0xff, 0xff][..]),
            Err(EapolParseError::BodyOverflow {
                declared: 65535,
                available: 0
            })
        );
    }

    /// Les neuf types du tableau 11-3 ont un nom, et toute valeur fait
    /// l'aller-retour ; une valeur inconnue est gardee, pas refusee.
    #[test]
    fn test_packet_types() {
        let names = [
            "EAP-Packet",
            "Start",
            "Logoff",
            "Key",
            "Encapsulated-ASF-Alert",
            "MKA",
            "Announcement (Generic)",
            "Announcement (Specific)",
            "Announcement-Req",
        ];
        for value in 0..=u8::MAX {
            let packet_type = EapolPacketType::from(value);
            assert_eq!(packet_type.value(), value);
            assert_eq!(
                packet_type.name(),
                names.get(usize::from(value)).copied(),
                "{value}"
            );
            assert_eq!(EapCode::from(value).value(), value);
        }
        // Synthetique : type 9, que la norme ne nomme pas.
        let frame = EapolFrame::try_from(&[0x03, 0x09, 0x00, 0x01, 0xaa][..]).expect("type 9");
        assert_eq!(frame.packet_type, EapolPacketType::Unknown(9));
        assert_eq!(frame.body, &[0xaa]);
        assert!(frame.eap().is_none());
    }

    /// Synthetique : en-tetes EAP incoherents. La trame EAPOL se decode,
    /// c'est l'accesseur qui refuse.
    /// Octets synthetiques : aucune capture du depot ne porte d'ERP
    /// (RFC 6696). Initiate et Finish ont un octet de type, comme Request
    /// et Response ; sans lui, le paquet est trop court.
    #[test]
    fn test_erp_codes_carry_a_type_byte() {
        for (code, expected) in [(5, EapCode::Initiate), (6, EapCode::Finish)] {
            // EAPOL v2, EAP-Packet, corps de 6 octets : code, identifiant
            // 7, longueur 6, type 2 (Re-auth), un octet de drapeaux.
            let frame = [2, 0, 0, 6, code, 7, 0, 6, 2, 0x80];
            let frame = EapolFrame::try_from(&frame[..]).expect("EAPOL");
            let eap = frame.eap().expect("EAPOL-EAP").expect("en-tete EAP");
            assert_eq!(
                (eap.code, eap.identifier, eap.length, eap.method_type),
                (expected, 7, 6, Some(2))
            );
            assert_eq!(eap.data, &[0x80]);

            // Quatre octets seulement : il manque le type.
            let short = [2, 0, 0, 4, code, 7, 0, 4];
            let frame = EapolFrame::try_from(&short[..]).expect("EAPOL");
            std::assert_matches!(
                frame.eap(),
                Some(Err(EapolParseError::TruncatedEapHeader {
                    expected: 5,
                    actual: 4
                }))
            );
        }
    }

    #[test]
    fn test_invalid_eap_headers() {
        fn eap(bytes: &[u8]) -> Result<EapHeader<'_>, EapolParseError> {
            EapolFrame::try_from(bytes)
                .expect("EAPOL")
                .eap()
                .expect("EAPOL-EAP")
        }
        // Corps de trois octets : pas d'en-tete EAP.
        assert_eq!(
            eap(&[0x01, 0x00, 0x00, 0x03, 0x03, 0x01, 0x00]),
            Err(EapolParseError::TruncatedEapHeader {
                expected: 4,
                actual: 3
            })
        );
        // Requete de quatre octets : pas de type de methode.
        assert_eq!(
            eap(&[0x01, 0x00, 0x00, 0x04, 0x01, 0x01, 0x00, 0x04]),
            Err(EapolParseError::TruncatedEapHeader {
                expected: 5,
                actual: 4
            })
        );
        // Longueur EAP nulle, plus courte que l'en-tete.
        assert_eq!(
            eap(&[0x01, 0x00, 0x00, 0x04, 0x03, 0x01, 0x00, 0x00]),
            Err(EapolParseError::InvalidEapLength {
                length: 0,
                minimum: 4,
                available: 4
            })
        );
        // Requete dont la longueur EAP ne couvre pas le type de methode.
        assert_eq!(
            eap(&[0x01, 0x00, 0x00, 0x05, 0x01, 0x01, 0x00, 0x04, 0x01]),
            Err(EapolParseError::InvalidEapLength {
                length: 4,
                minimum: 5,
                available: 5
            })
        );
        // Longueur EAP au-dela du corps EAPOL.
        assert_eq!(
            eap(&[0x01, 0x00, 0x00, 0x05, 0x02, 0x01, 0x00, 0x06, 0x01]),
            Err(EapolParseError::InvalidEapLength {
                length: 6,
                minimum: 5,
                available: 5
            })
        );
        // Longueur EAP plus courte que le corps : le reste est ignore.
        let header =
            eap(&[0x01, 0x00, 0x00, 0x06, 0x03, 0x07, 0x00, 0x04, 0xaa, 0xbb]).expect("EAP");
        assert_eq!((header.code, header.identifier), (EapCode::Success, 7));
        assert!(header.data.is_empty());
    }
}
