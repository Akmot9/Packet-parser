// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! HSRP, le Hot Standby Router Protocol de Cisco (UDP 1985, et 2029 sur
//! IPv6) : l'election du routeur qui porte l'adresse d'une passerelle.
//!
//! La version 1 suit la RFC 2281 : un en-tete fixe de vingt octets. Deux
//! ajouts de Cisco n'y sont pas : l'annonce d'interface (code 3), et le bloc
//! d'authentification MD5 en fin de message. La version 2, sans RFC, est une
//! suite de TLV. Ce qui n'est pas dans la RFC est lu sur des trames reelles
//! et suit le dissecteur de Wireshark.
//!
//! Le premier octet separe les deux : la version 1 s'ouvre par sa version,
//! 0, et la version 2 par le type de son premier TLV, 1 ou 2.

use std::{
    convert::TryFrom,
    net::{IpAddr, Ipv4Addr},
};

use crate::checks::application::hsrp::{
    self as checks, TLV_GROUP_STATE, TLV_HEADER_SIZE, TLV_INTERFACE_STATE,
};
use crate::errors::application::hsrp::HsrpError;

/// What the sender announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HsrpOpcode {
    /// 0: the router runs and can become active.
    Hello,
    /// 1: the router wants to become active.
    Coup,
    /// 2: the router no longer wants to be active.
    Resign,
}

/// State of the sender. The two versions number it differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HsrpState {
    /// 0 in version 1, 1 in version 2.
    Initial,
    /// 1 in version 1, 2 in version 2.
    Learn,
    /// 2 in version 1, 3 in version 2.
    Listen,
    /// 4 in both versions.
    Speak,
    /// 8 in version 1, 5 in version 2.
    Standby,
    /// 16 in version 1, 6 in version 2.
    Active,
    /// 0 in version 2, absent from version 1.
    Disabled,
}

/// MD5 authentication block, the same in both versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HsrpMd5Authentication<'a> {
    /// 1 for MD5, the only known value.
    pub algorithm: u8,
    pub flags: u16,
    /// Address of the sender; over IPv6, its last four bytes.
    pub sender: [u8; 4],
    pub key_id: u32,
    /// The sixteen bytes of the digest, never verified.
    pub digest: &'a [u8],
}

/// Hello, Coup or Resign message of version 1 (RFC 2281).
///
/// ```mermaid
/// ---
/// title: HsrpV1Message
/// ---
/// packet-beta
/// 0-7: "Version = 0"
/// 8-15: "Op Code u8"
/// 16-23: "State u8"
/// 24-31: "Hellotime u8 (s)"
/// 32-39: "Holdtime u8 (s)"
/// 40-47: "Priority u8"
/// 48-55: "Group u8"
/// 56-63: "Reserved u8"
/// 64-127: "Authentication Data (8 octets)"
/// 128-159: "Virtual IP Address (IPv4)"
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HsrpV1Message<'a> {
    pub opcode: HsrpOpcode,
    pub state: HsrpState,
    /// Seconds between two Hello messages.
    pub hello_time: u8,
    /// Seconds during which this Hello message stays valid.
    pub hold_time: u8,
    pub priority: u8,
    pub group: u8,
    /// Password in the clear, padded with zeros (`cisco` by default).
    pub authentication: &'a [u8],
    pub virtual_ip: Ipv4Addr,
    /// The block that Cisco appends to the RFC 2281 message.
    pub md5: Option<HsrpMd5Authentication<'a>>,
}

/// State of an interface, all groups together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HsrpInterfaceState {
    /// Groups for which the router is active.
    pub active_groups: u16,
    /// Groups for which it is not.
    pub passive_groups: u16,
}

/// Interface advertisement of version 1 (operation code 3), absent from
/// RFC 2281.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HsrpV1Advertisement {
    /// 1: dormant, 2: passive, 3: active.
    pub state: u8,
    pub groups: HsrpInterfaceState,
}

/// Group State TLV of version 2: what the message of version 1 carries, for
/// IPv4 or IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HsrpGroupState {
    pub opcode: HsrpOpcode,
    pub state: HsrpState,
    pub group: u16,
    /// Hardware address of the sender.
    pub identifier: [u8; 6],
    pub priority: u32,
    /// Milliseconds between two Hello messages.
    pub hello_time_ms: u32,
    /// Milliseconds during which this Hello message stays valid.
    pub hold_time_ms: u32,
    /// For IPv4, the first four bytes of the field. Real routers leave stale
    /// memory in the twelve others, which are ignored.
    pub virtual_ip: IpAddr,
}

/// One TLV of an HSRPv2 message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HsrpTlv<'a> {
    /// 1
    GroupState(HsrpGroupState),
    /// 2
    InterfaceState(HsrpInterfaceState),
    /// 3: password in the clear, padded with zeros.
    TextAuthentication(&'a [u8]),
    /// 4
    Md5Authentication(HsrpMd5Authentication<'a>),
    /// Any other type, never the first of a message.
    Unknown { tlv_type: u8, value: &'a [u8] },
}

/// Message of version 2: a run of TLVs, each a type, a length and a value.
///
/// ```mermaid
/// ---
/// title: HsrpV2Message (Group State en tete)
/// ---
/// packet-beta
/// 0-7: "Type = 1"
/// 8-15: "Length = 40"
/// 16-23: "Version = 2"
/// 24-31: "Op Code u8"
/// 32-39: "State u8"
/// 40-47: "IP Version (4, 6)"
/// 48-63: "Group u16"
/// 64-111: "Identifier (MAC)"
/// 112-143: "Priority u32"
/// 144-175: "Hellotime u32 (ms)"
/// 176-207: "Holdtime u32 (ms)"
/// 208-335: "Virtual IP Address (16 octets)"
/// 336-383: "TLV suivants : authentification"
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HsrpV2Message<'a> {
    /// The whole message, already checked: its TLVs tile it.
    pub raw_tlvs: &'a [u8],
}

impl<'a> HsrpV2Message<'a> {
    /// The TLVs of the message, in order.
    pub fn tlvs(&self) -> impl Iterator<Item = HsrpTlv<'a>> + use<'a> {
        let mut rest = self.raw_tlvs;
        // Le decodeur a deja lu chaque TLV : aucune erreur n'est possible.
        std::iter::from_fn(move || {
            let (tlv, after) = checks::split_tlv(rest).ok()?;
            rest = after;
            Some(tlv)
        })
    }

    /// The Group State TLV, `None` for a message that only carries the state
    /// of the interface.
    pub fn group_state(&self) -> Option<HsrpGroupState> {
        self.tlvs().find_map(|tlv| match tlv {
            HsrpTlv::GroupState(state) => Some(state),
            _ => None,
        })
    }
}

/// HSRP message, one per UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HsrpPacket<'a> {
    V1(HsrpV1Message<'a>),
    V1Advertisement(HsrpV1Advertisement),
    V2(HsrpV2Message<'a>),
}

impl<'a> TryFrom<&'a [u8]> for HsrpPacket<'a> {
    type Error = HsrpError;

    fn try_from(data: &'a [u8]) -> Result<Self, Self::Error> {
        let &[first, second, ..] = data else {
            return Err(HsrpError::MessageTooShort {
                expected: TLV_HEADER_SIZE,
                actual: data.len(),
            });
        };
        match (first, second) {
            (0, 3) => checks::extract_v1_advertisement(data).map(HsrpPacket::V1Advertisement),
            (0, _) => checks::extract_v1_message(data).map(HsrpPacket::V1),
            (TLV_GROUP_STATE | TLV_INTERFACE_STATE, _) => {
                checks::validate_tlvs(data)?;
                Ok(HsrpPacket::V2(HsrpV2Message { raw_tlvs: data }))
            }
            _ => Err(HsrpError::UnexpectedFirstByte(first)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// pcaps_exemple/protocols/hsrp/tcpdump_HSRP_coup.pcap, trame 22 : version 1, Coup.
    const V1_COUP: &str = "000102030ac80100636973636f000000c0a80001";

    /// pcaps_exemple/protocols/hsrp/tcpdump_HSRP_coup.pcap, trame 21 : version 1, annonce d'interface.
    const V1_ADVERTISEMENT: &str = "00030001000e0300000100026f000000";

    /// pcaps_exemple/The-Ultimate-PCAP.pcapng, trame 2654 : version 2, Group State IPv4 et MD5.
    const V2_IPV4_MD5: &str = concat!(
        "01280200060400790014699e11410000006e00000bb800002710c0a87901abcd",
        "fe9e11410101001e7a79041c01000000c0a879fe0000000033cbfe8007a3920b",
        "2c2b1bef73f1f6fd",
    );

    /// pcaps_exemple/The-Ultimate-PCAP.pcapng, trame 4926 : version 2, Interface State.
    const V2_INTERFACE: &str = "020400000001";

    #[test]
    fn test_decodes_a_version_1_coup() {
        let bytes = hex::decode(V1_COUP).unwrap();
        let Ok(HsrpPacket::V1(message)) = HsrpPacket::try_from(bytes.as_slice()) else {
            panic!("HSRPv1 attendu");
        };
        assert_eq!(message.opcode, HsrpOpcode::Coup);
        assert_eq!(message.state, HsrpState::Listen);
        assert_eq!((message.hello_time, message.hold_time), (3, 10));
        assert_eq!((message.priority, message.group), (200, 1));
        assert_eq!(message.authentication, b"cisco\0\0\0");
        assert_eq!(message.virtual_ip, Ipv4Addr::new(192, 168, 0, 1));
        assert_eq!(message.md5, None);
        assert!(
            bytes
                .as_ptr_range()
                .contains(&message.authentication.as_ptr())
        );
    }

    #[test]
    fn test_decodes_a_version_1_advertisement() {
        let bytes = hex::decode(V1_ADVERTISEMENT).unwrap();
        assert_eq!(
            HsrpPacket::try_from(bytes.as_slice()),
            Ok(HsrpPacket::V1Advertisement(HsrpV1Advertisement {
                state: 3,
                groups: HsrpInterfaceState {
                    active_groups: 1,
                    passive_groups: 2,
                },
            }))
        );
    }

    #[test]
    fn test_decodes_version_2_tlvs() {
        let bytes = hex::decode(V2_IPV4_MD5).unwrap();
        let Ok(HsrpPacket::V2(message)) = HsrpPacket::try_from(bytes.as_slice()) else {
            panic!("HSRPv2 attendu");
        };
        let state = message.group_state().expect("Group State");
        assert_eq!(
            (state.opcode, state.state),
            (HsrpOpcode::Hello, HsrpState::Active)
        );
        assert_eq!((state.group, state.priority), (121, 110));
        assert_eq!((state.hello_time_ms, state.hold_time_ms), (3000, 10_000));
        assert_eq!(state.identifier, [0x00, 0x14, 0x69, 0x9e, 0x11, 0x41]);
        // Le routeur laisse de la memoire residuelle apres l'adresse IPv4.
        assert_eq!(state.virtual_ip, IpAddr::from([192, 168, 121, 1]));
        assert_ne!(bytes[30..42], [0; 12]);
        let tlvs: Vec<_> = message.tlvs().collect();
        let [HsrpTlv::GroupState(_), HsrpTlv::Md5Authentication(md5)] = tlvs[..] else {
            panic!("TLV inattendus : {tlvs:?}");
        };
        assert_eq!((md5.algorithm, md5.flags, md5.key_id), (1, 0, 0));
        assert_eq!(md5.sender, [192, 168, 121, 254]);
        assert_eq!(md5.digest, &bytes[56..]);

        let bytes = hex::decode(V2_INTERFACE).unwrap();
        let Ok(HsrpPacket::V2(message)) = HsrpPacket::try_from(bytes.as_slice()) else {
            panic!("HSRPv2 attendu");
        };
        assert_eq!(message.group_state(), None);
        assert_eq!(
            message.tlvs().collect::<Vec<_>>(),
            [HsrpTlv::InterfaceState(HsrpInterfaceState {
                active_groups: 0,
                passive_groups: 1,
            })]
        );
    }

    /// Synthetique : un message reel de version 1, suivi du bloc MD5 d'un
    /// message reel de version 2. Aucune capture n'en porte.
    #[test]
    fn test_version_1_accepts_the_md5_block_only() {
        let block = &hex::decode(V2_IPV4_MD5).unwrap()[42..];
        let mut bytes = hex::decode(V1_COUP).unwrap();
        bytes.extend_from_slice(block);
        let Ok(HsrpPacket::V1(message)) = HsrpPacket::try_from(bytes.as_slice()) else {
            panic!("HSRPv1 attendu");
        };
        assert_eq!(message.md5.expect("bloc MD5").digest, &block[14..]);
        bytes.push(0);
        assert_eq!(
            HsrpPacket::try_from(bytes.as_slice()),
            Err(HsrpError::InvalidLength(51))
        );
    }

    /// Synthetique : trames reelles coupees, allongees ou modifiees.
    #[test]
    fn test_rejects_malformed_messages() {
        for real in [V1_COUP, V1_ADVERTISEMENT, V2_IPV4_MD5, V2_INTERFACE] {
            let bytes = hex::decode(real).unwrap();
            let accepted: Vec<usize> = (0..bytes.len())
                .filter(|&end| HsrpPacket::try_from(&bytes[..end]).is_ok())
                .collect();
            // Un message de version 2 coupe entre deux TLV reste bien forme.
            let whole: &[usize] = if real == V2_IPV4_MD5 { &[42] } else { &[] };
            assert_eq!(accepted, whole);
            let longer = [bytes.as_slice(), &[0]].concat();
            assert!(HsrpPacket::try_from(longer.as_slice()).is_err());
        }
        let with = |real: &str, offset: usize, value: u8| {
            let mut bytes = hex::decode(real).unwrap();
            bytes[offset] = value;
            HsrpPacket::try_from(bytes.as_slice()).map(|_| ())
        };
        assert_eq!(with(V1_COUP, 0, 3), Err(HsrpError::UnexpectedFirstByte(3)));
        assert_eq!(with(V1_COUP, 1, 4), Err(HsrpError::UnknownOpcode(4)));
        assert_eq!(with(V1_COUP, 2, 3), Err(HsrpError::UnknownState(3)));
        assert_eq!(
            with(V1_ADVERTISEMENT, 3, 2),
            Err(HsrpError::UnsupportedAdvertisement {
                advertisement_type: 2,
                length: 14
            })
        );
        assert_eq!(
            with(V1_ADVERTISEMENT, 6, 4),
            Err(HsrpError::UnknownState(4))
        );
        assert_eq!(
            with(V2_IPV4_MD5, 1, 39),
            Err(HsrpError::InvalidTlvLength {
                tlv_type: 1,
                length: 39
            })
        );
        assert_eq!(
            with(V2_IPV4_MD5, 43, 29),
            Err(HsrpError::TruncatedTlv {
                tlv_type: 4,
                declared: 29,
                available: 28
            })
        );
        assert_eq!(
            with(V2_IPV4_MD5, 2, 1),
            Err(HsrpError::UnsupportedVersion(1))
        );
        assert_eq!(with(V2_IPV4_MD5, 3, 3), Err(HsrpError::UnknownOpcode(3)));
        assert_eq!(with(V2_IPV4_MD5, 4, 7), Err(HsrpError::UnknownState(7)));
        assert_eq!(with(V2_IPV4_MD5, 5, 5), Err(HsrpError::UnknownIpVersion(5)));
        // Un type inconnu, apres le premier TLV, est garde tel quel.
        assert_eq!(with(V2_IPV4_MD5, 42, 9), Ok(()));
    }
}
