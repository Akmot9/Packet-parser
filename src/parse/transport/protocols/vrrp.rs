// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! VRRP, Virtual Router Redundancy Protocol (protocole IP 112) : l'election
//! du routeur qui porte les adresses d'une passerelle virtuelle. Version 2
//! (RFC 3768, IPv4) et version 3 (RFC 9568, qui remplace la RFC 5798, IPv4
//! et IPv6). Un seul type de message existe, ADVERTISEMENT.
//!
//! La longueur doit etre exacte. En version 3 c'est elle qui donne la
//! famille des adresses : le paquet ne la dit pas, et le decodeur ne voit
//! pas l'en-tete IP. En version 2 elle ecarte CARP, qui partage le numero
//! 112 et le premier octet `0x21`, avec un autre format. Seule exception,
//! l'authentification MD5 de Cisco (type 254), qui ajoute un bloc a la fin.
//!
//! Le decodeur attend donc un paquet entier : une annonce IPv6 coupee au
//! quart de ses adresses a la longueur d'une annonce IPv4. `parse` ne lui en
//! remet jamais, la couche internet refuse un paquet IP incomplet.
//!
//! La somme de controle est rendue telle quelle, jamais verifiee : celle de
//! la version 3 couvre un pseudo-en-tete IP.

use std::{
    convert::TryFrom,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::errors::transport::vrrp::VrrpError;

/// Version, type, VRID, priorite, nombre d'adresses, authentification et
/// intervalle, somme de controle.
const VRRP_HEADER_SIZE: usize = 8;
/// Donnees d'authentification, toujours presentes en version 2.
const VRRP_V2_AUTH_SIZE: usize = 8;
/// Bloc que Cisco ajoute apres elles pour le type 254 : `0xFE`, la longueur
/// de la suite (28), douze octets, puis l'empreinte MD5.
const CISCO_MD5_BLOCK_SIZE: usize = 30;
const CISCO_MD5_BLOCK_MARK: [u8; 2] = [0xFE, 28];
const MD5_SIZE: usize = 16;
const IPV4_SIZE: usize = 4;
const IPV6_SIZE: usize = 16;

/// Intervalle entre deux annonces, dans l'unite de la version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VrrpInterval {
    /// Version 2 : secondes, sur 8 bits.
    Seconds(u8),
    /// Version 3 : centisecondes, sur 12 bits.
    Centiseconds(u16),
}

impl VrrpInterval {
    /// L'intervalle en millisecondes, quelle que soit la version.
    pub fn as_millis(self) -> u32 {
        match self {
            VrrpInterval::Seconds(seconds) => u32::from(seconds) * 1000,
            VrrpInterval::Centiseconds(centiseconds) => u32::from(centiseconds) * 10,
        }
    }
}

/// Type d'authentification de la version 2. La RFC 3768 n'en garde qu'un,
/// `None` ; les types 1 et 2 viennent de la RFC 2338 et circulent encore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VrrpAuthType {
    /// 0
    None,
    /// 1 : mot de passe en clair.
    SimpleTextPassword,
    /// 2 : l'authentification est portee par un en-tete IP AH.
    IpAuthenticationHeader,
    /// 254 : empreinte MD5, extension de Cisco hors RFC. Voir
    /// [`VrrpAuthentication::md5_digest`].
    CiscoMd5,
    Unknown(u8),
}

impl From<u8> for VrrpAuthType {
    fn from(value: u8) -> Self {
        match value {
            0 => VrrpAuthType::None,
            1 => VrrpAuthType::SimpleTextPassword,
            2 => VrrpAuthType::IpAuthenticationHeader,
            254 => VrrpAuthType::CiscoMd5,
            other => VrrpAuthType::Unknown(other),
        }
    }
}

impl VrrpAuthType {
    pub fn value(self) -> u8 {
        match self {
            VrrpAuthType::None => 0,
            VrrpAuthType::SimpleTextPassword => 1,
            VrrpAuthType::IpAuthenticationHeader => 2,
            VrrpAuthType::CiscoMd5 => 254,
            VrrpAuthType::Unknown(value) => value,
        }
    }
}

/// Champs d'authentification de la version 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VrrpAuthentication<'a> {
    pub auth_type: VrrpAuthType,
    /// Tout ce qui suit les adresses. Huit octets : le mot de passe en
    /// clair, complete par des zeros, pour
    /// [`VrrpAuthType::SimpleTextPassword`], sans signification sinon. Plus,
    /// pour [`VrrpAuthType::CiscoMd5`] seulement, le bloc de Cisco.
    pub data: &'a [u8],
}

impl<'a> VrrpAuthentication<'a> {
    /// L'empreinte MD5 de Cisco, `None` pour un autre type ou un bloc d'une
    /// autre forme. Le format n'est pas publie : celui-ci est lu sur des
    /// trames reelles, et la place de l'empreinte est celle de tshark.
    pub fn md5_digest(&self) -> Option<&'a [u8]> {
        let block = self.data.get(VRRP_V2_AUTH_SIZE..)?;
        (self.auth_type == VrrpAuthType::CiscoMd5
            && block.len() == CISCO_MD5_BLOCK_SIZE
            && block.starts_with(&CISCO_MD5_BLOCK_MARK))
        .then(|| &block[CISCO_MD5_BLOCK_SIZE - MD5_SIZE..])
    }
}

/// Annonce VRRP, version 2 ou 3.
///
/// ```mermaid
/// ---
/// title: VrrpPacket (version 2)
/// ---
/// packet-beta
/// 0-3: "Version = 2"
/// 4-7: "Type = 1"
/// 8-15: "Virtual Rtr ID u8"
/// 16-23: "Priority u8"
/// 24-31: "Count IP Addrs u8"
/// 32-39: "Auth Type u8"
/// 40-47: "Adver Int u8 (s)"
/// 48-63: "Checksum u16"
/// 64-95: "IPv4 Addresses (count x 4 octets)"
/// 96-159: "Authentication Data (8 octets, puis 30 pour le MD5 de Cisco)"
/// ```
///
/// ```mermaid
/// ---
/// title: VrrpPacket (version 3)
/// ---
/// packet-beta
/// 0-3: "Version = 3"
/// 4-7: "Type = 1"
/// 8-15: "Virtual Rtr ID u8"
/// 16-23: "Priority u8"
/// 24-31: "IPvX Addr Count u8"
/// 32-35: "Reserved"
/// 36-47: "Max Advertise Interval u12 (cs)"
/// 48-63: "Checksum u16"
/// 64-127: "IPv4 or IPv6 Addresses (count x 4 or 16 octets)"
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VrrpPacket<'a> {
    /// 2 ou 3.
    pub version: u8,
    /// Identifiant du routeur virtuel (VRID).
    pub virtual_router_id: u8,
    /// Priorite de l'emetteur : 255 s'il possede les adresses, 0 quand le
    /// routeur actif quitte son role.
    pub priority: u8,
    pub address_count: u8,
    pub advertisement_interval: VrrpInterval,
    /// Rendue telle quelle, non verifiee.
    pub checksum: u16,
    /// Les adresses en octets bruts, voir [`addresses`](Self::addresses).
    pub raw_addresses: &'a [u8],
    /// En version 2 seulement : la version 3 n'authentifie plus rien.
    pub authentication: Option<VrrpAuthentication<'a>>,
}

impl<'a> VrrpPacket<'a> {
    /// Les adresses de la passerelle virtuelle, dans l'ordre du paquet,
    /// toutes de la meme famille.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + use<'a> {
        // Le decodeur a verifie que les adresses pavent la tranche, en 4 ou
        // en 16 octets : une seule des deux lectures rend quelque chose.
        let ipv6 = self.raw_addresses.len() == usize::from(self.address_count) * IPV6_SIZE;
        let (v4, v6) = if ipv6 {
            (&[][..], self.raw_addresses)
        } else {
            (self.raw_addresses, &[][..])
        };
        let v4 = v4.as_chunks::<IPV4_SIZE>().0.iter();
        let v6 = v6.as_chunks::<IPV6_SIZE>().0.iter();
        v4.map(|octets| IpAddr::V4(Ipv4Addr::from(*octets)))
            .chain(v6.map(|octets| IpAddr::V6(Ipv6Addr::from(*octets))))
    }
}

impl<'a> TryFrom<&'a [u8]> for VrrpPacket<'a> {
    type Error = VrrpError;

    fn try_from(data: &'a [u8]) -> Result<Self, Self::Error> {
        checks::validate_min_length(data)?;
        let version = checks::extract_version(data[0])?;
        checks::validate_type(data[0])?;
        let address_count = data[3];
        let (raw_addresses, auth_data) = checks::split_body(data, version, address_count)?;
        let (advertisement_interval, authentication) = match auth_data {
            Some(auth_data) => (
                VrrpInterval::Seconds(data[5]),
                Some(VrrpAuthentication {
                    auth_type: VrrpAuthType::from(data[4]),
                    data: auth_data,
                }),
            ),
            // Les quatre bits de poids fort sont reserves, et ignores a la
            // reception (RFC 9568 §5.2.6).
            None => (
                VrrpInterval::Centiseconds(u16::from_be_bytes([data[4] & 0x0F, data[5]])),
                None,
            ),
        };
        Ok(VrrpPacket {
            version,
            virtual_router_id: data[1],
            priority: data[2],
            address_count,
            advertisement_interval,
            checksum: u16::from_be_bytes([data[6], data[7]]),
            raw_addresses,
            authentication,
        })
    }
}

mod checks {
    use super::{IPV4_SIZE, IPV6_SIZE, VRRP_HEADER_SIZE, VRRP_V2_AUTH_SIZE, VrrpAuthType};
    use crate::errors::transport::vrrp::VrrpError;

    pub(super) fn validate_min_length(data: &[u8]) -> Result<(), VrrpError> {
        if data.len() < VRRP_HEADER_SIZE {
            return Err(VrrpError::PacketTooShort {
                expected: VRRP_HEADER_SIZE,
                actual: data.len(),
            });
        }
        Ok(())
    }

    pub(super) fn extract_version(first: u8) -> Result<u8, VrrpError> {
        match first >> 4 {
            version @ (2 | 3) => Ok(version),
            other => Err(VrrpError::UnsupportedVersion(other)),
        }
    }

    pub(super) fn validate_type(first: u8) -> Result<(), VrrpError> {
        match first & 0x0F {
            1 => Ok(()),
            other => Err(VrrpError::UnsupportedType(other)),
        }
    }

    /// Coupe ce qui suit l'en-tete en adresses et, pour la version 2,
    /// donnees d'authentification. L'en-tete est deja verifie.
    pub(super) fn split_body(
        data: &[u8],
        version: u8,
        address_count: u8,
    ) -> Result<(&[u8], Option<&[u8]>), VrrpError> {
        let body = &data[VRRP_HEADER_SIZE..];
        let count = usize::from(address_count);
        let ipv4_size = count * IPV4_SIZE;
        if version == 2 {
            let expected = ipv4_size + VRRP_V2_AUTH_SIZE;
            let cisco = VrrpAuthType::from(data[4]) == VrrpAuthType::CiscoMd5;
            if body.len() == expected || (cisco && body.len() > expected) {
                let (addresses, auth_data) = body.split_at(ipv4_size);
                return Ok((addresses, Some(auth_data)));
            }
        } else if count == 0 {
            return Err(VrrpError::NoAddress);
        } else if body.len() == ipv4_size || body.len() == count * IPV6_SIZE {
            return Ok((body, None));
        }
        Err(VrrpError::LengthMismatch {
            version,
            address_count,
            actual: data.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// pcaps_exemple/protocols/vrrp/tcpdump_vrrp.pcap, trame 1 : version 2, trois adresses, mot de passe.
    const V2_PASSWORD: &str = "212abf03010af11f0a042a010a042a020a042a036162636465666768";

    /// pcaps_exemple/protocols/vrrp/tcpdump_vrrp.pcap, trame 3 : version 3, deux adresses IPv4.
    const V3_IPV4: &str = "312cbf0203e8b3c60a042c640a042cc8";

    /// pcaps_exemple/protocols/vrrp/tcpdump_vrrp.pcap, trame 6 : version 3, deux adresses IPv6.
    const V3_IPV6: &str = concat!(
        "312dbf0203e8cfa0fe8000000000000002005efffe00022d2001000000000000",
        "00000000abcd000a",
    );

    /// pcaps_exemple/The-Ultimate-PCAP.pcapng, trame 32274 : version 2,
    /// authentification MD5 de Cisco.
    const V2_CISCO_MD5: &str = "21016401fe01e76ec0a82a010000000000000000fe1c01000000c0a82a0500000000c010264f5ec8561d45c7a086694bd638";

    fn addresses(packet: &VrrpPacket<'_>) -> Vec<String> {
        packet
            .addresses()
            .map(|address| address.to_string())
            .collect()
    }

    #[test]
    fn test_decodes_a_version_2_advertisement_with_its_password() {
        let bytes = hex::decode(V2_PASSWORD).unwrap();
        let packet = VrrpPacket::try_from(bytes.as_slice()).expect("VRRPv2");
        assert_eq!((packet.version, packet.virtual_router_id), (2, 42));
        assert_eq!(packet.priority, bytes[2]);
        assert_eq!(
            packet.advertisement_interval.as_millis(),
            u32::from(bytes[5]) * 1000
        );
        assert_eq!(addresses(&packet), ["10.4.42.1", "10.4.42.2", "10.4.42.3"]);
        let authentication = packet.authentication.expect("version 2");
        assert_eq!(authentication.auth_type, VrrpAuthType::SimpleTextPassword);
        assert_eq!(authentication.data, b"abcdefgh");
        assert!(bytes.as_ptr_range().contains(&authentication.data.as_ptr()));
    }

    #[test]
    fn test_reads_the_md5_digest_of_cisco() {
        let bytes = hex::decode(V2_CISCO_MD5).unwrap();
        assert_eq!(bytes.len(), 50);
        let packet = VrrpPacket::try_from(bytes.as_slice()).expect("VRRPv2");
        assert_eq!(addresses(&packet), ["192.168.42.1"]);
        let authentication = packet.authentication.expect("version 2");
        assert_eq!(authentication.auth_type, VrrpAuthType::CiscoMd5);
        assert_eq!(authentication.data.len(), 38);
        assert_eq!(authentication.md5_digest(), Some(&bytes[34..]));

        // Synthetique : sans le bloc, ou sans sa marque, pas d'empreinte ;
        // sous un autre type, le bloc est de trop.
        let bare = VrrpPacket::try_from(&bytes[..20]).expect("sans bloc");
        assert_eq!(bare.authentication.unwrap().md5_digest(), None);
        let mut changed = bytes.clone();
        changed[20] = 0;
        let unmarked = VrrpPacket::try_from(changed.as_slice()).expect("marque absente");
        assert_eq!(unmarked.authentication.unwrap().md5_digest(), None);
        let mut changed = bytes.clone();
        changed[4] = 0;
        std::assert_matches!(
            VrrpPacket::try_from(changed.as_slice()),
            Err(VrrpError::LengthMismatch { actual: 50, .. })
        );
    }

    #[test]
    fn test_version_3_reads_the_address_family_from_the_length() {
        let bytes = hex::decode(V3_IPV4).unwrap();
        let packet = VrrpPacket::try_from(bytes.as_slice()).expect("VRRPv3 IPv4");
        assert_eq!((packet.version, packet.virtual_router_id), (3, 44));
        assert_eq!(addresses(&packet), ["10.4.44.100", "10.4.44.200"]);
        assert_eq!(packet.authentication, None);

        let bytes = hex::decode(V3_IPV6).unwrap();
        let packet = VrrpPacket::try_from(bytes.as_slice()).expect("VRRPv3 IPv6");
        assert_eq!((packet.version, packet.virtual_router_id), (3, 45));
        assert_eq!(
            addresses(&packet),
            ["fe80::200:5eff:fe00:22d", "2001::abcd:a"]
        );
        assert_eq!(packet.authentication, None);
    }

    /// Synthetique : les bits reserves poses sur une annonce reelle.
    #[test]
    fn test_version_3_ignores_the_reserved_bits_of_the_interval() {
        let mut bytes = hex::decode(V3_IPV4).unwrap();
        bytes[4..6].copy_from_slice(&[0xFF, 0xFF]);
        let packet = VrrpPacket::try_from(bytes.as_slice()).expect("VRRPv3");
        assert_eq!(
            packet.advertisement_interval,
            VrrpInterval::Centiseconds(0x0FFF)
        );
        assert_eq!(packet.advertisement_interval.as_millis(), 40_950);
    }

    /// Synthetique : trames reelles coupees, allongees ou modifiees.
    #[test]
    fn test_rejects_every_malformed_header() {
        for real in [V2_PASSWORD, V3_IPV4, V3_IPV6] {
            let bytes = hex::decode(real).unwrap();
            // La seule coupe acceptee : l'annonce IPv6 reduite a la taille
            // de deux adresses IPv4, que rien ne distingue (voir l'en-tete
            // du module).
            let accepted: Vec<usize> = (0..bytes.len())
                .filter(|&end| VrrpPacket::try_from(&bytes[..end]).is_ok())
                .collect();
            let ambiguous: &[usize] = if real == V3_IPV6 { &[16] } else { &[] };
            assert_eq!(accepted, ambiguous);
            let longer = [bytes.as_slice(), &[0]].concat();
            assert_eq!(
                VrrpPacket::try_from(longer.as_slice()),
                Err(VrrpError::LengthMismatch {
                    version: bytes[0] >> 4,
                    address_count: bytes[3],
                    actual: longer.len(),
                })
            );
        }
        let bytes = hex::decode(V3_IPV4).unwrap();
        assert_eq!(
            VrrpPacket::try_from(&bytes[..7]),
            Err(VrrpError::PacketTooShort {
                expected: 8,
                actual: 7
            })
        );
        let with = |offset: usize, value: u8| {
            let mut changed = bytes.clone();
            changed[offset] = value;
            VrrpPacket::try_from(changed.as_slice()).map(|_| ())
        };
        assert_eq!(with(0, 0x11), Err(VrrpError::UnsupportedVersion(1)));
        assert_eq!(with(0, 0x41), Err(VrrpError::UnsupportedVersion(4)));
        assert_eq!(with(0, 0x32), Err(VrrpError::UnsupportedType(2)));
        assert_eq!(with(3, 0), Err(VrrpError::NoAddress));
    }

    /// Synthetique : l'en-tete CARP d'OpenBSD, protocole IP 112 lui aussi.
    /// Version 2, type 1, et sept mots d'authentification la ou VRRP compte
    /// ses adresses : 36 octets, quand VRRPv2 en voudrait 44.
    #[test]
    fn test_carp_is_not_vrrp() {
        let mut carp = [0u8; 36];
        carp[..6].copy_from_slice(&[0x21, 1, 0, 7, 0, 1]);
        assert_eq!(
            VrrpPacket::try_from(&carp[..]),
            Err(VrrpError::LengthMismatch {
                version: 2,
                address_count: 7,
                actual: 36
            })
        );
    }

    #[test]
    fn test_auth_types_round_trip() {
        for value in 0..=255 {
            assert_eq!(VrrpAuthType::from(value).value(), value);
        }
    }
}
