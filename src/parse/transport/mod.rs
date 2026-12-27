// Copyright (c) 2024 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use std::convert::TryFrom;

pub mod protocols;

use protocols::{
    TransportProtocol, esp::EspPacket, icmp::IcmpPacket, icmpv6::Icmpv6Packet, tcp::TcpPacket,
    udp::UdpPacket, vrrp::VrrpPacket,
};
use serde::Serialize;

use crate::errors::transport::TransportError;

/// Protocol-specific parsed header, kept alongside the flattened summary
/// fields so consumers never need to re-parse the transport payload.
///
/// `None` on [`Transport`] means the protocol has no dedicated parser yet
/// (ICMP, IGMP, …) or the value was built by hand.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum TransportDetails<'a> {
    Tcp(TcpPacket<'a>),
    Udp(UdpPacket<'a>),
    Icmp(IcmpPacket<'a>),
    Icmpv6(Icmpv6Packet<'a>),
    /// Native ESP (IP protocol 50): SPI and sequence number in the clear.
    Esp(EspPacket<'a>),
    /// VRRP advertisement (IP protocol 112), version 2 or 3.
    Vrrp(VrrpPacket<'a>),
}

/// Represents a transport layer packet (UDP, TCP, etc.)
// serde ecrit les champs dans l'ordre de leur declaration : celui de
// `TransportOwned`, dont le schema fait foi, pour que les deux modeles
// rendent le meme texte JSON, pas seulement les memes valeurs (#193).
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Transport<'a> {
    /// Source port
    pub source_port: Option<u16>,
    /// Destination port
    pub destination_port: Option<u16>,
    /// The transport layer protocol name
    // Meme cle et meme valeur que `TransportOwned` : le `Display` du
    // protocole ("TCP", "UDP", ...), pas le nom de la variante Rust (#22).
    #[serde(
        rename = "protocol_transport",
        serialize_with = "serialize_protocol_name"
    )]
    pub protocol: TransportProtocol,
    /// The payload of the transport packet
    #[serde(skip_serializing)]
    pub payload: Option<&'a [u8]>,
    /// Full parsed header when the protocol has a dedicated parser.
    ///
    /// Ignored by `PartialEq`/`Hash`/serialization: the flattened fields
    /// above define the identity of the transport layer.
    #[serde(skip_serializing)]
    pub details: Option<TransportDetails<'a>>,
}

fn serialize_protocol_name<S: serde::Serializer>(
    protocol: &TransportProtocol,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(protocol)
}

impl<'a> Transport<'a> {
    /// Segment TCP lisible mais porteur d'une anomalie semantique (voir
    /// `TcpPacket::anomaly`).
    #[inline(always)]
    pub(crate) fn is_anomalous_tcp(&self) -> bool {
        matches!(&self.details, Some(TransportDetails::Tcp(tcp)) if tcp.is_anomalous())
    }

    pub fn transport_from_u8(protocol: &u8) -> TransportProtocol {
        TransportProtocol::from_u8(*protocol)
    }

    pub fn try_from_parts(
        payload_protocol: Option<TransportProtocol>,
        payload: &'a [u8],
    ) -> Result<Self, TransportError> {
        // println!("debug try_from_parts: {:?}", payload_protocol);
        match payload_protocol {
            Some(TransportProtocol::Tcp) => Self::try_from_tcp(payload),
            Some(TransportProtocol::Udp) => Self::try_from_udp(payload),
            // ICMP n'a ni port ni session : il est atteint par le numero de
            // protocole IP (1), jamais par probing. Un message illisible ne
            // doit pas faire echouer tout le flux — le protocole reste
            // correctement identifie, seul `details` retombe a None.
            Some(TransportProtocol::Icmp) => Ok(Transport {
                protocol: TransportProtocol::Icmp,
                source_port: None,
                destination_port: None,
                // `payload` reste None : rien ne s'empile au-dessus d'ICMP, et
                // exposer ces octets les livrerait au probing applicatif de
                // `parse_application_from_transport`, qui les etiquetterait a
                // tort. Le contenu reste accessible via `details`.
                payload: None,
                details: IcmpPacket::try_from(payload)
                    .ok()
                    .map(TransportDetails::Icmp),
            }),
            // ICMPv6 : meme raisonnement qu'ICMPv4, mais numerotation de
            // types disjointe et parseur distinct (RFC 4443, RFC 4861).
            Some(TransportProtocol::Ipv6Icmp) => Ok(Transport {
                protocol: TransportProtocol::Ipv6Icmp,
                source_port: None,
                destination_port: None,
                payload: None,
                details: Icmpv6Packet::try_from(payload)
                    .ok()
                    .map(TransportDetails::Icmpv6),
            }),
            // ESP (RFC 4303, protocole IP 50) : le SPI et le numero de
            // sequence ont une place fixe ; la suite (IV et ICV en clair,
            // donnees et trailer chiffres sous confidentialite) ne se
            // decoupe qu'avec l'association de securite. `payload` reste
            // None comme pour ICMP : rien de lisible ne s'empile au-dessus,
            // et le probing applicatif etiquetterait du chiffre (#124).
            Some(TransportProtocol::Esp) => Ok(Transport {
                protocol: TransportProtocol::Esp,
                source_port: None,
                destination_port: None,
                payload: None,
                details: EspPacket::try_from(payload).ok().map(TransportDetails::Esp),
            }),
            // VRRP (protocole IP 112) : comme ICMP, rien ne s'empile
            // au-dessus, et une annonce illisible (CARP partage ce numero)
            // garde l'etiquette du protocole sans `details` (#429).
            Some(TransportProtocol::Vrrp) => Ok(Transport {
                protocol: TransportProtocol::Vrrp,
                source_port: None,
                destination_port: None,
                payload: None,
                details: VrrpPacket::try_from(payload)
                    .ok()
                    .map(TransportDetails::Vrrp),
            }),
            Some(other) => Ok(Transport {
                protocol: other,
                source_port: None,
                destination_port: None,
                payload: None,
                details: None,
            }),
            None => Err(TransportError::UnsupportedProtocol),
        }
    }
}

impl<'a> Transport<'a> {
    /// Le bras TCP de [`try_from_parts`](Self::try_from_parts), que le
    /// moteur appelle directement : en ligne, la couche s'ecrit a sa place
    /// dans le flux au lieu de passer par un `Result` commun a tous les
    /// protocoles.
    #[inline(always)]
    pub(crate) fn try_from_tcp(payload: &'a [u8]) -> Result<Self, TransportError> {
        let tcp_packet = TcpPacket::try_from(payload)?;
        Ok(Transport {
            protocol: TransportProtocol::Tcp,
            source_port: Some(tcp_packet.header.source_port),
            destination_port: Some(tcp_packet.header.destination_port),
            payload: Some(tcp_packet.payload),
            details: Some(TransportDetails::Tcp(tcp_packet)),
        })
    }

    /// Le bras UDP, comme [`try_from_tcp`](Self::try_from_tcp).
    #[inline(always)]
    pub(crate) fn try_from_udp(payload: &'a [u8]) -> Result<Self, TransportError> {
        let udp_packet = UdpPacket::try_from(payload)?;
        Ok(Transport {
            protocol: TransportProtocol::Udp,
            source_port: Some(udp_packet.source_port),
            destination_port: Some(udp_packet.destination_port),
            payload: Some(udp_packet.payload),
            details: Some(TransportDetails::Udp(udp_packet)),
        })
    }
}

impl<'a> Eq for Transport<'a> {}

impl<'a> PartialEq for Transport<'a> {
    fn eq(&self, other: &Self) -> bool {
        self.protocol == other.protocol
            && self.source_port == other.source_port
            && self.destination_port == other.destination_port
    }
}
use std::hash::{Hash, Hasher};

impl<'a> Hash for Transport<'a> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.protocol.hash(state);
        self.source_port.hash(state);
        self.destination_port.hash(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json;
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    fn hash_value<T: Hash>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    fn valid_tcp_packet() -> Vec<u8> {
        vec![
            0x30, 0x39, // source port = 12345
            0x00, 0x50, // destination port = 80
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x18, 0x04, 0x00, 0x12, 0x34,
            0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF,
        ]
    }

    fn valid_udp_packet() -> Vec<u8> {
        vec![
            0x30, 0x39, // source port = 12345
            0x00, 0x35, // destination port = 53
            0x00, 0x0c, // length = 12
            0x00, 0x00, // checksum
            0xDE, 0xAD, 0xBE, 0xEF,
        ]
    }

    #[test]
    fn test_transport_from_u8_tcp() {
        let proto = Transport::transport_from_u8(&6);
        assert_eq!(proto, TransportProtocol::Tcp);
    }

    #[test]
    fn test_transport_from_u8_udp() {
        let proto = Transport::transport_from_u8(&17);
        assert_eq!(proto, TransportProtocol::Udp);
    }

    #[test]
    fn test_transport_try_from_parts_tcp() {
        let packet = valid_tcp_packet();

        let tcp_packet =
            TcpPacket::try_from(packet.as_slice()).expect("Le paquet TCP doit être valide");

        assert_eq!(tcp_packet.header.source_port, 12345);
        assert_eq!(tcp_packet.header.destination_port, 80);
        assert_eq!(tcp_packet.payload, &packet[20..]);

        let transport =
            Transport::try_from_parts(Some(TransportProtocol::Tcp), packet.as_slice()).unwrap();

        assert_eq!(transport.protocol, TransportProtocol::Tcp);
        assert_eq!(transport.source_port, Some(12345));
        assert_eq!(transport.destination_port, Some(80));
        assert_eq!(transport.payload, Some(&packet[20..]));
    }

    #[test]
    fn test_transport_try_from_parts_udp() {
        let packet = valid_udp_packet();

        let udp_packet =
            UdpPacket::try_from(packet.as_slice()).expect("Le paquet UDP doit être valide");

        assert_eq!(udp_packet.source_port, 12345);
        assert_eq!(udp_packet.destination_port, 53);
        assert_eq!(udp_packet.payload, &packet[8..]);

        let transport =
            Transport::try_from_parts(Some(TransportProtocol::Udp), packet.as_slice()).unwrap();

        assert_eq!(transport.protocol, TransportProtocol::Udp);
        assert_eq!(transport.source_port, Some(12345));
        assert_eq!(transport.destination_port, Some(53));
        assert_eq!(transport.payload, Some(&packet[8..]));
    }

    #[test]
    fn test_transport_try_from_parts_without_protocol_should_fail() {
        let packet = [0x00, 0x01, 0x02, 0x03];

        let err = Transport::try_from_parts(None, &packet).unwrap_err();

        std::assert_matches!(err, TransportError::UnsupportedProtocol);
    }

    #[test]
    fn test_transport_try_from_parts_other_protocol_returns_metadata_only() {
        let packet = [0x00, 0x01, 0x02, 0x03];

        let transport = Transport::try_from_parts(Some(TransportProtocol::Icmp), &packet).unwrap();

        assert_eq!(transport.protocol, TransportProtocol::Icmp);
        assert_eq!(transport.source_port, None);
        assert_eq!(transport.destination_port, None);
        assert_eq!(transport.payload, None);
    }

    #[test]
    fn test_transport_partial_eq_ignores_payload() {
        let payload1 = [0xAA, 0xBB];
        let payload2 = [0xCC, 0xDD, 0xEE];

        let left = Transport {
            protocol: TransportProtocol::Tcp,
            source_port: Some(1000),
            destination_port: Some(2000),
            payload: Some(&payload1),
            details: None,
        };

        let right = Transport {
            protocol: TransportProtocol::Tcp,
            source_port: Some(1000),
            destination_port: Some(2000),
            payload: Some(&payload2),
            details: None,
        };

        assert_eq!(left, right);
    }

    #[test]
    fn test_transport_partial_eq_detects_different_ports() {
        let payload = [0xAA];

        let left = Transport {
            protocol: TransportProtocol::Tcp,
            source_port: Some(1000),
            destination_port: Some(2000),
            payload: Some(&payload),
            details: None,
        };

        let right = Transport {
            protocol: TransportProtocol::Tcp,
            source_port: Some(1001),
            destination_port: Some(2000),
            payload: Some(&payload),
            details: None,
        };

        assert_ne!(left, right);
    }

    #[test]
    fn test_transport_hash_ignores_payload() {
        let payload1 = [0x01, 0x02];
        let payload2 = [0x03, 0x04, 0x05];

        let left = Transport {
            protocol: TransportProtocol::Udp,
            source_port: Some(1111),
            destination_port: Some(2222),
            payload: Some(&payload1),
            details: None,
        };

        let right = Transport {
            protocol: TransportProtocol::Udp,
            source_port: Some(1111),
            destination_port: Some(2222),
            payload: Some(&payload2),
            details: None,
        };

        assert_eq!(hash_value(&left), hash_value(&right));
    }

    #[test]
    fn test_transport_serialize_skips_payload() {
        let payload = [0xDE, 0xAD, 0xBE, 0xEF];

        let transport = Transport {
            protocol: TransportProtocol::Tcp,
            source_port: Some(12345),
            destination_port: Some(443),
            payload: Some(&payload),
            details: None,
        };

        let json = serde_json::to_string(&transport).unwrap();

        assert!(json.contains("protocol"));
        assert!(json.contains("\"source_port\":12345"));
        assert!(json.contains("\"destination_port\":443"));
        assert!(!json.contains("payload"));
    }

    #[test]
    fn test_transport_clone_and_eq() {
        let payload = [0x10, 0x20];

        let transport = Transport {
            protocol: TransportProtocol::Udp,
            source_port: Some(5000),
            destination_port: Some(6000),
            payload: Some(&payload),
            details: None,
        };

        let cloned = transport.clone();

        assert_eq!(transport, cloned);
    }
}
