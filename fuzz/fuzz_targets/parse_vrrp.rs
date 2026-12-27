// Fuzz du decodeur VRRP (protocole IP 112, versions 2 et 3). Ni panic ni
// debordement ; quand le decodage reussit, l'en-tete, les adresses et
// l'authentification pavent l'entree, l'iterateur rend autant d'adresses que
// le compteur en annonce, toutes de la meme famille ; `Transport` garde
// l'etiquette VRRP dans tous les cas.
#![no_main]

#[path = "../oracles/seeds.rs"]
mod seeds;

use libfuzzer_sys::fuzz_target;
use packet_parser::parse::transport::protocols::vrrp::VrrpPacket;
use packet_parser::{Transport, TransportDetails, TransportProtocol};
use seeds::{inside, replay_mutated};

// tcpdump_vrrp.pcap, trame 1 : version 2, trois adresses, mot de passe.
const V2_PASSWORD: &[u8] = &[
    0x21, 0x2a, 0xbf, 0x03, 0x01, 0x0a, 0xf1, 0x1f, 0x0a, 0x04, 0x2a, 0x01, 0x0a, 0x04, 0x2a, 0x02,
    0x0a, 0x04, 0x2a, 0x03, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
];

// Meme capture, trame 3 : version 3, deux adresses IPv4.
const V3_IPV4: &[u8] = &[
    0x31, 0x2c, 0xbf, 0x02, 0x03, 0xe8, 0xb3, 0xc6, 0x0a, 0x04, 0x2c, 0x64, 0x0a, 0x04, 0x2c, 0xc8,
];

// Meme capture, trame 6 : version 3, deux adresses IPv6.
const V3_IPV6: &[u8] = &[
    0x31, 0x2d, 0xbf, 0x02, 0x03, 0xe8, 0xcf, 0xa0, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x02, 0x2d, 0x20, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xab, 0xcd, 0x00, 0x0a,
];

// The-Ultimate-PCAP.pcapng, trame 32274 : version 2, MD5 de Cisco.
const V2_CISCO_MD5: &[u8] = &[
    0x21, 0x01, 0x64, 0x01, 0xfe, 0x01, 0xe7, 0x6e, 0xc0, 0xa8, 0x2a, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xfe, 0x1c, 0x01, 0x00, 0x00, 0x00, 0xc0, 0xa8, 0x2a, 0x05, 0x00, 0x00,
    0x00, 0x00, 0xc0, 0x10, 0x26, 0x4f, 0x5e, 0xc8, 0x56, 0x1d, 0x45, 0xc7, 0xa0, 0x86, 0x69, 0x4b,
    0xd6, 0x38,
];

fn exercise(data: &[u8]) {
    let transport = Transport::try_from_parts(Some(TransportProtocol::Vrrp), data)
        .expect("un paquet VRRP illisible garde son etiquette");
    assert_eq!(transport.protocol, TransportProtocol::Vrrp);
    assert!(transport.payload.is_none());

    let Ok(packet) = VrrpPacket::try_from(data) else {
        assert!(transport.details.is_none());
        return;
    };
    assert!(matches!(
        transport.details,
        Some(TransportDetails::Vrrp(inner)) if inner == packet
    ));
    assert!(data[0] == 0x21 || data[0] == 0x31);
    assert_eq!(packet.version, data[0] >> 4);
    assert_eq!(
        (
            packet.virtual_router_id,
            packet.priority,
            packet.address_count
        ),
        (data[1], data[2], data[3])
    );
    assert_eq!(packet.authentication.is_some(), packet.version == 2);
    let auth = packet.authentication.map_or(&[][..], |auth| auth.data);
    assert_eq!(8 + packet.raw_addresses.len() + auth.len(), data.len());
    assert!(inside(data, packet.raw_addresses) && inside(data, auth));
    if data[4] != 254 && packet.version == 2 {
        assert_eq!(auth.len(), 8);
    }
    if let Some(digest) = packet.authentication.and_then(|auth| auth.md5_digest()) {
        assert!(data[4] == 254 && digest.len() == 16 && data.ends_with(digest));
    }
    let millis = packet.advertisement_interval.as_millis();
    assert!(millis <= if packet.version == 2 { 255_000 } else { 40_950 });

    let addresses: Vec<_> = packet.addresses().collect();
    assert_eq!(addresses.len(), usize::from(packet.address_count));
    let ipv6 = addresses.iter().filter(|address| address.is_ipv6()).count();
    assert!(ipv6 == 0 || (ipv6 == addresses.len() && packet.version == 3));
}

fuzz_target!(|data: &[u8]| {
    exercise(data);
    replay_mutated(
        &[V2_PASSWORD, V3_IPV4, V3_IPV6, V2_CISCO_MD5],
        data,
        exercise,
    );
});
