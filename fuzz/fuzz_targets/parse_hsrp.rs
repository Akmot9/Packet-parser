// Fuzz du decodeur HSRP (UDP 1985 et 2029, versions 1 et 2). Ni panic ni
// debordement ; quand le decodage reussit, la version 1 a l'une de ses trois
// tailles, les TLV de la version 2 pavent l'entree et l'iterateur les rend
// tous, et chaque emprunt pointe dans l'entree.
#![no_main]

#[path = "../oracles/seeds.rs"]
mod seeds;

use libfuzzer_sys::fuzz_target;
use packet_parser::parse::application::protocols::hsrp::{HsrpPacket, HsrpTlv};
use seeds::{inside, replay_mutated};

// tcpdump_HSRP_coup.pcap, trame 22 : version 1, Coup.
const V1_COUP: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x0a, 0xc8, 0x01, 0x00, 0x63, 0x69, 0x73, 0x63, 0x6f, 0x00, 0x00, 0x00,
    0xc0, 0xa8, 0x00, 0x01,
];

// tcpdump_HSRP_coup.pcap, trame 21 : version 1, annonce d'interface.
const V1_ADVERTISEMENT: &[u8] = &[
    0x00, 0x03, 0x00, 0x01, 0x00, 0x0e, 0x03, 0x00, 0x00, 0x01, 0x00, 0x02, 0x6f, 0x00, 0x00, 0x00,
];

// The-Ultimate-PCAP.pcapng, trame 2654 : version 2, Group State IPv4 et MD5.
const V2_IPV4_MD5: &[u8] = &[
    0x01, 0x28, 0x02, 0x00, 0x06, 0x04, 0x00, 0x79, 0x00, 0x14, 0x69, 0x9e, 0x11, 0x41, 0x00, 0x00,
    0x00, 0x6e, 0x00, 0x00, 0x0b, 0xb8, 0x00, 0x00, 0x27, 0x10, 0xc0, 0xa8, 0x79, 0x01, 0xab, 0xcd,
    0xfe, 0x9e, 0x11, 0x41, 0x01, 0x01, 0x00, 0x1e, 0x7a, 0x79, 0x04, 0x1c, 0x01, 0x00, 0x00, 0x00,
    0xc0, 0xa8, 0x79, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x33, 0xcb, 0xfe, 0x80, 0x07, 0xa3, 0x92, 0x0b,
    0x2c, 0x2b, 0x1b, 0xef, 0x73, 0xf1, 0xf6, 0xfd,
];

// The-Ultimate-PCAP.pcapng, trame 4926 : version 2, Interface State.
const V2_INTERFACE: &[u8] = &[0x02, 0x04, 0x00, 0x00, 0x00, 0x01];

fn exercise(data: &[u8]) {
    let Ok(packet) = HsrpPacket::try_from(data) else {
        return;
    };
    match packet {
        HsrpPacket::V1(message) => {
            assert!(data[0] == 0 && data[1] <= 2);
            assert_eq!(data.len(), if message.md5.is_some() { 50 } else { 20 });
            assert_eq!(message.authentication, &data[8..16]);
            assert_eq!(message.virtual_ip.octets(), data[16..20]);
            if let Some(md5) = message.md5 {
                assert_eq!(md5.digest, &data[34..]);
            }
        }
        HsrpPacket::V1Advertisement(_) => {
            assert!(data[..2] == [0, 3] && data.len() == 16);
        }
        HsrpPacket::V2(message) => {
            assert!(data[0] == 1 || data[0] == 2);
            // Les longueurs, relues sur l'entree sans le decodeur.
            let mut offset = 0;
            for tlv in message.tlvs() {
                let value = &data[offset + 2..offset + 2 + usize::from(data[offset + 1])];
                match tlv {
                    HsrpTlv::GroupState(group) => {
                        assert!(data[offset] == 1 && value.len() == 40);
                        assert_eq!(group.virtual_ip.is_ipv6(), value[3] == 6);
                    }
                    HsrpTlv::InterfaceState(_) => {
                        assert!(data[offset] == 2 && value.len() == 4);
                    }
                    HsrpTlv::TextAuthentication(text) => {
                        assert!(data[offset] == 3 && text == value && inside(data, text));
                    }
                    HsrpTlv::Md5Authentication(md5) => {
                        assert!(data[offset] == 4 && md5.digest == &value[12..]);
                    }
                    HsrpTlv::Unknown {
                        tlv_type,
                        value: raw,
                    } => {
                        assert!(!(1..=4).contains(&tlv_type) && raw == value);
                    }
                    _ => unreachable!("TLV inconnu de la cible"),
                }
                offset += 2 + value.len();
            }
            assert_eq!(offset, data.len());
        }
        _ => unreachable!("forme inconnue de la cible"),
    }
}

fuzz_target!(|data: &[u8]| {
    exercise(data);
    replay_mutated(
        &[V1_COUP, V1_ADVERTISEMENT, V2_IPV4_MD5, V2_INTERFACE],
        data,
        exercise,
    );
});
