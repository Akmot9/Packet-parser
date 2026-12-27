// Copyright (c) 2026 Cyprien Avico <avicocyprien@yahoo.com>
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! Golden test VRRP (protocole IP 112) sur trames reelles, issue #429.
//!
//! `protocols/vrrp/tcpdump_vrrp.pcap` — versions 2 et 3, IPv4 et IPv6, voir
//! `SOURCE.md` — et, lue en place, `The-Ultimate-PCAP.pcapng` — 818 annonces
//! en version 2.
//!
//! L'oracle est tshark 4.2.2 (`tools/vrrp_oracle.sh`, profil vide), fige dans
//! `tests/data/vrrp_tshark_oracle.tsv` et compare ici annonce par annonce.

use std::{collections::BTreeMap, fs, path::Path};

use packet_parser::{
    TransportDetails, TransportProtocol, parse,
    parse::transport::protocols::vrrp::{VrrpAuthType, VrrpInterval, VrrpPacket},
};

mod common;
use common::{FileRead, read_capture};

const PROTOCOLS: &str = "pcaps_exemple/protocols";
const ORACLE: &str = "tests/data/vrrp_tshark_oracle.tsv";

/// Les colonnes de l'oracle, lues sur l'annonce decodee par la crate.
fn columns(packet: &VrrpPacket<'_>) -> Vec<String> {
    let interval = match packet.advertisement_interval {
        VrrpInterval::Seconds(seconds) => u16::from(seconds),
        VrrpInterval::Centiseconds(centiseconds) => centiseconds,
        other => panic!("unite inattendue : {other:?}"),
    };
    let addresses: Vec<String> = packet.addresses().map(|a| a.to_string()).collect();
    let password = packet
        .authentication
        .filter(|auth| auth.auth_type == VrrpAuthType::SimpleTextPassword)
        .map(|auth| String::from_utf8(auth.data.to_vec()).expect("mot de passe ASCII"));
    vec![
        packet.version.to_string(),
        packet.virtual_router_id.to_string(),
        packet.priority.to_string(),
        packet.address_count.to_string(),
        packet
            .authentication
            .map_or("-".to_string(), |auth| auth.auth_type.value().to_string()),
        interval.to_string(),
        format!("{:#06x}", packet.checksum),
        addresses.join(","),
        password.unwrap_or_else(|| "-".to_string()),
        packet
            .authentication
            .and_then(|auth| auth.md5_digest())
            .map_or("-".to_string(), hex::encode),
    ]
}

/// Parite avec tshark : chaque annonce de l'oracle est decodee, avec les
/// memes champs, sans port, sans charge ni application ; aucune autre trame
/// des captures ne passe pour du VRRP.
#[test]
fn every_vrrp_advertisement_matches_the_tshark_oracle() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut oracle: BTreeMap<String, BTreeMap<usize, Vec<String>>> = BTreeMap::new();
    for line in fs::read_to_string(base.join(ORACLE))
        .expect("oracle lisible")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let fields: Vec<String> = line.split('\t').map(str::to_string).collect();
        assert_eq!(fields.len(), 12, "ligne d'oracle malformee : {line}");
        oracle.entry(fields[0].clone()).or_default().insert(
            fields[1].parse().expect("numero de trame"),
            fields[2..].to_vec(),
        );
    }

    // (capture, version, IPv6) -> annonces decodees.
    let mut decoded: BTreeMap<(&str, u8, bool), usize> = BTreeMap::new();
    for (name, rows) in &oracle {
        let path = base.join(PROTOCOLS).join(name);
        let FileRead::Frames { frames, .. } = read_capture(&path) else {
            panic!("{name} illisible");
        };
        for (index, (link_type, data)) in frames.iter().enumerate() {
            let number = index + 1;
            let flow = parse(*link_type, data).ok();
            let transport = flow.as_ref().and_then(|flow| flow.transport.as_ref());
            let Some(row) = rows.get(&number) else {
                assert!(
                    transport.is_none_or(|t| t.protocol != TransportProtocol::Vrrp),
                    "{name}:{number} : VRRP pour la crate seule"
                );
                continue;
            };
            let flow = flow.as_ref().expect("trame decodable");
            let transport = transport.expect("couche transport");
            assert!(flow.corrupted.is_none() && flow.application.is_none());
            assert_eq!(transport.protocol, TransportProtocol::Vrrp);
            assert_eq!(
                (transport.source_port, transport.destination_port),
                (None, None)
            );
            assert_eq!(transport.payload, None);
            let Some(TransportDetails::Vrrp(packet)) = &transport.details else {
                panic!("{name}:{number} : VRRP non decode");
            };
            assert_eq!(&columns(packet), row, "{name}:{number} : ecart avec tshark");
            // La famille lue dans la longueur est celle de l'en-tete IP.
            let source = flow.internet.as_ref().and_then(|ip| ip.source);
            let ipv6 = source.expect("adresse source").is_ipv6();
            assert!(packet.addresses().all(|address| address.is_ipv6() == ipv6));
            *decoded
                .entry((name.as_str(), packet.version, ipv6))
                .or_default() += 1;
        }
    }
    assert_eq!(
        decoded,
        BTreeMap::from([
            (("../The-Ultimate-PCAP.pcapng", 2, false), 818),
            (("vrrp/tcpdump_vrrp.pcap", 2, false), 68),
            (("vrrp/tcpdump_vrrp.pcap", 3, false), 33),
            (("vrrp/tcpdump_vrrp.pcap", 3, true), 64),
        ])
    );
}
