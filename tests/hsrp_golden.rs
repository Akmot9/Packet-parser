// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! Golden test HSRP (UDP 1985 et 2029) sur trames reelles, issue #429.
//!
//! `protocols/hsrp/tcpdump_HSRP_coup.pcap` — version 1, voir `SOURCE.md` —
//! et, lue en place, `The-Ultimate-PCAP.pcapng` — version 1, et version 2 sur
//! IPv4 et IPv6, a mot de passe ou a empreinte MD5.
//!
//! L'oracle est tshark 4.2.2 (`tools/hsrp_oracle.sh`, profil vide), fige dans
//! `tests/data/hsrp_tshark_oracle.tsv` et compare ici message par message.

use std::{collections::BTreeMap, fs, path::Path};

use packet_parser::{
    ApplicationProtocol, parse,
    parse::application::protocols::hsrp::{HsrpOpcode, HsrpPacket, HsrpState, HsrpTlv},
};

mod common;
use common::{FileRead, read_capture};

const PROTOCOLS: &str = "pcaps_exemple/protocols";
const ORACLE: &str = "tests/data/hsrp_tshark_oracle.tsv";

fn opcode(opcode: HsrpOpcode) -> String {
    match opcode {
        HsrpOpcode::Hello => "0",
        HsrpOpcode::Coup => "1",
        HsrpOpcode::Resign => "2",
        other => panic!("code inattendu : {other:?}"),
    }
    .to_string()
}

/// La valeur de l'etat sur le fil : (version 1, version 2).
fn state(state: HsrpState) -> (&'static str, &'static str) {
    match state {
        HsrpState::Initial => ("0", "1"),
        HsrpState::Learn => ("1", "2"),
        HsrpState::Listen => ("2", "3"),
        HsrpState::Speak => ("4", "4"),
        HsrpState::Standby => ("8", "5"),
        HsrpState::Active => ("16", "6"),
        HsrpState::Disabled => ("-", "0"),
        other => panic!("etat inattendu : {other:?}"),
    }
}

fn text(password: &[u8]) -> String {
    let password = std::str::from_utf8(password).expect("mot de passe ASCII");
    password.trim_end_matches('\0').to_string()
}

/// Les colonnes de l'oracle, lues sur le message decode par la crate.
fn columns(packet: &HsrpPacket<'_>) -> Vec<String> {
    let mut row = vec!["-".to_string(); 11];
    match packet {
        HsrpPacket::V1(message) => {
            row[0] = opcode(message.opcode);
            row[1] = state(message.state).0.to_string();
            row[2] = message.group.to_string();
            row[3] = message.priority.to_string();
            row[4] = message.hello_time.to_string();
            row[5] = message.hold_time.to_string();
            row[6] = message.virtual_ip.to_string();
            row[7] = text(message.authentication);
            assert_eq!(message.md5, None);
        }
        HsrpPacket::V1Advertisement(advertisement) => {
            row[0] = "3".to_string();
            row[1] = advertisement.state.to_string();
            row[9] = advertisement.groups.active_groups.to_string();
            row[10] = advertisement.groups.passive_groups.to_string();
        }
        HsrpPacket::V2(message) => {
            for tlv in message.tlvs() {
                match tlv {
                    HsrpTlv::GroupState(group) => {
                        row[0] = opcode(group.opcode);
                        row[1] = state(group.state).1.to_string();
                        row[2] = group.group.to_string();
                        row[3] = group.priority.to_string();
                        row[4] = group.hello_time_ms.to_string();
                        row[5] = group.hold_time_ms.to_string();
                        row[6] = group.virtual_ip.to_string();
                    }
                    HsrpTlv::InterfaceState(groups) => {
                        row[9] = groups.active_groups.to_string();
                        row[10] = groups.passive_groups.to_string();
                    }
                    HsrpTlv::TextAuthentication(password) => row[7] = text(password),
                    HsrpTlv::Md5Authentication(md5) => row[8] = hex::encode(md5.digest),
                    other => panic!("TLV inattendu : {other:?}"),
                }
            }
        }
        other => panic!("forme inattendue : {other:?}"),
    }
    row
}

fn form(packet: &HsrpPacket<'_>) -> &'static str {
    match packet {
        HsrpPacket::V1(_) => "v1",
        HsrpPacket::V1Advertisement(_) => "v1 annonce",
        _ => "v2",
    }
}

/// Parite avec tshark : chaque message de l'oracle est etiquete HSRP et
/// decode avec les memes champs ; aucune autre trame des captures ne passe
/// pour du HSRP.
#[test]
fn every_hsrp_message_matches_the_tshark_oracle() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut oracle: BTreeMap<String, BTreeMap<usize, Vec<String>>> = BTreeMap::new();
    for line in fs::read_to_string(base.join(ORACLE))
        .expect("oracle lisible")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let fields: Vec<String> = line.split('\t').map(str::to_string).collect();
        assert_eq!(fields.len(), 13, "ligne d'oracle malformee : {line}");
        oracle.entry(fields[0].clone()).or_default().insert(
            fields[1].parse().expect("numero de trame"),
            fields[2..].to_vec(),
        );
    }

    let mut decoded: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (name, rows) in &oracle {
        let path = base.join(PROTOCOLS).join(name);
        let FileRead::Frames { frames, .. } = read_capture(&path) else {
            panic!("{name} illisible");
        };
        for (index, (link_type, data)) in frames.iter().enumerate() {
            let number = index + 1;
            let flow = parse(*link_type, data).ok();
            let labelled = flow.as_ref().is_some_and(|flow| {
                flow.flatten().iter().any(|flow| {
                    flow.application
                        .as_ref()
                        .is_some_and(|app| app.protocol == ApplicationProtocol::Hsrp)
                })
            });
            let Some(row) = rows.get(&number) else {
                assert!(!labelled, "{name}:{number} : HSRP pour la crate seule");
                continue;
            };
            assert!(labelled, "{name}:{number} : HSRP non reconnu");
            let payload = flow
                .as_ref()
                .and_then(|flow| flow.transport.as_ref())
                .and_then(|transport| transport.payload)
                .expect("charge UDP");
            let packet = HsrpPacket::try_from(payload).expect("message HSRP");
            assert_eq!(
                &columns(&packet),
                row,
                "{name}:{number} : ecart avec tshark"
            );
            *decoded.entry((name.as_str(), form(&packet))).or_default() += 1;
        }
    }
    assert_eq!(
        decoded,
        BTreeMap::from([
            (("../The-Ultimate-PCAP.pcapng", "v1"), 167),
            (("../The-Ultimate-PCAP.pcapng", "v1 annonce"), 10),
            (("../The-Ultimate-PCAP.pcapng", "v2"), 768),
            (("hsrp/tcpdump_HSRP_coup.pcap", "v1"), 42),
            (("hsrp/tcpdump_HSRP_coup.pcap", "v1 annonce"), 9),
        ])
    );
}
