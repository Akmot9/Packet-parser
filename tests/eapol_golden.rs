// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! Golden test EAPOL (IEEE 802.1X, EtherType `0x888E`) sur trames reelles,
//! issue #394.
//!
//! Captures du depot qui en portent sur Ethernet : `protocols/eapol/` — une
//! session EAPOL-MKA d'un commutateur Cisco et une authentification
//! EAP-TTLS (EAPOL-EAP, EAPOL-Key), voir `SOURCE.md` — et, lue en place,
//! `The-Ultimate-PCAP.pcapng` — 144 EAPOL-MKA sous etiquette VLAN.
//!
//! Trois types seulement ont des trames reelles : EAP-Packet, Key et MKA.
//! EAPOL-Start et EAPOL-Logoff ne sont couverts que par des tests unitaires
//! synthetiques, dits tels, dans `src/parse/internet/protocols/eapol.rs` :
//! les captures publiques qui en portent ne sont pas versees (`SOURCE.md`,
//! « Capture ecartee »).
//!
//! L'oracle est tshark 4.6.10 (`tools/eapol_oracle.sh`, profil vide) : pour
//! chaque trame, la version, le type et la longueur du corps EAPOL et, pour
//! un EAPOL-EAP, le code, l'identifiant, la longueur et le type de methode
//! EAP, figes dans `tests/data/eapol_tshark_oracle.tsv` et compares ici
//! trame par trame.

use std::{collections::BTreeMap, fs, path::Path};

use packet_parser::{
    LinkType, parse,
    parse::internet::{
        InternetDetails,
        protocols::eapol::{EapolFrame, EapolPacketType},
    },
};

mod common;
use common::{FileRead, read_capture};

const PROTOCOLS: &str = "pcaps_exemple/protocols";
const ORACLE: &str = "tests/data/eapol_tshark_oracle.tsv";

fn read_oracle(path: &Path) -> BTreeMap<String, BTreeMap<usize, Vec<String>>> {
    let mut oracle: BTreeMap<String, BTreeMap<usize, Vec<String>>> = BTreeMap::new();
    for line in fs::read_to_string(path).expect("oracle lisible").lines() {
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<String> = line.split('\t').map(str::to_string).collect();
        assert_eq!(fields.len(), 9, "ligne d'oracle malformee : {line}");
        let number = fields[1].parse().expect("numero de trame");
        oracle
            .entry(fields[0].clone())
            .or_default()
            .insert(number, fields[2..].to_vec());
    }
    oracle
}

fn frames_of(path: &Path) -> Vec<(LinkType, Vec<u8>)> {
    let FileRead::Frames { frames, .. } = read_capture(path) else {
        panic!("{} illisible", path.display());
    };
    frames
}

fn field<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_string(), |value| value.to_string())
}

/// Les colonnes de l'oracle, lues sur la trame decodee par la crate.
fn columns(frame: &EapolFrame<'_>) -> Vec<String> {
    let eap = frame
        .eap()
        .map(|header| header.expect("en-tete EAP lisible"));
    vec![
        frame.version.to_string(),
        frame.packet_type.value().to_string(),
        frame.body_length.to_string(),
        field(eap.map(|header| header.code.value())),
        field(eap.map(|header| header.identifier)),
        field(eap.map(|header| header.length)),
        field(eap.and_then(|header| header.method_type)),
    ]
}

/// Parite avec tshark : chaque trame EAPOL de l'oracle est decodee dans la
/// couche internet, sans corruption, avec la meme version, le meme type, la
/// meme longueur et le meme en-tete EAP ; le corps est emprunte a la trame,
/// juste apres l'en-tete ; aucune autre trame des captures ne passe pour de
/// l'EAPOL. En JSON, la trame porte `EAPOL` comme EtherType et comme
/// protocole de la couche internet.
#[test]
fn every_eapol_frame_matches_the_tshark_oracle() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"));
    let oracle = read_oracle(&base.join(ORACLE));
    let mut decoded: BTreeMap<String, usize> = BTreeMap::new();
    let mut types: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut eap_headers = 0;
    for (name, rows) in &oracle {
        let frames = frames_of(&base.join(PROTOCOLS).join(name));
        for (index, (link_type, data)) in frames.iter().enumerate() {
            let number = index + 1;
            let flow = parse(*link_type, data).expect("trame decodable");
            let eapol = flow
                .internet
                .as_ref()
                .and_then(|internet| match &internet.details {
                    Some(InternetDetails::Eapol(frame)) => Some(frame),
                    _ => None,
                });
            let Some(row) = rows.get(&number) else {
                assert!(
                    eapol.is_none(),
                    "{name}:{number} : EAPOL pour la crate seule"
                );
                continue;
            };
            assert!(
                flow.corrupted.is_none(),
                "{name}:{number} : {:?}",
                flow.corrupted
            );
            let frame = eapol.unwrap_or_else(|| panic!("{name}:{number} : EAPOL non decode"));
            assert_eq!(
                flow.internet
                    .as_ref()
                    .map(|internet| internet.protocol_name),
                Some("EAPOL")
            );
            assert!(flow.transport.is_none() && flow.application.is_none());
            let json = serde_json::to_string(&flow).expect("flux serialisable");
            assert!(
                json.contains(r#""ethertype":"EAPOL""#)
                    && json.contains(r#""protocol_internet":"EAPOL""#),
                "{name}:{number} : {json}"
            );
            assert_eq!(&columns(frame), row, "{name}:{number} : ecart avec tshark");
            // Ce que la couche liaison remet apres l'EtherType, etiquette
            // VLAN de l'Ultimate PCAP comprise.
            let payload = flow.data_link.network_payload();
            assert_eq!(
                frame.body.as_ptr(),
                payload[4..].as_ptr(),
                "{name}:{number}"
            );
            assert_eq!(
                4 + frame.body.len() + frame.padding.len(),
                payload.len(),
                "{name}:{number}"
            );
            // Coupee d'un octet dans le corps, la trame ne se decode plus.
            if !frame.body.is_empty() {
                let end = 4 + frame.body.len();
                assert!(
                    EapolFrame::try_from(&payload[..end - 1]).is_err(),
                    "{name}:{number} coupe"
                );
            }
            *decoded.entry(name.clone()).or_default() += 1;
            *types
                .entry(frame.packet_type.name().expect("type nomme"))
                .or_default() += 1;
            eap_headers += usize::from(frame.packet_type == EapolPacketType::EapPacket);
        }
    }
    assert_eq!(
        decoded,
        BTreeMap::from([
            ("../The-Ultimate-PCAP.pcapng".to_string(), 144),
            ("eapol/eapol-mka.pcap".to_string(), 68),
            ("eapol/wireshark_15982_eap-tls-frag.pcap".to_string(), 17),
        ])
    );
    assert_eq!(
        types,
        BTreeMap::from([("EAP-Packet", 13), ("Key", 4), ("MKA", 212)])
    );
    assert_eq!(eap_headers, 13);
}

/// Les captures 802.11 du depot portent aussi de l'EAPOL (tshark en voit 4
/// et 8, sous radiotap, 802.11 et LLC/SNAP), mais la crate ne deroule pas le
/// 802.11 natif d'une capture : ces trames sont refusees a la couche
/// liaison et n'entrent pas dans l'oracle. Le jour ou elles se decodent, ce
/// test le dit, et elles rejoignent `tools/eapol_oracle.sh`.
#[test]
fn ieee80211_captures_are_not_reached() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"));
    for name in [
        "ieee80211/3e80211_wpaauth.pcapng",
        "ieee80211/3e80211_wpaauthfail.pcapng",
    ] {
        let frames = frames_of(&base.join(PROTOCOLS).join(name));
        assert!(!frames.is_empty(), "{name}");
        for (index, (link_type, data)) in frames.iter().enumerate() {
            assert!(
                parse(*link_type, data).is_err(),
                "{name}:{} : trame 802.11 decodee",
                index + 1
            );
        }
    }
}
