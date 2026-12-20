// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! Golden test DEC MOP (EtherTypes `0x6001` et `0x6002`) sur trames reelles,
//! issue #395.
//!
//! **Il n'y a pas d'oracle tshark** : Wireshark n'a pas de dissecteur MOP
//! (`tshark -G protocols` 4.6.10 ne liste rien, les trames sortent en
//! `data`). Les valeurs attendues ci-dessous ne viennent ni de tshark ni du
//! decodeur de la crate : elles ont ete lues a la main dans les octets des
//! trames (`tshark -x`), contre les deux specifications de Digital Equipment
//! Corporation :
//!
//! - *DECnet DNA Phase IV, Ethernet Data Link Functional Specification*
//!   (AA-Y298A-TK, 1983), §7.2.1 : la liaison prefixe le message de deux
//!   octets de longueur, octet de poids faible d'abord ;
//! - *DECnet DNA Phase IV, Maintenance Operations Functional Specification*
//!   (AA-X436A-TK, 1983, MOP 3.0.0), §5.3.3 : le System ID, code 7, un octet
//!   reserve, un numero de recu, puis des champs (type sur 16 bits, longueur
//!   sur 8 bits, valeur), tous octet de poids faible d'abord.
//!
//! La seule capture du depot qui porte du MOP est
//! `pcaps_exemple/The-Ultimate-PCAP.pcapng`, lue en place : douze trames,
//! toutes sous `0x6002` (Remote Console), toutes des System ID de 61 octets
//! emis vers `AB-00-00-02-00-00` par des equipements Cisco. Deux sont sous
//! etiquette VLAN (3413, 4717), deux en Ethernet II (23603, 23610) et huit
//! sur une interface IEEE 802.3br (preambule et SMD captures). Aucune trame
//! `0x6001` (Dump/Load) et aucun autre code que 7 : ils ne sont couverts que
//! par des tests unitaires synthetiques, dits tels, dans
//! `src/parse/internet/protocols/mop.rs`.
//!
//! Lecture de la trame 23603, apres l'EtherType :
//!
//! ```text
//! 3d 00                       longueur 61
//! 07                          code 7, System ID
//! 00                          reserve
//! 00 00                       numero de recu 0
//! 01 00 03 03 00 00           1 MAINTENANCE VERSION : 3, ECO 0, ECO util. 0
//! 02 00 02 21 00              2 FUNCTIONS : 0x0021, bits 0 (Loop) et 5
//!                               (Console carrier)
//! 03 00 06 00 00 00 00 00 00  3 CONSOLE USER : adresse nulle
//! 04 00 02 3c 00              4 RESERVATION TIMER : 60 s
//! 05 00 02 d8 05              5 CONSOLE COMMAND SIZE : 1496
//! 06 00 02 00 01              6 CONSOLE RESPONSE SIZE : 256
//! 07 00 06 00 1e 7a 79 3f 10  7 HARDWARE ADDRESS, celle de l'emetteur
//! 64 00 01 79                 100 COMMUNICATION DEVICE : 121
//! 90 01 01 01                 400 DATA LINK : 1, Ethernet (annexe A.2)
//! 91 01 02 ee 05              401 DATA LINK BUFFER SIZE : 1518
//! ef 5e 27 14                 apres la longueur annoncee (fin de trame)
//! ```
//!
//! 4 + 6 + 5 + 9 + 5 + 5 + 5 + 9 + 4 + 4 + 5 = 61. Les douze trames ne
//! different que par l'adresse materielle et par ce qui suit la longueur
//! annoncee. La valeur 121 de COMMUNICATION DEVICE n'est pas dans l'annexe
//! A.1 de la specification de 1983 : elle reste un nombre.

use std::{collections::BTreeMap, path::Path};

use packet_parser::{
    LinkType, NetworkProtocol, parse,
    parse::internet::{
        InternetDetails,
        protocols::mop::{MopCode, MopInfoField, MopMessage},
    },
};

mod common;
use common::{FileRead, read_capture};

const ULTIMATE_PCAP: &str = "pcaps_exemple/The-Ultimate-PCAP.pcapng";

/// Numero de trame, adresse materielle du champ 7 et octets qui suivent la
/// longueur annoncee, lus dans la capture. Les trames 23603 et 23610 gardent
/// quatre octets en fin de trame. Les huit trames 802.3br en portent quatre
/// aussi dans la capture, la sequence de controle, que la couche liaison de
/// la crate retire avec le preambule : rien ne suit alors le message.
const FRAMES: [(usize, &str, &str); 12] = [
    (3413, "0014699e1141", ""),
    (4717, "001a6ca12b99", ""),
    (23603, "001e7a793f10", "ef5e2714"),
    (23610, "0015626afef0", "275e6b0a"),
    (24695, "001e7a793f11", ""),
    (24873, "0025456017c0", ""),
    (25595, "0015626afef1", ""),
    (27220, "0015626afef1", ""),
    (27417, "0025456017c1", ""),
    (28822, "0025456017c1", ""),
    (29807, "0015626afef1", ""),
    (31109, "0025456017c1", ""),
];

/// Les dix champs d'information, type et valeur en hexadecimal, dans
/// l'ordre du message ; seule l'adresse materielle change d'une trame a
/// l'autre.
fn expected_fields(hardware_address: &str) -> Vec<(u16, String)> {
    [
        (1, "030000"),
        (2, "2100"),
        (3, "000000000000"),
        (4, "3c00"),
        (5, "d805"),
        (6, "0001"),
        (7, hardware_address),
        (100, "79"),
        (400, "01"),
        (401, "ee05"),
    ]
    .into_iter()
    .map(|(info_type, value)| (info_type, value.to_string()))
    .collect()
}

fn ultimate_frames() -> Vec<(LinkType, Vec<u8>)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(ULTIMATE_PCAP);
    let FileRead::Frames { frames, .. } = read_capture(&path) else {
        panic!("{} illisible", path.display());
    };
    frames
}

/// Chaque trame MOP de l'Ultimate PCAP se decode dans la couche internet,
/// sans corruption, avec la longueur, le code, le numero de recu et les dix
/// champs lus dans la specification ; aucune autre trame de la capture ne
/// passe pour du MOP. En JSON, la trame porte le nom de son EtherType et
/// celui de la couche internet.
#[test]
fn every_mop_frame_matches_the_reading_of_the_specification() {
    let expected: BTreeMap<usize, (&str, &str)> = FRAMES
        .iter()
        .map(|(number, address, trailer)| (*number, (*address, *trailer)))
        .collect();
    let mut decoded = Vec::new();
    for (index, (link_type, data)) in ultimate_frames().iter().enumerate() {
        let number = index + 1;
        let Ok(flow) = parse(*link_type, data) else {
            assert!(!expected.contains_key(&number), "trame {number} refusee");
            continue;
        };
        let mop = flow
            .internet
            .as_ref()
            .and_then(|internet| match &internet.details {
                Some(InternetDetails::Mop(message)) => Some(message),
                _ => None,
            });
        let Some((hardware_address, trailer)) = expected.get(&number) else {
            assert!(mop.is_none(), "trame {number} : MOP pour la crate seule");
            continue;
        };
        assert!(
            flow.corrupted.is_none(),
            "trame {number} : {:?}",
            flow.corrupted
        );
        let message = mop.unwrap_or_else(|| panic!("trame {number} : MOP non decode"));
        assert_eq!(
            flow.data_link.network_protocol(),
            NetworkProtocol::MopRemoteConsole,
            "trame {number}"
        );
        assert_eq!(
            flow.internet
                .as_ref()
                .map(|internet| internet.protocol_name),
            Some("MOP Remote Console"),
            "trame {number}"
        );
        assert!(flow.transport.is_none() && flow.application.is_none());
        let json = serde_json::to_string(&flow).expect("flux serialisable");
        assert!(
            json.contains(r#""ethertype":"DEC MOP Remote Console""#)
                && json.contains(r#""protocol_internet":"MOP Remote Console""#),
            "trame {number} : {json}"
        );

        assert_eq!(
            (message.data_length, message.code),
            (61, MopCode::SystemId),
            "trame {number}"
        );
        assert_eq!(message.code.name(), Some("System ID"));
        assert_eq!(hex::encode(message.padding), *trailer, "trame {number}");
        let system_id = message.system_id().expect("System ID");
        assert_eq!(
            (system_id.reserved, system_id.receipt_number),
            (0, 0),
            "trame {number}"
        );
        let fields: Vec<MopInfoField<'_>> = system_id
            .fields()
            .collect::<Result<_, _>>()
            .unwrap_or_else(|error| panic!("trame {number} : {error}"));
        let read: Vec<(u16, String)> = fields
            .iter()
            .map(|field| (field.info_type.value(), hex::encode(field.value)))
            .collect();
        assert_eq!(read, expected_fields(hardware_address), "trame {number}");
        // Tous les types sont dans le tableau du §5.3.3.
        assert!(fields.iter().all(|field| field.info_type.name().is_some()));

        // Les accesseurs types, contre la meme lecture.
        assert_eq!(
            fields[0].maintenance_version().map(|version| (
                version.version,
                version.eco,
                version.user_eco
            )),
            Some((3, 0, 0))
        );
        assert_eq!(fields[1].functions(), Some(0x0021));
        assert_eq!(fields[2].address(), Some([0; 6]));
        assert_eq!(fields[3].u16_value(), Some(60));
        assert_eq!(fields[4].u16_value(), Some(1496));
        assert_eq!(fields[5].u16_value(), Some(256));
        assert_eq!(fields[7].u8_value(), Some(121));
        assert_eq!(fields[8].u8_value(), Some(1));
        assert_eq!(fields[9].u16_value(), Some(1518));
        // L'adresse materielle annoncee est l'adresse source de la trame.
        assert_eq!(
            fields[6].address().map(|address| address.to_vec()),
            Some(hex::decode(hardware_address).expect("hex")),
        );
        assert_eq!(
            fields[6].address(),
            flow.data_link
                .as_ethernet()
                .map(|ethernet| ethernet.source_mac.0),
            "trame {number}"
        );

        // Ce que la couche liaison remet apres l'EtherType : la longueur, le
        // code, le corps emprunte et la fin de trame le pavent.
        let payload = flow.data_link.network_payload();
        assert_eq!(payload[..2], [0x3d, 0x00], "trame {number}");
        assert_eq!(message.body.as_ptr(), payload[3..].as_ptr());
        assert_eq!(
            3 + message.body.len() + message.padding.len(),
            payload.len(),
            "trame {number}"
        );
        // Coupee d'un octet dans le message, la trame ne se decode plus.
        assert!(MopMessage::try_from(&payload[..62]).is_err());
        decoded.push(number);
    }
    assert_eq!(
        decoded,
        FRAMES.iter().map(|frame| frame.0).collect::<Vec<_>>()
    );
}
