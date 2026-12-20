// Fuzz du decodeur DEC MOP (DECnet Phase IV, EtherTypes 0x6001 et 0x6002) :
// longueur des donnees sur deux octets petit-boutistes, code, corps
// emprunte, fin de trame, et les champs d'information d'un System ID. Ni
// panic ni debordement ; quand le decodage reussit, la longueur, le code, le
// corps et la fin de trame pavent l'entree, chaque emprunt pointe dans
// l'entree, les champs d'un System ID pavent sa suite d'informations sans
// une erreur ; un refus ne vient que d'une longueur coupee, nulle ou au-dela
// de la trame, ou d'un System ID incoherent ; `Internet` rend le meme
// message sous les deux EtherTypes et ne le sonde jamais a l'aveugle.
#![no_main]

#[path = "../oracles/seeds.rs"]
mod seeds;

use libfuzzer_sys::fuzz_target;
use packet_parser::NetworkProtocol;
use packet_parser::parse::internet::{
    Internet, InternetDetails,
    protocols::mop::{MopCode, MopInfoType, MopMessage},
};
use seeds::{inside, replay_mutated};

// The-Ultimate-PCAP.pcapng, trame 23603, apres l'EtherType 0x6002 : System
// ID d'un equipement Cisco, 61 octets annonces et quatre octets de fin de
// trame.
const SYSTEM_ID: &[u8] = &[
    0x3d, 0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x02, 0x21,
    0x00, 0x03, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x3c, 0x00, 0x05,
    0x00, 0x02, 0xd8, 0x05, 0x06, 0x00, 0x02, 0x00, 0x01, 0x07, 0x00, 0x06, 0x00, 0x1e, 0x7a, 0x79,
    0x3f, 0x10, 0x64, 0x00, 0x01, 0x79, 0x90, 0x01, 0x01, 0x01, 0x91, 0x01, 0x02, 0xee, 0x05, 0xef,
    0x5e, 0x27, 0x14,
];

// Meme capture, trame 3413 (sous etiquette VLAN) : un autre emetteur, sans
// octets de fin de trame.
const SYSTEM_ID_VLAN: &[u8] = &[
    0x3d, 0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x02, 0x21,
    0x00, 0x03, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x3c, 0x00, 0x05,
    0x00, 0x02, 0xd8, 0x05, 0x06, 0x00, 0x02, 0x00, 0x01, 0x07, 0x00, 0x06, 0x00, 0x14, 0x69, 0x9e,
    0x11, 0x41, 0x64, 0x00, 0x01, 0x79, 0x90, 0x01, 0x01, 0x01, 0x91, 0x01, 0x02, 0xee, 0x05,
];

// Synthetique : Request ID (code 5), octet reserve et numero de recu, borde
// de zeros (aucune capture du depot n'en porte).
const REQUEST_ID: &[u8] = &[
    0x04, 0x00, 0x05, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Ce que le decodeur doit refuser, recalcule sans lui.
fn must_be_refused(data: &[u8]) -> bool {
    if data.len() < 2 {
        return true;
    }
    let declared = usize::from(u16::from_le_bytes([data[0], data[1]]));
    if declared == 0 || declared > data.len() - 2 {
        return true;
    }
    let message = &data[2..2 + declared];
    if message[0] != 7 {
        return false;
    }
    if message.len() < 4 {
        return true;
    }
    let mut info = &message[4..];
    // Un a trois octets nuls en fin de message sont du bourrage (MOP 4.0.0,
    // §5.5.3).
    while !(info.len() <= 3 && info.iter().all(|byte| *byte == 0)) {
        if info.len() < 3 || usize::from(info[2]) > info.len() - 3 {
            return true;
        }
        info = &info[3 + usize::from(info[2])..];
    }
    false
}

fn exercise(data: &[u8]) {
    let message = match MopMessage::try_from(data) {
        Ok(message) => message,
        Err(_) => {
            assert!(must_be_refused(data));
            for protocol in [NetworkProtocol::MopDumpLoad, NetworkProtocol::MopRemoteConsole] {
                assert!(Internet::try_from_network_parts(protocol, data).is_err());
            }
            return;
        }
    };
    assert!(!must_be_refused(data));
    assert_eq!(message.data_length, u16::from_le_bytes([data[0], data[1]]));
    assert_eq!(message.code.value(), data[2]);
    assert_eq!(MopCode::from(data[2]), message.code);
    assert_eq!(1 + message.body.len(), usize::from(message.data_length));
    assert_eq!(3 + message.body.len() + message.padding.len(), data.len());
    assert!(inside(data, message.body) && inside(data, message.padding));
    assert_eq!(
        message.code.name().is_some(),
        matches!(data[2], 0..=15 | 17 | 19 | 20 | 24 | 26)
    );

    match message.system_id() {
        None => assert_ne!(message.code, MopCode::SystemId),
        Some(system_id) => {
            assert_eq!(message.code, MopCode::SystemId);
            assert_eq!(system_id.reserved, message.body[0]);
            assert_eq!(
                system_id.receipt_number,
                u16::from_le_bytes([message.body[1], message.body[2]])
            );
            assert_eq!(
                3 + system_id.info.len() + system_id.padding.len(),
                message.body.len()
            );
            assert!(inside(message.body, system_id.info));
            assert!(system_id.padding.len() <= 3);
            assert!(system_id.padding.iter().all(|byte| *byte == 0));
            // Les champs pavent la suite d'informations, sans une erreur.
            let mut consumed = 0;
            for field in system_id.fields() {
                let field = field.expect("champ deja valide par try_from");
                assert!(inside(system_id.info, field.value));
                assert!(field.value.len() <= usize::from(u8::MAX));
                let raw = u16::from_le_bytes([
                    system_id.info[consumed],
                    system_id.info[consumed + 1],
                ]);
                assert_eq!(field.info_type.value(), raw);
                assert_eq!(MopInfoType::from(raw), field.info_type);
                assert_eq!(
                    field.info_type.name().is_some(),
                    matches!(raw, 1..=8 | 100..=499)
                );
                assert_eq!(usize::from(system_id.info[consumed + 2]), field.value.len());
                // Un accesseur type ne repond que pour la longueur de la
                // specification.
                assert!(field.maintenance_version().is_none() || field.value.len() == 3);
                assert!(field.functions().is_none() || field.value.len() == 2);
                assert!(field.address().is_none() || field.value.len() == 6);
                assert!(field.u16_value().is_none() || field.value.len() == 2);
                assert!(field.u8_value().is_none() || field.value.len() == 1);
                consumed += 3 + field.value.len();
            }
            assert_eq!(consumed, system_id.info.len());
        }
    }

    // Sous l'un ou l'autre EtherType, la couche internet garde le meme
    // message ; sans eux, elle ne le reconnait pas.
    for (protocol, name) in [
        (NetworkProtocol::MopDumpLoad, "MOP Dump/Load"),
        (NetworkProtocol::MopRemoteConsole, "MOP Remote Console"),
    ] {
        let internet =
            Internet::try_from_network_parts(protocol, data).expect("message MOP decode");
        assert_eq!(internet.protocol_name, name);
        assert!(matches!(
            internet.details,
            Some(InternetDetails::Mop(inner)) if inner == message
        ));
    }
    if let Ok(probed) = Internet::try_from(data) {
        assert!(!matches!(probed.details, Some(InternetDetails::Mop(_))));
    }
}

fuzz_target!(|data: &[u8]| {
    exercise(data);
    replay_mutated(&[SYSTEM_ID, SYSTEM_ID_VLAN, REQUEST_ID], data, exercise);
});
