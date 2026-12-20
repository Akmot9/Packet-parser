// Fuzz du decodeur EAPOL (IEEE 802.1X, EtherType 0x888E) : en-tete de
// quatre octets, corps emprunte, bourrage, et l'en-tete EAP (RFC 3748) lu a
// la demande dans un EAPOL-EAP. Ni panic ni debordement ; quand le decodage
// reussit, l'en-tete, le corps et le bourrage pavent l'entree, la longueur
// annoncee est celle du corps, chaque emprunt pointe dans l'entree ; un
// refus ne vient que d'un en-tete coupe ou d'un corps qui depasse la trame ;
// `Internet` rend la meme trame sous l'EtherType et ne la sonde jamais a
// l'aveugle.
#![no_main]

#[path = "../oracles/seeds.rs"]
mod seeds;

use libfuzzer_sys::fuzz_target;
use packet_parser::NetworkProtocol;
use packet_parser::parse::internet::{
    Internet, InternetDetails,
    protocols::eapol::{EapCode, EapolFrame, EapolPacketType},
};
use seeds::{inside, replay_mutated};

// wireshark_15982_eap-tls-frag.pcap, trame 2 : reponse d'identite EAP.
const RESPONSE_IDENTITY: &[u8] = &[
    0x01, 0x00, 0x00, 0x0d, 0x02, 0x67, 0x00, 0x0d, 0x01, 0x74, 0x65, 0x73, 0x74, 0x75, 0x73, 0x65,
    0x72,
];

// Meme capture, trame 3 : requete EAP-TTLS.
const REQUEST_TTLS: &[u8] = &[
    0x02, 0x00, 0x00, 0x06, 0x01, 0x68, 0x00, 0x06, 0x15, 0x20,
];

// Meme capture, trame 13 : EAP Success, sans type de methode.
const SUCCESS: &[u8] = &[
    0x02, 0x00, 0x00, 0x04, 0x03, 0x6c, 0x00, 0x04,
];

// Synthetique : EAPOL-Logoff en version 1, corps vide (aucune capture du
// depot n'en porte).
const LOGOFF: &[u8] = &[
    0x01, 0x02, 0x00, 0x00,
];

// eapol-mka.pcap, trame 2 : EAPOL-MKA d'un commutateur Cisco.
const MKA: &[u8] = &[
    0x03, 0x05, 0x00, 0x54, 0x01, 0x00, 0xf0, 0x3c, 0xa8, 0x0c, 0x0d, 0xee, 0xce, 0x04, 0x00, 0x0a,
    0x37, 0x3f, 0x56, 0x3a, 0x49, 0x22, 0x78, 0x8f, 0x27, 0x71, 0x28, 0xf9, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x80, 0xc2, 0x01, 0x90, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x10, 0x8b, 0x1f, 0x3c, 0x43, 0x0f, 0x24, 0xe0, 0x96,
    0xe9, 0x3e, 0xfd, 0xff, 0xca, 0x50, 0xbd, 0x53,
];

fn exercise(data: &[u8]) {
    let frame = match EapolFrame::try_from(data) {
        Ok(frame) => frame,
        Err(_) => {
            // Les deux seuls refus : moins de quatre octets, ou un corps
            // annonce plus long que ce qui suit l'en-tete.
            assert!(
                data.len() < 4
                    || usize::from(u16::from_be_bytes([data[2], data[3]])) > data.len() - 4
            );
            assert!(Internet::try_from_network_parts(NetworkProtocol::Eapol, data).is_err());
            return;
        }
    };
    assert_eq!(frame.version, data[0]);
    assert_eq!(frame.packet_type.value(), data[1]);
    assert_eq!(EapolPacketType::from(data[1]), frame.packet_type);
    assert_eq!(frame.body_length, u16::from_be_bytes([data[2], data[3]]));
    assert_eq!(frame.body.len(), usize::from(frame.body_length));
    assert_eq!(4 + frame.body.len() + frame.padding.len(), data.len());
    assert!(inside(data, frame.body) && inside(data, frame.padding));
    assert_eq!(frame.packet_type.name().is_some(), data[1] <= 8);

    match frame.eap() {
        None => assert_ne!(frame.packet_type, EapolPacketType::EapPacket),
        Some(eap) => {
            assert_eq!(frame.packet_type, EapolPacketType::EapPacket);
            if let Ok(header) = eap {
                assert_eq!(header.code.value(), frame.body[0]);
                assert_eq!(header.identifier, frame.body[1]);
                let length = usize::from(header.length);
                assert!(length <= frame.body.len());
                // Request et Response (RFC 3748), Initiate et Finish
                // (RFC 6696 §5.3) portent un octet de type.
                let typed = matches!(
                    header.code,
                    EapCode::Request | EapCode::Response | EapCode::Initiate | EapCode::Finish
                );
                assert_eq!(header.method_type.is_some(), typed);
                assert_eq!(4 + usize::from(typed) + header.data.len(), length);
                assert!(inside(frame.body, header.data));
            }
        }
    }

    // Sous l'EtherType, la couche internet garde la meme trame ; sans lui,
    // elle ne la reconnait pas.
    let internet = Internet::try_from_network_parts(NetworkProtocol::Eapol, data)
        .expect("trame EAPOL decodee");
    assert_eq!(internet.protocol_name, "EAPOL");
    assert!(matches!(
        internet.details,
        Some(InternetDetails::Eapol(inner)) if inner == frame
    ));
    if let Ok(probed) = Internet::try_from(data) {
        assert_ne!(probed.protocol_name, "EAPOL");
    }
}

fuzz_target!(|data: &[u8]| {
    exercise(data);
    replay_mutated(
        &[RESPONSE_IDENTITY, REQUEST_TTLS, SUCCESS, LOGOFF, MKA],
        data,
        exercise,
    );
});
