// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use super::first_bytes::{FirstBytes, PROVEN_BELOW, first_bytes};
use super::index::RuleSet;
use super::ports::Ports;
use super::probes::*;
use super::rules::*;
use super::*;
use crate::parse::application::protocols::ntp::NtpPacket;
use crate::parse::application::protocols::wireguard::WireGuardPacket;

/// Payload TCP minimal pour exercer la table hors ports standards.
fn tcp_transport<'a>(payload: &'a [u8]) -> Transport<'a> {
    Transport {
        protocol: TransportProtocol::Tcp,
        source_port: Some(40_000),
        destination_port: Some(50_000),
        payload: Some(payload),
        details: None,
    }
}

/// Issue #66 : un verbe propre a un protocole est detecte hors port ;
/// un verbe partage reste inconnu hors port.
#[test]
fn unambiguous_verbs_classify_off_port_shared_verbs_do_not() {
    for (payload, expected) in [
        (&b"PASV\r\n"[..], "FTP"),
        (&b"STOR fichier.bin\r\n"[..], "FTP"),
        (&b"EHLO client.example\r\n"[..], "SMTP"),
        (&b"MAIL FROM:<a@b.example>\r\n"[..], "SMTP"),
        (&b"ARTICLE 12345\r\n"[..], "NNTP"),
        (&b"XOVER 1-5\r\n"[..], "NNTP"),
    ] {
        let transport = tcp_transport(payload);
        let label = classify(&transport, &[]).map(|a| a.protocol.label());
        assert_eq!(label, Some(expected), "payload {payload:?}");
    }

    // QUIT existe dans les trois protocoles : jamais par contenu seul.
    let transport = tcp_transport(b"QUIT\r\n");
    let label = classify(&transport, &[]).map(|a| a.protocol.label());
    assert_ne!(label, Some("FTP"));
    assert_ne!(label, Some("SMTP"));
    assert_ne!(label, Some("NNTP"));
}

/// Issue #66, l'autre moitie de la regle : un verbe propre a FTP en tete
/// du payload ne suffit pas, il faut une commande complete. Sans ce test,
/// reduire la sonde a sa garde `starts_with_one_of` passait inapercu.
#[test]
fn unambiguous_verbs_require_a_complete_command() {
    for payload in [
        &b"STOR\r\n"[..],          // STOR exige un argument
        &b"PASV extra\r\n"[..],    // PASV n'en prend aucun
        &b"STOR fichier.bin"[..],  // ligne sans CRLF
        &b"RETR \xff\xfe\r\n"[..], // UTF-8 invalide
    ] {
        let transport = tcp_transport(payload);
        let label = classify(&transport, &[]).map(|a| a.protocol.label());
        assert_ne!(label, Some("FTP"), "payload {payload:?}");
    }
}

/// Issue #109 : un CR ou un LF nu, ou un octet de controle, dans
/// l'argument ou apres la ligne de commande, et le payload n'est plus une
/// commande complete — pour les trois protocoles texte.
#[test]
fn unambiguous_verbs_reject_bare_line_breaks_and_control_bytes() {
    for (payload, label) in [
        (&b"STOR a\nb\r\n"[..], "FTP"),
        (&b"STOR a\rb\r\n"[..], "FTP"),
        (&b"STOR a\x00b\r\n"[..], "FTP"),
        (&b"STOR +2\r\n\x17\x15\x00\x17"[..], "FTP"),
        (&b"MAIL FROM:<a\nb@c.example>\r\n"[..], "SMTP"),
        (&b"EHLO host\x1b[0m\r\n"[..], "SMTP"),
        (&b"ARTICLE 1\n2\r\n"[..], "NNTP"),
        (&b"XOVER 1-5\r\n\x00"[..], "NNTP"),
    ] {
        let transport = tcp_transport(payload);
        let found = classify(&transport, &[]).map(|a| a.protocol.label());
        assert_ne!(found, Some(label), "payload {payload:?}");
    }
}

/// Issue #108 (trouve par la cible `policy_dispatch`) : la tabulation
/// separe aussi un verbe NNTP de ses arguments (RFC 3977 §3.1), et la
/// garde a cout constant doit la laisser passer comme l'espace. FTP et
/// SMTP ne coupent que sur l'espace : `STOR\tx` reste inconnu.
#[test]
fn nntp_tab_separator_is_detected_off_port() {
    for (payload, expected) in [
        (&b"ARTICLE\t12345\r\n"[..], Some("NNTP")),
        (&b"XOVER\t1-5\r\n"[..], Some("NNTP")),
        (&b"ARTICLE 12345\r\n"[..], Some("NNTP")),
        (&b"STOR\tfichier.bin\r\n"[..], None),
        (&b"MAIL\tFROM:<a@b.example>\r\n"[..], None),
    ] {
        let transport = tcp_transport(payload);
        let label = classify(&transport, &[])
            .map(|a| a.protocol.label())
            .filter(|label| matches!(*label, "FTP" | "SMTP" | "NNTP"));
        assert_eq!(label, expected, "payload {payload:?}");
    }
}

/// Issue #109 : les quatre entrees du fuzz nocturne qui ont fait echouer
/// l'oracle FTP de `parse_packetflow` (#107), rejouees telles quelles par
/// le point d'entree public. Trames synthetiques produites par libFuzzer
/// (runs 33303582320, 35430998713, 35500009371 et 35705447950) : IPv4 a
/// options (IHL 14), TCP hors port, commande `STOR` suivie d'octets de
/// controle. Aucune ne doit plus sortir `FTP`.
#[test]
fn nightly_fuzz_inputs_of_107_are_not_ftp() {
    const PREFIX: [u8; 32] = [
        0x00, 0x25, 0x8a, 0x9a, 0x9a, 0x0d, 0x00, 0x00, 0x00, 0x0a, 0xfd, 0xfb, 0x08, 0x00, 0x4e,
        0x00, 0x00, 0x63, 0x8a, 0x9a, 0x00, 0x00, 0x4e, 0x06, 0x4e, 0xff, 0x4e, 0x4e, 0x00, 0x00,
        0x00, 0x00,
    ];
    let frames: [&[u8]; 4] = [
        // Run 33303582320 (30 aout) : TCP 255 -> 20046, `STOR SPSH-*\x17\x14\x00\n\r\n`.
        &[
            0xfd, 0x00, 0x0a, 0xff, 0xff, 0x08, 0x25, 0x00, 0x4e, 0xff, 0xff, 0x00, 0x34, 0x0e,
            0x4f, 0x9a, 0x0e, 0x51, 0xf3, 0x49, 0x4f, 0x4e, 0x7e, 0x4a, 0x00, 0x00, 0x00, 0x81,
            0x00, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x4e, 0x4e,
            0x00, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x0a, 0xff, 0x50, 0x54, 0x00, 0x00, 0x00, 0x29,
            0x4e, 0x53, 0x53, 0x54, 0x4f, 0x52, 0x20, 0x53, 0x50, 0x53, 0x48, 0x2d, 0x2a, 0x17,
            0x14, 0x00, 0x0a, 0x0d, 0x0a, 0x17, 0x15, 0x00, 0x17, 0x00, 0x00, 0x10,
        ],
        // Run 35430998713 (19 septembre) : TCP 5888 -> 30464, `STOR PSH-*\x17\x14  \r\n`.
        &[
            0xfd, 0x00, 0x0a, 0xff, 0xff, 0x08, 0x25, 0x00, 0x4e, 0xff, 0xff, 0x00, 0x34, 0x0e,
            0x4f, 0x9a, 0x0e, 0x51, 0xf3, 0x49, 0x4f, 0x4e, 0x7e, 0x4a, 0x00, 0x00, 0x00, 0x81,
            0x00, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x15, 0x17, 0x00, 0x77, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x9a, 0x0e, 0x50, 0x54, 0x00, 0x00, 0x00, 0x4e,
            0x53, 0x53, 0x53, 0x54, 0x4f, 0x52, 0x20, 0x50, 0x53, 0x48, 0x2d, 0x2a, 0x17, 0x14,
            0x20, 0x20, 0x0d, 0x0a, 0x17, 0x15, 0x00, 0x17, 0x00, 0x00, 0x10,
        ],
        // Run 35500009371 (20 septembre) : TCP 0 -> 0, `STOR PSH-*\x17\x14\x00 \r\n`
        // (longueur IP 96, octets 16-17 differents du prefixe commun).
        &[
            0xfd, 0x00, 0x0a, 0xff, 0xff, 0x00, 0x25, 0x00, 0x4e, 0xff, 0xff, 0x00, 0x34, 0x0e,
            0x4f, 0x9a, 0x0e, 0x51, 0xf3, 0x49, 0x4f, 0x4e, 0x7e, 0x4a, 0x00, 0x00, 0x81, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x15, 0x77, 0x17, 0x00, 0x01, 0x00, 0x9a, 0x0e, 0x50, 0x54, 0x00, 0x00, 0x00, 0x4e,
            0x53, 0x53, 0x53, 0x54, 0x4f, 0x52, 0x20, 0x50, 0x53, 0x48, 0x2d, 0x2a, 0x17, 0x14,
            0x00, 0x20, 0x0d, 0x0a, 0x17, 0x15, 0x00, 0x17,
        ],
        // Run 35705447950 (22 septembre) : TCP 1 -> 0, `STOR +2\r\n` puis
        // `\x17\x15\x00\x17\n\r\n...` — la ligne de commande est saine.
        &[
            0xfd, 0x00, 0x0a, 0xff, 0xd8, 0x00, 0x02, 0x01, 0x4e, 0xff, 0xff, 0x00, 0x36, 0x0e,
            0x4f, 0x9a, 0x0e, 0x51, 0xf3, 0x49, 0x4f, 0x4e, 0x7e, 0x4a, 0x00, 0x00, 0x00, 0x81,
            0x00, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x9a, 0x0e, 0x50, 0x54, 0x00, 0x00, 0x00, 0x4e,
            0x53, 0x50, 0x53, 0x54, 0x4f, 0x52, 0x20, 0x2b, 0x32, 0x0d, 0x0a, 0x17, 0x15, 0x00,
            0x17, 0x0a, 0x0d, 0x0a, 0x17, 0x15, 0x00, 0x17, 0x00, 0x00, 0x10,
        ],
    ];
    for (index, tail) in frames.iter().enumerate() {
        let mut frame = PREFIX.to_vec();
        if index == 2 {
            frame[17] = 0x60; // longueur IP 96
        }
        frame.extend_from_slice(tail);
        let flow = crate::PacketFlow::try_from(frame.as_slice())
            .unwrap_or_else(|error| panic!("entree {index} : {error}"));
        let labels: Vec<_> = flow
            .flatten()
            .into_iter()
            .filter_map(|flow| flow.application.as_ref())
            .map(|application| application.protocol.label())
            .collect();
        assert!(!labels.contains(&"FTP"), "entree {index} : {labels:?}");
        let transport = flow.transport.as_ref().expect("TCP");
        assert_eq!(transport.protocol, TransportProtocol::Tcp, "entree {index}");
        assert!(
            transport
                .payload
                .is_some_and(|payload| payload.starts_with(b"STOR ")),
            "entree {index} : le payload doit rester la commande STOR du fuzz"
        );
    }
}

/// Issue #65 : un port declare par l'appelant etend les gardes — port ET
/// contenu — sans changer le comportement par defaut.
#[test]
fn decode_as_extends_port_guards_without_replacing_them() {
    // USER est un verbe partage : jamais detecte hors port par defaut...
    let transport = tcp_transport(b"USER alice\r\n");
    assert_ne!(
        classify(&transport, &[]).map(|a| a.protocol.label()),
        Some("FTP")
    );
    // ... mais l'appelant peut declarer que 50 000 porte du FTP.
    let decode_as = [(50_000_u16, DecodeAsProtocol::Ftp)];
    assert_eq!(
        classify(&transport, &decode_as).map(|a| a.protocol.label()),
        Some("FTP")
    );
    // Le port declare ne suffit jamais : contenu non-FTP refuse.
    let garbage = tcp_transport(b"\x16\x03\x03\x00\x10aaaaaaaaaaaaaaaa");
    assert_ne!(
        classify(&garbage, &decode_as).map(|a| a.protocol.label()),
        Some("FTP")
    );
    // La garde de transport du protocole reste appliquee : declarer un
    // port DNS datagramme sur du TCP ne sonde pas la forme datagramme.
    let decode_udp_only = [(50_000_u16, DecodeAsProtocol::Mdns)];
    assert_ne!(
        classify(&transport, &decode_udp_only).map(|a| a.protocol.label()),
        Some("mDNS")
    );
}

/// UDP 4500 (RFC 3948) : marqueur non-ESP puis IKE, ESP a SPI non nul,
/// NAT-keepalive d'un octet ; ailleurs, rien sans Decode As (#124).
#[test]
fn udp_4500_demultiplexes_ike_esp_and_keepalive() {
    // IKEv2 minimal : en-tete seul, IKE_SA_INIT de l'initiateur.
    const IKE: [u8; 28] = [
        0x62, 0xf9, 0x4c, 0x98, 0x87, 0x71, 0x5a, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x20, 0x22,
        0x08, 0, 0, 0, 0, 0, 0, 0, 28,
    ];
    const MARKED_IKE: [u8; 32] = {
        let mut marked = [0u8; 32];
        let mut i = 0;
        while i < 28 {
            marked[i + 4] = IKE[i];
            i += 1;
        }
        marked
    };
    const ESP: [u8; 12] = [0xcb, 0xb7, 0xa0, 0xc6, 0, 0, 0, 1, 0x2b, 0x0f, 0x39, 0xc7];
    const KEEPALIVE: [u8; 1] = [0xff];
    let transport = |port: u16, payload: &'static [u8]| Transport {
        protocol: TransportProtocol::Udp,
        source_port: Some(port),
        destination_port: Some(port),
        payload: Some(payload),
        details: None,
    };
    let label = |port: u16, payload: &'static [u8], decode_as: &[(u16, DecodeAsProtocol)]| {
        classify(&transport(port, payload), decode_as).map(|a| a.protocol.label())
    };
    assert_eq!(label(4500, &MARKED_IKE, &[]), Some("IKE"));
    assert_eq!(label(500, &IKE, &[]), Some("IKE"));
    assert_eq!(label(4500, &IKE, &[]), Some("IKE"));
    assert_eq!(label(4500, &ESP, &[]), Some("ESP"));
    assert_eq!(label(4500, &KEEPALIVE, &[]), Some("NAT-keepalive"));
    // UDP 500 ne porte ni ESP ni keepalive.
    assert_eq!(label(500, &ESP, &[]), Some("Unknown"));
    assert_eq!(label(500, &KEEPALIVE, &[]), Some("Unknown"));
    // Un autre port : rien, sauf declaration.
    assert_eq!(label(4501, &MARKED_IKE, &[]), Some("Unknown"));
    assert_eq!(label(4501, &ESP, &[]), Some("Unknown"));
    assert_eq!(label(4501, &KEEPALIVE, &[]), Some("Unknown"));
    assert_eq!(
        label(4501, &MARKED_IKE, &[(4501, DecodeAsProtocol::Ike)]),
        Some("IKE")
    );
    assert_eq!(
        label(4501, &ESP, &[(4501, DecodeAsProtocol::Esp)]),
        Some("ESP")
    );
    assert_eq!(
        label(4501, &ESP, &[(4501, DecodeAsProtocol::Ike)]),
        Some("Unknown")
    );
}

/// #167 : sur TCP 502, l'enveloppe MBAP suffit, UMAS d'abord ; ailleurs,
/// le code fonction et la taille de la PDU doivent concorder. Requete
/// Read Holding Registers de Modbus.pcap (trame 1), puis la meme portant
/// le code 0x41, defini par l'utilisateur.
#[test]
fn modbus_is_lenient_on_port_502_and_strict_elsewhere() {
    const READ: [u8; 12] = [0x00, 0xd1, 0, 0, 0, 6, 0x01, 0x03, 0x00, 0x01, 0x00, 0x01];
    const USER_DEFINED: [u8; 12] = [0x00, 0xd1, 0, 0, 0, 6, 0x01, 0x41, 0x00, 0x01, 0x00, 0x01];
    // UMAS : code 0x5A, session 0, fonction 0x02 (Read ID).
    const UMAS: [u8; 10] = [0x00, 0x01, 0, 0, 0, 4, 0x00, 0x5a, 0x00, 0x02];
    let label = |protocol: TransportProtocol, port: u16, payload: &'static [u8]| {
        let transport = Transport {
            protocol,
            source_port: Some(40_000),
            destination_port: Some(port),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, &[]).map(|a| a.protocol.label())
    };
    let tcp = TransportProtocol::Tcp;
    assert_eq!(label(tcp, 502, &READ), Some("ModbusTCP"));
    assert_eq!(label(tcp, 40_001, &READ), Some("ModbusTCP"));
    assert_eq!(label(tcp, 502, &USER_DEFINED), Some("ModbusTCP"));
    assert_ne!(label(tcp, 40_001, &USER_DEFINED), Some("ModbusTCP"));
    assert_eq!(label(tcp, 502, &UMAS), Some("UMAS"));
    assert_eq!(label(tcp, 40_001, &UMAS), Some("UMAS"));
    // Sur UDP, le port 502 seul, sous sa propre etiquette (#257) : aucune
    // sonde sans port, et UMAS n'y est pas distingue.
    let udp = TransportProtocol::Udp;
    assert_eq!(label(udp, 502, &READ), Some("ModbusUDP"));
    assert_eq!(label(udp, 502, &USER_DEFINED), Some("ModbusUDP"));
    assert_eq!(label(udp, 502, &UMAS), Some("ModbusUDP"));
    assert_eq!(label(udp, 40_001, &READ), Some("Unknown"));
    // Un autre port UDP se declare ; la declaration ne vaut pas sur TCP.
    let declared = |protocol: TransportProtocol| {
        let transport = Transport {
            protocol,
            source_port: Some(40_000),
            destination_port: Some(40_001),
            payload: Some(&USER_DEFINED),
            details: None,
        };
        classify(&transport, &[(40_001, DecodeAsProtocol::ModbusUdp)]).map(|a| a.protocol.label())
    };
    assert_eq!(declared(udp), Some("ModbusUDP"));
    assert_eq!(declared(tcp), Some("Unknown"));
}

/// La garde du bras `ModbusTcpBlind` (identifiant de protocole nul aux
/// octets 2 et 3) ne refuse rien que la sonde aveugle accepte : le bras rend
/// la decision de `is_blind_tcp_match` sur des ADU construits, sur les
/// payloads du corpus, sur leurs troncatures et sur chaque valeur de leurs
/// huit premiers octets.
#[test]
fn modbus_blind_guard_never_refuses_what_the_probe_accepts() {
    use crate::parse::application::protocols::modbus_tcp::ModbusTcpPacket;

    // Rend la decision commune du bras et de la sonde sans garde.
    fn agree(payload: &[u8]) -> bool {
        let expected = ModbusTcpPacket::is_blind_tcp_match(payload);
        assert_eq!(
            run_probe(ProbeId::ModbusTcpBlind, payload),
            expected,
            "{payload:02x?}"
        );
        expected
    }
    // Troncatures de l'en-tete, puis chaque valeur de ses octets.
    fn agree_on_variants(payload: &[u8], accepted: &mut usize, rejected: &mut usize) {
        let mut check = |candidate: &[u8]| {
            if agree(candidate) {
                *accepted += 1;
            } else {
                *rejected += 1;
            }
        };
        check(payload);
        for length in 0..payload.len().min(16) {
            check(&payload[..length]);
        }
        let mut mutated = payload.to_vec();
        for index in 0..payload.len().min(8) {
            for value in 0..=u8::MAX {
                mutated[index] = value;
                check(&mutated);
            }
            mutated[index] = payload[index];
        }
    }

    let seeds: [&[u8]; 5] = [
        // Read Holding Registers : requete, reponse, puis les deux a la suite.
        &[0x00, 0xd1, 0, 0, 0, 6, 0x01, 0x03, 0x00, 0x01, 0x00, 0x01],
        &[0x00, 0xd1, 0, 0, 0, 5, 0x01, 0x03, 0x02, 0x12, 0x34],
        &[
            0x00, 0xd1, 0, 0, 0, 6, 0x01, 0x03, 0x00, 0x01, 0x00, 0x01, 0x00, 0xd2, 0, 0, 0, 5,
            0x01, 0x03, 0x02, 0x12, 0x34,
        ],
        // Write Single Coil, puis une exception.
        &[0x12, 0x34, 0, 0, 0, 6, 0xff, 0x05, 0x00, 0x10, 0xff, 0x00],
        &[0x00, 0x01, 0, 0, 0, 3, 0x01, 0x83, 0x02],
    ];
    let (mut accepted, mut rejected) = (0, 0);
    for seed in seeds {
        assert!(agree(seed), "{seed:02x?}");
        agree_on_variants(seed, &mut accepted, &mut rejected);
    }
    assert!(accepted > 2_000, "{accepted} variantes acceptees");
    assert!(rejected > 2_000, "{rejected} variantes refusees");

    // Le corpus, absent de l'archive publiee : chaque payload, et les
    // variantes d'un sur sept.
    let corpus = corpus_payloads(64);
    let mut recognised = 0;
    for (index, payload) in corpus.iter().enumerate() {
        recognised += usize::from(agree(payload));
        if index % 7 == 0 {
            agree_on_variants(payload, &mut accepted, &mut rejected);
        }
    }
    assert!(corpus.is_empty() || recognised > 100, "{recognised} ADU");
}

/// #164 : sur UDP 123, le decodeur NTP tolerant ; sur tout autre port,
/// la sonde aveugle stricte. Synthetique : une reponse NTPv4 de serveur
/// (stratum 2, poll 6, precision -20), puis la meme avec une precision
/// de +5 (2^5 s) ou cinq octets de trop apres l'en-tete.
#[test]
fn ntp_is_lenient_on_port_123_and_strict_elsewhere() {
    const REPLY: [u8; 48] = {
        let mut reply = [0u8; 48];
        reply[0] = 0x24;
        reply[1] = 2;
        reply[2] = 6;
        reply[3] = 0xec;
        reply[12] = 192;
        reply[13] = 0;
        reply[14] = 2;
        reply[15] = 1;
        // Receive puis transmit, en 2026.
        reply[32] = 0xec;
        reply[33] = 0x7c;
        reply[40] = 0xec;
        reply[41] = 0x7c;
        reply[47] = 1;
        reply
    };
    const COARSE: [u8; 48] = {
        let mut coarse = REPLY;
        coarse[3] = 5;
        coarse
    };
    // Le poll de 49 d'un datagramme Gnutella du corpus nDPI.
    const SLOW_POLL: [u8; 48] = {
        let mut slow = REPLY;
        slow[2] = 49;
        slow
    };
    const PADDED: [u8; 53] = {
        let mut padded = [0u8; 53];
        let mut i = 0;
        while i < 48 {
            padded[i] = REPLY[i];
            i += 1;
        }
        padded
    };
    let label = |port: u16, payload: &'static [u8]| {
        let transport = Transport {
            protocol: TransportProtocol::Udp,
            source_port: Some(port),
            destination_port: Some(40_000),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, &[]).map(|a| a.protocol.label())
    };
    assert_eq!(label(123, &REPLY), Some("NTP"));
    assert_eq!(label(40_001, &REPLY), Some("NTP"));
    for payload in [&COARSE[..], &SLOW_POLL[..], &PADDED[..]] {
        assert_eq!(label(123, payload), Some("NTP"));
        assert_ne!(label(40_001, payload), Some("NTP"));
    }
    // Jamais sur TCP, port 123 compris.
    let tcp = Transport {
        protocol: TransportProtocol::Tcp,
        source_port: Some(123),
        destination_port: Some(40_000),
        payload: Some(&REPLY),
        details: None,
    };
    assert_ne!(classify(&tcp, &[]).map(|a| a.protocol.label()), Some("NTP"));
}

/// #164 : la sonde aveugle lit tout le datagramme, pas les PROBE_CAP
/// premiers octets — un champ d'extension qui finit au plafond et des
/// octets au-dela ne font pas un paquet NTP. Synthetique.
#[test]
fn ntp_blind_probe_reads_the_whole_datagram() {
    let mut datagram = vec![0u8; 48];
    datagram[..4].copy_from_slice(&[0x24, 2, 6, 0xec]);
    datagram[32..34].copy_from_slice(&[0xec, 0x7c]);
    datagram[40..42].copy_from_slice(&[0xec, 0x7c]);
    let field = PROBE_CAP - 48;
    datagram.extend_from_slice(&[0x01, 0x04]);
    datagram.extend_from_slice(&(field as u16).to_be_bytes());
    datagram.resize(PROBE_CAP, 0);
    let label = |payload: &[u8]| {
        let transport = Transport {
            protocol: TransportProtocol::Udp,
            source_port: Some(40_000),
            destination_port: Some(40_001),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, &[]).map(|a| a.protocol.label())
    };
    assert_eq!(label(&datagram), Some("NTP"));
    datagram.extend_from_slice(&[0; 100]);
    assert_ne!(label(&datagram), Some("NTP"));
}

/// #184 : la sonde ASTERIX lit tout le datagramme, comme la sonde NTP
/// aveugle (#164) : des blocs qui finissent au plafond, suivis d'un octet
/// ou d'un bloc d'une categorie non supportee, ne font pas un datagramme
/// ASTERIX ; un bloc valide a cheval sur le plafond en fait un, comme
/// sept blocs dont le dernier le chevauche. Synthetique : records CAT 048
/// minimaux, FSPEC `80` et I048/010.
#[test]
fn asterix_probe_reads_the_whole_datagram() {
    let block = |records: usize| {
        let mut block = vec![0x30];
        block.extend_from_slice(&((3 + 3 * records) as u16).to_be_bytes());
        for _ in 0..records {
            block.extend_from_slice(&[0x80, 0x19, 0xc9]);
        }
        block
    };
    let label = |payload: &[u8]| {
        let transport = Transport {
            protocol: TransportProtocol::Udp,
            source_port: Some(40_000),
            destination_port: Some(8600),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, &[]).map(|a| a.protocol.label())
    };
    let exact = block((PROBE_CAP - 3) / 3);
    assert_eq!(exact.len(), PROBE_CAP);
    assert_eq!(label(&exact), Some("ASTERIX"));

    let mut trailing = exact.clone();
    trailing.push(0x00);
    assert_ne!(label(&trailing), Some("ASTERIX"));

    let mut unsupported = exact.clone();
    unsupported.extend_from_slice(&[0x0a, 0x00, 0x06, 0x80, 0x19, 0xc9]);
    assert_ne!(label(&unsupported), Some("ASTERIX"));

    // Un bloc valide a cheval sur le plafond, puis sept blocs dont seul
    // le dernier le chevauche.
    let straddling = block(7000);
    assert!(straddling.len() > PROBE_CAP);
    assert_eq!(label(&straddling), Some("ASTERIX"));

    let thousand = block(1000);
    let seven = thousand.repeat(7);
    assert!(6 * thousand.len() < PROBE_CAP && PROBE_CAP < seven.len());
    assert_eq!(label(&seven), Some("ASTERIX"));
}

/// #184 : hors port 53, la sonde DNS aveugle exige des sections qui
/// consomment exactement le datagramme (#118), lu en entier comme par la
/// sonde NTP aveugle (#164) : des sections qui finissent au plafond et des
/// octets au-dela ne font pas un message DNS ; une reponse exacte plus
/// longue que le plafond en fait un, sur le port 53 aussi, ou la regle de
/// port, qui ne lit que le plafond, la refuse. Synthetique : une reponse
/// `example.com TXT` de PROBE_CAP octets, puis cent octets nuls ; la meme
/// a 20 000 octets de TXT.
#[test]
fn dns_blind_probe_does_not_accept_a_capped_prefix() {
    let label_from = |source_port: u16, payload: &[u8]| {
        let transport = Transport {
            protocol: TransportProtocol::Udp,
            source_port: Some(source_port),
            destination_port: Some(40_001),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, &[]).map(|a| a.protocol.label())
    };
    let label = |payload: &[u8]| label_from(40_000, payload);
    // Une question, une reponse TXT de `rdlength` octets de chaines.
    let response = |rdlength: usize| {
        let mut response = vec![0xbe, 0xef, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        response.extend_from_slice(b"\x07example\x03com\x00\x00\x10\x00\x01");
        response.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60]);
        response.extend_from_slice(&(rdlength as u16).to_be_bytes());
        let mut left = rdlength;
        while left > 0 {
            let chunk = (left - 1).min(255);
            response.push(chunk as u8);
            response.extend(std::iter::repeat_n(b'a', chunk));
            left -= 1 + chunk;
        }
        response
    };
    // 41 octets precedent les chaines : en-tete, question, puis la
    // reponse jusqu'a RDLENGTH.
    let mut capped = response(PROBE_CAP - response(0).len());
    assert_eq!(capped.len(), PROBE_CAP);
    assert_eq!(label(&capped), Some("DNS"));

    capped.extend_from_slice(&[0; 100]);
    assert_ne!(label(&capped), Some("DNS"));

    let long = response(20_000);
    assert_eq!(long.len(), 20_041);
    assert!(long.len() > PROBE_CAP);
    assert_eq!(label(&long), Some("DNS"));
    assert_eq!(label_from(53, &long), Some("DNS"));
}

/// #185 : au-dela de PROBE_CAP, chaque sonde juge le payload que son
/// decodeur lira. Payloads synthetiques des tableaux de l'issue : pour
/// les decodeurs qui exigent le pavage exact du buffer (SNMP, Modbus/TCP,
/// PostgreSQL, MQTT), un message exact de plus de PROBE_CAP octets est
/// etiquete et le meme message suivi d'octets en trop ne l'est plus ;
/// pour ceux dont une longueur declaree doit tenir (NBSS, DNS sur TCP,
/// TLS), un message complet de plus de PROBE_CAP octets est etiquete.
#[test]
fn whole_payload_probes_judge_the_payload_beyond_the_cap() {
    let label = |protocol: TransportProtocol, source: u16, destination: u16, payload: &[u8]| {
        let transport = Transport {
            protocol,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, &[]).map(|a| a.protocol.label())
    };
    let tcp = |destination: u16, payload: &[u8]| {
        label(TransportProtocol::Tcp, 50_000, destination, payload)
    };
    let udp = |destination: u16, payload: &[u8]| {
        label(TransportProtocol::Udp, 40_000, destination, payload)
    };
    let ber_length = |n: usize| -> Vec<u8> {
        assert!(n < 65_536);
        if n < 128 {
            vec![n as u8]
        } else if n < 256 {
            vec![0x81, n as u8]
        } else {
            vec![0x82, (n >> 8) as u8, n as u8]
        }
    };
    let tlv = |tag: u8, value: &[u8]| -> Vec<u8> {
        let mut tlv = vec![tag];
        tlv.extend(ber_length(value.len()));
        tlv.extend_from_slice(value);
        tlv
    };

    // SNMPv2c GetResponse, une seule variable OCTET STRING de `size`
    // octets : la longueur du message vaut size + 45 au-dela de 256.
    let snmp = |size: usize| -> Vec<u8> {
        let mut varbind = tlv(0x06, &[0x2b, 0x06, 0x01]);
        varbind.extend(tlv(0x04, &vec![b'v'; size]));
        let varbinds = tlv(0x30, &tlv(0x30, &varbind));
        let mut pdu = vec![0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00];
        pdu.extend(varbinds);
        let mut message = vec![0x02, 0x01, 0x01];
        message.extend(tlv(0x04, b"public"));
        message.extend(tlv(0xa2, &pdu));
        tlv(0x30, &message)
    };
    let exact = snmp(20_005);
    assert_eq!(exact.len(), 20_050);
    assert!(exact.len() > PROBE_CAP);
    assert_eq!(udp(161, &exact), Some("SNMP"));
    assert_eq!(udp(40_001, &exact), Some("SNMP"));
    assert_eq!(tcp(50_001, &exact), Some("SNMP"));
    let mut trailing = snmp(PROBE_CAP - 45);
    assert_eq!(trailing.len(), PROBE_CAP);
    assert_eq!(udp(161, &trailing), Some("SNMP"));
    trailing.extend_from_slice(&[0; 100]);
    assert_eq!(udp(161, &trailing), Some("Unknown"));
    assert_eq!(udp(40_001, &trailing), Some("Unknown"));
    assert_eq!(tcp(50_001, &trailing), Some("Unknown"));

    // Modbus/TCP : des ADU de douze octets (Read Holding Registers, dix
    // registres), 1 536 pour PROBE_CAP.
    let adus = |count: usize| -> Vec<u8> {
        let mut adus = Vec::with_capacity(12 * count);
        for i in 0..count {
            adus.extend_from_slice(&(i as u16).to_be_bytes());
            adus.extend_from_slice(&[0, 0, 0, 6, 1, 3, 0, 0, 0, 10]);
        }
        adus
    };
    let mut capped = adus(PROBE_CAP / 12);
    assert_eq!(capped.len(), PROBE_CAP);
    assert_eq!(tcp(502, &capped), Some("ModbusTCP"));
    assert_eq!(tcp(50_001, &capped), Some("ModbusTCP"));
    capped.push(0);
    assert_eq!(tcp(502, &capped), Some("Unknown"));
    assert_eq!(tcp(50_001, &capped), Some("Unknown"));
    let straddling = adus(PROBE_CAP / 12 + 1);
    assert!(straddling.len() > PROBE_CAP);
    assert_eq!(tcp(502, &straddling), Some("ModbusTCP"));
    assert_eq!(tcp(50_001, &straddling), Some("ModbusTCP"));

    // PostgreSQL sur son port : 300 DataRow d'une colonne de 80 octets,
    // puis ReadyForQuery (27 306 octets). A l'aveugle : un Query de
    // 20 005 octets.
    let mut rows = Vec::new();
    for _ in 0..300 {
        rows.push(b'D');
        rows.extend_from_slice(&90u32.to_be_bytes());
        rows.extend_from_slice(&1u16.to_be_bytes());
        rows.extend_from_slice(&80u32.to_be_bytes());
        rows.extend(std::iter::repeat_n(b'x', 80));
    }
    rows.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
    assert_eq!(rows.len(), 27_306);
    assert_eq!(tcp(5432, &rows), Some("PostgreSQL"));
    let mut query = vec![b'Q'];
    query.extend_from_slice(&20_004u32.to_be_bytes());
    query.extend_from_slice(b"SELECT '");
    query.extend(std::iter::repeat_n(b'a', 20_004 - 4 - 8 - 2));
    query.extend_from_slice(b"'\0");
    assert_eq!(query.len(), 20_005);
    assert_eq!(tcp(50_001, &query), Some("PostgreSQL"));

    // MQTT : un PUBLISH exact de 20 004 octets, puis deux octets nuls.
    let mut publish = vec![0x30, 0xa0, 0x9c, 0x01, 0x00, 0x01, b'a'];
    publish.extend(std::iter::repeat_n(b'p', 20_004 - publish.len()));
    assert_eq!(tcp(50_001, &publish), Some("MQTT"));
    publish.extend_from_slice(&[0, 0]);
    assert_eq!(tcp(50_001, &publish), Some("Unknown"));

    // NBSS sur 445 : une longueur declaree de 30 000.
    let mut nbss = vec![0x00, 0x00, 0x75, 0x30];
    nbss.extend(std::iter::repeat_n(0x5a, 30_000));
    assert_eq!(tcp(445, &nbss), Some("NBSS"));

    // DNS sur TCP 53 : un message de 20 039 octets prefixe de sa
    // longueur, une reponse TXT (la forme de #184).
    let mut response = vec![0xbe, 0xef, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    response.extend_from_slice(b"\x07example\x03com\x00\x00\x10\x00\x01");
    response.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60]);
    let rdlength = 20_039 - response.len() - 2;
    response.extend_from_slice(&(rdlength as u16).to_be_bytes());
    let mut left = rdlength;
    while left > 0 {
        let chunk = (left - 1).min(255);
        response.push(chunk as u8);
        response.extend(std::iter::repeat_n(b'a', chunk));
        left -= 1 + chunk;
    }
    assert_eq!(response.len(), 20_039);
    let mut dns_tcp = (response.len() as u16).to_be_bytes().to_vec();
    dns_tcp.extend_from_slice(&response);
    assert_eq!(dns_tcp.len(), 20_041);
    assert_eq!(tcp(53, &dns_tcp), Some("DNS"));
    // Et la reponse exacte sur UDP 53, par la regle de port cette fois.
    assert_eq!(udp(53, &response), Some("DNS"));

    // TLS 1.2 : un record application_data de 2^14 + 2048 octets de
    // fragment, le maximum de la RFC 5246 §6.2.3, 18 437 avec l'en-tete.
    let mut record = vec![0x17, 0x03, 0x03, 0x48, 0x00];
    record.extend(std::iter::repeat_n(0xc3, PROBE_CAP));
    assert_eq!(record.len(), 18_437);
    assert_eq!(tcp(50_001, &record), Some("TLS"));
}

/// #185 : les sondes des protocoles texte gardent le plafond, que
/// l'oracle du fuzz recopie — une commande FTP de plus de PROBE_CAP
/// octets est jugee sur son prefixe, donc refusee, et une commande qui
/// tient sous le plafond suivie d'octets au-dela est acceptee sur le
/// prefixe comme en 11.6.0.
#[test]
fn text_probes_keep_the_cap() {
    let mut stor = b"STOR ".to_vec();
    stor.extend(std::iter::repeat_n(b'a', 20_000));
    stor.extend_from_slice(b"\r\n");
    let transport = tcp_transport(&stor);
    assert_eq!(
        classify(&transport, &[]).map(|a| a.protocol.label()),
        Some("Unknown")
    );
    let mut stor = b"STOR a\r\n".to_vec();
    stor.resize(PROBE_CAP, 0);
    assert_ne!(
        classify(&tcp_transport(&stor), &[]).map(|a| a.protocol.label()),
        Some("FTP")
    );
}

/// #164 : la regle NTP est la derniere regle de port — un datagramme
/// qui part du port 123 vers un port a regle (ici une requete DNS vers
/// 53) garde l'etiquette de ce port, meme quand ses octets forment un
/// en-tete NTP. Synthetique : requete DNS de 48 octets avec EDNS,
/// identifiant 0x2302 (lu VN 4, mode 3, stratum 2), drapeau RD.
#[test]
fn ntp_port_rule_comes_after_the_other_port_rules() {
    const QUERY: [u8; 48] = [
        0x23, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 15, b'a', b'b',
        b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o', 3, b'c',
        b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01, 0, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0x00, 0x00,
    ];
    assert!(NtpPacket::try_from(&QUERY[..]).is_ok());
    let transport = Transport {
        protocol: TransportProtocol::Udp,
        source_port: Some(123),
        destination_port: Some(53),
        payload: Some(&QUERY),
        details: None,
    };
    assert_eq!(
        classify(&transport, &[]).map(|a| a.protocol.label()),
        Some("DNS")
    );
}

/// 51820 est un port ephemere (#169, revue) : un paquet ESP de 148 octets
/// au SPI `0x01......` a la forme d'une initiation WireGuard, une reponse
/// DNS de 92 octets a l'identifiant `0x02..` celle d'une reponse
/// WireGuard. La regle de port WireGuard vient donc apres les leurs. Et
/// sur 51820, un datagramme DCE/RPC (`04 00 28 00`, octets reserves non
/// nuls) n'est pas des donnees WireGuard, comme pour tshark.
#[test]
fn wireguard_port_rule_comes_after_the_other_udp_port_rules() {
    let label = |source: u16, destination: u16, payload: &[u8]| {
        let transport = Transport {
            protocol: TransportProtocol::Udp,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, &[]).map(|a| a.protocol.label())
    };
    let mut esp = vec![0x01, 0x02, 0x03, 0x04, 0, 0, 0, 1];
    esp.extend((0..140).map(|i| (i * 7 + 3) as u8));
    assert_eq!(esp.len(), 148);
    assert!(WireGuardPacket::is_port_udp_match(&esp));
    assert_eq!(label(51820, 4500, &esp), Some("ESP"));

    let mut dns = vec![
        0x02, 0xab, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
        b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x10, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01,
        0, 0, 0, 60, 0, 51, 50,
    ];
    dns.extend([b'a'; 50]);
    assert_eq!(dns.len(), 92);
    assert!(WireGuardPacket::is_port_udp_match(&dns));
    assert_eq!(label(53, 51820, &dns), Some("DNS"));

    let mut dcerpc = vec![0x04, 0x00, 0x28, 0x00];
    dcerpc.extend([0x10; 76]);
    assert!(WireGuardPacket::try_from(dcerpc.as_slice()).is_ok());
    assert_ne!(label(49153, 51820, &dcerpc), Some("WireGuard"));
    assert_eq!(
        classify(
            &Transport {
                protocol: TransportProtocol::Udp,
                source_port: Some(49153),
                destination_port: Some(51820),
                payload: Some(&dcerpc),
                details: None,
            },
            &[(51820, DecodeAsProtocol::WireGuard)]
        )
        .map(|a| a.protocol.label()),
        Some("WireGuard"),
        "un port declare reste tolerant"
    );

    let keepalive =
        hex::decode("0400000006f47dab03000000000000001956e2b6651dd4f59cb23092a0d09671").unwrap();
    assert_eq!(label(40000, 51820, &keepalive), Some("WireGuard"));
}

/// Valmet DNA : sur UDP 2517, une famille de message inconnue a
/// l'en-tete coherent est acceptee, et la balise de 42 octets sur
/// 4516 -> 4517 ; hors de ces ports, seules les deux familles connues
/// passent a l'aveugle, la balise et les familles inconnues restent
/// « Unknown » sauf par Decode As. Trames reelles de
/// pcaps_exemple/protocols/valmet_dna/valmet-dna-multicast-anon.pcap
/// (telegramme d'etat de la trame 1, balise de la trame 591).
#[test]
fn valmet_dna_is_lenient_on_its_ports_and_strict_elsewhere() {
    let label =
        |source: u16, destination: u16, payload: &[u8], decode_as: &[(u16, DecodeAsProtocol)]| {
            let transport = Transport {
                protocol: TransportProtocol::Udp,
                source_port: Some(source),
                destination_port: Some(destination),
                payload: Some(payload),
                details: None,
            };
            classify(&transport, decode_as).map(|a| a.protocol.label())
        };
    let status = hex::decode(concat!(
        "ab01801d00ff007c00000fff001003b00000048ace4818e03d0018803f000000",
        "000000000a0002010005000000000003010120200000000000001d00018a0052",
        "c59c00000001ef00ab0100000000000000000000000000000000000000000000",
        "00000000000000000000540f5bf154059702000000000000000009d609d6",
    ))
    .unwrap();
    assert_eq!(label(2517, 2517, &status, &[]), Some("Valmet DNA"));
    assert_eq!(label(40000, 40001, &status, &[]), Some("Valmet DNA"));

    let mut unknown_kind = status.clone();
    unknown_kind[11] = 0xFE;
    assert_eq!(label(2517, 2517, &unknown_kind, &[]), Some("Valmet DNA"));
    assert_eq!(label(40000, 40001, &unknown_kind, &[]), Some("Unknown"));
    assert_eq!(
        label(
            40000,
            40001,
            &unknown_kind,
            &[(40001, DecodeAsProtocol::ValmetDna)]
        ),
        Some("Valmet DNA")
    );

    let beacon = hex::decode(concat!(
        "00000000abcc0006238000003e0f252702d8ffe0000000000000000086950900",
        "0003010120200a000209",
    ))
    .unwrap();
    assert_eq!(label(4516, 4517, &beacon, &[]), Some("Valmet DNA"));
    assert_eq!(label(40000, 40001, &beacon, &[]), Some("Unknown"));
    assert_eq!(
        label(
            40000,
            40001,
            &beacon,
            &[(40000, DecodeAsProtocol::ValmetDna)]
        ),
        Some("Valmet DNA")
    );
    // La garde de transport reste : le meme telegramme sur TCP n'est pas
    // du Valmet DNA, Decode As compris.
    let tcp = Transport {
        protocol: TransportProtocol::Tcp,
        source_port: Some(2517),
        destination_port: Some(2517),
        payload: Some(&status),
        details: None,
    };
    assert_ne!(
        classify(&tcp, &[(2517, DecodeAsProtocol::ValmetDna)]).map(|a| a.protocol.label()),
        Some("Valmet DNA")
    );
}

/// Java RMI (#313) : l'en-tete de flux, le Call et le Return se reconnaissent
/// sur tout port TCP ; les messages courts (Ping, PingAck, DgcAck) sur 1099
/// et par Decode As seulement ; rien de JRMP sur UDP. Trames reelles de
/// pcaps_exemple/protocols/java_rmi/jdk11-loopback.pcap.
#[test]
fn java_rmi_is_blind_for_calls_and_port_guarded_for_short_messages() {
    let label = |protocol: TransportProtocol,
                 source: u16,
                 destination: u16,
                 payload: &[u8],
                 decode_as: &[(u16, DecodeAsProtocol)]| {
        let transport = Transport {
            protocol,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, decode_as).map(|a| a.protocol.label())
    };
    use TransportProtocol::{Tcp, Udp};
    // Trame 4 : en-tete StreamProtocol ; trame 60 : `Station.add(2, 3)` ;
    // trame 61 : son retour.
    let header = hex::decode("4a524d4900024b").unwrap();
    let call = hex::decode(concat!(
        "50aced0005772a18ab9a4555f8f98abfcb98ab000001a1e8ed9c5b8001ffffffff",
        "94a9af306652c3a60000000200000003",
    ))
    .unwrap();
    let ret = hex::decode("51aced0005771301bfcb98ab000001a1e8ed9c5b800a00000005").unwrap();
    for message in [&header, &call, &ret] {
        assert_eq!(label(Tcp, 53372, 50050, message, &[]), Some("Java RMI"));
        assert_eq!(label(Tcp, 36556, 1099, message, &[]), Some("Java RMI"));
        assert_ne!(label(Udp, 53372, 50050, message, &[]), Some("Java RMI"));
    }

    // Trames 36, 37 et 53 : Ping, PingAck et DgcAck.
    let dgc_ack = hex::decode("54bfcb98ab000001a1e8ed9c5b8007").unwrap();
    for message in [&[0x52][..], &[0x53][..], &dgc_ack] {
        assert_eq!(label(Tcp, 36568, 1099, message, &[]), Some("Java RMI"));
        assert_eq!(label(Tcp, 53372, 50050, message, &[]), Some("Unknown"));
        assert_eq!(
            label(
                Tcp,
                53372,
                50050,
                message,
                &[(50050, DecodeAsProtocol::JavaRmi)]
            ),
            Some("Java RMI")
        );
        assert_ne!(
            label(
                Udp,
                36568,
                1099,
                message,
                &[(1099, DecodeAsProtocol::JavaRmi)]
            ),
            Some("Java RMI")
        );
    }
}

/// Anti-derive (revue 10.4.0) : chaque protocole Decode-As doit se
/// resoudre vers une etiquette et une sonde que la table connait — les
/// deux encodages ne peuvent pas diverger silencieusement.
#[test]
fn decode_as_protocols_resolve_to_table_rules() {
    use ProbeId as P;
    // `ALL` sort de la meme liste que l'enum : aucune variante n'echappe a
    // ce test (#274).
    let all = DecodeAsProtocol::ALL;
    // Decode As plus tolerant que la regle de port, a dessein : un port
    // declare est du WireGuard, octets reserves de Cloudflare compris
    // (le recours que l'heuristique de Wireshark indique), la ou 51820
    // n'est qu'un port ephemere (#169). La table doit connaitre la sonde
    // jumelle.
    let lenient_twins = [
        (ProbeId::WireGuard, ProbeId::WireGuardPort),
        (ProbeId::Nmf, ProbeId::NmfBlind),
        (ProbeId::Rtcp, ProbeId::RtcpBlind),
    ];
    // RTP n'a pas de regle dans la table, a dessein (#364) : deux bits
    // fixes ne font pas une sonde aveugle sans faux positif. Decode As est
    // la seule facon de le nommer.
    let decode_as_only = [ProbeId::Rtp];
    for protocol in all {
        for transport in [TransportProtocol::Tcp, TransportProtocol::Udp] {
            let (label, _, probe) = protocol.rule(transport);
            if decode_as_only
                .iter()
                .any(|only| *only as u32 == probe as u32)
            {
                assert!(
                    !RULES.iter().any(|rule| rule.label == label),
                    "{label} : Decode As seulement, mais la table le nomme"
                );
                continue;
            }
            let table_probe = lenient_twins
                .iter()
                .find(|(lenient, _)| *lenient as u32 == probe as u32)
                .map_or(probe, |(_, twin)| *twin);
            assert!(
                RULES
                    .iter()
                    .any(|rule| rule.label == label && rule.probe as u32 == table_probe as u32),
                "{label} (sonde {:?}) absent de la table",
                probe as u32
            );
        }
    }
    let _ = [P::Snmp]; // use alias
}

/// Decode As EtherNet/IP suit ses regles aveugles (#288) : sur TCP, des
/// messages complets qui pavent le segment, la sonde de la regle TCP ; sur
/// UDP, un seul message. Un port declare n'est jamais plus strict que la
/// table sans port.
#[test]
fn decode_as_ethernet_ip_follows_the_transport() {
    let (label, guard, probe) = DecodeAsProtocol::EthernetIp.rule(TransportProtocol::Tcp);
    assert_eq!(label, ApplicationProtocol::EthernetIp);
    std::assert_matches!(guard, Guard::Tcp);
    assert_eq!(probe as u32, ProbeId::EthernetIpTcp as u32);
    let (_, _, probe) = DecodeAsProtocol::EthernetIp.rule(TransportProtocol::Udp);
    assert_eq!(probe as u32, ProbeId::EthernetIp as u32);
}

/// Les ports terminaux de la table ne sont pas contournables par
/// Decode-As : un paquet mDNS sur UDP 5353 declare "DNS" par l'appelant
/// reste arbitre par la regle terminale.
#[test]
fn decode_as_cannot_override_terminal_reserved_ports() {
    // Requete mDNS reelle minimaliste : en-tete + une question.
    let mdns_query =
        hex::decode("000000000001000000000000045f687474045f746370056c6f63616c00000c0001")
            .expect("fixture");
    let transport = Transport {
        protocol: TransportProtocol::Udp,
        source_port: Some(5353),
        destination_port: Some(5353),
        payload: Some(&mdns_query),
        details: None,
    };
    let decode_as = [(5353_u16, DecodeAsProtocol::Dns)];
    assert_eq!(
        classify(&transport, &decode_as).map(|a| a.protocol.label()),
        Some("mDNS"),
        "la regle terminale de la table garde la main sur 5353"
    );
}

/// `ProbeId::COUNT` est le nombre de variantes (#212). Toute variante
/// est construite par une regle de `RULES` ou de Decode As (une variante
/// jamais construite echoue au lint `dead_code`, clippy `-D warnings`) :
/// le plus grand identifiant qu'elles portent est donc la derniere
/// variante. Une sonde ajoutee en fin d'enum sans deplacer
/// `ProbeId::LAST` fait echouer ce test.
#[test]
fn probe_count_is_the_number_of_variants() {
    let decode_as = DecodeAsProtocol::ALL.iter().flat_map(|protocol| {
        [TransportProtocol::Tcp, TransportProtocol::Udp]
            .map(|transport| protocol.rule(transport).2 as u32)
    });
    let highest = RULES
        .iter()
        .map(|rule| rule.probe as u32)
        .chain(decode_as)
        .max()
        .expect("la table a des regles");
    assert_eq!(highest, ProbeId::LAST as u32);
    assert_eq!(ProbeId::COUNT, highest + 1);
    assert_eq!(ProbeId::LAST.bit(), 1 << (ProbeId::COUNT - 1));
}

/// L'invariant central de la table : une regle a port sans garde de
/// transport serait un retour de l'override port-seul (issue #25).
/// Seule DNS/53 est volontairement bi-transport.
#[test]
fn port_rules_carry_a_transport_guard() {
    for rule in RULES.iter().filter(|rule| rule.ports.is_some()) {
        assert!(
            !matches!(rule.guard, Guard::Any) || rule.label.label() == "DNS",
            "regle a port sans garde de transport : {}",
            rule.label
        );
    }
}

/// Les listes par transport de l'index sont la table filtree par la garde
/// de transport, dans l'ordre de la table, pour chaque numero de protocole
/// IP : la boucle de `classify` visite les memes regles qu'en parcourant
/// `RULES`.
#[test]
fn transport_lists_are_the_table_filtered_by_its_guards() {
    for number in 0..=u8::MAX {
        let protocol = TransportProtocol::from_u8(number);
        let expected: Vec<&Rule> = RULES
            .iter()
            .filter(|rule| rule.guard.admits(protocol))
            .collect();
        let listed = index::list_for(protocol).rules();
        assert_eq!(listed.len(), expected.len(), "{protocol:?}");
        for (listed, expected) in listed.iter().map(|listed| listed.rule).zip(expected) {
            assert!(
                listed.label == expected.label
                    && listed.probe as u32 == expected.probe as u32
                    && listed.ports.is_some() == expected.ports.is_some()
                    && listed.ports_veto.is_some() == expected.ports_veto.is_some()
                    && listed.terminal_on_port == expected.terminal_on_port,
                "{protocol:?} : {} au rang de {}",
                listed.label,
                expected.label
            );
        }
    }
    // Les trois listes existent : TCP et UDP ont leurs regles, les autres
    // protocoles seulement les regles `Guard::Any`.
    assert!(index::list_for(TransportProtocol::Tcp).rules().len() > 4);
    assert!(index::list_for(TransportProtocol::Udp).rules().len() > 4);
    assert!(
        index::list_for(TransportProtocol::Sctp)
            .rules()
            .iter()
            .all(|listed| matches!(listed.rule.guard, Guard::Any))
    );
}

/// Les regles de `list` que retient `keep`, en ensemble.
fn rule_set(list: &index::RuleList, keep: impl Fn(&Rule) -> bool) -> RuleSet {
    list.rules()
        .iter()
        .enumerate()
        .filter(|(_, listed)| keep(listed.rule))
        .fold(0, |set, (rank, _)| set | 1 << rank)
}

/// L'index des ports dit de chaque port ce qu'en disent la garde et le veto
/// de chaque regle : les 65 536 ports et le port inconnu, pour les trois
/// listes. Avec `transport_lists_are_the_table_filtered_by_its_guards`, les
/// regles que `classify` visite sont celles que retient un parcours de
/// `RULES`.
#[test]
fn port_effects_are_the_port_guards_and_vetoes_of_each_rule() {
    for protocol in [
        TransportProtocol::Tcp,
        TransportProtocol::Udp,
        TransportProtocol::Sctp,
    ] {
        let list = index::list_for(protocol);
        assert_eq!(
            list.portless,
            rule_set(list, |rule| rule.ports.is_none()),
            "{protocol:?}"
        );
        assert_eq!(
            list.terminal,
            rule_set(list, |rule| rule.terminal_on_port && rule.ports.is_some()),
            "{protocol:?}"
        );
        let unknown = list.port_effect(None);
        assert_eq!((unknown.opens, unknown.vetoes), (0, 0), "{protocol:?}");

        // Par regle, les ports de sa garde et de son veto : une passe sur
        // les ports par regle, plutot qu'une passe sur les regles par port.
        let mut opens: Vec<RuleSet> = vec![0; usize::from(u16::MAX) + 1];
        let mut vetoes: Vec<RuleSet> = vec![0; usize::from(u16::MAX) + 1];
        for (rank, rule) in list.rules().iter().map(|listed| listed.rule).enumerate() {
            for port in 0..=u16::MAX {
                if rule.ports.is_some_and(|ports| ports.contains(port)) {
                    opens[usize::from(port)] |= 1 << rank;
                }
                if rule.ports_veto.is_some_and(|ports| ports.contains(port)) {
                    vetoes[usize::from(port)] |= 1 << rank;
                }
            }
        }
        for port in 0..=u16::MAX {
            let effect = list.port_effect(Some(port));
            assert_eq!(
                (effect.opens, effect.vetoes),
                (opens[usize::from(port)], vetoes[usize::from(port)]),
                "{protocol:?}, port {port}"
            );
        }
    }
    // Les listes ne sont pas vides de ports : 53 ouvre une regle sur chaque
    // transport, 21 en ouvre une et en interdit trois sur TCP.
    let dns = |protocol| index::list_for(protocol).port_effect(Some(53)).opens;
    assert_eq!(dns(TransportProtocol::Tcp).count_ones(), 1);
    assert_eq!(dns(TransportProtocol::Udp).count_ones(), 1);
    let ftp = index::list_for(TransportProtocol::Tcp).port_effect(Some(21));
    assert_eq!((ftp.opens.count_ones(), ftp.vetoes.count_ones()), (1, 3));
}

/// La memoisation des echecs : les jumelles d'une regle sont les regles non
/// terminales qui la suivent dans sa liste et portent sa sonde, et rien
/// d'autre. Une regle retiree a tort de la visite changerait un verdict ;
/// une regle terminale retiree ne rendrait plus `None` a son rang.
#[test]
fn twins_are_the_later_rules_that_carry_the_same_probe() {
    for protocol in [
        TransportProtocol::Tcp,
        TransportProtocol::Udp,
        TransportProtocol::Sctp,
    ] {
        let list = index::list_for(protocol);
        let same_probe = |listed: &index::Listed, other: &Rule| {
            other.probe as u32 == listed.rule.probe as u32 && !other.terminal_on_port
        };
        for (rank, listed) in list.rules().iter().enumerate() {
            let later = list
                .rules()
                .iter()
                .enumerate()
                .filter(|(later, other)| *later > rank && same_probe(listed, other.rule))
                .fold(0, |set, (later, _)| set | 1 << later);
            // L'echec retire la regle et ses jumelles, et laisse le reste.
            assert_eq!(
                listed.left,
                !(1 << rank | later),
                "{protocol:?}, rang {rank}"
            );
            // Un echec vu par Decode As retire les memes regles, ou
            // qu'elles soient dans la liste.
            assert_eq!(
                list.already_failed(listed.rule.probe.bit()),
                rule_set(list, |other| same_probe(listed, other)),
                "{protocol:?}, rang {rank}"
            );
        }
        assert_eq!(list.already_failed(0), 0);
        assert_eq!(
            list.already_failed(ProbeMask::MAX),
            rule_set(list, |rule| !rule.terminal_on_port)
        );
        // Aucune regle terminale de la table ne partage sa sonde : une
        // sonde ne s'execute donc qu'une fois par payload, regles
        // terminales comprises.
        for (rank, listed) in list.rules().iter().enumerate() {
            if listed.rule.terminal_on_port {
                assert!(
                    list.rules().iter().enumerate().all(|(other, twin)| {
                        other == rank || twin.rule.probe as u32 != listed.rule.probe as u32
                    }),
                    "{protocol:?} : la regle terminale {} partage sa sonde",
                    listed.rule.label
                );
            }
        }
    }
    // La table a des sondes partagees : SNMP et RADIUS sur UDP, UMAS sur
    // TCP, chacune sur son port puis a l'aveugle.
    let twinned = |protocol| {
        index::list_for(protocol)
            .rules()
            .iter()
            .filter(|listed| listed.left.count_zeros() > 1)
            .count()
    };
    assert!(twinned(TransportProtocol::Udp) >= 2);
    assert!(twinned(TransportProtocol::Tcp) >= 1);
}

/// `Ports::first_from`, dont l'index tire la liste des ports cites, rend le
/// plus petit port de la famille a partir du plancher : pour chaque famille
/// de la table et quelques familles limites, a chaque plancher.
#[test]
fn ports_first_from_is_the_smallest_port_from_the_floor() {
    let mut families: Vec<Ports> = RULES
        .iter()
        .flat_map(|rule| [rule.ports, rule.ports_veto])
        .flatten()
        .collect();
    assert!(families.len() > 40);
    families.extend([
        Ports::Among(&[]),
        Ports::Among(&[0]),
        Ports::Among(&[u16::MAX, 7, 0, 7]),
        Ports::Range(0, 0),
        Ports::Range(0, u16::MAX),
        Ports::Range(65_000, u16::MAX),
        Ports::Range(9, 3),
    ]);
    for (index, family) in families.into_iter().enumerate() {
        let mut expected = None;
        for floor in (0..=u16::MAX).rev() {
            if family.contains(floor) {
                expected = Some(floor);
            }
            assert_eq!(
                family.first_from(floor),
                expected,
                "famille {index}, plancher {floor}"
            );
        }
    }
}

/// `classify` telle qu'elle s'ecrivait avant l'index : un parcours de
/// `RULES`, la garde de transport, la garde et le veto de port de chaque
/// regle evalues sur les deux ports, les echecs memoises par sonde.
fn classify_by_scanning_the_table(
    transport: &Transport<'_>,
    decode_as: &[(u16, DecodeAsProtocol)],
) -> Option<Application> {
    let payload = transport.payload?;
    if payload.is_empty() {
        return None;
    }
    let on = |ports: Ports| {
        [transport.source_port, transport.destination_port]
            .into_iter()
            .flatten()
            .any(|port| ports.contains(port))
    };
    let mut failed: Vec<u32> = Vec::new();
    let on_terminal_port = RULES.iter().any(|rule| {
        rule.terminal_on_port && rule.guard.admits(transport.protocol) && rule.ports.is_some_and(on)
    });
    if !decode_as.is_empty() && !on_terminal_port {
        for (port, protocol) in decode_as {
            if transport.source_port != Some(*port) && transport.destination_port != Some(*port) {
                continue;
            }
            let (label, guard, probe) = protocol.rule(transport.protocol);
            if !guard.admits(transport.protocol) {
                continue;
            }
            if !failed.contains(&(probe as u32)) && run_probe(probe, payload) {
                return Some(Application { protocol: label });
            }
            failed.push(probe as u32);
        }
    }
    for rule in RULES {
        if !rule.guard.admits(transport.protocol) {
            continue;
        }
        if rule.ports.is_some_and(|ports| !on(ports)) {
            continue;
        }
        if rule.ports_veto.is_some_and(on) {
            continue;
        }
        if !failed.contains(&(rule.probe as u32)) && run_probe(rule.probe, payload) {
            return Some(Application {
                protocol: rule.label,
            });
        }
        failed.push(rule.probe as u32);
        if rule.terminal_on_port {
            return None;
        }
    }
    Some(Application {
        protocol: ApplicationProtocol::Unknown,
    })
}

/// Des payloads que des regles differentes reconnaissent, par leur port ou
/// a l'aveugle, et d'autres que rien ne reconnait.
fn differential_payloads() -> Vec<Vec<u8>> {
    let mut payloads: Vec<Vec<u8>> = [
        // Requete mDNS : mDNS sur 5353, DNS sur 53, terminale sur 5355.
        "000000000001000000000000045f687474045f746370056c6f63616c00000c0001",
        // La meme, prefixee de sa longueur : DNS sur TCP 53.
        "0021000000000001000000000000045f687474045f746370056c6f63616c00000c0001",
        // NTP, reconnu sur 123 et a l'aveugle.
        concat!(
            "d9000afa00000000000102900000000000000000000000000000000000000000",
            "0000000000000000c50204ecec42ee92"
        ),
        // Modbus : une lecture, puis UMAS.
        "00d100000006010300010001",
        "000100000004005a0002",
        // IKE_SA_INIT, ESP dans UDP, NAT-keepalive.
        "62f94c9887715a34000000000000000000202208000000000000001c",
        "cbb7a0c6000000012b0f39c7",
        "ff",
        // Java RMI : en-tete de flux, DgcAck.
        "4a524d4900024b",
        "54bfcb98ab000001a1e8ed9c5b8007",
        // WireGuard, donnees de transport.
        "0400000006f47dab03000000000000001956e2b6651dd4f59cb23092a0d09671",
        // SNMPv1 GetRequest, communaute `public`.
        "302602010004067075626c6963a019020101020100020100300e300c06082b060102010101000500",
        // Record TLS : une alerte.
        "15030300020100",
    ]
    .into_iter()
    .map(|fixture| hex::decode(fixture).expect("fixture"))
    .collect();
    payloads.extend(
        [
            &b"PASV\r\n"[..],
            b"EHLO client.example\r\n",
            b"ARTICLE 12345\r\n",
            b"220 Service ready\r\n",
            b"QUIT\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"SSH-2.0-OpenSSH_9.6\r\n",
            b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\r\n",
            b"<34>Oct 11 22:14:15 mymachine su: 'su root' failed\n",
            b"\x00",
        ]
        .map(<[u8]>::to_vec),
    );
    // Du bruit deterministe, de plusieurs tailles.
    let mut state = 0x9e37_79b9_u32;
    for length in [1, 8, 48, 300] {
        payloads.push(
            (0..length)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    state.to_be_bytes()[0]
                })
                .collect(),
        );
    }
    payloads
}

/// La table des sondes rend, pour chaque sonde de la table et de Decode As,
/// ce que rend son bras de `probe_body` : chaque fonction est au rang de son
/// identifiant.
#[test]
fn probe_table_runs_the_arm_of_each_probe() {
    let payloads = differential_payloads();
    let declared = DecodeAsProtocol::ALL.iter().flat_map(|protocol| {
        [TransportProtocol::Tcp, TransportProtocol::Udp].map(|transport| protocol.rule(transport).2)
    });
    let mut accepted = std::collections::BTreeSet::new();
    for probe in RULES.iter().map(|rule| rule.probe).chain(declared) {
        for payload in &payloads {
            let expected = probe_body(probe, payload);
            assert_eq!(
                run_probe(probe, payload),
                expected,
                "sonde {}, payload {}",
                probe as u32,
                hex::encode(payload)
            );
            if expected {
                accepted.insert(probe as u32);
            }
        }
    }
    // Des sondes differentes acceptent des payloads differents : une table
    // decalee d'un rang ne passerait pas.
    assert!(accepted.len() > 15, "{accepted:?}");
}

/// `classify` rend ce que rend un parcours de `RULES`, pour chaque couple
/// de ports que cite la table (plus un port ephemere et le port inconnu),
/// sur TCP, UDP et un protocole que seules les regles `Guard::Any`
/// admettent, avec et sans Decode As ; puis pour chaque valeur du premier
/// octet de chaque payload, que le prefiltre lit et que le parcours ignore.
#[test]
fn classify_agrees_with_a_scan_of_the_table() {
    let payloads = differential_payloads();
    let mut labels = std::collections::BTreeSet::new();
    let mut compared = 0_u32;
    let mut check = |payloads: &[Vec<u8>],
                     protocol,
                     source_port,
                     destination_port,
                     decode_as: &[_]| {
        for payload in payloads {
            let transport = Transport {
                protocol,
                source_port,
                destination_port,
                payload: Some(payload),
                details: None,
            };
            let expected = classify_by_scanning_the_table(&transport, decode_as);
            assert_eq!(
                classify(&transport, decode_as),
                expected,
                "{protocol:?} {source_port:?} -> {destination_port:?}, {} Decode As, payload {}",
                decode_as.len(),
                hex::encode(payload)
            );
            labels.insert(expected.map(|application| application.protocol.label()));
            compared += 1;
        }
    };

    // Les ports que cite une regle de ce transport, le port inconnu et un
    // port ephemere.
    let cited_ports = |protocol| {
        let mut ports = vec![None, Some(40_000)];
        for rule in RULES.iter().filter(|rule| rule.guard.admits(protocol)) {
            for family in [rule.ports, rule.ports_veto].into_iter().flatten() {
                let mut floor = 0;
                while let Some(port) = family.first_from(floor) {
                    ports.push(Some(port));
                    let Some(next) = port.checked_add(1) else {
                        break;
                    };
                    floor = next;
                }
            }
        }
        ports.sort_unstable();
        ports.dedup();
        ports
    };
    let protocols = [
        TransportProtocol::Tcp,
        TransportProtocol::Udp,
        TransportProtocol::Sctp,
    ];

    for protocol in protocols {
        let ports = cited_ports(protocol);
        for source_port in &ports {
            for destination_port in &ports {
                check(&payloads, protocol, *source_port, *destination_port, &[]);
            }
        }
    }

    // Decode As : chaque protocole declare sur un port ephemere, sur un port
    // que la table garde et sur un port terminal ; une declaration en
    // double ; et tous les protocoles sur le meme port, dont les echecs se
    // memoisent d'une declaration a l'autre puis dans la table.
    let everything: Vec<(u16, DecodeAsProtocol)> = DecodeAsProtocol::ALL
        .iter()
        .map(|protocol| (40_000, *protocol))
        .collect();
    let ports = [None, Some(40_000), Some(53), Some(502), Some(5353)];
    for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
        for source_port in ports {
            for destination_port in ports {
                check(
                    &payloads,
                    protocol,
                    source_port,
                    destination_port,
                    &everything,
                );
                for declared in DecodeAsProtocol::ALL {
                    for port in [40_000, 53, 5353] {
                        let twice = [(port, *declared), (port, *declared)];
                        check(
                            &payloads,
                            protocol,
                            source_port,
                            destination_port,
                            &twice[..1],
                        );
                        check(&payloads, protocol, source_port, destination_port, &twice);
                    }
                }
            }
        }
    }

    // Le premier octet : chaque payload avec chacune des 256 valeurs en
    // tete, sans port, sur un port ephemere ou tout est declare par Decode
    // As, et sur les ports qui changent le verdict du payload d'origine,
    // ports terminaux compris.
    for payload in &payloads {
        let variants: Vec<Vec<u8>> = (0..=u8::MAX)
            .map(|first| {
                let mut variant = payload.clone();
                variant[0] = first;
                variant
            })
            .collect();
        for protocol in protocols {
            let verdict = |port| {
                classify_by_scanning_the_table(
                    &Transport {
                        protocol,
                        source_port: None,
                        destination_port: port,
                        payload: Some(payload),
                        details: None,
                    },
                    &[],
                )
            };
            let unguarded = verdict(None);
            check(&variants, protocol, None, None, &[]);
            check(&variants, protocol, Some(40_000), None, &everything);
            for port in cited_ports(protocol) {
                if verdict(port) != unguarded {
                    check(&variants, protocol, None, port, &[]);
                }
            }
        }
    }

    // Le test compare des verdicts varies, pas seulement `Unknown`.
    assert!(compared > 400_000, "{compared} comparaisons");
    assert!(labels.contains(&None), "aucun verdict terminal");
    assert!(labels.len() > 15, "{labels:?}");
}

/// SIP (#342) : sonde aveugle sur TCP comme sur UDP, sur tout port, disjointe
/// de HTTP et de SSDP. Decode As le rend sur un port qu'une autre regle garde.
#[test]
fn sip_is_blind_on_both_transports_and_disjoint_from_http_and_ssdp() {
    let label = |protocol: TransportProtocol,
                 source: u16,
                 destination: u16,
                 payload: &[u8],
                 decode_as: &[(u16, DecodeAsProtocol)]| {
        let transport = Transport {
            protocol,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, decode_as).map(|a| a.protocol.label())
    };
    use TransportProtocol::{Tcp, Udp};
    // Synthetique : les formes de RFC 3261 §24.2, F1 et F2.
    let invite = b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
        Via: SIP/2.0/TCP pc33.atlanta.com;branch=z9hG4bKnashds8\r\n\
        To: Bob <sip:bob@biloxi.com>\r\n\
        From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n\
        Call-ID: a84b4c76e66710\r\n\
        CSeq: 314159 INVITE\r\n\
        Content-Length: 0\r\n\
        \r\n";
    let ringing = b"SIP/2.0 180 Ringing\r\n\
        v: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKnashds8\r\n\
        t: Bob <sip:bob@biloxi.com>;tag=a6c85cf\r\n\
        f: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n\
        i: a84b4c76e66710\r\n\
        CSeq: 314159 INVITE\r\n\
        \r\n";
    for message in [&invite[..], &ringing[..]] {
        for protocol in [Tcp, Udp] {
            assert_eq!(label(protocol, 5060, 5060, message, &[]), Some("SIP"));
            assert_eq!(label(protocol, 40000, 12345, message, &[]), Some("SIP"));
        }
    }

    // HTTP et SSDP restent les leurs, sur le port de SIP compris.
    let http = b"OPTIONS / HTTP/1.1\r\nHost: biloxi.com\r\n\r\n";
    assert_eq!(label(Tcp, 40000, 5060, http, &[]), Some("HTTP"));
    let ssdp = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\
        NT: upnp:rootdevice\r\nNTS: ssdp:alive\r\n\r\n";
    assert_eq!(label(Udp, 40000, 1900, ssdp, &[]), Some("SSDP"));
    assert_eq!(label(Udp, 40000, 5060, ssdp, &[]), Some("Unknown"));

    // Sans CSeq, la tete n'est pas SIP, ni HTTP.
    let text = std::str::from_utf8(invite).unwrap();
    let without_cseq = text.replace("CSeq: 314159 INVITE\r\n", "");
    assert_eq!(
        label(Tcp, 40000, 5060, without_cseq.as_bytes(), &[]),
        Some("Unknown")
    );

    // mDNS garde 5353 (RFC 6762) : un echec n'y retombe sur aucune autre
    // sonde, et Decode As ne contourne pas un port reserve.
    assert_eq!(label(Udp, 40000, 5353, invite, &[]), None);
    assert_eq!(
        label(Udp, 40000, 5353, invite, &[(5353, DecodeAsProtocol::Sip)]),
        None
    );
    // Decode As passe avant la table, sur les deux transports.
    for protocol in [Tcp, Udp] {
        assert_eq!(
            label(
                protocol,
                40000,
                2000,
                invite,
                &[(2000, DecodeAsProtocol::Sip)]
            ),
            Some("SIP")
        );
    }
}

/// RTCP (#354) : la sonde aveugle, derniere de la cascade UDP, veut un SR ou un RR en
/// tete, ou un message de retour seul ; un port declare prend tout
/// datagramme bien forme. Octets synthetiques.
#[test]
fn rtcp_is_blind_on_reports_and_declared_otherwise() {
    use TransportProtocol::{Tcp, Udp};
    let label =
        |protocol: TransportProtocol, payload: &[u8], decode_as: &[(u16, DecodeAsProtocol)]| {
            let transport = Transport {
                protocol,
                source_port: Some(40001),
                destination_port: Some(40003),
                payload: Some(payload),
                details: None,
            };
            classify(&transport, decode_as).map(|a| a.protocol.label())
        };
    let declared = [(40003, DecodeAsProtocol::Rtcp)];
    // Receiver Report sans bloc : en-tete et SSRC.
    let report = [0x80, 201, 0, 1, 0x12, 0x34, 0x56, 0x78];
    assert_eq!(label(Udp, &report, &[]), Some("RTCP"));
    assert_eq!(label(Tcp, &report, &[]), Some("Unknown"));

    // BYE seul : bien forme, hors de la sonde aveugle.
    let bye = [0x81, 203, 0, 1, 0x12, 0x34, 0x56, 0x78];
    assert_eq!(label(Udp, &bye, &[]), Some("Unknown"));
    assert_eq!(label(Udp, &bye, &declared), Some("RTCP"));
    assert_eq!(label(Tcp, &bye, &declared), Some("Unknown"));

    // Un octet de trop : les longueurs ne pavent plus le datagramme.
    let mut long = report.to_vec();
    long.push(0);
    assert_eq!(label(Udp, &long, &declared), Some("Unknown"));
}

/// DCE/RPC (#356) : l'en-tete commun sur TCP, sur n'importe quel port.
/// Octets synthetiques : un Shutdown de seize octets.
#[test]
fn dcerpc_is_blind_on_tcp_only() {
    use TransportProtocol::{Tcp, Udp};
    let label = |protocol: TransportProtocol, payload: &[u8]| {
        let transport = Transport {
            protocol,
            source_port: Some(49152),
            destination_port: Some(49667),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, &[]).map(|a| a.protocol.label())
    };
    let shutdown = [5, 0, 17, 3, 0x10, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0];
    assert_eq!(label(Tcp, &shutdown), Some("DCE/RPC"));
    assert_eq!(label(Udp, &shutdown), Some("Unknown"));

    // Version 4 (sans connexion) et octets reserves de drep non nuls.
    let mut v4 = shutdown;
    v4[0] = 4;
    assert_eq!(label(Tcp, &v4), Some("Unknown"));
    let mut drep = shutdown;
    drep[6] = 1;
    assert_eq!(label(Tcp, &drep), Some("Unknown"));

    // Des octets apres le fragment qui ne sont pas un second PDU.
    let mut trailing = shutdown.to_vec();
    trailing.extend([0xde, 0xad]);
    assert_eq!(label(Tcp, &trailing), Some("Unknown"));
}

/// CAPWAP (#355) : un en-tete RFC 5415 ou un preambule DTLS, sur UDP 5246
/// et 5247 seulement. Octets synthetiques.
#[test]
fn capwap_is_named_on_its_two_udp_ports_only() {
    use TransportProtocol::{Tcp, Udp};
    let label = |protocol: TransportProtocol, port: u16, payload: &[u8]| {
        let transport = Transport {
            protocol,
            source_port: Some(40000),
            destination_port: Some(port),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, &[]).map(|a| a.protocol.label())
    };
    // En-tete de deux mots, WBID 1, puis un message de controle.
    let control = [0x00, 0x10, 0x02, 0x00, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(label(Udp, 5246, &control), Some("CAPWAP"));
    assert_eq!(label(Udp, 5247, &control), Some("CAPWAP"));
    assert_eq!(label(Udp, 5248, &control), Some("Unknown"));
    assert_eq!(label(Tcp, 5246, &control), Some("Unknown"));

    // Preambule DTLS : un enregistrement handshake DTLS 1.0 de deux octets.
    let dtls = [
        0x01, 0, 0, 0, 22, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0xaa, 0xbb,
    ];
    assert_eq!(label(Udp, 5246, &dtls), Some("CAPWAP"));
    let mut cut = dtls;
    cut[16] = 3; // longueur au-dela du datagramme
    assert_eq!(label(Udp, 5246, &cut), Some("Unknown"));

    // Refus : version 1, HLEN d'un mot, WBID nul, bits reserves, bit L ou
    // decalage sans bit F.
    for (index, value) in [
        (0, 0x10),
        (1, 0x08),
        (2, 0x00),
        (3, 0x01),
        (3, 0x40),
        (7, 0x08),
        (7, 0x01),
    ] {
        let mut bad = control;
        bad[index] = value;
        assert_eq!(label(Udp, 5246, &bad), Some("Unknown"), "octet {index}");
    }
    // Avec le bit F, un fragment a decalage non nul est admis.
    let mut fragment = control;
    fragment[3] = 0x80;
    fragment[7] = 0x08;
    assert_eq!(label(Udp, 5247, &fragment), Some("CAPWAP"));

    // Keep-alive du canal de donnees (RFC 5415 §4.4.1, #383) : tout l'en-tete
    // est nul sauf HLEN et le bit K, WBID compris. Puis la longueur des
    // elements et un Session ID (type 35, seize octets).
    let mut keep_alive = vec![0x00, 0x10, 0x00, 0x08, 0, 0, 0, 0, 0, 20, 0, 35, 0, 16];
    keep_alive.extend([0xab; 16]);
    assert_eq!(label(Udp, 5247, &keep_alive), Some("CAPWAP"));
    // Avec un WBID, comme l'emettent des equipements, il passait deja.
    let mut with_wbid = keep_alive.clone();
    with_wbid[2] = 0x02;
    assert_eq!(label(Udp, 5247, &with_wbid), Some("CAPWAP"));
    // Un WBID nul n'est admis que sous cette forme : K seul, le reste nul.
    for (index, value) in [
        (3, 0x00),
        (3, 0x18),
        (1, 0x11),
        (2, 0x01),
        (5, 0x01),
        (7, 0x08),
    ] {
        let mut bad = keep_alive.clone();
        bad[index] = value;
        assert_eq!(label(Udp, 5247, &bad), Some("Unknown"), "octet {index}");
    }
}

/// Skinny (#370) : des messages qui pavent le segment, sur TCP 2000 ou sur
/// un port declare, jamais ailleurs. Octets synthetiques : un KeepAlive de
/// douze octets, version d'en-tete 0x11.
#[test]
fn skinny_is_named_on_tcp_2000_only() {
    use TransportProtocol::{Tcp, Udp};
    let label = |protocol: TransportProtocol,
                 source: u16,
                 destination: u16,
                 payload: &[u8],
                 decode_as: &[(u16, DecodeAsProtocol)]| {
        let transport = Transport {
            protocol,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, decode_as).map(|a| a.protocol.label())
    };
    let keep_alive = [4, 0, 0, 0, 0x11, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(label(Tcp, 49152, 2000, &keep_alive, &[]), Some("Skinny"));
    assert_eq!(label(Tcp, 2000, 49152, &keep_alive, &[]), Some("Skinny"));
    assert_eq!(label(Tcp, 49152, 2001, &keep_alive, &[]), Some("Unknown"));
    assert_eq!(label(Udp, 49152, 2000, &keep_alive, &[]), Some("Unknown"));

    // Un autre port se declare, sous la meme garde de transport.
    let declared = [(2001, DecodeAsProtocol::Skinny)];
    assert_eq!(
        label(Tcp, 49152, 2001, &keep_alive, &declared),
        Some("Skinny")
    );
    assert_eq!(
        label(Udp, 49152, 2001, &keep_alive, &declared),
        Some("Unknown")
    );

    // Deux messages qui pavent le segment. Deux octets derriere eux sont le
    // debut d'un en-tete que TCP a coupe (#382) ; quatre octets qui
    // annoncent une longueur impossible refusent le segment.
    let mut two = keep_alive.to_vec();
    two.extend([8, 0, 0, 0, 0x11, 0, 0, 0, 3, 0, 0, 0, 5, 0, 0, 0]);
    assert_eq!(label(Tcp, 49152, 2000, &two, &[]), Some("Skinny"));
    two.extend([0xde, 0xad]);
    assert_eq!(label(Tcp, 49152, 2000, &two, &[]), Some("Skinny"));
    two.extend([0xbe, 0xef]);
    assert_eq!(label(Tcp, 49152, 2000, &two, &[]), Some("Unknown"));

    // Refus sur le port : longueur sous l'identifiant, version d'en-tete
    // inconnue, identifiant hors plage, message coupe de plus de 64 Kio.
    for (index, value) in [(0, 3), (4, 1), (5, 1), (9, 2), (11, 1), (2, 1)] {
        let mut bad = keep_alive;
        bad[index] = value;
        assert_eq!(
            label(Tcp, 49152, 2000, &bad, &[]),
            Some("Unknown"),
            "octet {index}"
        );
    }

    // 2000 est aussi un port ephemere : une requete HTTP qui en part garde
    // son etiquette.
    let http = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
    assert_eq!(label(Tcp, 2000, 80, http, &[]), Some("HTTP"));
}

/// Kerberos V5 (#379) : un message par datagramme sur UDP 88, un
/// enregistrement prefixe de sa longueur sur TCP 88, ou sur un port declare,
/// jamais ailleurs. Octets reels : la KRB-ERROR de 102 octets de
/// pcaps_exemple/protocols/kerberos/ndpi_kerberos-error.pcap, trame 2 ; sa
/// marque d'enregistrement est ajoutee ici.
#[test]
fn kerberos_is_named_on_its_port_only() {
    use TransportProtocol::{Tcp, Udp};
    let label = |protocol: TransportProtocol,
                 source: u16,
                 destination: u16,
                 payload: &[u8],
                 decode_as: &[(u16, DecodeAsProtocol)]| {
        let transport = Transport {
            protocol,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, decode_as).map(|a| a.protocol.label())
    };
    let message = hex::decode(concat!(
        "7e643062a003020105a10302011ea411180f32303232303232323037343630345aa5",
        "0502030ec26da603020134a9111b0f4c494e55582e5348454c4c2e434f4daa243022",
        "a003020102a11b30191b066b72627467741b0f4c494e55582e5348454c4c2e434f4d",
    ))
    .expect("hexa valide");
    let mut record = vec![0, 0, 0, 102];
    record.extend(&message);

    assert_eq!(label(Udp, 49152, 88, &message, &[]), Some("Kerberos"));
    assert_eq!(label(Udp, 88, 49152, &message, &[]), Some("Kerberos"));
    assert_eq!(label(Tcp, 49152, 88, &record, &[]), Some("Kerberos"));
    assert_eq!(label(Tcp, 88, 49152, &record, &[]), Some("Kerberos"));
    assert_eq!(label(Udp, 49152, 89, &message, &[]), Some("Unknown"));
    assert_eq!(label(Tcp, 49152, 89, &record, &[]), Some("Unknown"));

    // Chaque transport a sa forme : la marque d'enregistrement n'existe que
    // sur TCP.
    assert_eq!(label(Udp, 49152, 88, &record, &[]), Some("Unknown"));
    assert_eq!(label(Tcp, 49152, 88, &message, &[]), Some("Unknown"));
    // Un segment peut couper un enregistrement, pas un datagramme.
    assert_eq!(label(Tcp, 49152, 88, &record[..60], &[]), Some("Kerberos"));
    assert_eq!(label(Udp, 49152, 88, &message[..60], &[]), Some("Unknown"));
    // Un segment de suite ne s'ouvre pas par une marque et un message.
    assert_eq!(label(Tcp, 49152, 88, &record[60..], &[]), Some("Unknown"));
    // Derriere un enregistrement entier, le debut du suivant, que TCP coupe
    // dans sa marque, ne retire rien (#382) ; seul, il ne nomme rien, et un
    // debut faux refuse le segment.
    let mut two = record.clone();
    two.extend(&record[..3]);
    assert_eq!(label(Tcp, 49152, 88, &two, &[]), Some("Kerberos"));
    assert_eq!(label(Tcp, 49152, 88, &record[..3], &[]), Some("Unknown"));
    two.extend([0, 0xff]);
    assert_eq!(label(Tcp, 49152, 88, &two, &[]), Some("Unknown"));
    // Une marque entiere se juge sans son message : nulle ou a bit reserve,
    // elle n'ouvre aucun enregistrement.
    for mark in [[0, 0, 0, 0], [0x80, 0, 0, 0x40]] {
        let mut two = record.clone();
        two.extend(mark);
        assert_eq!(label(Tcp, 49152, 88, &two, &[]), Some("Unknown"));
    }

    // Un autre port se declare, sur TCP comme sur UDP, chacun sous sa forme.
    let declared = [(8088, DecodeAsProtocol::Kerberos)];
    assert_eq!(
        label(Udp, 49152, 8088, &message, &declared),
        Some("Kerberos")
    );
    assert_eq!(
        label(Tcp, 49152, 8088, &record, &declared),
        Some("Kerberos")
    );
    assert_eq!(label(Udp, 49152, 8088, &record, &declared), Some("Unknown"));
    assert_eq!(
        label(Tcp, 49152, 8088, &message, &declared),
        Some("Unknown")
    );
}

/// NetBIOS Datagram Service (#377) : sur UDP 138 ou sur un port declare,
/// jamais ailleurs ni sur TCP. Octets synthetiques : un message d'erreur de
/// onze octets et une requete de 44 octets, au nom fait de `A`.
#[test]
fn nbds_is_named_on_its_port_only() {
    use TransportProtocol::{Tcp, Udp};
    let label = |protocol: TransportProtocol,
                 source: u16,
                 destination: u16,
                 payload: &[u8],
                 decode_as: &[(u16, DecodeAsProtocol)]| {
        let transport = Transport {
            protocol,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, decode_as).map(|a| a.protocol.label())
    };
    let error = [0x13, 0x02, 0x12, 0x34, 10, 0, 0, 1, 0, 138, 0x82];
    let mut query = vec![0x14, 0x02, 0x12, 0x35, 10, 0, 0, 1, 0, 138, 0x20];
    query.extend([b'A'; 32]);
    query.push(0);
    for payload in [&error[..], &query[..]] {
        assert_eq!(label(Udp, 138, 138, payload, &[]), Some("NBDS"));
        assert_eq!(label(Udp, 49152, 138, payload, &[]), Some("NBDS"));
        assert_eq!(label(Udp, 49152, 139, payload, &[]), Some("Unknown"));
        assert_eq!(label(Tcp, 49152, 138, payload, &[]), Some("Unknown"));
        let declared = [(1138, DecodeAsProtocol::Nbds)];
        assert_eq!(label(Udp, 49152, 1138, payload, &declared), Some("NBDS"));
        assert_eq!(label(Tcp, 49152, 1138, payload, &declared), Some("Unknown"));
    }

    // Refus sur le port : type inconnu, drapeaux reserves, octet de trop.
    for (index, value) in [(0, 0x17), (1, 0x82)] {
        let mut bad = error;
        bad[index] = value;
        assert_eq!(label(Udp, 138, 138, &bad, &[]), Some("Unknown"), "{index}");
    }
    let mut long = error.to_vec();
    long.push(0);
    assert_eq!(label(Udp, 138, 138, &long, &[]), Some("Unknown"));

    // Un datagramme de groupe : deux noms, quatre octets de donnees. Entier,
    // il annonce ce qu'il porte ; premier de deux fragments (`MORE`), il
    // annonce le datagramme entier, donc plus (#382).
    let mut datagram = vec![0x11, 0x02, 0x12, 0x36, 10, 0, 0, 1, 0, 138, 0, 72, 0, 0];
    for _ in 0..2 {
        datagram.push(0x20);
        datagram.extend([b'A'; 32]);
        datagram.push(0);
    }
    datagram.extend([1, 2, 3, 4]);
    assert_eq!(label(Udp, 138, 138, &datagram, &[]), Some("NBDS"));
    datagram[11] = 73;
    assert_eq!(label(Udp, 138, 138, &datagram, &[]), Some("Unknown"));
    datagram[1] = 0x03;
    assert_eq!(label(Udp, 138, 138, &datagram, &[]), Some("NBDS"));
    // Un paquet `FIRST` ouvre les donnees : son decalage est nul.
    datagram[13] = 4;
    assert_eq!(label(Udp, 138, 138, &datagram, &[]), Some("Unknown"));
    datagram[13] = 0;
    datagram[11] = 72;
    assert_eq!(label(Udp, 138, 138, &datagram, &[]), Some("Unknown"));
    datagram[1] = 0x02;
    assert_eq!(label(Udp, 138, 138, &datagram, &[]), Some("NBDS"));
    datagram[12] = 1;
    assert_eq!(label(Udp, 138, 138, &datagram, &[]), Some("Unknown"));
}

/// Syslog (#374) : un message par datagramme sur UDP 514, des trames de la
/// RFC 6587 sur TCP 514 et 601, ou sur un port declare, jamais ailleurs.
/// Octets synthetiques.
#[test]
fn syslog_is_named_on_its_ports_only() {
    use TransportProtocol::{Tcp, Udp};
    let label = |protocol: TransportProtocol,
                 source: u16,
                 destination: u16,
                 payload: &[u8],
                 decode_as: &[(u16, DecodeAsProtocol)]| {
        let transport = Transport {
            protocol,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, decode_as).map(|a| a.protocol.label())
    };
    let message = b"<13>Feb  5 17:32:18 host app: text";
    let line = b"<13>Feb  5 17:32:18 host app: text\n";
    let counted = b"34 <13>Feb  5 17:32:18 host app: text";

    assert_eq!(label(Udp, 49152, 514, message, &[]), Some("Syslog"));
    assert_eq!(label(Udp, 514, 49152, message, &[]), Some("Syslog"));
    assert_eq!(label(Udp, 49152, 515, message, &[]), Some("Unknown"));
    // 601 n'est un port syslog que sur TCP.
    assert_eq!(label(Udp, 49152, 601, message, &[]), Some("Unknown"));
    for payload in [&message[..], line, counted] {
        assert_eq!(label(Tcp, 49152, 514, payload, &[]), Some("Syslog"));
        assert_eq!(label(Tcp, 49152, 601, payload, &[]), Some("Syslog"));
        assert_eq!(label(Tcp, 49152, 515, payload, &[]), Some("Unknown"));
    }

    // Un datagramme est un message : le comptage d'octets n'existe que sur
    // TCP.
    assert_eq!(label(Udp, 49152, 514, counted, &[]), Some("Unknown"));
    // Sur TCP, chaque ligne s'ouvre par une priorite ; un datagramme, lui,
    // garde ses LF dans son contenu.
    let two_lines = b"<13>first\nsecond\n";
    assert_eq!(label(Tcp, 49152, 514, two_lines, &[]), Some("Unknown"));
    assert_eq!(label(Udp, 49152, 514, two_lines, &[]), Some("Syslog"));

    // Un autre port se declare, sur TCP comme sur UDP, chacun sous sa forme.
    let declared = [(1514, DecodeAsProtocol::Syslog)];
    assert_eq!(label(Udp, 49152, 1514, message, &declared), Some("Syslog"));
    assert_eq!(label(Tcp, 49152, 1514, counted, &declared), Some("Syslog"));
    assert_eq!(label(Udp, 49152, 1514, counted, &declared), Some("Unknown"));

    // Refus sur le port : pas de priorite, priorite hors bornes, le debut
    // d'une session rsh sur TCP 514.
    for payload in [&b"text without priority"[..], b"<192>text", b"<01>text"] {
        assert_eq!(label(Udp, 49152, 514, payload, &[]), Some("Unknown"));
        assert_eq!(label(Tcp, 49152, 514, payload, &[]), Some("Unknown"));
    }
    let rsh = b"1021\0root\0root\0ls\0";
    assert_eq!(label(Tcp, 1022, 514, rsh, &[]), Some("Unknown"));
}

/// LDAP (#372) : des PDU qui pavent le payload, sur TCP 389 et 3268, sur
/// UDP 389 ou sur un port declare, jamais ailleurs. Octets synthetiques :
/// un UnbindRequest de sept octets, et l'en-tete d'un tampon SASL chiffre
/// suivi de quatre octets de donnees.
#[test]
fn ldap_is_named_on_its_ports_only() {
    use TransportProtocol::{Tcp, Udp};
    let label = |protocol: TransportProtocol,
                 source: u16,
                 destination: u16,
                 payload: &[u8],
                 decode_as: &[(u16, DecodeAsProtocol)]| {
        let transport = Transport {
            protocol,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, decode_as).map(|a| a.protocol.label())
    };
    let unbind = [0x30, 0x05, 0x02, 0x01, 0x01, 0x42, 0x00];
    let sealed = [
        0, 0, 0, 20, 0x05, 0x04, 0x06, 0xff, 0, 0, 0, 0x1c, 0, 0, 0, 0, 0, 0, 0, 1, 0xde, 0xad,
        0xbe, 0xef,
    ];
    for payload in [&unbind[..], &sealed[..]] {
        assert_eq!(label(Tcp, 49152, 389, payload, &[]), Some("LDAP"));
        assert_eq!(label(Tcp, 389, 49152, payload, &[]), Some("LDAP"));
        assert_eq!(label(Tcp, 49152, 3268, payload, &[]), Some("LDAP"));
        assert_eq!(label(Udp, 49152, 389, payload, &[]), Some("LDAP"));
        // Le catalogue global n'existe que sur TCP.
        assert_eq!(label(Udp, 49152, 3268, payload, &[]), Some("Unknown"));
        assert_eq!(label(Tcp, 49152, 390, payload, &[]), Some("Unknown"));
        assert_eq!(label(Udp, 49152, 390, payload, &[]), Some("Unknown"));
    }

    // Un autre port se declare, sur TCP comme sur UDP.
    let declared = [(10389, DecodeAsProtocol::Ldap)];
    assert_eq!(label(Tcp, 49152, 10389, &unbind, &declared), Some("LDAP"));
    assert_eq!(label(Udp, 49152, 10389, &unbind, &declared), Some("LDAP"));

    // Deux PDU qui pavent le segment ; deux octets de trop le refusent.
    let mut two = sealed.to_vec();
    two.extend(unbind);
    assert_eq!(label(Tcp, 49152, 389, &two, &[]), Some("LDAP"));
    two.extend([0xde, 0xad]);
    assert_eq!(label(Tcp, 49152, 389, &two, &[]), Some("Unknown"));
    // Le debut d'une enveloppe, que TCP coupe dans sa longueur, ne retire
    // rien aux PDU entiers qui le precedent (#382) ; seul, il ne nomme rien.
    two.truncate(two.len() - 2);
    two.extend([0x30, 0x84]);
    assert_eq!(label(Tcp, 49152, 389, &two, &[]), Some("LDAP"));
    assert_eq!(label(Tcp, 49152, 389, &[0x30, 0x84], &[]), Some("Unknown"));

    // Refus sur le port : pas une SEQUENCE, longueur indefinie, identifiant
    // qui n'est pas un INTEGER, operation inconnue, UnbindRequest non vide.
    for (index, value) in [(0, 0x31), (1, 0x80), (2, 0x04), (5, 0x62), (6, 0x01)] {
        let mut bad = unbind;
        bad[index] = value;
        assert_eq!(
            label(Tcp, 49152, 389, &bad, &[]),
            Some("Unknown"),
            "octet {index}"
        );
    }
    // Tampon SASL : longueur sous l'en-tete du jeton, autre jeton, bourrage.
    for (index, value) in [(3, 15), (0, 1), (4, 0x60), (5, 0x05), (7, 0x00)] {
        let mut bad = sealed;
        bad[index] = value;
        assert_eq!(
            label(Tcp, 49152, 389, &bad, &[]),
            Some("Unknown"),
            "octet {index}"
        );
    }

    // 3268 est aussi un port ephemere : une requete HTTP qui en part garde
    // son etiquette.
    let http = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
    assert_eq!(label(Tcp, 3268, 80, http, &[]), Some("HTTP"));
}

/// NMF (#352) : la sonde aveugle prend un preambule ou une enveloppe qui
/// s'ouvre comme [MC-NBFSE] ; l'accuse de preambule, un octet, ne se nomme
/// que sur un port declare. Octets synthetiques.
#[test]
fn nmf_is_blind_on_preamble_and_envelope_only() {
    use TransportProtocol::{Tcp, Udp};
    let label =
        |protocol: TransportProtocol, payload: &[u8], decode_as: &[(u16, DecodeAsProtocol)]| {
            let transport = Transport {
                protocol,
                source_port: Some(40000),
                destination_port: Some(40002),
                payload: Some(payload),
                details: None,
            };
            classify(&transport, decode_as).map(|a| a.protocol.label())
        };
    let declared = [(40002, DecodeAsProtocol::Nmf)];

    let preamble = b"\x00\x01\x00\x01\x02\x02\x0dnet.tcp://h/s\x03\x08\x0c";
    assert_eq!(label(Tcp, preamble, &[]), Some("NMF"));
    assert_eq!(label(Udp, preamble, &[]), Some("Unknown"));

    // Enveloppe a taille, table de chaines vide, s:Envelope.
    let envelope = [0x06, 0x07, 0x00, 0x56, 0x02, 0x0B, 0x01, 0x73, 0x04];
    assert_eq!(label(Tcp, &envelope, &[]), Some("NMF"));

    // Preamble Ack : un octet, hors de la sonde aveugle.
    assert_eq!(label(Tcp, &[0x0B], &[]), Some("Unknown"));
    assert_eq!(label(Tcp, &[0x0B], &declared), Some("NMF"));
    assert_eq!(label(Udp, &[0x0B], &declared), Some("Unknown"));

    // Un segment de suite ne se decoupe pas en enregistrements.
    assert_eq!(label(Tcp, &[0x45, 0x17, 0x14], &declared), Some("Unknown"));
}
/// RTP (#353, #364) : jamais a l'aveugle, deux bits fixes ne suffisent pas ;
/// un port declare par Decode As prend tout paquet bien forme, sur UDP
/// seulement. Octets synthetiques : un en-tete de douze octets et une
/// charge de quatre.
#[test]
fn rtp_is_named_on_a_declared_udp_port_only() {
    use TransportProtocol::{Tcp, Udp};
    let label =
        |protocol: TransportProtocol, payload: &[u8], decode_as: &[(u16, DecodeAsProtocol)]| {
            let transport = Transport {
                protocol,
                source_port: Some(40000),
                destination_port: Some(40002),
                payload: Some(payload),
                details: None,
            };
            classify(&transport, decode_as).map(|a| a.protocol.label())
        };
    let declared = [(40002, DecodeAsProtocol::Rtp)];
    let plain = [
        0x80, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0xA0, 0x12, 0x34, 0x56, 0x78, 1, 2, 3, 4,
    ];
    assert_eq!(label(Udp, &plain, &[]), Some("Unknown"));
    assert_eq!(label(Udp, &plain, &declared), Some("RTP"));
    assert_eq!(label(Tcp, &plain, &declared), Some("Unknown"));

    // Un CSRC : bien forme, donc nomme sur le port declare.
    let mut mixed = plain.to_vec();
    mixed[0] = 0x81;
    assert_eq!(label(Udp, &mixed, &[]), Some("Unknown"));
    assert_eq!(label(Udp, &mixed, &declared), Some("RTP"));

    // `0xC8` en deuxieme octet : un Sender Report de RTCP, jamais du RTP.
    let mut rtcp = plain.to_vec();
    rtcp[1] = 0xC8;
    assert_eq!(label(Udp, &rtcp, &declared), Some("Unknown"));

    // Version 1 : refusee meme sur un port declare.
    let mut old = plain.to_vec();
    old[0] = 0x40;
    assert_eq!(label(Udp, &old, &declared), Some("Unknown"));
}

/// La liste aveugle de la table, figee : un protocole ajoute ou deplace s'y
/// voit.
#[test]
fn blind_rules_order_is_frozen() {
    let blind: Vec<&str> = RULES
        .iter()
        .filter(|rule| rule.ports.is_none())
        .map(|rule| rule.label.label())
        .collect();
    assert_eq!(
        blind,
        [
            "S7Comm",
            "FTP",
            "SMTP",
            "NNTP",
            "NTP",
            "RTPS",
            "Valmet DNA",
            "ASTERIX",
            "DIS",
            "DNP3",
            "RADIUS",
            "BACnet/IP",
            "Bitcoin",
            "OPC UA",
            // TCP, puis UDP (#288).
            "EtherNet/IP",
            "EtherNet/IP",
            "PostgreSQL",
            "DNS",
            "SNMP",
            "TLS",
            "SSH",
            "SIP",
            "HTTP",
            "SSH",
            "GIOP",
            "Java RMI",
            "DHCP",
            "SRVLOC",
            "UMAS",
            "ModbusTCP",
            "QUIC",
            "WireGuard",
            "RTCP",
            "NMF",
            "DCE/RPC",
            "MQTT",
        ],
        "S7Comm est promu en tete (priorite sur COTP), et les verbes \
             non-ambigus FTP/SMTP/NNTP ne valent que hors de leurs ports \
             (issue #66, veto de port)"
    );
}

/// Les gardes de la sonde HTTP (#249) ne refusent rien que les decodeurs
/// acceptent : sur des requetes et des reponses valides, precedees de chaque
/// blanc Unicode, puis alterees octet par octet, « le decodeur accepte »
/// implique toujours « la garde accepte ». Une garde trop stricte changerait
/// des etiquettes sans qu'aucun autre test le voie.
#[test]
fn http_guards_never_refuse_what_the_decoders_accept() {
    use crate::checks::application::http::{may_start_request, may_start_response};
    use crate::parse::application::protocols::http::{HttpRequest, HttpResponse};

    fn check(payload: &[u8], accepted: &mut usize) {
        if HttpRequest::try_from(payload).is_ok() {
            *accepted += 1;
            assert!(may_start_request(payload), "requete refusee : {payload:?}");
        }
        if HttpResponse::try_from(payload).is_ok() {
            *accepted += 1;
            assert!(may_start_response(payload), "reponse refusee : {payload:?}");
        }
    }

    let seeds: [&[u8]; 6] = [
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"POST /submit HTTP/1.0\r\nContent-Length: 2\r\n\r\nok",
        b"OPTIONS * HTTP/2",
        b"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n",
        b"HTTP/1.0 404 Not Found",
    ];
    let whitespace: Vec<char> = (0..=u32::from(char::MAX))
        .filter_map(char::from_u32)
        .filter(|character| character.is_whitespace())
        .collect();
    let mut accepted = 0;

    for seed in seeds {
        check(seed, &mut accepted);
        // Un blanc, puis deux, devant chaque graine.
        for first in &whitespace {
            for second in whitespace.iter().map(Some).chain([None]) {
                let mut payload = first.to_string();
                payload.extend(second);
                let mut payload = payload.into_bytes();
                payload.extend_from_slice(seed);
                check(&payload, &mut accepted);
            }
        }
        // Chaque octet de la premiere ligne remplace par chaque valeur.
        for index in 0..seed.len().min(24) {
            for value in 0..=u8::MAX {
                let mut payload = seed.to_vec();
                payload[index] = value;
                check(&payload, &mut accepted);
            }
        }
    }
    // Le test n'est pas vide : graines, variantes a blancs et alterations
    // acceptees par les decodeurs.
    assert!(accepted > 2_000, "{accepted} cas acceptes seulement");
}

/// Les sondes texte qui ne passent pas par `try_from` rendent la decision de
/// leur decodeur : sur les payloads du corpus, leurs troncatures et des
/// alterations de leurs octets (fins de ligne, separateurs, casse, binaire).
/// Hors du depot, le corpus est vide et seuls les tests de chaque decodeur
/// couvrent sa sonde.
#[test]
fn text_probes_agree_with_their_decoders_on_the_corpus() {
    use crate::parse::application::protocols::ssh::SshPacket;
    use crate::parse::application::protocols::{ftp, http, sip, smtp, ssdp};

    // La decision du decodeur, sur le payload que la sonde recoit.
    type Decoder = fn(&[u8]) -> bool;
    let probes: [(ProbeId, Decoder); 6] = [
        (ProbeId::SshAfterLines, |payload| {
            SshPacket::try_from(payload).is_ok()
        }),
        // Les decodeurs HTTP rendent aussi la valeur et l'erreur de leur
        // reference, qui lit la tete par les chercheurs de `str`.
        (ProbeId::Http, |payload| {
            let text = &payload[..payload.len().min(PROBE_CAP)];
            let request = http::reference::parse_http_request(text);
            let response = http::reference::parse_http_response(text);
            assert_eq!(http::parse_http_request(text), request, "{text:?}");
            assert_eq!(http::parse_http_response(text), response, "{text:?}");
            request.is_ok() || response.is_ok()
        }),
        // De meme pour SIP, dont la reference compare chaque nom d'en-tete
        // aux six qu'elle lit.
        (ProbeId::Sip, |payload| {
            let text = &payload[..payload.len().min(PROBE_CAP)];
            let message = sip::reference::parse(text);
            assert_eq!(sip::SipMessage::try_from(text), message, "{text:?}");
            message.is_ok()
        }),
        // Et pour SSDP, sur le datagramme entier.
        (ProbeId::Ssdp, |payload| {
            let packet = ssdp::reference::parse(payload);
            assert_eq!(ssdp::SsdpPacket::try_from(payload), packet, "{payload:?}");
            packet.is_ok()
        }),
        // FTP et SMTP : leurs references coupent les lignes par `str::find`.
        (ProbeId::Ftp, |payload| {
            let text = &payload[..payload.len().min(PROBE_CAP)];
            let message = ftp::reference::parse_ftp_message(text);
            assert_eq!(ftp::parse_ftp_message(text), message, "{text:?}");
            message.is_ok()
        }),
        (ProbeId::Smtp, |payload| {
            let text = &payload[..payload.len().min(PROBE_CAP)];
            let message = smtp::reference::parse_smtp_message(text);
            assert_eq!(smtp::parse_smtp_message(text), message, "{text:?}");
            message.is_ok()
        }),
    ];
    let mut accepted = [0_usize; 6];
    let mut check = |payload: &[u8]| {
        for (index, (probe, decoder)) in probes.iter().enumerate() {
            let expected = decoder(payload);
            assert_eq!(run_probe(*probe, payload), expected, "{payload:02x?}");
            accepted[index] += usize::from(expected);
        }
    };

    let corpus = corpus_payloads(96);
    for (index, payload) in corpus.iter().enumerate() {
        check(payload);
        // Les variantes d'un payload sur trois parmi ceux qui s'ouvrent
        // comme du texte, et d'un payload binaire sur seize.
        let opens_as_text = payload
            .first()
            .is_some_and(|byte| byte.is_ascii_graphic() || byte.is_ascii_whitespace());
        if index % if opens_as_text { 3 } else { 16 } != 0 {
            continue;
        }
        let step = payload.len().div_ceil(32).max(1);
        let mut mutated = payload.clone();
        for position in (0..payload.len()).step_by(step) {
            check(&payload[..position]);
            let original = payload[position];
            for value in [b'\r', b'\n', b' ', b':', b'S', 0x00, 0x80, original ^ 0x20] {
                mutated[position] = value;
                check(&mutated);
            }
            mutated[position] = original;
        }
        // Une ligne de preambule devant le payload, puis le debut d'une
        // banniere SSH, que la premiere ligne d'un payload texte complete.
        for prefix in [&b"motd\r\n"[..], b"SSH-2.0-", b"motd\r\nSSH-2.0-"] {
            let mut prefixed = prefix.to_vec();
            prefixed.extend_from_slice(payload);
            check(&prefixed);
        }
    }
    assert!(
        corpus.is_empty() || accepted.iter().all(|count| *count > 50),
        "{accepted:?} payloads acceptes"
    );
}

/// AMS (#290) : sur TCP 48898, l'en-tete AMS/TCP de 6 octets precede chaque
/// message ; la regle UDP 48899 lit l'en-tete AMS nu. Chaque transport n'a
/// que sa forme, Decode As compris.
#[test]
fn ams_reads_its_tcp_header_on_tcp_and_the_bare_header_on_udp() {
    // ADS Read Request construit a la main, lu « ADS Read (2) » par tshark.
    let ams_tcp = hex::decode(concat!(
        "00002c000000",
        "c0a8016401015303c0a801650101e880",
        "020004000c0000000000000007000000",
        "05f000000000000004000000"
    ))
    .expect("fixture");
    let bare = &ams_tcp[6..];
    let on = |protocol, port, payload| Transport {
        protocol,
        source_port: Some(33_000),
        destination_port: Some(port),
        payload: Some(payload),
        details: None,
    };
    let label = |transport: &Transport<'_>, decode_as: &[(u16, DecodeAsProtocol)]| {
        classify(transport, decode_as).map(|a| a.protocol.label())
    };

    assert_eq!(
        label(&on(TransportProtocol::Tcp, 48898, &ams_tcp), &[]),
        Some("AMS")
    );
    assert_ne!(
        label(&on(TransportProtocol::Tcp, 48898, bare), &[]),
        Some("AMS")
    );
    assert_eq!(
        label(&on(TransportProtocol::Udp, 48899, bare), &[]),
        Some("AMS")
    );
    assert_ne!(
        label(&on(TransportProtocol::Udp, 48899, &ams_tcp), &[]),
        Some("AMS")
    );

    let decode_as = [(50_000_u16, DecodeAsProtocol::Ams)];
    assert_eq!(
        label(&on(TransportProtocol::Tcp, 50_000, &ams_tcp), &decode_as),
        Some("AMS")
    );
    assert_ne!(
        label(&on(TransportProtocol::Tcp, 50_000, bare), &decode_as),
        Some("AMS")
    );
    assert_eq!(
        label(&on(TransportProtocol::Udp, 50_000, bare), &decode_as),
        Some("AMS")
    );
}

/// HSRP (#429) : sur UDP 1985 et 2029 ou sur un port declare, jamais
/// ailleurs ni sur TCP. Messages reels, ceux des tests de `hsrp.rs`.
#[test]
fn hsrp_is_named_on_its_ports_only() {
    use TransportProtocol::{Tcp, Udp};
    let label = |protocol: TransportProtocol,
                 port: u16,
                 payload: &[u8],
                 decode_as: &[(u16, DecodeAsProtocol)]| {
        let transport = Transport {
            protocol,
            source_port: Some(port),
            destination_port: Some(port),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, decode_as).map(|a| a.protocol.label())
    };
    for message in [
        "000102030ac80100636973636f000000c0a80001",
        "00030001000e0300000100026f000000",
        "01280200060400790014699e11410000006e00000bb800002710c0a87901abcdfe9e11410101001e7a79",
        "020400000001",
    ] {
        let payload = hex::decode(message).unwrap();
        for port in [1985, 2029] {
            assert_eq!(label(Udp, port, &payload, &[]), Some("HSRP"));
            assert_ne!(label(Tcp, port, &payload, &[]), Some("HSRP"));
        }
        assert_ne!(label(Udp, 1986, &payload, &[]), Some("HSRP"));
        let declared = [(1986, DecodeAsProtocol::Hsrp)];
        assert_eq!(label(Udp, 1986, &payload, &declared), Some("HSRP"));
        assert_ne!(label(Tcp, 1986, &payload, &declared), Some("HSRP"));

        // Un octet de trop : le port ne suffit pas.
        let longer = [payload.as_slice(), &[0]].concat();
        assert_ne!(label(Udp, 1985, &longer, &[]), Some("HSRP"));
    }
}

/// ONC RPC (#381) : un message par datagramme sur UDP 111 et 2049, des
/// fragments d'enregistrement sur TCP 111 et 2049, ou sur un port declare,
/// jamais ailleurs. Octets reels : l'appel au portmapper de 64 octets de
/// pcaps_exemple/protocols/oncrpc/ndpi_nfsv2.pcap, trame 1, et l'appel NFSv3
/// de 144 octets, marque comprise, de wireshark_getsetacl.cap, trame 1.
#[test]
fn oncrpc_is_named_on_its_ports_only() {
    use TransportProtocol::{Tcp, Udp};
    let label = |protocol: TransportProtocol,
                 source: u16,
                 destination: u16,
                 payload: &[u8],
                 decode_as: &[(u16, DecodeAsProtocol)]| {
        let transport = Transport {
            protocol,
            source_port: Some(source),
            destination_port: Some(destination),
            payload: Some(payload),
            details: None,
        };
        classify(&transport, decode_as).map(|a| a.protocol.label())
    };
    let message = hex::decode(concat!(
        "3841169f0000000000000002000186a0000000030000000300000000000000000000",
        "000000000000000186a50000000100000003756470000000000000000000",
    ))
    .expect("hexa valide");
    let record = hex::decode(concat!(
        "8000008c2a8d57520000000000000002000186a30000000300000004000000010000",
        "004802b007a70000000f7361686c626572672d6c6170746f7000000003e8000003e8",
        "000000090000000400000014000000180000002e00000069000000770000007a0000",
        "007b000003e8000000000000000000000014010006003643452cf67348ea92152c6c",
        "306413990000001f",
    ))
    .expect("hexa valide");

    for port in [111, 2049] {
        assert_eq!(label(Udp, 49152, port, &message, &[]), Some("ONC RPC"));
        assert_eq!(label(Udp, port, 49152, &message, &[]), Some("ONC RPC"));
        assert_eq!(label(Tcp, 49152, port, &record, &[]), Some("ONC RPC"));
        assert_eq!(label(Tcp, port, 49152, &record, &[]), Some("ONC RPC"));
    }
    // mountd, statd et lockd prennent un port que le portmapper annonce :
    // sans declaration, ils ne sont pas nommes.
    assert_eq!(label(Udp, 49152, 671, &message, &[]), Some("Unknown"));
    assert_eq!(label(Tcp, 49152, 671, &record, &[]), Some("Unknown"));

    // Chaque transport a sa forme : la marque de fragment n'existe que sur
    // TCP.
    assert_eq!(label(Udp, 49152, 2049, &record, &[]), Some("Unknown"));
    assert_eq!(label(Tcp, 49152, 2049, &message, &[]), Some("Unknown"));
    // Un segment peut couper un enregistrement une fois son en-tete lu, pas
    // un datagramme.
    assert_eq!(
        label(Tcp, 49152, 2049, &record[..120], &[]),
        Some("ONC RPC")
    );
    assert_eq!(
        label(Udp, 49152, 2049, &message[..36], &[]),
        Some("Unknown")
    );
    // Un segment de suite ne s'ouvre pas par une marque et un message.
    assert_eq!(
        label(Tcp, 49152, 2049, &record[120..], &[]),
        Some("Unknown")
    );

    // TCP coupe ou il veut : derriere un enregistrement entier, le debut
    // du suivant garde l'etiquette ; seul, il ne nomme rien, et une marque
    // entiere qui n'annonce aucun message refuse le segment.
    let with = |tail: &[u8]| [record.as_slice(), tail].concat();
    assert_eq!(
        label(Tcp, 49152, 2049, &with(&record[..10]), &[]),
        Some("ONC RPC")
    );
    assert_eq!(label(Tcp, 49152, 2049, &record[..10], &[]), Some("Unknown"));
    for mark in [[0, 0, 0, 0], [0x80, 0, 0, 19]] {
        assert_eq!(label(Tcp, 49152, 2049, &with(&mark), &[]), Some("Unknown"));
    }

    // Un autre port se declare, sur TCP comme sur UDP, chacun sous sa forme.
    let declared = [(671, DecodeAsProtocol::OncRpc)];
    assert_eq!(label(Udp, 49152, 671, &message, &declared), Some("ONC RPC"));
    assert_eq!(label(Tcp, 49152, 671, &record, &declared), Some("ONC RPC"));
    assert_eq!(label(Udp, 49152, 671, &record, &declared), Some("Unknown"));
    assert_eq!(label(Tcp, 49152, 671, &message, &declared), Some("Unknown"));
}

/// Les sondes des regles de la table, une fois chacune.
fn table_probes() -> Vec<ProbeId> {
    let mut probes: Vec<ProbeId> = Vec::new();
    for rule in RULES {
        if probes
            .iter()
            .all(|probe| *probe as u32 != rule.probe as u32)
        {
            probes.push(rule.probe);
        }
    }
    probes
}

/// Les valeurs d'un ensemble de premiers octets.
fn members(set: FirstBytes) -> Vec<u8> {
    (0..=u8::MAX).filter(|byte| set.contains(*byte)).collect()
}

/// L'index du prefiltre dit de chaque premier octet ce qu'en disent les
/// ensembles declares : une regle vaut la visite si sa sonde peut accepter
/// l'octet, ou si elle est terminale. Une regle terminale ecartee ne
/// rendrait plus `None` a son rang.
#[test]
fn first_byte_index_is_the_declared_sets_and_the_terminal_rules() {
    for protocol in [
        TransportProtocol::Tcp,
        TransportProtocol::Udp,
        TransportProtocol::Sctp,
    ] {
        let list = index::list_for(protocol);
        for first in 0..=u8::MAX {
            assert_eq!(
                list.worth_visiting(first),
                rule_set(list, |rule| {
                    rule.terminal_on_port || first_bytes(rule.probe).contains(first)
                }),
                "{protocol:?}, premier octet {first:#04x}"
            );
            assert_eq!(
                list.worth_visiting(first) & list.terminal,
                list.terminal,
                "{protocol:?}, premier octet {first:#04x}"
            );
        }
    }
    // Les ensembles ne sont pas tous pleins : un octet nul ecarte la
    // plupart des regles sans port de TCP et d'UDP, et aucun octet ne les
    // garde toutes.
    for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
        let list = index::list_for(protocol);
        let kept = |first| (list.worth_visiting(first) & list.portless).count_ones();
        assert!(kept(0x00) < 8, "{protocol:?} : {}", kept(0x00));
        assert!(
            (0..=u8::MAX).all(|first| kept(first) < list.portless.count_ones()),
            "{protocol:?}"
        );
    }
    // Une sonde de Decode As seul n'a pas d'ensemble : rien ne le lirait.
    let in_table: Vec<u32> = table_probes()
        .into_iter()
        .map(|probe| probe as u32)
        .collect();
    for protocol in DecodeAsProtocol::ALL {
        for transport in [TransportProtocol::Tcp, TransportProtocol::Udp] {
            let probe = protocol.rule(transport).2;
            assert!(
                in_table.contains(&(probe as u32)) || members(first_bytes(probe)).len() == 256,
                "{protocol:?} : ensemble declare pour une sonde hors table"
            );
        }
    }
}

/// Les payloads TCP et UDP des captures de `pcaps_exemple/`, les
/// `per_capture` premiers de chaque capture. Vide hors du depot : l'archive
/// publiee n'embarque pas le corpus.
fn corpus_payloads(per_capture: usize) -> Vec<Vec<u8>> {
    use pcap_file::pcap::PcapReader;
    use pcap_file::pcapng::{Block, PcapNgReader};
    use std::io::{Read, Seek};

    fn walk(directory: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for path in entries.flatten().map(|entry| entry.path()) {
            if path.is_dir() {
                walk(&path, files);
            } else {
                files.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pcaps_exemple"),
        &mut files,
    );
    files.sort();

    let mut payloads = Vec::new();
    for path in files {
        let Ok(mut file) = std::fs::File::open(&path) else {
            continue;
        };
        let mut magic = [0_u8; 4];
        if file.read_exact(&mut magic).is_err() || file.rewind().is_err() {
            continue;
        }
        let wanted = payloads.len().saturating_add(per_capture);
        // Garde le payload de la trame ; rend `false` quand la capture a
        // donne son compte.
        let mut keep = |link_type: crate::LinkType, frame: &[u8]| {
            let payload = crate::parse(link_type, frame)
                .ok()
                .and_then(|flow| flow.transport)
                .filter(|transport| {
                    matches!(
                        transport.protocol,
                        TransportProtocol::Tcp | TransportProtocol::Udp
                    )
                })
                .and_then(|transport| transport.payload)
                .filter(|payload| !payload.is_empty());
            if let Some(payload) = payload {
                payloads.push(payload.to_vec());
            }
            payloads.len() < wanted
        };
        let reader = std::io::BufReader::new(file);
        if magic == [0x0A, 0x0D, 0x0D, 0x0A] {
            let Ok(mut reader) = PcapNgReader::new(reader) else {
                continue;
            };
            // Le type de lien de chaque interface de la section courante.
            let mut link_types = Vec::new();
            while let Some(Ok(block)) = reader.next_block() {
                let more = match block {
                    Block::SectionHeader(_) => {
                        link_types.clear();
                        true
                    }
                    Block::InterfaceDescription(interface) => {
                        link_types.push(crate::LinkType::from(u32::from(interface.linktype)));
                        true
                    }
                    Block::EnhancedPacket(packet) => {
                        match link_types.get(packet.interface_id as usize) {
                            Some(link_type) => keep(*link_type, &packet.data),
                            None => false,
                        }
                    }
                    _ => true,
                };
                if !more {
                    break;
                }
            }
        } else if let Ok(mut reader) = PcapReader::new(reader) {
            let link_type = crate::LinkType::from(u32::from(reader.header().datalink));
            while let Some(Ok(packet)) = reader.next_raw_packet() {
                if !keep(link_type, &packet.data) {
                    break;
                }
            }
        }
    }
    payloads
}

/// Des payloads pour les sondes restreintes que les premieres trames des
/// captures n'exercent pas.
fn first_byte_fixtures() -> Vec<Vec<u8>> {
    [
        // Bitcoin : un `verack` mainnet, sans charge.
        "f9beb4d976657261636b000000000000000000005df6e0e2",
        // SLPv2 : un SrvRqst, trame du corpus.
        concat!(
            "0201000042200000003853d80002656e00000017736572766963653a64697265",
            "63746f72792d6167656e74000744454641554c54000000000002000000000000",
            "0000"
        ),
        // QUIC v1 a l'aveugle : un Initial, trame du corpus.
        concat!(
            "c5000000010008fdc28ad4630b64b00040161aa014d420c596c29668d4d2c299",
            "fa8ebf913aec7b6b"
        ),
    ]
    .into_iter()
    .map(|fixture| hex::decode(fixture).expect("fixture"))
    .collect()
}

/// Le filet des ensembles de `first_bytes` : pour chaque sonde restreinte de
/// la table, les payloads qu'elle accepte (ceux des captures de
/// `pcaps_exemple/`, et des payloads construits pour les sondes que le
/// corpus n'exerce pas) ne sont jamais acceptes avec un premier octet hors
/// de l'ensemble declare, quand cet octet prend chacune des 256 valeurs. Un
/// ensemble trop etroit changerait une etiquette en silence.
#[test]
fn first_byte_sets_hold_on_accepted_payloads() {
    let mut payloads = differential_payloads();
    payloads.extend(first_byte_fixtures());
    let built = payloads.len();
    payloads.extend(corpus_payloads(256));
    let with_corpus = payloads.len() > built;

    let narrowed: Vec<(ProbeId, FirstBytes)> = table_probes()
        .into_iter()
        .map(|probe| (probe, first_bytes(probe)))
        .filter(|(_, set)| members(*set).len() < 256)
        .collect();
    assert!(narrowed.len() > 40, "{} sondes restreintes", narrowed.len());

    // Par sonde : les premiers octets des payloads acceptes, et le nombre de
    // payloads dont les 256 variantes ont ete rejouees.
    let mut accepted = vec![[false; 256]; narrowed.len()];
    let mut explored = vec![0_u32; narrowed.len()];
    let mut rejected_outside_the_set = 0_u32;
    for payload in &payloads {
        let mut variant = payload.clone();
        for (index, (probe, set)) in narrowed.iter().enumerate() {
            if !run_probe(*probe, payload) {
                continue;
            }
            let original = payload[0];
            assert!(
                set.contains(original),
                "la sonde {} accepte le premier octet {original:#04x}, hors de son ensemble : {}",
                *probe as u32,
                hex::encode(payload)
            );
            // Un payload de plus n'apprend rien d'une sonde deja rejouee
            // sur ce premier octet : la borne garde le test court.
            if explored[index] >= 24 && accepted[index][usize::from(original)] {
                continue;
            }
            accepted[index][usize::from(original)] = true;
            explored[index] += 1;
            for first in 0..=u8::MAX {
                if set.contains(first) {
                    continue;
                }
                variant[0] = first;
                assert!(
                    !run_probe(*probe, &variant),
                    "la sonde {} accepte le premier octet {first:#04x}, hors de son ensemble : {}",
                    *probe as u32,
                    hex::encode(&variant)
                );
                rejected_outside_the_set += 1;
            }
            variant[0] = original;
        }
    }

    // Chaque sonde restreinte a ete exercee sur un payload qu'elle accepte.
    let unexercised: Vec<u32> = narrowed
        .iter()
        .zip(&explored)
        .filter(|(_, explored)| **explored == 0)
        .map(|((probe, _), _)| *probe as u32)
        .collect();
    if with_corpus {
        assert!(
            unexercised.is_empty(),
            "sondes sans payload accepte : {unexercised:?}"
        );
    }
    // Sans le corpus, les payloads construits en exercent encore une part.
    assert!(narrowed.len() - unexercised.len() > 15, "{unexercised:?}");
    assert!(
        rejected_outside_the_set > 3_000,
        "{rejected_outside_the_set}"
    );
}

/// Les ensembles sont prouves sous `PROVEN_BELOW` octets : au-dela, rien
/// n'est ecarte. Un StartupMessage PostgreSQL de 16 Mio s'ouvre par sa
/// longueur, `01 00 00 00`, et l'ensemble de la sonde ne contient pas 0x01.
#[test]
fn first_byte_filter_stops_at_the_proven_payload_size() {
    assert!(!first_bytes(ProbeId::Postgresql).contains(0x01));
    assert!(first_bytes(ProbeId::Postgresql).contains(0x00));

    let startup = |length: usize| {
        let mut payload = Vec::with_capacity(length);
        payload.extend_from_slice(&u32::try_from(length).expect("u32").to_be_bytes());
        payload.extend_from_slice(&196_608_u32.to_be_bytes());
        payload.extend_from_slice(b"user\0");
        payload.resize(length - 2, b'a');
        payload.extend_from_slice(&[0, 0]);
        payload
    };
    for (length, first) in [(PROVEN_BELOW - 1, 0x00), (PROVEN_BELOW, 0x01)] {
        let payload = startup(length);
        assert_eq!(payload[0], first);
        let transport = tcp_transport(&payload);
        let label = classify(&transport, &[]).map(|application| application.protocol.label());
        assert_eq!(label, Some("PostgreSQL"), "{length} octets");
        assert_eq!(
            classify(&transport, &[]),
            classify_by_scanning_the_table(&transport, &[]),
            "{length} octets"
        );
    }
}

/// Les ensembles de `first_bytes.rs` couvrent ce que le controle du premier
/// octet de chaque decodeur accepte, appele ici directement sur les 256
/// valeurs. Les deux tiers de ces ensembles sont des litteraux recopies : un
/// decodeur elargi sans le sien (un type de message de plus, une version)
/// echoue ici, avant de changer une etiquette en silence, alors que ses
/// propres tests, qui appellent `try_from` et non `classify`, restent verts.
#[test]
fn first_byte_sets_cover_what_the_decoder_checks_accept() {
    use crate::checks::application as checks;
    use crate::errors::application::hsrp::HsrpError;
    use crate::errors::application::java_rmi::JavaRmiError;
    use crate::errors::application::srvloc::SrvlocPacketParseError;
    use crate::parse::application::protocols;

    let any = |accepts: &dyn Fn(u8) -> bool| (u8::MIN..=u8::MAX).any(accepts);
    let covers = |check: &str, probes: &[ProbeId], accepts: &dyn Fn(u8) -> bool| {
        let mut accepted = 0;
        for byte in u8::MIN..=u8::MAX {
            if !accepts(byte) {
                continue;
            }
            accepted += 1;
            for probe in probes {
                assert!(
                    first_bytes(*probe).contains(byte),
                    "{check} accepte {byte:#04x}, hors de l'ensemble de la sonde {}",
                    *probe as usize
                );
            }
        }
        assert!(accepted > 0, "{check} n'accepte aucun octet");
    };

    covers("la version TPKT de S7Comm", &[ProbeId::S7Comm], &|byte| {
        checks::s7comm::validate_tpkt_version(byte).is_ok()
    });
    covers("l'en-tete TPKT de RDP", &[ProbeId::Rdp], &|byte| {
        checks::rdp::validate_tpkt_header(byte, 0).is_ok()
    });
    covers("les octets de depart DNP3", &[ProbeId::Dnp3], &|byte| {
        any(&|second| checks::dnp3::validate_start_bytes([byte, second]).is_ok())
    });
    covers(
        "le type de message OPC UA",
        &[ProbeId::Opcua, ProbeId::OpcuaBlind],
        &|byte| {
            any(&|second| {
                any(&|third| checks::opcua::extract_message_type([byte, second, third]).is_ok())
            })
        },
    );
    covers(
        "la commande EtherNet/IP",
        &[ProbeId::EthernetIp, ProbeId::EthernetIpTcp],
        &|byte| {
            any(&|high| {
                protocols::ethernet_ip::EtherNetIpCommand::try_from(u16::from_le_bytes([
                    byte, high,
                ]))
                .is_ok()
            })
        },
    );
    covers(
        "le type de message PostgreSQL",
        &[ProbeId::Postgresql, ProbeId::PostgresqlPort],
        &|byte| checks::postgresql::extract_message_type(byte).is_ok(),
    );
    covers("l'etiquette ASN.1 de SNMP", &[ProbeId::Snmp], &|byte| {
        checks::snmp::validate_tag("message", byte, checks::snmp::ASN1_SEQUENCE_TAG).is_ok()
    });
    covers("le type de contenu TLS", &[ProbeId::Tls], &|byte| {
        protocols::tls::TlsContentType::try_from(byte).is_ok()
    });
    covers(
        "le type de message Java RMI",
        &[ProbeId::JavaRmi],
        &|byte| {
            !matches!(
                protocols::java_rmi::JavaRmiPacket::try_from(&[byte][..]),
                Err(JavaRmiError::UnknownMessageType(_))
            )
        },
    );
    covers("le type et les drapeaux MQTT", &[ProbeId::Mqtt], &|byte| {
        checks::mqtt::parse_packet_type(byte)
            .and_then(|kind| checks::mqtt::validate_fixed_header_flags(kind, byte))
            .is_ok()
    });
    covers(
        "les drapeaux NTP",
        &[ProbeId::Ntp, ProbeId::NtpBlind],
        &|byte| checks::ntp::extract_flags(&byte).is_ok(),
    );
    covers("la magie Valmet DNA", &[ProbeId::ValmetDnaBlind], &|byte| {
        any(&|low| checks::valmet_dna::validate_magic(u16::from_be_bytes([byte, low])).is_ok())
    });
    covers("la categorie ASTERIX", &[ProbeId::Asterix], &|byte| {
        protocols::asterix::uap::uap_for(byte).is_some()
    });
    covers(
        "la version DIS",
        &[ProbeId::Dis, ProbeId::DisLenient],
        &|byte| checks::dis::extract_version(byte).is_ok(),
    );
    covers("le code RADIUS", &[ProbeId::Radius], &|byte| {
        checks::radius::validate_code(byte).is_ok()
    });
    covers("le type BVLC de BACnet", &[ProbeId::Bacnet], &|byte| {
        checks::bacnet::validate_bvlc_type(byte).is_ok()
    });
    covers("l'operation DHCP", &[ProbeId::Dhcp], &|byte| {
        checks::dhcp::validate_operation(byte).is_ok()
    });
    covers(
        "le premier octet d'un en-tete long QUIC",
        &[ProbeId::QuicLongHeader, ProbeId::QuicLongHeaderPort],
        &|byte| checks::quic::extract_first_byte(byte).is_ok(),
    );
    covers(
        "l'en-tete court QUIC",
        &[ProbeId::QuicShortHeader],
        &|byte| checks::quic::is_plausible_short_header(&[byte; 1500]),
    );
    covers(
        "les invariants de l'en-tete long QUIC",
        &[ProbeId::QuicLongHeaderPort],
        &|byte| {
            let mut datagram = [0; 64];
            datagram[0] = byte;
            datagram[1..5].copy_from_slice(&[0xfa, 0xce, 0xb0, 0x02]);
            checks::quic::is_invariant_long_header(&datagram)
        },
    );
    covers(
        "le type de message WireGuard",
        &[ProbeId::WireGuardBlind, ProbeId::WireGuardPort],
        &|byte| {
            (0..2048).any(|length| checks::wireguard::validate_message_length(byte, length).is_ok())
        },
    );
    covers("le type de message DHCPv6", &[ProbeId::Dhcpv6], &|byte| {
        checks::dhcpv6::validate_dhcpv6_message_type(byte).is_ok()
    });
    covers("l'octet de depart IEC 104", &[ProbeId::Iec104], &|byte| {
        checks::iec104::validate_start_byte(byte).is_ok()
    });
    covers(
        "le preambule STANAG 5066",
        &[ProbeId::Stanag5066],
        &|byte| any(&|second| checks::stanag5066::validate_preamble([byte, second]).is_ok()),
    );
    covers("le type de message NBSS", &[ProbeId::Nbss], &|byte| {
        checks::netbios::extract_nbss_message_type(byte).is_ok()
    });
    covers("le type de message NBDS", &[ProbeId::Nbds], &|byte| {
        checks::netbios::extract_nbds_message_type(byte).is_ok()
    });
    covers(
        "la version ou le premier TLV HSRP",
        &[ProbeId::Hsrp],
        &|byte| {
            !matches!(
                protocols::hsrp::HsrpPacket::try_from(&[byte, 0][..]),
                Err(HsrpError::UnexpectedFirstByte(_))
            )
        },
    );
    covers("la version SLP", &[ProbeId::Srvloc], &|byte| {
        !matches!(
            protocols::srvloc::SrvlocPacket::try_from(&[byte, 1, 0, 0, 0, 0, 0, 0][..]),
            Err(SrvlocPacketParseError::UnsupportedVersion(_))
        )
    });

    // Les gardes des sondes texte lisent plus d'un octet : chaque debut
    // qu'elles acceptent, l'initiale de chaque mot remplacee par les 256
    // valeurs.
    let starts = |accepts: &dyn Fn(&[u8]) -> bool, tails: &[&[u8]]| {
        let mut first = [false; 256];
        let mut payload = Vec::new();
        for byte in u8::MIN..=u8::MAX {
            for tail in tails {
                payload.clear();
                payload.push(byte);
                payload.extend_from_slice(tail);
                first[usize::from(byte)] |= accepts(&payload);
            }
        }
        first
    };
    // Et ce qui peut preceder ce debut : un, deux ou trois octets, les deux
    // derniers pris parmi les octets de continuation d'UTF-8 quand il y en a
    // trois (les blancs Unicode qu'un decodeur saute, le texte d'un
    // preambule).
    let leads = |accepts: &dyn Fn(&[u8]) -> bool, text: &[u8]| {
        let mut first = [false; 256];
        let mut payload = Vec::new();
        let mut try_lead = |lead: &[u8]| {
            payload.clear();
            payload.extend_from_slice(lead);
            payload.extend_from_slice(text);
            first[usize::from(lead[0])] |= accepts(&payload);
        };
        for byte in u8::MIN..=u8::MAX {
            try_lead(&[byte]);
            for second in u8::MIN..=u8::MAX {
                try_lead(&[byte, second]);
            }
            for second in 0x80..=0xbf {
                for third in 0x80..=0xbf {
                    try_lead(&[byte, second, third]);
                }
            }
        }
        first
    };
    let either = |a: [bool; 256], b: [bool; 256]| {
        move |byte: u8| a[usize::from(byte)] || b[usize::from(byte)]
    };

    let http_guard = |payload: &[u8]| {
        checks::http::may_start_request(payload) || checks::http::may_start_response(payload)
    };
    let request: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    covers(
        "la garde HTTP",
        &[ProbeId::Http],
        &either(
            starts(
                &http_guard,
                &[
                    b"ET / HTTP/1.1\r\n\r\n",
                    b"EAD / HTTP/1.1\r\n\r\n",
                    b"OST / HTTP/1.1\r\n\r\n",
                    b"UT / HTTP/1.1\r\n\r\n",
                    b"ELETE / HTTP/1.1\r\n\r\n",
                    b"ONNECT a:1 HTTP/1.1\r\n\r\n",
                    b"PTIONS * HTTP/1.1\r\n\r\n",
                    b"RACE / HTTP/1.1\r\n\r\n",
                    b"ATCH / HTTP/1.1\r\n\r\n",
                    b"TTP/1.1 200 OK\r\n\r\n",
                ],
            ),
            leads(&http_guard, request),
        ),
    );
    covers(
        "la garde SIP",
        &[ProbeId::Sip],
        &either(
            starts(
                &checks::sip::may_start_sip,
                &[
                    b"IP/2.0 200 OK\r\n",
                    b"NVITE sip:a SIP/2.0\r\n",
                    b"CK sip:a SIP/2.0\r\n",
                    b"PTIONS sip:a SIP/2.0\r\n",
                    b"YE sip:a SIP/2.0\r\n",
                    b"ANCEL sip:a SIP/2.0\r\n",
                    b"EGISTER sip:a SIP/2.0\r\n",
                    b"RACK sip:a SIP/2.0\r\n",
                    b"UBSCRIBE sip:a SIP/2.0\r\n",
                    b"OTIFY sip:a SIP/2.0\r\n",
                    b"UBLISH sip:a SIP/2.0\r\n",
                    b"NFO sip:a SIP/2.0\r\n",
                    b"EFER sip:a SIP/2.0\r\n",
                    b"ESSAGE sip:a SIP/2.0\r\n",
                    b"PDATE sip:a SIP/2.0\r\n",
                ],
            ),
            leads(&checks::sip::may_start_sip, b"INVITE sip:a SIP/2.0\r\n"),
        ),
    );
    let after_lines = |payload: &[u8]| checks::ssh::locate_ssh_identification(payload).is_ok();
    covers(
        "l'identification SSH apres d'autres lignes",
        &[ProbeId::SshAfterLines],
        &either(
            starts(&after_lines, &[b"SH-2.0-OpenSSH_9.6\r\n"]),
            leads(&after_lines, b"\r\nSSH-2.0-OpenSSH_9.6\r\n"),
        ),
    );
    for (family, probe, verbs) in [
        ("FTP", ProbeId::FtpUnambiguous, &FTP_ONLY_VERBS[..]),
        ("SMTP", ProbeId::SmtpUnambiguous, &SMTP_ONLY_VERBS[..]),
        ("NNTP", ProbeId::NntpUnambiguous, &NNTP_ONLY_VERBS[..]),
    ] {
        let tails: Vec<Vec<u8>> = verbs
            .iter()
            .map(|verb| [&verb.as_bytes()[1..], b" x\r\n"].concat())
            .collect();
        let tails: Vec<&[u8]> = tails.iter().map(Vec::as_slice).collect();
        let accepted = starts(&|payload: &[u8]| starts_with_one_of(payload, verbs), &tails);
        covers(&format!("un verbe propre a {family}"), &[probe], &|byte| {
            accepted[usize::from(byte)]
        });
    }
}

/// #405 : sept sondes ne construisent plus le paquet. Chacune partage son
/// parcours avec le decodeur public, et doit en rendre la decision pour
/// tout payload : ceux du corpus, leurs troncatures, leurs alterations d'un
/// octet et leurs repetitions. Les sondes Modbus aveugle et UMAS, plus
/// strictes que leur decodeur, sont comparees a leur ecriture d'avant #405.
#[test]
fn allocation_free_probes_agree_with_their_decoders() {
    use crate::parse::application::protocols::dis::DisPacket;
    use crate::parse::application::protocols::modbus_tcp::ModbusTcpPacket;
    use crate::parse::application::protocols::radius::RadiusPacket;
    use crate::parse::application::protocols::rdp::RdpPacket;
    use crate::parse::application::protocols::umas::UmasPacket;

    type Decision = fn(&[u8]) -> bool;
    let pairs: [(&str, Decision, Decision); 7] = [
        ("DIS strict", DisPacket::is_strict_match, |payload| {
            DisPacket::try_from(payload).is_ok()
        }),
        ("DIS tolerant", DisPacket::is_lenient_match, |payload| {
            DisPacket::try_from_lenient(payload).is_ok()
        }),
        ("RADIUS", RadiusPacket::is_match, |payload| {
            RadiusPacket::try_from(payload).is_ok()
        }),
        ("RDP", RdpPacket::is_match, |payload| {
            RdpPacket::try_from(payload).is_ok()
        }),
        ("Modbus/TCP", ModbusTcpPacket::is_tcp_match, |payload| {
            ModbusTcpPacket::try_from(payload).is_ok()
        }),
        (
            "Modbus/TCP aveugle",
            ModbusTcpPacket::is_blind_tcp_match,
            ModbusTcpPacket::is_blind_tcp_match_by_decoding,
        ),
        (
            "UMAS",
            UmasPacket::is_tcp_match,
            UmasPacket::is_tcp_match_by_decoding,
        ),
    ];
    // Par sonde : payloads acceptes et refuses.
    let mut seen = [(0_usize, 0_usize); 7];
    let mut check = |payload: &[u8]| -> bool {
        let mut any = false;
        for (index, (name, probe, decoder)) in pairs.iter().enumerate() {
            let decoded = decoder(payload);
            assert_eq!(probe(payload), decoded, "{name} : {payload:02x?}");
            if decoded {
                seen[index].0 += 1;
                any = true;
            } else {
                seen[index].1 += 1;
            }
        }
        any
    };

    check(&[]);
    let corpus = corpus_payloads(96);
    for (index, payload) in corpus.iter().enumerate() {
        // Les variantes de tout payload qu'une des sondes accepte, et d'un
        // autre sur vingt-neuf.
        if !check(payload) && index % 29 != 0 {
            continue;
        }
        let step = payload.len().div_ceil(48).max(1);
        let mut mutated = payload.clone();
        for position in (0..payload.len()).step_by(step) {
            check(&payload[..position]);
            let original = payload[position];
            for value in [
                original ^ 0x01,
                original ^ 0x80,
                0x00,
                0xff,
                original.wrapping_add(1),
            ] {
                mutated[position] = value;
                check(&mutated);
            }
            mutated[position] = original;
        }
        // Un octet de plus, puis le payload deux fois de suite.
        mutated.push(0);
        check(&mutated);
        mutated.pop();
        mutated.extend_from_slice(payload);
        check(&mutated);
    }
    if corpus.is_empty() {
        return;
    }
    // Le corpus est bien celui du depot, et chaque sonde a rendu ses deux
    // decisions (la moins exercee, Modbus aveugle, accepte 5 000 payloads).
    for ((name, ..), (accepted, refused)) in pairs.iter().zip(seen) {
        assert!(accepted > 4_000, "{name} : {accepted} payloads acceptes");
        assert!(refused > 100_000, "{name} : {refused} payloads refuses");
    }
}

/// #404 : la sonde S7Comm ne construit plus le paquet. Elle partage son
/// parcours avec `S7CommPacket::try_from` et doit en rendre la decision
/// pour tout payload : ceux du corpus (dont les captures de
/// `protocols/s7comm/`), leurs troncatures, leurs alterations d'un octet et
/// leurs repetitions.
#[test]
fn s7comm_probe_agrees_with_its_decoder() {
    use crate::parse::application::protocols::s7comm::S7CommPacket;

    let (mut accepted, mut refused) = (0_usize, 0_usize);
    let mut check = |payload: &[u8]| -> bool {
        let decoded = S7CommPacket::try_from(payload).is_ok();
        assert_eq!(
            S7CommPacket::is_tcp_match(payload),
            decoded,
            "{payload:02x?}"
        );
        if decoded {
            accepted += 1;
        } else {
            refused += 1;
        }
        decoded
    };

    check(&[]);
    let corpus = corpus_payloads(400);
    let mut frames = 0_usize;
    for (index, payload) in corpus.iter().enumerate() {
        // Les variantes de tout payload S7Comm, et d'un autre sur trente et
        // un. Chaque octet des 40 premiers, ou vivent TPKT, COTP, l'en-tete
        // S7 et le debut des parametres ; au-dela, des positions espacees.
        let decoded = check(payload);
        frames += usize::from(decoded);
        if !decoded && index % 31 != 0 {
            continue;
        }
        let step = payload.len().div_ceil(64).max(1);
        let mut mutated = payload.clone();
        let positions = (0..payload.len().min(40)).chain((40..payload.len()).step_by(step));
        for position in positions {
            check(&payload[..position]);
            let original = payload[position];
            for value in [
                original ^ 0x01,
                original ^ 0x80,
                0x00,
                0xff,
                original.wrapping_add(1),
                original.wrapping_sub(1),
            ] {
                mutated[position] = value;
                check(&mutated);
            }
            mutated[position] = original;
        }
        // Un octet de plus, puis le payload deux fois de suite.
        mutated.push(0);
        check(&mutated);
        mutated.pop();
        mutated.extend_from_slice(payload);
        check(&mutated);
    }
    if corpus.is_empty() {
        return;
    }
    // Le corpus est bien celui du depot, et les variantes exercent les deux
    // decisions.
    assert!(frames > 500, "{frames} trames S7Comm");
    assert!(accepted > 50_000, "{accepted} payloads acceptes");
    assert!(refused > 200_000, "{refused} payloads refuses");
}

/// #403 : les cinq sondes DNS ne construisent plus le message. Elles
/// valident les sections par les controles du decodeur, dans le meme ordre,
/// et doivent en rendre la decision pour tout payload : ceux du corpus,
/// leurs troncatures, leurs alterations d'un octet (dont les marques de
/// pointeur de compression), leurs repetitions, et les memes derriere un
/// prefixe de longueur TCP. La sonde aveugle, plus stricte que son
/// decodeur, est comparee a son ecriture d'avant #403.
#[test]
fn dns_probes_agree_with_their_decoders() {
    use crate::parse::application::protocols::dns::DnsPacket;

    type Decision = fn(&[u8]) -> bool;
    let pairs: [(&str, Decision, Decision); 5] = [
        ("DNS UDP", DnsPacket::is_udp_match, |payload| {
            DnsPacket::try_from(payload).is_ok()
        }),
        ("DNS TCP", DnsPacket::is_tcp_match, |payload| {
            DnsPacket::try_from_tcp(payload).is_ok()
        }),
        ("mDNS", DnsPacket::is_mdns_match, |payload| {
            DnsPacket::try_from_mdns(payload).is_ok()
        }),
        ("LLMNR", DnsPacket::is_llmnr_match, |payload| {
            DnsPacket::try_from_llmnr(payload).is_ok()
        }),
        (
            "DNS aveugle",
            DnsPacket::is_blind_udp_match,
            DnsPacket::is_blind_udp_match_by_decoding,
        ),
    ];
    // Par sonde : payloads acceptes et refuses.
    let mut seen = [(0_usize, 0_usize); 5];
    let mut check = |payload: &[u8]| -> bool {
        let mut any = false;
        for (index, (name, probe, decoder)) in pairs.iter().enumerate() {
            let decoded = decoder(payload);
            assert_eq!(probe(payload), decoded, "{name} : {payload:02x?}");
            if decoded {
                seen[index].0 += 1;
                any = true;
            } else {
                seen[index].1 += 1;
            }
        }
        any
    };

    check(&[]);
    let corpus = corpus_payloads(96);
    for (index, payload) in corpus.iter().enumerate() {
        // Le meme message derriere le prefixe de longueur de TCP.
        let mut framed = u16::try_from(payload.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes()
            .to_vec();
        framed.extend_from_slice(payload);
        // Les variantes de tout payload qu'une des sondes accepte, et d'un
        // autre sur vingt-trois.
        if !(check(payload) | check(&framed)) && index % 23 != 0 {
            continue;
        }
        for bytes in [payload, &framed] {
            // Chaque octet des 96 premiers (en-tete, question, premiers
            // enregistrements), puis des positions espacees.
            let step = bytes.len().div_ceil(48).max(1);
            let positions = (0..bytes.len().min(96)).chain((96..bytes.len()).step_by(step));
            let mut mutated = bytes.clone();
            for position in positions {
                check(&bytes[..position]);
                let original = bytes[position];
                for value in [
                    original ^ 0x01,
                    original ^ 0x80,
                    0x00,
                    0xff,
                    original.wrapping_add(1),
                    // Un pointeur de compression, vers l'en-tete puis vers
                    // lui-meme ou plus loin.
                    0xc0,
                    0x0c,
                ] {
                    mutated[position] = value;
                    check(&mutated);
                }
                mutated[position] = original;
            }
            // Un octet de plus, puis le payload deux fois de suite.
            mutated.push(0);
            check(&mutated);
            mutated.pop();
            mutated.extend_from_slice(bytes);
            check(&mutated);
        }
    }
    if corpus.is_empty() {
        return;
    }
    // Le corpus est bien celui du depot, et chaque sonde a rendu ses deux
    // decisions (la moins exercee, la sonde aveugle, accepte 72 999
    // payloads).
    for ((name, ..), (accepted, refused)) in pairs.iter().zip(seen) {
        assert!(accepted > 50_000, "{name} : {accepted} payloads acceptes");
        assert!(refused > 500_000, "{name} : {refused} payloads refuses");
    }
}

/// #405, suite : les sondes IKE, NBNS et RTPS ne construisent plus le
/// paquet. Chacune partage son parcours avec le decodeur public et doit en
/// rendre la decision pour tout payload : ceux du corpus, nus et derriere
/// le marqueur non-ESP d'UDP 4500, leurs troncatures, leurs alterations
/// d'un octet et leurs repetitions.
#[test]
fn ike_nbns_rtps_probes_agree_with_their_decoders() {
    use crate::parse::application::protocols::ike::IkePacket;
    use crate::parse::application::protocols::netbios::NbnsPacket;
    use crate::parse::application::protocols::rtps::RtpsPacket;

    type Decision = fn(&[u8]) -> bool;
    let pairs: [(&str, Decision, Decision); 3] = [
        (
            "IKE",
            |payload| IkePacket::is_udp_match(payload),
            |payload| IkePacket::from_udp(payload).is_ok(),
        ),
        ("NBNS", NbnsPacket::is_match, |payload| {
            NbnsPacket::try_from(payload).is_ok()
        }),
        (
            "RTPS",
            |payload| RtpsPacket::is_datagram_match(payload),
            |payload| {
                !payload.is_empty() && RtpsPacket::messages(payload).all(|message| message.is_ok())
            },
        ),
    ];
    // Par sonde : payloads acceptes et refuses.
    let mut seen = [(0_usize, 0_usize); 3];
    let mut check = |payload: &[u8]| -> bool {
        let mut any = false;
        for (index, (name, probe, decoder)) in pairs.iter().enumerate() {
            let decoded = decoder(payload);
            assert_eq!(probe(payload), decoded, "{name} : {payload:02x?}");
            if decoded {
                seen[index].0 += 1;
                any = true;
            } else {
                seen[index].1 += 1;
            }
        }
        any
    };

    check(&[]);
    check(&[0; 4]);
    let corpus = corpus_payloads(96);
    for (index, payload) in corpus.iter().enumerate() {
        // Les variantes de tout payload qu'une des sondes accepte, et d'un
        // autre sur vingt-neuf.
        if !check(payload) && index % 29 != 0 {
            continue;
        }
        // Derriere le marqueur non-ESP (RFC 3948 §2.2), que seul IKE lit.
        let mut marked = vec![0_u8; 4];
        marked.extend_from_slice(payload);
        check(&marked);
        check(&marked[..marked.len() - 1]);

        let step = payload.len().div_ceil(48).max(1);
        let mut mutated = payload.clone();
        for position in (0..payload.len()).step_by(step) {
            check(&payload[..position]);
            let original = payload[position];
            for value in [
                original ^ 0x01,
                original ^ 0x80,
                0x00,
                0xff,
                original.wrapping_add(1),
            ] {
                mutated[position] = value;
                check(&mutated);
            }
            mutated[position] = original;
        }
        // Un octet de plus, puis le payload deux fois de suite.
        mutated.push(0);
        check(&mutated);
        mutated.pop();
        mutated.extend_from_slice(payload);
        check(&mutated);
    }
    if corpus.is_empty() {
        return;
    }
    // Le corpus est bien celui du depot, et chaque sonde a rendu ses deux
    // decisions (la moins exercee, NBNS, accepte 4 772 payloads).
    for ((name, ..), (accepted, refused)) in pairs.iter().zip(seen) {
        assert!(accepted > 4_000, "{name} : {accepted} payloads acceptes");
        assert!(refused > 100_000, "{name} : {refused} payloads refuses");
    }
}

/// #405, suite : les sondes IEC 104 et SNMP ne gardent plus ce qu'elles
/// valident. Chacune suit le parcours de son decodeur public, en mode
/// « jeter », et doit en rendre la decision pour tout payload : ceux du
/// corpus, leurs troncatures, leurs alterations d'un octet et leurs
/// repetitions.
#[test]
fn iec104_snmp_probes_agree_with_their_decoders() {
    use crate::parse::application::protocols::iec104::Iec104Packet;
    use crate::parse::application::protocols::snmp::SnmpPacket;

    type Decision = fn(&[u8]) -> bool;
    let pairs: [(&str, Decision, Decision); 2] = [
        ("IEC 104", Iec104Packet::is_match, |payload| {
            Iec104Packet::try_from(payload).is_ok()
        }),
        ("SNMP", SnmpPacket::is_match, |payload| {
            SnmpPacket::try_from(payload).is_ok()
        }),
    ];
    // Par sonde : payloads acceptes et refuses.
    let mut seen = [(0_usize, 0_usize); 2];
    let mut check = |payload: &[u8]| -> bool {
        let mut any = false;
        for (index, (name, probe, decoder)) in pairs.iter().enumerate() {
            let decoded = decoder(payload);
            assert_eq!(probe(payload), decoded, "{name} : {payload:02x?}");
            if decoded {
                seen[index].0 += 1;
                any = true;
            } else {
                seen[index].1 += 1;
            }
        }
        any
    };

    check(&[]);
    let corpus = corpus_payloads(96);
    for (index, payload) in corpus.iter().enumerate() {
        // Les variantes de tout payload qu'une des sondes accepte, et d'un
        // autre sur vingt-neuf. Chaque octet des 48 premiers, ou vivent les
        // APCI, l'en-tete d'ASDU et les premiers TLV de SNMP ; au-dela, des
        // positions espacees.
        if !check(payload) && index % 29 != 0 {
            continue;
        }
        let step = payload.len().div_ceil(48).max(1);
        let mut mutated = payload.clone();
        let positions = (0..payload.len().min(48)).chain((48..payload.len()).step_by(step));
        for position in positions {
            check(&payload[..position]);
            let original = payload[position];
            for value in [
                original ^ 0x01,
                original ^ 0x80,
                0x00,
                0xff,
                original.wrapping_add(1),
                original.wrapping_sub(1),
            ] {
                mutated[position] = value;
                check(&mutated);
            }
            mutated[position] = original;
        }
        // Un octet de plus, puis le payload deux fois de suite.
        mutated.push(0);
        check(&mutated);
        mutated.pop();
        mutated.extend_from_slice(payload);
        check(&mutated);
    }
    if corpus.is_empty() {
        return;
    }
    // Le corpus est bien celui du depot, et chaque sonde a rendu ses deux
    // decisions (SNMP, que la moindre alteration d'un TLV refuse, accepte
    // 1 608 payloads).
    for ((name, ..), (accepted, refused)) in pairs.iter().zip(seen) {
        assert!(accepted > 1_000, "{name} : {accepted} payloads acceptes");
        assert!(refused > 100_000, "{name} : {refused} payloads refuses");
    }
}

/// #405, suite : les deux sondes PostgreSQL ne construisent plus le paquet.
/// Elles suivent le parcours du decodeur et n'en retiennent que leur
/// verdict ; chacune doit rendre la decision de son ecriture d'avant, sur
/// le paquet decode, pour tout payload : ceux du corpus, leurs troncatures,
/// leurs alterations d'un octet et leurs repetitions.
#[test]
fn postgresql_probes_agree_with_their_decoder() {
    use crate::parse::application::protocols::postgresql::{
        is_likely_postgresql_payload, is_likely_postgresql_payload_by_decoding,
        is_plausible_postgresql_payload, is_plausible_postgresql_payload_by_decoding,
    };

    type Decision = fn(&[u8]) -> bool;
    let pairs: [(&str, Decision, Decision); 2] = [
        (
            "PostgreSQL aveugle",
            is_likely_postgresql_payload,
            is_likely_postgresql_payload_by_decoding,
        ),
        (
            "PostgreSQL sur son port",
            is_plausible_postgresql_payload,
            is_plausible_postgresql_payload_by_decoding,
        ),
    ];
    // Par sonde : payloads acceptes et refuses.
    let mut seen = [(0_usize, 0_usize); 2];
    let mut check = |payload: &[u8]| -> bool {
        let mut any = false;
        for (index, (name, probe, decoder)) in pairs.iter().enumerate() {
            let decoded = decoder(payload);
            assert_eq!(probe(payload), decoded, "{name} : {payload:02x?}");
            if decoded {
                seen[index].0 += 1;
                any = true;
            } else {
                seen[index].1 += 1;
            }
        }
        any
    };

    check(&[]);
    // La reponse d'un octet a SSLRequest, et un octet qui n'en est pas une.
    check(b"S");
    check(b"N");
    check(b"X");
    let corpus = corpus_payloads(96);
    for (index, payload) in corpus.iter().enumerate() {
        // Les variantes de tout payload qu'une des sondes accepte, et d'un
        // autre sur vingt-neuf. Chaque octet des 48 premiers, ou vivent le
        // type, la longueur et le debut du premier message ; au-dela, des
        // positions espacees.
        if !check(payload) && index % 29 != 0 {
            continue;
        }
        let step = payload.len().div_ceil(48).max(1);
        let mut mutated = payload.clone();
        let positions = (0..payload.len().min(48)).chain((48..payload.len()).step_by(step));
        for position in positions {
            check(&payload[..position]);
            let original = payload[position];
            for value in [
                original ^ 0x01,
                original ^ 0x80,
                0x00,
                0xff,
                original.wrapping_add(1),
                original.wrapping_sub(1),
            ] {
                mutated[position] = value;
                check(&mutated);
            }
            mutated[position] = original;
        }
        // Un octet de plus, puis le payload deux fois de suite.
        mutated.push(0);
        check(&mutated);
        mutated.pop();
        mutated.extend_from_slice(payload);
        check(&mutated);
    }
    if corpus.is_empty() {
        return;
    }
    // Le corpus est bien celui du depot, et chaque sonde a rendu ses deux
    // decisions.
    for ((name, ..), (accepted, refused)) in pairs.iter().zip(seen) {
        assert!(accepted > 15_000, "{name} : {accepted} payloads acceptes");
        assert!(refused > 100_000, "{name} : {refused} payloads refuses");
    }
}

/// #404, suite : la sonde COTP sous TPKT ne garde plus les parametres des
/// en-tetes. Elle suit le decodage de `CotpHeader::from_bytes`, avec une
/// empreinte a la place du `Vec`, et doit rendre la decision de
/// `cotp_from_tpkt`, qui construit l'en-tete, pour tout payload : ceux du
/// corpus, leurs troncatures, leurs alterations d'un octet et leurs
/// repetitions.
#[test]
fn cotp_probe_agrees_with_its_decoder() {
    use crate::parse::application::protocols::cotp::{cotp_from_tpkt, is_tpkt_match};

    let (mut accepted, mut refused) = (0_usize, 0_usize);
    let mut check = |payload: &[u8]| -> bool {
        let decoded = cotp_from_tpkt(payload).is_some();
        assert_eq!(is_tpkt_match(payload), decoded, "{payload:02x?}");
        if decoded {
            accepted += 1;
        } else {
            refused += 1;
        }
        decoded
    };

    check(&[]);
    let corpus = corpus_payloads(400);
    let mut frames = 0_usize;
    for (index, payload) in corpus.iter().enumerate() {
        // Les variantes de tout payload COTP, et d'un autre sur trente et
        // un. Chaque octet des 48 premiers, ou vivent TPKT, l'en-tete COTP
        // et les parametres d'un CR ou d'un CC, avec toutes les valeurs de
        // l'octet sur les 12 premiers (longueur, type de TPDU, classe, codes
        // de parametre) ; au-dela, des positions espacees.
        let decoded = check(payload);
        frames += usize::from(decoded);
        if !decoded && index % 31 != 0 {
            continue;
        }
        let step = payload.len().div_ceil(64).max(1);
        let mut mutated = payload.clone();
        let positions = (0..payload.len().min(48)).chain((48..payload.len()).step_by(step));
        for position in positions {
            check(&payload[..position]);
            let original = payload[position];
            if decoded && position < 12 {
                for value in 0..=u8::MAX {
                    mutated[position] = value;
                    check(&mutated);
                }
            } else {
                for value in [
                    original ^ 0x01,
                    original ^ 0x80,
                    0x00,
                    0xff,
                    original.wrapping_add(1),
                    original.wrapping_sub(1),
                ] {
                    mutated[position] = value;
                    check(&mutated);
                }
            }
            mutated[position] = original;
        }
        // Un octet de plus, puis le payload deux fois de suite.
        mutated.push(0);
        check(&mutated);
        mutated.pop();
        mutated.extend_from_slice(payload);
        check(&mutated);
    }
    if corpus.is_empty() {
        return;
    }
    // Le corpus est bien celui du depot, et les variantes exercent les deux
    // decisions.
    assert!(frames > 500, "{frames} trames COTP");
    assert!(accepted > 500_000, "{accepted} payloads acceptes");
    assert!(refused > 1_000_000, "{refused} payloads refuses");
}

/// #405, suite : la sonde DNP3 ne recopie plus les donnees utilisateur et
/// ne garde plus les trames. Elle applique les controles du decodeur
/// (en-tete de liaison, CRC de chaque bloc, en-tete applicatif) et doit en
/// rendre la decision pour tout payload : ceux du corpus, leurs
/// troncatures, leurs alterations d'un octet et leurs repetitions.
#[test]
fn dnp3_probe_agrees_with_its_decoder() {
    use crate::parse::application::protocols::dnp3::Dnp3Packet;

    let (mut accepted, mut refused) = (0_usize, 0_usize);
    let mut check = |payload: &[u8]| -> bool {
        let decoded = Dnp3Packet::try_from(payload).is_ok();
        assert_eq!(Dnp3Packet::is_match(payload), decoded, "{payload:02x?}");
        if decoded {
            accepted += 1;
        } else {
            refused += 1;
        }
        decoded
    };

    check(&[]);
    let corpus = corpus_payloads(400);
    let mut frames = 0_usize;
    for (index, payload) in corpus.iter().enumerate() {
        let decoded = check(payload);
        frames += usize::from(decoded);
        if !decoded && index % 31 != 0 {
            continue;
        }
        // Toute alteration casse un CRC : la sonde et le decodeur doivent
        // refuser ensemble. Les troncatures, elles, tombent parfois sur une
        // frontiere de trame et restent du DNP3.
        let step = payload.len().div_ceil(64).max(1);
        let mut mutated = payload.clone();
        let positions = (0..payload.len().min(48)).chain((48..payload.len()).step_by(step));
        for position in positions {
            check(&payload[..position]);
            let original = payload[position];
            for value in [
                original ^ 0x01,
                original ^ 0x80,
                0x00,
                0xff,
                original.wrapping_add(1),
                original.wrapping_sub(1),
            ] {
                mutated[position] = value;
                check(&mutated);
            }
            mutated[position] = original;
        }
        // Un octet de plus, puis le payload deux fois de suite.
        mutated.push(0);
        check(&mutated);
        mutated.pop();
        mutated.extend_from_slice(payload);
        check(&mutated);
    }
    if corpus.is_empty() {
        return;
    }
    // Le corpus est bien celui du depot.
    assert!(frames > 150, "{frames} trames DNP3");
    let mut synthetic = 0_usize;

    // Octets synthetiques, CRC justes : une alteration du corpus casse un
    // CRC avant d'atteindre l'en-tete applicatif. Ici chaque trame passe la
    // liaison, et c'est l'en-tete applicatif qui decide : toutes les
    // longueurs de donnees utilisateur de 0 a 20, un octet de transport avec
    // et sans FIR, et les 256 codes de fonction, requetes et reponses.
    use crate::checks::application::dnp3::crc16;
    for user_len in 0..=20_u8 {
        for transport in [0x00, 0x40, 0x80, 0xc0, 0xff] {
            for function_code in 0..=u8::MAX {
                let mut user_data = vec![transport, 0xc0, function_code, 0x00, 0x00];
                user_data.resize(usize::from(user_len).max(5), 0x01);
                user_data.truncate(usize::from(user_len));
                let mut frame = vec![0x05, 0x64, 5 + user_len, 0x44, 0x01, 0x00, 0x02, 0x00];
                frame.extend(crc16(&frame).to_le_bytes());
                for block in user_data.chunks(16) {
                    frame.extend_from_slice(block);
                    frame.extend(crc16(block).to_le_bytes());
                }
                synthetic += usize::from(check(&frame));
            }
        }
    }
    assert!(accepted > 3_000, "{accepted} payloads acceptes");
    assert!(
        synthetic > 10_000,
        "{synthetic} trames synthetiques acceptees"
    );
    assert!(refused > 200_000, "{refused} payloads refuses");
}
