// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! Snapshot de classification applicative sur le corpus reel (audit 8.1.0
//! §5.3, prerequis a toute refonte du dispatch L7) : l'histogramme
//! {etiquette -> nombre de flux} sur `pcaps_exemple/protocols/` (hors
//! `s7comm/`, couvert par sa propre regression, selection < 2 Mo) est fige.
//!
//! Une regression de classification — un protocole qui cesse d'etre reconnu,
//! un faux positif qui apparait — casse ce test avec un diff lisible. Toute
//! evolution volontaire du dispatch doit mettre a jour l'attendu **dans le
//! meme commit**, avec sa justification.

use std::collections::BTreeMap;
use std::path::Path;

use packet_parser::parse;

mod common;
use common::{FileRead, collect_capture_files, read_capture};

/// Etiquette d'un flux : son protocole applicatif, ou un marqueur explicite.
const NO_APPLICATION: &str = "(sans application)";
const LINK_ERROR: &str = "(erreur L2)";

fn classification_histogram() -> BTreeMap<String, usize> {
    let protocol_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("pcaps_exemple")
        .join("protocols");
    let mut captures = Vec::new();
    collect_capture_files(protocol_dir.as_path(), &mut captures);
    captures.sort();
    assert!(!captures.is_empty(), "corpus introuvable");

    let mut histogram: BTreeMap<String, usize> = BTreeMap::new();
    for path in &captures {
        let FileRead::Frames { frames, .. } = read_capture(path) else {
            continue;
        };
        for (link_type, data) in &frames {
            let Ok(flow) = parse(*link_type, data) else {
                *histogram.entry(LINK_ERROR.to_string()).or_default() += 1;
                continue;
            };
            for flattened in flow.flatten() {
                let label = flattened
                    .application
                    .as_ref()
                    .map_or(NO_APPLICATION, |application| application.protocol.label());
                *histogram.entry(label.to_string()).or_default() += 1;
            }
        }
    }
    histogram
}

#[test]
fn application_classification_histogram_is_frozen() {
    let actual = classification_histogram();

    // Fige le 2026-08-19 sur 58 captures (2 893 trames), avant la refonte du
    // dispatch L7 en table declarative. Les 42 « erreur L2 » sont les trames
    // de mqtt_packets_MosquittoLinux.pcap et consorts au LINKTYPE non
    // supporte, deja comptees par la regression s7comm.
    //
    // Evolutions volontaires (meme jour) :
    // - DNS 102 -> 104 : correction NXDOMAIN — l'exigence aa=1 sur rcode 3
    //   rejetait les reponses des resolveurs recursifs
    //   (dns_query_nonexistent.pcapng#2, dns_lab.pcapng#18) ;
    // - NTP 4 -> 0, TLS 584 -> 587, Unknown 419 -> 418 : gardes de transport
    //   sur les sondes aveugles. Les quatre « NTP » etaient des faux positifs
    //   sur du TCP (dont trois Encrypted Alerts TLS de dump.pcapng, 0x15 lu
    //   comme LI/VN/mode) — le corpus n'a aucune vraie capture NTP
    //   (protocols/ntp/ ne contient qu'un .gitkeep).
    //
    // 2026-08-20 (issue #57) : ajout de protocols/ethernet_ip/ (3 captures
    // ITI/ICS-Security-Tools, 13 trames). Les 4 trames EtherNet/IP reelles
    // (ListIdentity requete/reponse, SendRRData, SendUnitData) creent
    // l'entree "EtherNet/IP" ; les 9 trames restantes d'enip_test.pcap sont
    // du handshake/teardown TCP sans payload -> "(sans application)"
    // 1233 -> 1242.
    //
    // 2026-08-20 (issue #5) : ajout de protocols/openvpn/ (2 samples publics
    // de la wiki Wireshark, 878 trames, session tls-auth sur UDP puis TCP
    // 1194). Le module openvpn n'etant pas encore cable dans le dispatch,
    // aucune etiquette OpenVPN : les 766 trames portant un message OpenVPN
    // sortent "Unknown" (439 datagrammes UDP + 327 segments TCP a payload,
    // comptes par `tshark -Y openvpn` moins la trame ICMP ci-dessous) ;
    // les 112 restantes n'ont pas de L7 (111 segments TCP purs
    // handshake/ACK sans payload, plus la trame UDP 440 — un ICMP port
    // unreachable qui embarque l'extrait du datagramme OpenVPN, que tshark
    // compte "openvpn" mais que la crate classe ICMP). "(sans application)"
    // 1242 -> 1354, "Unknown" 418 -> 1184. Au cablage du port 1194, ces 766
    // "Unknown" deviendront l'entree "OpenVPN".
    //
    // 2026-08-20 (issue #58) : ajout de protocols/giop/corba.pcap (corpus de
    // tests nDPI, 28 trames, verifie avec tshark 4.6.6). Les 3 messages GIOP
    // qui tiennent dans leur segment TCP (trames 4, 6, 12 : Request "echo" et
    // deux Reply) creent l'entree "GIOP" ; 9 trames TCP sans payload
    // (handshake/ACK) vont en "(sans application)" ; les 16 restantes sortent
    // "Unknown" (+16, 1184 -> 1200) : 10 datagrammes UDP MIOP (le dispatch ne
    // sonde GIOP que sur TCP), 5 segments d'un Request/Reply GIOP deborde de
    // son segment (s=4152/4017, tronque par la segmentation TCP) et 1 message
    // ZIOP (GIOP compresse, magic "ZIOP", hors perimetre).
    //
    // Constate lors du meme gel (travaux concurrents deja presents dans
    // l'arbre, hors issue #58) :
    // - les 5 trames de protocols/ftp/ sortent desormais en flux aplatis
    //   "IP-in-IP" (externe) + "FTP" (interne), soit +5 "FTP", +5 "IP-in-IP"
    //   et -5 "(sans application)" (1354 + 9 - 5 = 1358) ;
    // - le cablage OpenVPN (issue #5) est arrive : les 766 trames OpenVPN
    //   annoncees ci-dessus quittent "Unknown" pour l'entree "OpenVPN"
    //   (1184 + 16 - 766 = 434).
    //
    // 2026-09-19 (epic #76, GIOP complet) : dix captures rejoignent
    // protocols/giop/ — trois pieces jointes du tracker Wireshark et sept
    // captures du labo omniORB (voir SOURCE.md), 372 trames recoupees avec
    // tshark 4.6.6 :
    // - "GIOP" 3 -> 123 : +119 messages des nouvelles captures, et +1 pour la
    //   trame 8 de corba.pcap — le premier segment d'un message qui deborde
    //   de son segment TCP est desormais accepte et marque `truncated` au
    //   lieu d'etre rejete (elle quitte "Unknown") ;
    // - "HTTP" 62 -> 72 : les 10 `GET /PM.LTEOMS-...` de la capture #11616
    //   (`http.request` en compte 10) ;
    // - "(sans application)" 1358 -> 1566 : +208 segments TCP sans payload
    //   (`tcp.len==0` : 133+2+5+9+10+11+11+11+8+8) ;
    // - "Unknown" 434 -> 468 : +35 segments de continuation (suite d'un
    //   message GIOP ou d'une reponse HTTP, sans magic : non reconnaissables
    //   sans etat), -1 pour la trame 8 de corba.pcap.
    //
    // 2026-09-20 (issue #10, UMAS) : +1 capture protocols/umas/umas.pcap
    // (corpus nDPI, 191 trames Ethernet/IPv4/TCP), et le code fonction
    // Modbus 0x5A reconnu comme UMAS :
    // - "UMAS" 0 -> 181 : les 180 trames 0x5A de la nouvelle capture, plus
    //   la trame 229 de protocols/modbus/MODBUS-TestDataPart2.pcap, une
    //   requete UMAS adressee a un automate qui la refuse (sa reponse, code
    //   fonction 0xDA, est une exception Modbus et reste ModbusTCP) ;
    // - "ModbusTCP" 383 -> 382 : cette seule trame change d'etiquette ;
    // - "(sans application)" 1566 -> 1577 : les 11 trames TCP sans payload
    //   de la nouvelle capture.
    //
    // 2026-09-20 (issue #95, LINKTYPE_NULL) : +1 capture
    // protocols/opcua/opcua_loopback.pcap (corpus nDPI, 381 trames en
    // encapsulation loopback BSD), que le decodeur de liaison rend enfin
    // lisible — elles echouaient toutes en UnsupportedLinkType :
    // - "OPC UA" 0 -> 187 : parite exacte avec `tshark -Y opcua` ;
    // - "(sans application)" 1577 -> 1771 : les 194 trames TCP sans payload
    //   de la capture, ce que tshark compte aussi.
    // "(erreur L2)" ne bouge pas : aucune de ces trames n'echoue au L2.
    //
    // 2026-09-30 (ASTERIX) : +2 captures dans protocols/asterix/ —
    // cat048_multicast.pcap (203 datagrammes CAT 048 sur UDP 8611/8612,
    // capture du mainteneur anonymisee) et cat_034_048.pcap (100
    // datagrammes CAT 034 + 048, echantillon CroatiaControlLtd/asterix,
    // GPL-2.0), voir SOURCE.md. La sonde structurelle etiquette
    // exactement ces 303 trames (`tshark -Y asterix` en compte autant) :
    // - "ASTERIX" 0 -> 303 ;
    // - rien d'autre ne bouge : aucune trame du reste du corpus ne passe la
    //   sonde (tous les data blocks d'une categorie connue, records
    //   decoupes selon l'UAP jusqu'au dernier octet), et aucune trame
    //   ASTERIX n'etait volee par une sonde precedente.
    //
    // 2026-10-08 (lot defense, epopee #125) : +34 captures, 57 190 trames —
    // 6 dans protocols/asterix/, puis rtps/, ptp/, stanag5066/, dis/ et
    // ipsec/ (voir le SOURCE.md de chaque dossier et
    // docs/protocoles-defense.md). Aucun decodeur ne change : ces captures
    // attendent leurs issues (#119 a #124), et l'histogramme fige ce que la
    // crate en fait aujourd'hui, recoupe avec tshark 4.6.6 :
    // - "ASTERIX" 303 -> 13 739 : +11 881 datagrammes de
    //   wireshark_8579_radardata.pcap, exactement ceux qui ne portent que du
    //   CAT 034/048 (tshark en compte autant), et +1 555 datagrammes CAT 021
    //   de wireshark_9953_cat021023.pcap ;
    // - "Unknown" 468 -> 42 276 (+41 808) : 36 353 trames de radardata.pcap,
    //   dont ses 30 047 datagrammes ASTERIX qui portent une categorie non
    //   decodee (001, 002, 008, 062, 063, 065 — #119) ; 721 datagrammes
    //   ASTERIX des autres nouvelles captures (CAT 023/247, 062/065, 008) ;
    //   et les 4 734 trames a payload des cinq nouveaux dossiers, qu'aucune
    //   regle ne reconnait encore (RTPS 231, PTP sur UDP 3 221, STANAG 5066
    //   39, DIS 393, IKE/ESP 850) ;
    // - "(sans application)" 1 771 -> 3 618 (+1 847) : 1 530 fragments IPv4,
    //   92 IGMP et 45 trames hors IPv4 (LOOP, DTP, CDP, HP, ARP, ICMPv6) de
    //   radardata.pcap ; 107 trames PTP en couche 2 (EtherType 0x88F7, nomme
    //   mais pas decode) ; 8 ESP natifs ; 16 fragments IPv4 de
    //   RTPS_Discovery.pcapng ; 47 segments TCP sans payload des captures
    //   STANAG 5066 ; 2 ICMP de la NodeB ;
    // - "STP" 0 -> 95 et "DHCP" 6 -> 9 : BPDU et echanges DHCP reels de
    //   radardata.pcap (tshark : 95 et 3) ;
    // - "SRVLOC" 0 -> 1 : la requete SLPv2 de radardata.pcap (tshark : 1).
    //   Les 829 PTP Delay_Req de ptp/wireshark_6126_nodeb_startup.pcap, dont
    //   l'en-tete a la forme d'un SLPv1, sont rejetes par le champ language,
    //   qui doit etre un code ISO 639 de deux lettres (#117) ;
    // - "DNS" reste a 104 : les 37 datagrammes du flux radar
    //   225.10.1.1:20201 de radardata.pcap, en-tetes vides suivis d'octets en
    //   trop, sont rejetes par la sonde aveugle stricte (#118).
    //
    // Decodeur PTP (#121) : "PTP" 0 -> 3 221, exactement les messages PTP
    // sur UDP 319/320 de ptp/ que tshark voit (3 217 PTPv2 et 4 PTPv1), qui
    // quittent "Unknown" (42 276 -> 39 055). Les 107 trames PTP en couche 2
    // restent "(sans application)" : PTP y est la couche internet (EtherType
    // 0x88F7), verifiee trame par trame par tests/ptp_golden.rs.
    //
    // 2026-10-12 (issue #133, PROFINET) : +7 captures dans
    // protocols/profinet/, 2 685 trames dont 232 PN-RT (voir SOURCE.md) : deux
    // traces de cisagov/icsnpp-profinet-io-cm (BSD-3), trois d'ITI/ICS-
    // Security-Tools (CC-BY-4.0, dont la piece jointe du wiki Wireshark
    // PROFINET/DCP) et deux du labo de miguelob/ICS-Hacking (GPL-3.0). Aucun
    // decodeur ne change ; recoupe avec tshark 4.6.6 :
    // - "NBNS" 0 -> 731, "LLMNR" 0 -> 136, "SSDP" 0 -> 24, "DHCP" 9 -> 71,
    //   "DHCPv6" 4 -> 32 : le bruit Windows de mixed_1 (tshark : nbns 731,
    //   llmnr 136, ssdp 24, dhcp 62, dhcpv6 28) ;
    // - "mDNS" 4 -> 12 : les 8 datagrammes mDNS (4 IPv4, 4 IPv6) de
    //   miguelob_pn.pcapng ;
    // - "Unknown" 39 055 -> 40 177 (+1 122) : 1 000 datagrammes DCE/RPC du
    //   PROFINET IO-CM sur UDP 34964 (950 + 38 + 12), qu'aucune regle ne
    //   nomme ; 88 annonces Dropbox LAN sync (db-lsp-disc, UDP 17500), 32
    //   datagrammes UDP 1947 et 2 NetBIOS Datagram (UDP 138) de mixed_1 ;
    // - "(sans application)" 3 618 -> 4 192 (+574) : les 232 trames PN-RT
    //   (EtherType 0x8892 : 164 + 10 + 4 + 14 + 4 + 18 + 18), sans transport,
    //   dont la crate rend 103 `internet = Profinet` et 129 `corrupted`
    //   (tests/profinet_corpus.rs fige ce partage, point de depart de #133) ;
    //   205 LLDP ; 25 ARP ; 67 ICMPv6 ; 45 IGMP.
    //
    // 2026-10-12 (provenance du corpus, suite de #104) : deux fichiers
    // fabriques retires, contraires a la regle « trames reelles uniquement »
    // — protocols/http/simple-http-request.pcap (1 trame : MAC
    // 00:11:22:33:44:55, epoch 1 710 000 000 exactement, User-Agent
    // « SampleClient/1.0 ») et capwap-multi-wtp.pcap (24 trames rejouees
    // depuis capwap-only.pcap avec des MAC aa:bb:cc:… et des horodatages
    // ronds). Seul mouvement : "HTTP" 72 -> 71, la trame fabriquee.
    //
    // 2026-10-12 (#119, ASTERIX multi-categories) : le decodeur gagne huit
    // categories (001, 002, 008, 023, 062, 063, 065, 247), les deux UAP de
    // CAT 001 et le Random Field Sequencing. "ASTERIX" 13 739 -> 44 507
    // (+30 768) et "Unknown" 40 177 -> 9 409 (-30 768), exactement :
    // - les 30 047 datagrammes de radardata.pcap qui portent une categorie
    //   jusque-la non decodee, dont les 96 sur lesquels tshark bute (I002/050
    //   de deux octets, voir SOURCE.md et asterix_tshark_limits.tsv) ;
    // - les 721 datagrammes des autres captures : 668 de cat62_re.pcap, 33
    //   CAT 023/247 de cat021023.pcap, 19 de cat008only(-2).pcap, 1 de
    //   cat_062_065.pcap.
    // Parite item par item avec tshark sur 44 411 trames
    // (tests/asterix_golden.rs). Rien d'autre ne bouge.
    //
    // 2026-10-12 (#120, RTPS) : "RTPS" 0 -> 231 et "Unknown" 9 409 -> 9 178
    // (-231) : exactement les trames RTPS de protocols/rtps/ hors fragments
    // IPv4 (tshark en compte 237, dont 6 par reassemblage), en parite trame
    // par trame (tests/rtps_golden.rs). La sonde est aveugle (magic + pavage
    // exact) : rien d'autre ne bouge dans le reste du corpus.
    //
    // 2026-10-12 (#122, STANAG 5066 SIS) : "STANAG 5066" 0 -> 34 et "Unknown"
    // 9 178 -> 9 144 (-34) : les segments TCP 5066 de protocols/stanag5066/
    // qui commencent un S_PDU, en parite avec tshark sans reassemblage
    // (tests/stanag5066_golden.rs). Les 5 segments de continuation, sans
    // preambule, restent "Unknown" — tshark non plus ne les etiquette pas
    // sans reassembler.
    //
    // 2026-10-12 (#123, DIS) : "DIS" 0 -> 390 et "Unknown" 9 144 -> 8 754
    // (-390) : les trames de protocols/dis/ dont les PDU pavent exactement
    // le datagramme, 263 sur UDP 3000 par la regle de port, 127 sur 6993 et
    // 22999 par la sonde aveugle. Les 3 PDU de gestion de donnees de
    // wireshark_3492_dis_test2.pcap (Set Data, Data Query, Data ; UDP 6993)
    // annoncent 48 octets pour 160 : "Unknown" sans Decode As, DIS avec
    // (tests/dis_golden.rs, parite tshark sur les 393).
    //
    // 2026-10-12 (#124, IKE et ESP) : "IKE" 0 -> 535 (UDP 500 et 4500 de
    // protocols/ipsec/, nus ou derriere le marqueur non-ESP), "ESP" 0 -> 315
    // (ESP dans UDP 4500), "Unknown" 8 754 -> 7 904 (-850). Les 8 ESP natifs
    // (protocole IP 50) restent sans application, comme ICMP : leur SPI est
    // dans `TransportDetails::Esp` (tests/ipsec_golden.rs, parite tshark sur
    // les 858).
    //
    // 2026-10-12 (#98, corpus PostgreSQL de Zeek, 14 captures, 331 segments a
    // payload) : "PostgreSQL" 0 -> 278 (276 segments en parite tshark + les
    // 2 retransmissions de psql-login-no-role.pcap, que tshark ne dissèque
    // pas), "TLS" 587 -> 613 (+26 : la session TLS apres le `S` de
    // psql-aws-ssl-preferred/require), "HTTP" 71 -> 72 (+1 : la requete de
    // http-on-port-5432.pcap, negatif), "Unknown" 7 904 -> 7 930 (+26 : les
    // 18 segments MySQL et 4 HTTP des negatifs, 4 segments TLS retransmis ou
    // coupes), "(sans application)" 4 192 -> 4 392 (+200 : les ACK).
    //
    // 2026-10-12 (#99, corpus DNP3 de Zeek, 16 captures, 423 trames) :
    // "DNP3" 0 -> 218 (les 218 trames de liaison, toutes a l'aveugle, TCP et
    // UDP, dont les 2 de dnp3_read_p20001.pcap sur le port 20001), "Unknown"
    // 7 930 -> 7 932 (+2 : deux segments de dnp3.pcap, port 2803, qui ne
    // sont pas du DNP3), "(sans application)" 4 392 -> 4 595 (+203 : les
    // ACK).
    //
    // 2026-10-12 (#101, corpus RADIUS de Zeek, 2 captures, 23 trames) :
    // "RADIUS" 0 -> 23, toutes etiquetees (ports 1812 et 1645, et la sonde
    // aveugle sur radius_localhost.pcap en LINKTYPE_NULL). Les 72 paquets
    // RADIUS de The-Ultimate-PCAP.pcapng, a la racine, ne sont pas comptes
    // ici (tests/radius_golden.rs les lit sur place).
    //
    // 2026-10-12 (#100, corpus RDP de Zeek, 5 captures, 1 246 trames) :
    // "RDP" 0 -> 89 (83 segments de connexion X.224 et de PDU MCS, plus 6
    // retransmissions que tshark ne disseque pas, deux dans chacune de
    // rdp-no-cookie-mstshash, rdp-unknown-keyboard et rdp-x509), "TLS" 613 ->
    // 1 066 (+453 : les sessions apres la negociation CredSSP de rdp-to-ssl
    // et rdp-no-cookie, dont 4 retransmissions de rdp-no-cookie), "Unknown"
    // 7 932 -> 8 251 (+319 : suites de TPKT et de records TLS coupes par la
    // segmentation, segments que tshark laisse en `data`),
    // "(sans application)" 4 595 -> 4 980 (+385 : les ACK).
    //
    // 2026-10-12 (epopee #102, corpus IEC 60870-5-104, 5 captures, 651
    // trames : wiki Wireshark, nDPI, ITI) : "IEC 104" 0 -> 374 (373 segments
    // a payload sur le port 2404, plus la retransmission de
    // iti_JavaRMI_and_IEC_Misc.pcap que tshark ne dissèque pas), "Unknown"
    // 8 251 -> 8 254 (+3 : un segment RMI et deux segments sans APDU complet
    // de la meme capture), "(sans application)" 5 029 -> 5 254 (+225 : les
    // ACK).
    //
    // 2026-10-12 (epopee #102, corpus BACnet/IP, 2 captures, 49 trames) :
    // "BACnet/IP" 0 -> 45 (tous les datagrammes BVLC, port 47808 ou sonde
    // aveugle), "(sans application)" 5 254 -> 5 258 (+4 : les datagrammes
    // UDP vides de iti_bacnet_test.pcap).
    //
    // 2026-10-13 (epopee #102, corpus GOOSE, 4 captures ITI, 761 trames) :
    // les 494 trames GOOSE sont la couche internet (EtherType 0x88B8, comme
    // PTP en couche 2) et restent "(sans application)" ; le reste est le
    // trafic IPv4 du poste de iti_Sample_File_MMS_and_GOOSE.pcap :
    // "(sans application)" 5 258 -> 5 864 (+606 : 494 GOOSE, 95 segments
    // TCP sans payload, 15 ICMP, 2 trames LLC NetBIOS), "COTP" 0 -> 32 (MMS
    // sur ISO-TSAP, port 102, que la crate ne decode pas au-dela de COTP),
    // "NBSS" 0 -> 32, "NTP" 0 -> 32, "SNMP" 0 -> 14, "STP" 95 -> 107, "NBNS"
    // 731 -> 737, "Unknown" 8 254 -> 8 281 (+27 : 20 datagrammes NTP que la
    // crate n'accepte pas, 3 portmap, 3 segments TCP d'un octet vers le
    // port 102, un segment COTP).
    //
    // 2026-10-13 (#161) : le decodeur NTP ne compare plus l'horodatage
    // originate (horloge du client) a receive (horloge du serveur) : les 20
    // reponses de serveur de iti_Sample_File_MMS_and_GOOSE.pcap qu'un client
    // en avance de quelques millisecondes (ou un originate nul, v1) faisait
    // rejeter sont reconnues, ainsi que l'echange de
    // iec104/iti_JavaRMI_and_IEC_Misc.pcap (#162 : horodatage de l'ere 1 du
    // client, serveur de stratum 1 `SHM`) : "NTP" 32 -> 54, "Unknown"
    // 8 281 -> 8 259.
    //
    // 2026-10-13 (#164, corpus NTP, 10 captures, 1 032 trames) : deux vrais
    // NTP de nDPI (ndpi_NTPv3.pcap, ndpi_NTPv4.pcap), les 13 datagrammes
    // NTPv4 et v3 a MAC SHA-1, SHA-256 et SHA-512 de
    // wireshark_16640_NTP-with-mac.pcap, les 8 de tcpdump_ntp.pcap (chrony,
    // ntpd), et six captures nDPI dont l'ancienne sonde NTP aveugle prenait
    // 31 datagrammes pour du NTP (QUIC, CryNet, KCP, PFCP, LINE, OpenVPN
    // obfusque) : "NTP" 54 -> 77, "TLS"
    // 1 066 -> 1 122 (56 trames de ndpi_line.pcap ; tshark, sans
    // reassemblage, en voit 59 : les trames 71 et 72 sont des
    // continuations, la trame 275 une trame TSO), "(sans application)"
    // 5 864 -> 6 001 (+137 : 105 segments TCP sans payload, la trame 275 de
    // ndpi_line.pcap — TSO, longueur totale IPv4 nulle, couche internet
    // corrompue — et 31 erreurs ICMP et ICMPv6 qui citent un datagramme
    // QUIC), "Unknown" 8 259 -> 9 075 (+816, dont les 31 anciens faux
    // positifs NTP).
    //
    // 2026-10-13 (#168, longueur totale IPv4 nulle) : la trame 275 de
    // ntp/ndpi_line.pcap, capturee avant la segmentation par la carte (TSO),
    // n'est plus une couche internet corrompue : "(sans application)"
    // 6 001 -> 6 000, "TLS" 1 122 -> 1 123 (son record Application Data).
    //
    // 2026-10-13 (epopee #103, corpus WireGuard, 9 captures, 1 110 trames) :
    // "WireGuard" 0 -> 128 (Linux, NordVPN, ProtonVPN sur UDP 443, Mullvad
    // sur UDP 5060, TunnelBear, Tailscale sur UDP 41641), "TLS" 1 123 ->
    // 1 294 (+171 : les applications de NordVPN, ProtonVPN, TunnelBear et
    // Zoom, dont trois retransmissions de TunnelBear que tshark ne dissèque
    // pas), "(sans application)" 6 000 -> 6 307 (+307 segments TCP sans
    // payload), "Unknown" 9 075 -> 9 579 (+504 : 326 trames de la session
    // Zoom, dont les 22 datagrammes que l'heuristique WireGuard de tshark
    // accepte ; les 61 messages disco de Tailscale ; chez NordVPN, 43
    // datagrammes OpenVPN obfusques, 32 segments d'OpenVPN sur TCP 995 et 3
    // segments TLS sur 8443 ; 3 segments TLS de ProtonVPN ; chez TunnelBear,
    // ses 2 handshakes etendus et 26 segments TLS ; les 8 datagrammes de
    // League of Legends ; dans 18 de ces trames TCP, tshark termine un record
    // TLS qu'il a reassemble — sans reassemblage, dans aucune).
    //
    // 2026-10-18 (#176, reponses HTTP) : "HTTP" 72 -> 146, "Unknown" 9 579
    // -> 9 505 (-74) : les 72 reponses HTTP/1.x que la sonde, requetes
    // seules jusque-la, laissait inconnues (41 de `tcp_ports.pcapng`, 15 de
    // `arppoison.pcapng`, 5 de `dns_isp_hijack.pcapng`, 10 de
    // `wireshark_11616_locate_fragment.pcap`, 1 de `http-on-port-5432.pcap`,
    // toutes dissequees par tshark 4.6.6 sans reassemblage, la derniere avec
    // un « Decode As »), et 2 retransmissions de reponses que tshark ne
    // dissèque pas (`dns_isp_hijack.pcapng` trame 41, `tcp_ports.pcapng`
    // trame 503). Parite trame par trame dans `tests/http_golden.rs`.
    //
    // 2026-11-03 (Valmet DNA) : +1 capture
    // protocols/valmet_dna/valmet-dna-multicast-anon.pcap (capture du
    // mainteneur, anonymisee : 720 datagrammes UDP multicast en douze
    // secondes, 319 telegrammes d'etat de 17 noeuds et 400 messages a
    // etiquette sur UDP 2517, une balise sur UDP 4516 -> 4517). Le decodeur
    // les etiquette tous : "Valmet DNA" 0 -> 720. tshark n'a pas de
    // dissecteur ; tests/valmet_dna_golden.rs verifie la structure contre
    // les en-tetes IP et la coherence des horloges et des compteurs. La
    // sonde aveugle exige la magie `AB 01`, une longueur egale au datagramme
    // moins deux et une famille connue a sa taille exacte : rien d'autre ne
    // bouge dans le reste du corpus.
    //
    // 2026-11-15 (#257, Modbus sur UDP) : +1 capture
    // protocols/modbus/modbus-udp.pcapng, les trames 50281 a 50318 de
    // The-Ultimate-PCAP.pcapng : 38 datagrammes sur UDP 502, 19 requetes et
    // 19 reponses, que tshark decode par `mbudp`. La regle de port UDP 502
    // les etiquette tous : "ModbusUDP" 0 -> 38, rien d'autre ne bouge.
    // Parite datagramme par datagramme dans `tests/modbus_golden.rs`.
    //
    // 2026-11-17 (#291, MQTT 5) : +4 captures protocols/mqtt/wireshark_*,
    // pieces jointes des issues Wireshark #15257 et #15428 (auteur de
    // Mosquitto, boucle locale), 420 trames. 150 paquets MQTT 5 selon
    // tshark 4.6.9 : 149 sortent "MQTT" (38 -> 187), l'UNSUBACK sans reason
    // code de #15257 (trame 11, non conforme a §3.11.3) sort "Unknown"
    // (9 505 -> 9 506) ; les 270 segments sans payload vont en
    // "(sans application)" (6 307 -> 6 577). Parite paquet par paquet dans
    // `tests/mqtt_golden.rs`.
    //
    // 2026-11-17 (#313, Java RMI) : +1 capture protocols/java_rmi/
    // jdk11-loopback.pcap, deux JVM sur la boucle locale, 394 trames. Les
    // 158 segments sans charge vont en "(sans application)" (6 577 ->
    // 6 735). Sur les 236 segments a charge, 143 sortent "Java RMI" : les
    // 114 en-tetes de flux, Call et Return des ports 50050 et 50051, et 29
    // messages du port 1099 ; les 93 autres sortent "Unknown" (9 506 ->
    // 9 599) : Ping, PingAck et DgcAck hors de 1099 (sans Decode As), les
    // EndpointIdentifier des clients, qui n'ont pas d'octet de type, et un
    // en-tete au protocole inconnu. Aucune autre capture ne change
    // d'etiquette. Parite segment par segment dans `tests/java_rmi_golden.rs`.
    //
    // 2026-11-18 (#298, COTP) : le CR de classe 0 a TPDU de 8192 octets du
    // poste IEC 61850 (iti_Sample_File_MMS_and_GOOSE.pcap, trame 107), que
    // tshark decode, est tolere : "COTP" 32 -> 33, "Unknown" 9 599 -> 9 598.
    //
    // 2026-11-18 (#299, QUIC) : les 74 datagrammes UDP 443 de
    // ndpi_quic_interop_V.pcapng, 13 Version Negotiation et 61 paquets en
    // version reservee 0x0a0a0a0a, sont lus selon les invariants de QUIC
    // (RFC 8999), comme tshark : "QUIC" 0 -> 74, "Unknown" 9 598 -> 9 524.
    // Les autres constats de #288 ne changent aucune etiquette du corpus.
    //
    // 2026-11-19 (#342, SIP) : le dossier `sip/` verse quatre captures.
    // "SIP" 0 -> 181, exactement les trames SIP de tshark : 81 de
    // wireshark_aaa.pcap, 92 de wireshark_FAX-Call-t38-CA-TDM-SIP-FB-1.pcap
    // et 8 de ndpi_sip_hello.pcapng (tests/sip_golden.rs). Le reste vient du
    // trafic qui les entoure :
    // - wireshark_aaa.pcap (691 trames) : "DNS" 104 -> 461 (+357), "NBNS"
    //   737 -> 848 (+111), "DHCP" 71 -> 73 et "FTP" 5 -> 18 (+13), autant
    //   que tshark sauf pour FTP : les 16 autres trames FTP sont la banniere
    //   multiligne `230-` d'un serveur ProFTPD, une ligne par segment, que
    //   le parseur sans etat ne reconnait pas. Elles sortent "Unknown", avec
    //   8 datagrammes NetBIOS Datagram (UDP 138), 21 keep-alive de cinq
    //   espaces sur UDP 5060, que tshark ne dissèque pas non plus, et 10
    //   RTP/RTCP :
    //   +55 "Unknown" ; 72 trames sans charge (ARP, accuses TCP) ;
    // - wireshark_FAX-Call-t38-CA-TDM-SIP-FB-1.pcap (7 217 trames) : MEGACO,
    //   RTP et T.38, que la crate ne decode pas : +7 125 "Unknown" ;
    // - ndpi_sip_hello.pcapng : 22 keep-alive `hello` sur UDP 5060, que
    //   tshark ne dissèque pas, +22 "Unknown" ;
    // - ndpi_http_on_sip_port.pcap, le negatif : "HTTP" 146 -> 148, la
    //   requete et sa reponse sur TCP 5060, et 2 trames sans charge.
    // "Unknown" 9 524 -> 16 726 (+7 202), "(sans application)" 6 735 ->
    // 6 809 (+74).
    //
    // 2026-11-22 (#353, RTP) : aucune capture ajoutee, la regle aveugle RTP
    // ferme la cascade UDP. "RTP" 0 -> 7 109, "Unknown" 16 726 -> 9 617,
    // rien d'autre ne bouge. 7 104 sont des paquets RTP pour tshark 4.6.9,
    // heuristique `rtp_udp` activee et dissecteur T.38 coupe
    // (tests/rtp_golden.rs) : 6 995 de
    // wireshark_FAX-Call-t38-CA-TDM-SIP-FB-1.pcap, 9 de wireshark_aaa.pcap
    // et 100 de ndpi_line.pcap. Les 5 autres sont des faux positifs connus
    // et figes par le meme test : trois lignes de texte sur UDP 7001 de
    // wireshark_8579_radardata.pcap (`80 3C`...) et deux Version
    // Negotiation QUIC hors du port 443 de ndpi_quic_interop_V.pcapng.
    //
    // 2026-11-22 (#352, NMF) : +1 capture
    // protocols/nmf/terrain_nmf_censure.pcap, 32 trames de terrain
    // censurees (voir son SOURCE.md). "NMF" 0 -> 6 : un preambule et cinq
    // enveloppes a taille. "Unknown" 9 617 -> 9 634 (+17) : l'accuse de
    // preambule et la fin de session, un octet chacun, et 15 segments de
    // suite ; "(sans application)" 6 809 -> 6 818 (+9 segments sans charge).
    // Parite trame par trame dans `tests/nmf_golden.rs`.
    //
    // 2026-11-22 (#354, RTCP) : +1 capture
    // protocols/rtcp/terrain_rtcp_censure.pcap, 40 datagrammes de terrain
    // censures (voir son SOURCE.md), tous RTCP. La regle aveugle RTCP,
    // placee avant RTP, nomme aussi 12 datagrammes deja presents :
    // "RTCP" 0 -> 52, "Unknown" 9 634 -> 9 622 (-12 : les 11 messages de
    // retour de ndpi_line.pcap et le SR + SDES + BYE de wireshark_aaa.pcap).
    // Ce sont les 52 datagrammes que tshark dissèque comme RTCP dans ces
    // captures (`tests/rtcp_golden.rs`).
    //
    // 2026-11-22 (#364, RTP sans regle aveugle) : la regle aveugle RTP de
    // #353 est retiree, deux bits fixes ne permettant pas une sonde sans
    // faux positif. "RTP" 7 109 -> 0 (l'entree disparait), "Unknown"
    // 9 622 -> 16 731 (+7 109) : les 7 104 paquets RTP selon tshark et les
    // cinq faux positifs de wireshark_8579_radardata.pcap et de
    // ndpi_quic_interop_V.pcapng. RTP ne sort plus que sur un port declare
    // (`tests/rtp_golden.rs`).
    //
    // 2026-11-23 (#370, Skinny) : +6 captures dans protocols/skinny/ (voir
    // SOURCE.md), 1 478 trames. "Skinny" 0 -> 656 : les 656 segments que
    // tshark dissèque, reassemblage et analyse des sequences coupes
    // (`tests/skinny_golden.rs`), et aucune trame des autres captures :
    // la regle a port de TCP 2000 ne prend rien ailleurs dans le corpus.
    // - ndpi_skinny.pcap (200 trames) : 40 "Skinny", 135 RTP sans port
    //   declare, "Unknown", 25 sans charge ;
    // - ndpi_sccp_hw_conf_register.pcapng (17) : 8 "Skinny", 9 sans charge ;
    // - wireshark_6041_cm7_type_b_more.pcap (85) : 85 "Skinny" ;
    // - wireshark_8616_100030.pcap (178) : 67 "Skinny", 48 "Unknown" (40
    //   datagrammes TFTP, que la crate ne decode pas, et 8 segments de
    //   suite Skinny), 63 sans charge ;
    // - wireshark_8805_packets.cap (759) : 415 "Skinny", 344 sans charge ;
    // - wireshark_10262_7911_CUCM_registration_RFC2833.pcapng (239) : 41
    //   "Skinny", 15 "Unknown" (9 segments de suite HTTP, 3 de Skinny, 3
    //   datagrammes NetBIOS sur UDP 138), 140 sans charge, et le trafic
    //   d'un poste Windows : "SSDP" 24 -> 42, "NBNS" 848 -> 857, "DHCP"
    //   73 -> 79, "HTTP" 148 -> 154, "DNS" 461 -> 463, "LLMNR" 136 -> 138.
    // "Unknown" 16 731 -> 16 929 (+198), "(sans application)" 6 818 ->
    // 7 399 (+581).
    //
    // 2026-11-23 (#372, LDAP) : +8 captures dans protocols/ldap/ (voir
    // SOURCE.md), 161 trames. "LDAP" 0 -> 79 : les 79 segments que tshark
    // dissèque, reassemblage et analyse des sequences coupes
    // (`tests/ldap_golden.rs`), et aucune trame des autres captures : les
    // regles a port de TCP 389 et 3268 et d'UDP 389 ne prennent rien
    // ailleurs dans ce dossier.
    // - les cinq captures d'un client OpenLDAP (ldap-and-search,
    //   ldap-attribute-value-list, ldap-extensible-match,
    //   ldap-extensible-match-with-dn : 13 trames chacune ; ldap-substring :
    //   26) : 30 "LDAP", 48 sans charge ;
    // - ldap-controls-dirsync-01.cap (12) : 5 "LDAP", 7 sans charge ;
    // - ldap-krb5-sign-seal-01.cap (40) : 24 "LDAP", 8 "Unknown" (6
    //   segments de suite LDAP, 2 datagrammes Kerberos sur UDP 88, que la
    //   crate ne decode pas), 8 sans charge ;
    // - ntlm_ldap.pcapng (31) : 20 "LDAP", 3 "Unknown" (segments de suite),
    //   8 sans charge.
    // "Unknown" 16 929 -> 16 940 (+11), "(sans application)" 7 399 ->
    // 7 470 (+71).
    //
    // 2026-11-23 (#374, syslog) : +2 captures dans protocols/syslog/ (voir
    // SOURCE.md, nDPI), 102 trames. "Syslog" 0 -> 88, et aucune trame des
    // autres captures : les regles a port d'UDP 514 et de TCP 514 et 601 ne
    // prennent rien ailleurs dans ce dossier.
    // - ndpi_syslog.pcap (94) : 83 "Syslog" sur UDP 514, dont 6 dans un
    //   tunnel IPv6 sur IPv4 (trames 26 a 31), que l'histogramme compte deux
    //   fois : "IP-in-IP" 5 -> 11 pour le flux externe, "Syslog" pour le
    //   flux interne ; 1 "Unknown" (trame 81, un message de la RFC 5424 sur
    //   TCP 52173, nomme une fois le port declare par Decode As :
    //   `tests/syslog_golden.rs`) ; 10 sans charge ;
    // - ndpi_rsh-syslog-false-positive.pcap (8) : 5 "Syslog" sur TCP 514,
    //   1 "Unknown" (trame 8, un segment de suite), et 2 trames que la
    //   capture a coupees (6 et 7), arretees a la couche reseau.
    // "Unknown" 16 940 -> 16 942 (+2), "(sans application)" 7 470 -> 7 482
    // (+12).
    //
    // 2026-11-23 (#377, NBDS) : le service de datagrammes NetBIOS, sur UDP
    // 138. "NBDS" 0 -> 179, les 179 datagrammes que tshark dissèque
    // (`tests/nbds_golden.rs`) :
    // - 14 quittent "Unknown" (16 942 -> 16 928) dans quatre captures deja
    //   la : sip/wireshark_aaa.pcap (8),
    //   skinny/wireshark_10262_7911_CUCM_registration_RFC2833.pcapng (3),
    //   profinet/cisagov_profinet_io_cm_mixed_1.pcap (2) et
    //   iec104/iti_090813_diverse.pcap (1) ;
    // - +1 capture, netbios/smb-browser-elections.pcapng (wiki Wireshark,
    //   voir SOURCE.md), 223 trames : 165 "NBDS", 42 "NBNS" (857 -> 899) et
    //   16 ARP, "(sans application)" 7 482 -> 7 498.
    //
    // 2026-11-23 (#379, Kerberos) : Kerberos V5 sur UDP 88 et TCP 88.
    // "Kerberos" 0 -> 319, les messages que tshark dissèque sans
    // reassemblage (`tests/kerberos_golden.rs`) :
    // - 2 quittent "Unknown" dans ldap/ldap-krb5-sign-seal-01.cap, deja la ;
    // - +10 captures dans protocols/kerberos/ (corpus de nDPI, voir
    //   SOURCE.md), 689 trames : 317 "Kerberos" ; 214 "Unknown", dont 99
    //   segments de suite d'un message Kerberos, le reste des suites de SMB2
    //   et de DCE/RPC ("Unknown" 16 928 - 2 + 214 = 17 140) ; et, dans les
    //   deux captures d'un domaine Active Directory (ndpi_kerberos.pcap,
    //   ndpi_kerberos2.pcap), 67 "LDAP" (79 -> 146), 33 "DCE/RPC" (0 -> 33)
    //   et 24 "NBSS" (32 -> 56) ; 34 segments TCP sans charge,
    //   "(sans application)" 7 498 -> 7 532.
    //
    // 2026-11-23 (#381, ONC RPC) : ONC RPC sur les ports 111 et 2049, en
    // UDP et en TCP. "ONC RPC" 0 -> 399, les messages que tshark dissèque
    // sans reassemblage sur ces ports (`tests/oncrpc_golden.rs`) :
    // - 3 appels au portmapper quittent "Unknown" dans
    //   goose/iti_Sample_File_MMS_and_GOOSE.pcap, deja la ;
    // - +4 captures dans protocols/oncrpc/ (corpus de nDPI et wiki
    //   Wireshark, voir SOURCE.md), 453 trames : 396 "ONC RPC" ; 18
    //   "Unknown", dix messages de mountd sur un port que le portmapper
    //   annonce et huit segments de suite ("Unknown" 17 140 - 3 + 18 =
    //   17 155) ; 39 segments TCP sans charge, "(sans application)"
    //   7 532 -> 7 571.
    //
    // 2026-12-20 (#394, EAPOL) : EAPOL (EtherType 0x888E) se decode dans la
    // couche internet, comme LLDP : aucune etiquette applicative ne bouge
    // dans les captures deja la, qui n'en portent pas sur Ethernet (les 12
    // trames EAPOL de ieee80211/ sont sous radiotap, refusees a la couche
    // liaison comme avant). +2 captures dans protocols/eapol/ (wiki et
    // tracker Wireshark, voir SOURCE.md), 92 trames sans application :
    // 85 EAPOL (`tests/eapol_golden.rs`) et 7 ICMPv6,
    // "(sans application)" 7 571 -> 7 663.
    //
    // 2026-12-27 (#429, VRRP) : +1 capture dans protocols/vrrp/ (corpus de
    // tcpdump, voir SOURCE.md), 165 annonces VRRP decodees dans la couche
    // transport (`tests/vrrp_golden.rs`), sans application :
    // "(sans application)" 7 663 -> 7 828. Aucune etiquette ne bouge.
    //
    // 2026-12-27 (#429, HSRP) : +1 capture dans protocols/hsrp/ (corpus de
    // tcpdump, voir SOURCE.md), 51 messages sur UDP 1985 : "HSRP" 0 -> 51.
    // Aucune autre etiquette ne bouge.
    let expected: BTreeMap<String, usize> = [
        (LINK_ERROR, 42_usize),
        (NO_APPLICATION, 7828),
        ("ASTERIX", 44_507),
        ("BACnet/IP", 45),
        ("COTP", 33),
        ("DCE/RPC", 33),
        ("DHCP", 79),
        ("DIS", 390),
        ("DNP3", 218),
        ("DHCPv6", 32),
        ("DNS", 463),
        ("ESP", 315),
        ("EtherNet/IP", 4),
        ("FTP", 18),
        ("GIOP", 123),
        ("HSRP", 51),
        ("HTTP", 154),
        ("IEC 104", 374),
        ("IKE", 535),
        ("Java RMI", 143),
        ("Kerberos", 319),
        ("IP-in-IP", 11),
        ("LDAP", 146),
        ("LLMNR", 138),
        ("MQTT", 187),
        ("NBDS", 179),
        ("NBNS", 899),
        ("NBSS", 56),
        ("ModbusTCP", 382),
        ("ModbusUDP", 38),
        ("UMAS", 181),
        ("NMF", 6),
        ("NNTP", 6),
        ("NTP", 77),
        ("ONC RPC", 399),
        ("OPC UA", 187),
        ("OpenVPN", 766),
        ("PTP", 3221),
        ("PostgreSQL", 278),
        ("QUIC", 74),
        ("RADIUS", 23),
        ("RDP", 89),
        ("RTCP", 52),
        ("Skinny", 656),
        ("Syslog", 88),
        ("SIP", 181),
        ("SMTP", 6),
        ("SNMP", 14),
        ("SRVLOC", 1),
        ("SSDP", 42),
        ("STP", 107),
        ("TLS", 1294),
        ("RTPS", 231),
        ("STANAG 5066", 34),
        ("Unknown", 17155),
        ("Valmet DNA", 720),
        ("WireGuard", 128),
        ("mDNS", 12),
    ]
    .into_iter()
    .map(|(label, count)| (label.to_string(), count))
    .collect();

    assert_eq!(
        actual, expected,
        "\nhistogramme observe (a figer dans `expected` si le changement est voulu) :\n{:#?}\n",
        actual
    );
}
