// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use std::{fs::File, path::Path};

use packet_parser::{
    LinkType,
    errors::application::s7comm::S7CommParseError,
    parse,
    parse::{
        application::protocols::s7comm::{S7CommPacket, S7ProtocolVersion},
        transport::protocols::TransportProtocol,
    },
};
use pcap_file::pcap::PcapReader;

mod common;
use common::{FileRead, collect_capture_files, read_capture};

// Real TCP payloads extracted from the repository's S7Comm fixtures. The
// expected fields and frame numbers were cross-checked with Wireshark 4.6.6:
// - Setup Communication: frames 9 (JOB) and 10 (ACK-Data) of
//   s7comm_varservice_libnodavedemo.pcap;
// - Read Var: frames 11 (JOB) and 12 (ACK-Data) of that same capture;
// - Userdata: frames 10 (request) and 11 (response) of
//   s7comm_program_blocklist_onlineview.pcap.
/// Frame 11: Read Var JOB (`s7comm_varservice_libnodavedemo.pcap`).
const READ_VAR_REQUEST: &str = "0300001f02f080320100000000000e00000401120a10020040000184000000";
/// Frame 12: Read Var ACK-Data (`s7comm_varservice_libnodavedemo.pcap`).
const READ_VAR_ACK_DATA: &str = concat!(
    "0300005902f0803203000000000002004400000401",
    "ff0402000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000"
);
/// Frame 9: Setup Communication JOB (`s7comm_varservice_libnodavedemo.pcap`).
const SETUP_COMM_REQUEST: &str = "0300001902f08032010000ffff00080000f000000100010780";
/// Frame 10: Setup Communication ACK-Data (`s7comm_varservice_libnodavedemo.pcap`).
const SETUP_COMM_ACK_DATA: &str = "0300001b02f08032030000ffff000800000000f0000001000100f0";
/// Frame 10: Userdata request (`s7comm_program_blocklist_onlineview.pcap`).
const USERDATA_REQUEST: &str = "0300002102f080320700000300000800080001120411440100ff09000401320004";
/// Frame 11: Userdata response (`s7comm_program_blocklist_onlineview.pcap`).
const USERDATA_RESPONSE: &str = concat!(
    "0300005102f080320700000300000c0034000112081284010100000000",
    "ff090030013200040028000100040001000000010002000000005656bc04a3d58401d6b202",
    "000000000000000000000000000000"
);

fn decode(hex_payload: &str) -> Vec<u8> {
    hex::decode(hex_payload).expect("valid regression fixture")
}

#[test]
fn real_read_var_request_and_ack_data_response_parse() {
    let request_bytes = decode(READ_VAR_REQUEST);
    let request = S7CommPacket::try_from(request_bytes.as_slice()).expect("real Read Var request");

    assert_eq!(request.tpkt.length, request_bytes.len() as u16);
    assert_eq!(request.cotp.length, 2);
    assert_eq!(request.cotp.pdu_type, 0xf0);
    assert!(request.cotp.last_data_unit);
    assert_eq!(request.s7_header.protocol_id, 0x32);
    assert_eq!(request.s7_header.rosctr, 0x01);
    assert_eq!(request.s7_header.parameter_length, 14);
    assert_eq!(request.s7_header.data_length, 0);
    assert_eq!(request.parameter.function, 0x04);
    assert_eq!(request.parameter.item_count, Some(1));
    assert_eq!(request.parameter.raw, &request_bytes[17..31]);
    assert_eq!(request.parameter.items.len(), 1);
    assert_eq!(request.parameter.items[0].count, 64);
    assert_eq!(request.parameter.items[0].db_number, 1);
    assert_eq!(request.parameter.items[0].area, 0x84);
    assert_eq!(request.parameter.items[0].address, 0);
    assert!(request.payload.is_none());

    let response_bytes = decode(READ_VAR_ACK_DATA);
    let response =
        S7CommPacket::try_from(response_bytes.as_slice()).expect("real Read Var ACK-Data response");

    assert_eq!(response.tpkt.length, response_bytes.len() as u16);
    assert_eq!(response.s7_header.rosctr, 0x03);
    assert_eq!(response.s7_header.parameter_length, 2);
    assert_eq!(response.s7_header.data_length, 68);
    assert_eq!(response.s7_header.error_class, Some(0));
    assert_eq!(response.s7_header.error_code, Some(0));
    assert_eq!(response.parameter.function, 0x04);
    assert_eq!(response.parameter.item_count, Some(1));
    assert_eq!(response.parameter.raw, &response_bytes[19..21]);
    // In an ACK-Data, byte 1 is the number of data results, not a count of
    // S7ANY parameter descriptors. The result values live in the data area.
    assert!(response.parameter.items.is_empty());
    assert_eq!(response.payload.expect("Read Var result data").len(), 68);
}

#[test]
fn real_setup_communication_and_userdata_frames_parse() {
    let setup_request_bytes = decode(SETUP_COMM_REQUEST);
    let setup_request = S7CommPacket::try_from(setup_request_bytes.as_slice())
        .expect("real Setup Communication request");
    assert_eq!(setup_request.s7_header.rosctr, 0x01);
    assert_eq!(setup_request.s7_header.parameter_length, 8);
    assert_eq!(setup_request.parameter.function, 0xf0);
    assert_eq!(setup_request.parameter.item_count, None);
    assert_eq!(setup_request.parameter.raw, &setup_request_bytes[17..25]);
    assert!(setup_request.parameter.items.is_empty());

    let setup_response_bytes = decode(SETUP_COMM_ACK_DATA);
    let setup_response = S7CommPacket::try_from(setup_response_bytes.as_slice())
        .expect("real Setup Communication response");
    assert_eq!(setup_response.s7_header.rosctr, 0x03);
    assert_eq!(setup_response.s7_header.parameter_length, 8);
    assert_eq!(setup_response.parameter.function, 0xf0);
    assert_eq!(setup_response.parameter.item_count, None);
    assert_eq!(setup_response.parameter.raw, &setup_response_bytes[19..27]);
    assert!(setup_response.parameter.items.is_empty());

    let userdata_request_bytes = decode(USERDATA_REQUEST);
    let userdata_request =
        S7CommPacket::try_from(userdata_request_bytes.as_slice()).expect("real Userdata request");
    assert_eq!(userdata_request.s7_header.rosctr, 0x07);
    assert_eq!(userdata_request.s7_header.parameter_length, 8);
    assert_eq!(userdata_request.s7_header.data_length, 8);
    assert_eq!(userdata_request.parameter.item_count, None);
    assert_eq!(
        userdata_request.parameter.raw,
        &userdata_request_bytes[17..25]
    );
    assert_eq!(
        userdata_request
            .payload
            .expect("Userdata request data")
            .len(),
        8
    );

    let userdata_response_bytes = decode(USERDATA_RESPONSE);
    let userdata_response =
        S7CommPacket::try_from(userdata_response_bytes.as_slice()).expect("real Userdata response");
    assert_eq!(userdata_response.s7_header.rosctr, 0x07);
    assert_eq!(userdata_response.s7_header.parameter_length, 12);
    assert_eq!(userdata_response.s7_header.data_length, 52);
    assert_eq!(userdata_response.parameter.item_count, None);
    assert_eq!(
        userdata_response.parameter.raw,
        &userdata_response_bytes[17..29]
    );
    assert_eq!(
        userdata_response
            .payload
            .expect("Userdata response data")
            .len(),
        52
    );
}

#[test]
fn invalid_tpkt_cotp_and_s7_signatures_are_rejected() {
    let valid = decode(READ_VAR_REQUEST);
    assert_eq!(valid.len(), 31);

    let mut mutations = Vec::new();

    let mut non_zero_tpkt_reserved = valid.clone();
    non_zero_tpkt_reserved[1] = 0x01;
    mutations.push(("TPKT reserved byte is non-zero", non_zero_tpkt_reserved));

    let mut tpkt_too_short = valid.clone();
    tpkt_too_short[2..4].copy_from_slice(&30_u16.to_be_bytes());
    mutations.push(("TPKT length shorter than its S7 sections", tpkt_too_short));

    let mut tpkt_too_long = valid.clone();
    tpkt_too_long[2..4].copy_from_slice(&32_u16.to_be_bytes());
    mutations.push(("TPKT length longer than the input", tpkt_too_long));

    let mut wrong_cotp_length = valid.clone();
    wrong_cotp_length[4] = 0x03;
    mutations.push(("COTP DT length indicator is not 2", wrong_cotp_length));

    let mut wrong_cotp_type = valid.clone();
    wrong_cotp_type[5] = 0xe0;
    mutations.push(("COTP is not a DT TPDU", wrong_cotp_type));

    let mut missing_eot = valid.clone();
    missing_eot[6] = 0x00;
    mutations.push(("COTP DT does not end its TSDU", missing_eot));

    let mut non_zero_tpdu_number = valid.clone();
    non_zero_tpdu_number[6] = 0xff;
    mutations.push(("COTP DT carries TPDU-NR 0x7f", non_zero_tpdu_number));

    let mut wrong_protocol_id = valid.clone();
    wrong_protocol_id[7] = 0x33;
    mutations.push(("S7 protocol ID is not 0x32", wrong_protocol_id));

    let mut non_zero_s7_reserved = valid.clone();
    non_zero_s7_reserved[9] = 0x01;
    mutations.push(("S7 reserved field is non-zero", non_zero_s7_reserved));

    let mut invalid_specification_type = valid.clone();
    invalid_specification_type[19] = 0x11;
    mutations.push((
        "Read Var item is not a variable specification",
        invalid_specification_type,
    ));

    let mut unknown_rosctr = valid;
    unknown_rosctr[8] = 0x99;
    mutations.push(("unknown S7 ROSCTR", unknown_rosctr));

    for (name, bytes) in mutations {
        assert!(
            S7CommPacket::try_from(bytes.as_slice()).is_err(),
            "accepted invalid signature: {name}"
        );
    }
}

#[test]
fn coalesced_tpkts_are_bounded_to_the_first_declared_frame() {
    let first = decode(READ_VAR_REQUEST);
    let second = decode(SETUP_COMM_REQUEST);
    let first_length = first.len();
    let mut coalesced = first.clone();
    coalesced.extend_from_slice(second.as_slice());

    let parsed = S7CommPacket::try_from(coalesced.as_slice()).expect("first complete TPKT");
    assert_eq!(usize::from(parsed.tpkt.length), first_length);
    let item_raw = parsed.parameter.items[0].raw.expect("S7ANY raw descriptor");
    let raw_start = item_raw.as_ptr() as usize - coalesced.as_ptr() as usize;
    assert!(raw_start + item_raw.len() <= first_length);

    // The same physical buffer must not let a truncated first TPKT borrow its
    // missing final byte from the following, otherwise the section-length
    // validation silently crosses an RFC 1006 frame boundary.
    let mut truncated_first = first;
    truncated_first.pop();
    let truncated_length = truncated_first.len() as u16;
    truncated_first[2..4].copy_from_slice(&truncated_length.to_be_bytes());
    truncated_first.extend_from_slice(second.as_slice());
    assert!(S7CommPacket::try_from(truncated_first.as_slice()).is_err());
}

#[test]
fn ack_data_requires_both_error_bytes() {
    // TPKT + COTP-DT + the complete 12-byte ACK-Data header, with no
    // parameter or data section.
    let complete = decode("0300001302f080320300000001000000000000");
    assert_eq!(complete.len(), 19);
    let parsed = S7CommPacket::try_from(complete.as_slice()).expect("complete ACK-Data header");
    assert_eq!(parsed.s7_header.error_class, Some(0));
    assert_eq!(parsed.s7_header.error_code, Some(0));
    assert_eq!(parsed.parameter.item_count, None);
    assert!(parsed.parameter.raw.is_empty());

    let mut missing_error_code = complete;
    missing_error_code.pop();
    let truncated_length = missing_error_code.len() as u16;
    missing_error_code[2..4].copy_from_slice(&truncated_length.to_be_bytes());
    assert!(S7CommPacket::try_from(missing_error_code.as_slice()).is_err());
}

fn ethernet_ipv4_tcp(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    let ip_total_length = 20 + 20 + payload.len();
    let mut frame = vec![
        0,
        1,
        2,
        3,
        4,
        5, // destination MAC
        6,
        7,
        8,
        9,
        10,
        11, // source MAC
        0x08,
        0x00, // IPv4
        0x45,
        0x00, // version/IHL, DSCP/ECN
        (ip_total_length >> 8) as u8,
        ip_total_length as u8,
        0x00,
        0x01, // identification
        0x40,
        0x00, // don't fragment
        64,
        6, // TTL, TCP
        0,
        0, // checksum (not validated by the parser)
        192,
        0,
        2,
        1, // TEST-NET-1
        198,
        51,
        100,
        2, // TEST-NET-2
    ];
    frame.extend_from_slice(&source_port.to_be_bytes());
    frame.extend_from_slice(&destination_port.to_be_bytes());
    frame.extend_from_slice(&[
        0, 0, 0, 1, // sequence number
        0, 0, 0, 1, // acknowledgement number
        0x50, 0x18, // data offset, PSH+ACK
        0x20, 0x00, // window
        0, 0, // checksum
        0, 0, // urgent pointer
    ]);
    frame.extend_from_slice(payload);
    frame
}

fn ethernet_ipv4_udp(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_length = 8 + payload.len();
    let ip_total_length = 20 + udp_length;
    let mut frame = vec![
        0,
        1,
        2,
        3,
        4,
        5, // destination MAC
        6,
        7,
        8,
        9,
        10,
        11, // source MAC
        0x08,
        0x00, // IPv4
        0x45,
        0x00, // version/IHL, DSCP/ECN
        (ip_total_length >> 8) as u8,
        ip_total_length as u8,
        0x00,
        0x01, // identification
        0x40,
        0x00, // don't fragment
        64,
        17, // TTL, UDP
        0,
        0, // checksum (not validated by the parser)
        192,
        0,
        2,
        1, // TEST-NET-1
        198,
        51,
        100,
        2, // TEST-NET-2
    ];
    frame.extend_from_slice(&source_port.to_be_bytes());
    frame.extend_from_slice(&destination_port.to_be_bytes());
    frame.extend_from_slice(&(udp_length as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]); // checksum
    frame.extend_from_slice(payload);
    frame
}

fn application_label(frame: &[u8]) -> Option<&'static str> {
    parse(LinkType::ETHERNET, frame)
        .expect("synthetic Ethernet frame")
        .application
        .map(|application| application.protocol.label())
}

#[test]
fn packetflow_requires_tcp_for_s7_but_allows_a_non_standard_port() {
    let payload = decode(READ_VAR_REQUEST);

    let standard_port = ethernet_ipv4_tcp(40_000, 102, payload.as_slice());
    assert_eq!(application_label(standard_port.as_slice()), Some("S7Comm"));

    // A complete, strictly signed S7 envelope remains recognizable when an
    // installation deliberately exposes it away from TCP/102.
    let non_standard_port = ethernet_ipv4_tcp(40_000, 40_001, payload.as_slice());
    let flow = parse(LinkType::ETHERNET, non_standard_port.as_slice()).unwrap();
    assert_eq!(
        flow.application
            .as_ref()
            .map(|application| application.protocol.label()),
        Some("S7Comm")
    );
    assert_eq!(
        flow.transport.as_ref().expect("S7 transport").protocol,
        TransportProtocol::Tcp
    );

    let udp = ethernet_ipv4_udp(40_000, 102, payload.as_slice());
    assert_ne!(application_label(udp.as_slice()), Some("S7Comm"));
}

#[test]
fn packetflow_decodes_tpkt_before_cotp_on_tcp_102() {
    // Frames 7 and 8 of s7comm_varservice_libnodavedemo.pcap.
    let connection_request = decode("0300001611e00000000100c1020100c2020102c00109");
    let connection_confirm = decode("0300001611d00001000300c00109c1020100c2020102");

    for payload in [connection_request, connection_confirm] {
        let frame = ethernet_ipv4_tcp(42_258, 102, payload.as_slice());
        assert_eq!(application_label(frame.as_slice()), Some("COTP"));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameOracle {
    count: usize,
    frame_digest: u64,
}

fn update_frame_digest(digest: &mut u64, frame_number: usize) {
    // FNV-1a over fixed-width little-endian frame numbers. Counts are checked
    // separately, so both a missing/replaced frame and a reordered sequence
    // change the oracle.
    for byte in (frame_number as u64).to_le_bytes() {
        *digest ^= u64::from(byte);
        *digest = digest.wrapping_mul(1_099_511_628_211);
    }
}

fn count_fixture_protocols(path: &Path) -> (FrameOracle, FrameOracle) {
    let file = File::open(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut reader =
        PcapReader::new(file).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let link_type = LinkType::from(u32::from(reader.header().datalink));
    let mut s7comm = 0;
    let mut cotp = 0;
    let mut s7comm_digest = 14_695_981_039_346_656_037;
    let mut cotp_digest = 14_695_981_039_346_656_037;
    let mut frame_number = 0;

    while let Some(packet) = reader.next_packet() {
        frame_number += 1;
        let packet = packet.unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let flow = parse(link_type, packet.data.as_ref())
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let innermost = flow.flatten().into_iter().last().unwrap();
        match innermost
            .application
            .as_ref()
            .map(|application| application.protocol.label())
        {
            Some("S7Comm") => {
                s7comm += 1;
                update_frame_digest(&mut s7comm_digest, frame_number);
            }
            Some("COTP") => {
                cotp += 1;
                update_frame_digest(&mut cotp_digest, frame_number);
            }
            _ => {}
        }
    }

    (
        FrameOracle {
            count: s7comm,
            frame_digest: s7comm_digest,
        },
        FrameOracle {
            count: cotp,
            frame_digest: cotp_digest,
        },
    )
}

#[test]
fn repository_pcaps_keep_the_complete_s7_and_cotp_corpus() {
    // These counts and FNV-1a digests were generated independently from
    // `tshark -Y s7comm` and `tshark -Y 'cotp && !s7comm'`, using the ordered
    // `frame.number` fields. The test itself only uses the pure-Rust pcap
    // reader and PacketFlow: no external executable is needed at runtime.
    let fixtures = [
        (
            "s7comm_program_blocklist_onlineview.pcap",
            FrameOracle {
                count: 70,
                frame_digest: 0xdb90_4d1c_981a_bb26,
            },
            FrameOracle {
                count: 45,
                frame_digest: 0xce71_aa49_3749_cf50,
            },
        ),
        (
            "s7comm_downloading_block_db1.pcap",
            FrameOracle {
                count: 48,
                frame_digest: 0x47ad_cd73_de51_b389,
            },
            FrameOracle {
                count: 30,
                frame_digest: 0x8508_dfd0_9144_e650,
            },
        ),
        (
            "s7comm_varservice_libnodavedemo.pcap",
            FrameOracle {
                count: 16,
                frame_digest: 0x8e12_f725_f282_f135,
            },
            FrameOracle {
                count: 2,
                frame_digest: 0x92fc_16a9_7f3a_6caa,
            },
        ),
        (
            "s7comm_varservice_libnodavedemo_bench.pcap",
            FrameOracle {
                count: 10_006,
                frame_digest: 0x02f5_39b8_8cb2_5ec9,
            },
            FrameOracle {
                count: 2,
                frame_digest: 0xa918_1db4_3578_e1c4,
            },
        ),
        (
            "s7comm_reading_setting_plc_time.pcap",
            FrameOracle {
                count: 26,
                frame_digest: 0xd431_dc2f_bba2_6baf,
            },
            FrameOracle {
                count: 15,
                frame_digest: 0x545a_b00a_90b1_9612,
            },
        ),
        (
            "s7comm_reading_plc_status.pcap",
            FrameOracle {
                count: 144,
                frame_digest: 0xf86d_29db_88ab_0025,
            },
            FrameOracle {
                count: 74,
                frame_digest: 0x29a7_1408_07db_e910,
            },
        ),
    ];
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("pcaps_exemple")
        .join("protocols")
        .join("s7comm");
    let mut total = (0, 0);

    for (name, expected_s7comm, expected_cotp) in fixtures {
        let counts = count_fixture_protocols(fixture_dir.join(name).as_path());
        assert_eq!(
            counts,
            (expected_s7comm, expected_cotp),
            "protocol counts changed for {name}"
        );
        total.0 += counts.0.count;
        total.1 += counts.1.count;
    }

    assert_eq!(total, (10_310, 168));
}

#[test]
fn non_s7_protocol_corpus_has_no_s7comm_or_cotp_false_positive() {
    // The protocol-specific negative corpus deliberately excludes the six
    // S7Comm captures. Do not broaden this to all of pcaps_exemple: the large
    // 4SICS capture contains genuine S7 traffic outside the protocol folder.
    let protocol_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("pcaps_exemple")
        .join("protocols");
    let mut captures = Vec::new();
    collect_capture_files(protocol_dir.as_path(), &mut captures);
    captures.sort();

    let mut opened_files = 0;
    let mut frame_count = 0;
    let mut parsed_flows = 0;
    let mut link_errors = 0;
    let mut skipped_files = Vec::new();
    let mut read_errors = Vec::new();
    let mut s7comm_frames = Vec::new();
    let mut cotp_frames = Vec::new();

    for path in &captures {
        // Normalise le separateur : les oracles ci-dessous sont ecrits avec
        // des `/` et doivent rester vrais sous Windows.
        let relative = path
            .strip_prefix(protocol_dir.as_path())
            .unwrap()
            .display()
            .to_string()
            .replace('\\', "/");
        let (frames, read_error_after) = match read_capture(path) {
            FileRead::Unsupported => {
                skipped_files.push(relative);
                continue;
            }
            FileRead::Frames {
                frames,
                read_error_after,
            } => (frames, read_error_after),
        };
        opened_files += 1;
        if let Some(after) = read_error_after {
            read_errors.push((relative.clone(), after));
        }

        for (index, (link_type, data)) in frames.iter().enumerate() {
            let file_frame = index + 1;
            frame_count += 1;
            let Ok(flow) = parse(*link_type, data) else {
                link_errors += 1;
                continue;
            };
            parsed_flows += 1;

            for flattened in flow.flatten() {
                let label = flattened
                    .application
                    .as_ref()
                    .map(|application| application.protocol.label());
                let frames = match label {
                    Some("S7Comm") => &mut s7comm_frames,
                    Some("COTP") => &mut cotp_frames,
                    _ => continue,
                };
                frames.push(format!("{relative}:{file_frame}"));
            }
        }
    }

    // Coverage oracle: a green test must prove it actually walked the corpus.
    // 2026-08-20 (issue #57) : +3 captures EtherNet/IP dans
    // protocols/ethernet_ip/ (enip_test.pcap 11 trames, cip-eth-set-2.pcap
    // et cip_unlock_cpu.pcap 1 trame chacune), toutes Ethernet/IPv4/TCP et
    // decodees sans erreur L2 : 59 -> 62 captures, 58 -> 61 fichiers lus,
    // 2 893 -> 2 906 trames, 2 851 -> 2 864 flux.
    // 2026-08-20 (issue #5) : +2 captures OpenVPN dans protocols/openvpn/
    // (samples publics de la wiki Wireshark, session tls-auth sur UDP 1194 —
    // OpenVPN_UDP_tls-auth.pcapng, 440 trames — et TCP 1194 —
    // OpenVPN_TCP_tls-auth.pcapng, 438 trames), toutes Ethernet/IPv4 et
    // decodees sans erreur L2 : 62 -> 64 captures, 61 -> 63 fichiers lus,
    // 2 906 -> 3 784 trames, 2 864 -> 3 742 flux.
    // 2026-08-20 (issue #58) : +1 capture GIOP dans protocols/giop/
    // (corba.pcap, corpus de tests nDPI, 28 trames : session TCP loopback
    // GIOP 1.2 + ZIOP, et datagrammes UDP MIOP), toutes Ethernet/IPv4 et
    // decodees sans erreur L2 : 64 -> 65 captures, 63 -> 64 fichiers lus,
    // 3 784 -> 3 812 trames, 3 742 -> 3 770 flux.
    // 2026-09-19 (epic #76) : +10 captures GIOP dans protocols/giop/ (trois
    // pieces jointes du tracker Wireshark, 216 + 12 + 7 trames, et sept
    // captures du labo omniORB, 137 trames — voir SOURCE.md), toutes
    // Ethernet/IPv4/TCP et decodees sans erreur L2 : 65 -> 75 captures,
    // 64 -> 74 fichiers lus, 3 812 -> 4 184 trames, 3 770 -> 4 142 flux.
    // 2026-09-20 (issue #10) : +1 capture UMAS dans protocols/umas/
    // (umas.pcap, corpus nDPI, 191 trames), Ethernet/IPv4/TCP et decodee
    // sans erreur L2 : 75 -> 76 captures, 74 -> 75 fichiers lus,
    // 4 184 -> 4 375 trames, 4 142 -> 4 333 flux.
    // 2026-09-20 (issue #95) : +1 capture OPC UA dans protocols/opcua/
    // (opcua_loopback.pcap, corpus nDPI, 381 trames en LINKTYPE_NULL,
    // decodees sans erreur L2 depuis le decodeur de liaison) :
    // 76 -> 77 captures, 75 -> 76 fichiers lus, 4 375 -> 4 756 trames,
    // 4 333 -> 4 714 flux.
    // 2026-09-30 (ASTERIX) : +2 captures dans protocols/asterix/
    // (cat048_multicast.pcap, 203 trames, et cat_034_048.pcap, 100 trames
    // — voir SOURCE.md), toutes Ethernet/IPv4/UDP et decodees sans erreur
    // L2 : 77 -> 79 captures, 76 -> 78 fichiers lus, 4 756 -> 5 059 trames,
    // 4 714 -> 5 017 flux. Le flux brut cat21_re.ast du meme dossier n'est
    // pas une capture : le collecteur l'ignore.
    // 2026-10-08 (lot defense, epopee #125) : +34 captures — 6 dans
    // protocols/asterix/, 8 dans rtps/, 8 dans ptp/, 4 dans stanag5066/,
    // 5 dans dis/ et 3 dans ipsec/, voir leurs SOURCE.md —, toutes lues par
    // pcap-file et decodees sans erreur L2, dont deux en LINKTYPE_NULL
    // (rtps/) : 79 -> 113 captures, 78 -> 112 fichiers lus,
    // 5 059 -> 62 249 trames, 5 017 -> 62 207 flux.
    // 2026-10-12 (issue #133) : +7 captures PROFINET dans protocols/profinet/
    // (deux traces CISA icsnpp, trois ITI/ICS-Security-Tools, deux du labo
    // miguelob/ICS-Hacking — voir SOURCE.md), 2 685 trames Ethernet, dont 232
    // PN-RT sans transport, toutes decodees sans erreur L2 :
    // 113 -> 120 captures, 112 -> 119 fichiers lus, 62 249 -> 64 934 trames,
    // 62 207 -> 64 892 flux. Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-10-12 (provenance du corpus, suite de #104) : -1 capture,
    // protocols/http/simple-http-request.pcap, une trame fabriquee (MAC
    // 00:11:22:33:44:55, epoch 1 710 000 000 exactement) retiree du corpus :
    // 120 -> 119 captures, 119 -> 118 fichiers lus, 64 934 -> 64 933 trames,
    // 64 892 -> 64 891 flux. capwap-multi-wtp.pcap, fabrique lui aussi et
    // retire le meme jour, etait a la racine : ce collecteur ne le voyait pas.
    // 2026-10-12 (#98) : +14 captures PostgreSQL du corpus Zeek dans
    // protocols/postgresql/ (voir SOURCE.md), 531 trames Ethernet/IPv4/TCP
    // decodees sans erreur L2, dont les deux negatifs HTTP et MySQL sur le
    // port 5432 : 119 -> 133 captures, 118 -> 132 fichiers lus,
    // 64 933 -> 65 464 trames, 64 891 -> 65 422 flux. Aucune n'est etiquetee
    // S7Comm ni COTP.
    // 2026-10-12 (#99) : +16 captures DNP3 du corpus Zeek dans
    // protocols/dnp3/ (voir SOURCE.md), 423 trames Ethernet/IPv4, TCP et UDP,
    // decodees sans erreur L2 : 133 -> 149 captures, 132 -> 148 fichiers
    // lus, 65 464 -> 65 887 trames, 65 422 -> 65 845 flux. Aucune n'est
    // etiquetee S7Comm ni COTP.
    // 2026-10-12 (#101) : +2 captures RADIUS du corpus Zeek dans
    // protocols/radius/ (voir SOURCE.md), 23 trames dont 19 en LINKTYPE_NULL,
    // decodees sans erreur L2 : 149 -> 151 captures, 148 -> 150 fichiers
    // lus, 65 887 -> 65 910 trames, 65 845 -> 65 868 flux.
    // 2026-10-12 (#100) : +5 captures RDP du corpus Zeek dans
    // protocols/rdp/ (voir SOURCE.md), 1 246 trames Ethernet/IPv4/TCP
    // decodees sans erreur L2 : 151 -> 156 captures, 150 -> 155 fichiers
    // lus, 65 910 -> 67 156 trames, 65 868 -> 67 114 flux. Aucune n'est
    // etiquetee S7Comm ni COTP : sur le port 3389, COTP est du RDP.
    // 2026-10-12 (epopee #102) : +5 captures IEC 60870-5-104 dans
    // protocols/iec104/ (voir SOURCE.md : wiki Wireshark, nDPI, ITI), 651
    // trames Ethernet/IPv4/TCP decodees sans erreur L2 : 156 -> 161 captures,
    // 155 -> 160 fichiers lus, 67 156 -> 67 807 trames, 67 114 -> 67 765 flux.
    // Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-10-12 (epopee #102) : +2 captures BACnet/IP dans protocols/bacnet/
    // (voir SOURCE.md : ITI, nDPI), 49 trames Ethernet/IPv4/UDP decodees sans
    // erreur L2 : 161 -> 163 captures, 160 -> 162 fichiers lus,
    // 67 807 -> 67 856 trames, 67 765 -> 67 814 flux.
    // 2026-10-13 (epopee #102) : +4 captures GOOSE dans protocols/goose/
    // (voir SOURCE.md : ITI), 761 trames Ethernet (494 GOOSE, VLAN comprise,
    // et le trafic IPv4 d'un poste IEC 61850) decodees sans erreur L2 :
    // 163 -> 167 captures, 162 -> 166 fichiers lus, 67 856 -> 68 617 trames,
    // 67 814 -> 68 575 flux. iti_Sample_File_MMS_and_GOOSE.pcap porte du MMS
    // (ISO 9506) sur TPKT/COTP, port 102 : ses 32 segments COTP sont de
    // vrais COTP, mis a part ci-dessous ; aucun n'est etiquete S7Comm.
    // 2026-10-13 (#164) : +10 captures dans protocols/ntp/ (voir SOURCE.md :
    // nDPI, tracker Wireshark, tcpdump), 1 032 trames Ethernet et IP brut
    // decodees sans erreur L2 : 167 -> 177 captures, 166 -> 176 fichiers lus,
    // 68 617 -> 69 649 trames, 68 575 -> 69 607 flux. Aucune n'est etiquetee
    // S7Comm ni COTP.
    // 2026-10-13 (epopee #103) : +9 captures WireGuard dans
    // protocols/wireguard/ (voir SOURCE.md : depot Wireshark, nDPI,
    // Corelight), 1 110 trames Ethernet et IP brut decodees sans erreur L2 :
    // 177 -> 186 captures, 176 -> 185 fichiers lus, 69 649 -> 70 759 trames,
    // 69 607 -> 70 717 flux. Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-11-03 (Valmet DNA) : +1 capture dans protocols/valmet_dna/ (voir
    // SOURCE.md : capture du mainteneur, anonymisee), 720 trames
    // Ethernet/IPv4/UDP decodees sans erreur L2 : 186 -> 187 captures,
    // 185 -> 186 fichiers lus, 70 759 -> 71 479 trames, 70 717 -> 71 437
    // flux. Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-11-15 (#257) : +1 capture dans protocols/modbus/ (voir SOURCE.md :
    // 38 trames de l'Ultimate PCAP, Modbus sur UDP 502), decodees sans
    // erreur L2 : 187 -> 188 captures, 186 -> 187 fichiers lus,
    // 71 479 -> 71 517 trames, 71 437 -> 71 475 flux. Aucune n'est etiquetee
    // S7Comm ni COTP.
    // 2026-11-17 (#291) : +4 captures MQTT 5 dans protocols/mqtt/ (voir
    // SOURCE.md : tracker Wireshark), 420 trames Ethernet/IPv4/TCP decodees
    // sans erreur L2 : 188 -> 192 captures, 187 -> 191 fichiers lus,
    // 71 517 -> 71 937 trames, 71 475 -> 71 895 flux. Aucune n'est etiquetee
    // S7Comm ni COTP.
    // 2026-11-17 (#313) : +1 capture Java RMI dans protocols/java_rmi/ (voir
    // SOURCE.md : deux JVM sur la boucle locale), 394 trames
    // Ethernet/IPv4/TCP decodees sans erreur L2 : 192 -> 193 captures,
    // 191 -> 192 fichiers lus, 71 937 -> 72 331 trames, 71 895 -> 72 289
    // flux. Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-11-19 (#342) : +4 captures SIP dans protocols/sip/ (voir
    // SOURCE.md : wiki Wireshark, nDPI), 7 942 trames Ethernet/IPv4 decodees
    // sans erreur L2 : 193 -> 197 captures, 192 -> 196 fichiers lus,
    // 72 331 -> 80 273 trames, 72 289 -> 80 231 flux. Aucune n'est etiquetee
    // S7Comm ni COTP.
    // 2026-11-22 (#352) : +1 capture NMF dans protocols/nmf/ (voir
    // SOURCE.md : trames de terrain censurees), 32 trames
    // Ethernet/IPv4/TCP decodees sans erreur L2 : 197 -> 198 captures,
    // 196 -> 197 fichiers lus, 80 273 -> 80 305 trames, 80 231 -> 80 263
    // flux. Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-11-22 (#354) : +1 capture RTCP dans protocols/rtcp/ (voir
    // SOURCE.md : trames de terrain censurees), 40 trames
    // Ethernet/IPv4/UDP decodees sans erreur L2 : 198 -> 199 captures,
    // 197 -> 198 fichiers lus, 80 305 -> 80 345 trames, 80 263 -> 80 303
    // flux. Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-11-23 (#370) : +6 captures Skinny dans protocols/skinny/ (voir
    // SOURCE.md : nDPI, tracker Wireshark), 1 478 trames Ethernet ou Linux
    // cooked decodees sans erreur L2 : 199 -> 205 captures, 198 -> 204
    // fichiers lus, 80 345 -> 81 823 trames, 80 303 -> 81 781 flux. Aucune
    // n'est etiquetee S7Comm ni COTP. wireshark_8805_packets.cap finit au
    // milieu d'un enregistrement, apres ses 759 trames.
    // 2026-11-23 (#372) : +8 captures LDAP dans protocols/ldap/ (voir
    // SOURCE.md : wiki Wireshark), 161 trames Ethernet decodees sans erreur
    // L2 : 205 -> 213 captures, 204 -> 212 fichiers lus, 81 823 -> 81 984
    // trames, 81 781 -> 81 942 flux. Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-11-23 (#374) : +2 captures syslog dans protocols/syslog/ (voir
    // SOURCE.md : nDPI), 102 trames Ethernet ou IP brut decodees sans erreur
    // L2 : 213 -> 215 captures, 212 -> 214 fichiers lus, 81 984 -> 82 086
    // trames, 81 942 -> 82 044 flux. Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-11-23 (#377) : +1 capture NetBIOS, netbios/smb-browser-elections
    // .pcapng (voir SOURCE.md : wiki Wireshark), 223 trames Ethernet
    // decodees sans erreur L2 : 215 -> 216 captures, 214 -> 215 fichiers
    // lus, 82 086 -> 82 309 trames, 82 044 -> 82 267 flux. Aucune n'est
    // etiquetee S7Comm ni COTP.
    // 2026-11-23 (#379) : +10 captures Kerberos dans protocols/kerberos/
    // (voir SOURCE.md : nDPI), 689 trames Ethernet decodees sans erreur L2 :
    // 216 -> 226 captures, 215 -> 225 fichiers lus, 82 309 -> 82 998 trames,
    // 82 267 -> 82 956 flux. Aucune n'est etiquetee S7Comm ni COTP.
    // 2026-11-23 (#381) : +4 captures ONC RPC dans protocols/oncrpc/ (voir
    // SOURCE.md : nDPI et wiki Wireshark), 453 trames Ethernet decodees sans
    // erreur L2 : 226 -> 230 captures, 225 -> 229 fichiers lus, 82 998 ->
    // 83 451 trames, 82 956 -> 83 409 flux. Aucune n'est etiquetee S7Comm ni
    // COTP.
    // 2026-12-20 (#394) : +2 captures EAPOL dans protocols/eapol/ (voir
    // SOURCE.md : wiki et tracker Wireshark), 92 trames Ethernet decodees
    // sans erreur L2 : 230 -> 232 captures, 229 -> 231 fichiers lus,
    // 83 451 -> 83 543 trames, 83 409 -> 83 501 flux. Aucune n'est etiquetee
    // S7Comm ni COTP.
    // 2026-12-27 (#429) : +1 capture VRRP, vrrp/tcpdump_vrrp.pcap (voir
    // SOURCE.md), 165 trames Ethernet decodees sans erreur L2 : 232 -> 233
    // captures, 231 -> 232 fichiers lus, 83 543 -> 83 708 trames, 83 501 ->
    // 83 666 flux. Aucune n'est etiquetee S7Comm ni COTP.
    //
    // 2026-12-27 (#429) : +1 capture hsrp/ (corpus de tcpdump, voir
    // SOURCE.md), 51 trames Ethernet decodees sans erreur L2 : 233 -> 234
    // captures, 232 -> 233 fichiers lus, 83 708 -> 83 759 trames, 83 666 ->
    // 83 717 flux.
    assert_eq!(captures.len(), 234);
    assert_eq!(opened_files, 233);
    assert_eq!(frame_count, 83_759);
    // +17 / -17 depuis le support de LINKTYPE_IPV4 (228) : les 17 trames de
    // protocols/tls/tls12-dsb.pcapng echouaient toutes en L2 faute de decodeur.
    // +3 depuis l'ajout de protocols/icmp/icmp_destination_unreachable.pcapng,
    // +13 depuis celui de protocols/icmp/icmp_mtu_exceeded.pcapng.
    assert_eq!(parsed_flows, 83_717);
    assert_eq!(link_errors, 42);
    assert_eq!(
        skipped_files,
        ["mqtt/mqtt_packets_Windows.cap"],
        "only the legacy NetXRay capture is unsupported by pcap-file"
    );
    assert_eq!(
        read_errors,
        [
            ("mqtt/mqtt_packets_RedHat61_tcpdump.pcap".to_string(), 1),
            ("skinny/wireshark_8805_packets.cap".to_string(), 759),
        ],
        "the legacy RedHat capture has a malformed second pcap record, and \
         the Skinny capture of Wireshark issue 8805 stops six bytes into a \
         record header after its 759 frames"
    );
    assert!(
        s7comm_frames.is_empty(),
        "false-positive S7Comm labels: {s7comm_frames:?}"
    );
    // Le poste IEC 61850 parle MMS sur ISO-TSAP : COTP y est attendu, et la
    // crate ne decode pas MMS (hors perimetre).
    let (mms_cotp, cotp_frames): (Vec<_>, Vec<_>) = cotp_frames
        .into_iter()
        .partition(|frame| frame.starts_with("goose/iti_Sample_File_MMS_and_GOOSE.pcap:"));
    // 33 depuis #298, comme tshark sur TCP 102 : le CR de la trame 107
    // annonce une TPDU de 8192 octets en classe 0.
    assert_eq!(mms_cotp.len(), 33, "segments COTP du poste IEC 61850");
    assert!(
        cotp_frames.is_empty(),
        "false-positive COTP labels: {cotp_frames:?}"
    );
}

/// Golden S7CommPlus sur trames reelles (issue #93).
///
/// Le chemin qui distingue S7CommPlus (protocol id 0x72) d'un S7Comm
/// corrompu n'avait qu'une fixture synthetique, faute de trame reelle dans
/// le corpus. `s7comm_plus.pcap` en apporte 36.
///
/// La capture est dans `protocols/s7comm/`, que `collect_capture_files`
/// exclut du parcours de corpus : ni l'histogramme de `golden_pcaps` ni les
/// compteurs ci-dessus ne bougent.
#[test]
fn real_s7commplus_frames_are_recognized_and_never_parsed_as_s7comm() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("pcaps_exemple/protocols/s7comm/s7comm_plus.pcap");
    let FileRead::Frames { frames, .. } = read_capture(&path) else {
        panic!("s7comm_plus.pcap : capture illisible");
    };
    assert_eq!(frames.len(), 79, "s7comm_plus.pcap compte 79 trames");

    let mut s7commplus = 0;
    let mut labelled_cotp = 0;
    for (index, (link_type, data)) in frames.iter().enumerate() {
        let flow =
            parse(*link_type, data).unwrap_or_else(|error| panic!("trame {} : {error}", index + 1));
        if flow.application.as_ref().map(|a| a.protocol.label()) == Some("COTP") {
            labelled_cotp += 1;
        }
        let Some(payload) = flow
            .transport
            .as_ref()
            .and_then(|transport| transport.payload)
        else {
            continue;
        };
        if payload.is_empty() {
            continue;
        }

        match S7CommPacket::detect_protocol_version(payload) {
            Some(S7ProtocolVersion::S7CommPlus) => {
                s7commplus += 1;
                // La propriete qui compte : un PDU 0x72 ne doit jamais etre
                // decode comme du S7Comm, ni ressortir en erreur generique.
                assert_eq!(
                    S7CommPacket::try_from(payload).unwrap_err(),
                    S7CommParseError::InvalidS7ProtocolId { protocol_id: 0x72 },
                    "trame {}",
                    index + 1
                );
            }
            // Trames COTP sans charge S7 (connexion, acquittements).
            None => {}
            other => panic!("trame {} : {other:?} inattendu", index + 1),
        }
    }

    // tshark ne reconnait pas ces trames : son filtre `-Y s7comm-plus` rend
    // zero, y compris ici. L'oracle est la recherche d'octets
    // `tcp.payload =~ ^0300[0-9a-f]{4}02f08072`, qui en compte 36.
    assert_eq!(s7commplus, 36);

    // S7CommPlus n'est pas decode : le pipeline s'arrete a COTP, l'etiquette
    // la plus precise qu'il puisse produire. Fige ici pour que ce choix soit
    // visible plutot que subi.
    //
    // 63 et non les 38 de `tshark -Y cotp` : l'ecart est entier et explique.
    // La capture porte 26 retransmissions TCP, dont 25 rejouent un TPKT
    // valide (la 26e est un ACK sans charge utile). tshark suit les numeros
    // de sequence et ne redissecte pas un segment deja vu ; ce parseur est
    // sans etat et decode chaque segment sur ses propres merites — un
    // segment retransmis porte bel et bien un PDU COTP valide.
    //
    //   38 (tshark) + 25 (retransmissions porteuses) = 63
    //
    // Douze de ces retransmissions portent du 0x72 : sur les 36 trames
    // S7CommPlus ci-dessus, 24 sont des originaux et 12 des rejeux.
    assert_eq!(labelled_cotp, 63);
}
