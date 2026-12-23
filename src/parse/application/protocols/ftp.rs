// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! Module for parsing FTP control-channel messages (RFC 959).

use std::convert::TryFrom;

use crate::{
    checks::application::ftp::{
        FtpFault, looks_like_reply, parse_payload_as_utf8, parse_reply_code, require_known_command,
        split_first_line, validate_command_syntax, validate_ftp_payload_not_empty,
        validate_payload_characters,
    },
    errors::application::ftp::FtpParseError,
};

/// A parsed FTP control-channel message: either a client command or a server
/// reply.
///
/// ```mermaid
/// ---
/// title: FTP control line
/// ---
/// packet-beta
/// 0-31: "Command verb or reply code"
/// 32-95: "Optional arguments or reply text"
/// 96-111: "CRLF"
/// ```
///
/// All borrowed fields are zero-copy views into the original packet payload.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FtpMessage<'a> {
    /// A client command, e.g. `USER csanders`.
    Command {
        verb: &'a str,
        args: Option<&'a str>,
    },
    /// A server reply, e.g. `230 Logged in` or a multi-line `211-...`/`211 End.`
    /// reply. `lines` holds the text of every line after its code/separator,
    /// in order; a single-line reply has exactly one entry.
    Reply { code: u16, lines: Vec<&'a str> },
}

impl<'a> TryFrom<&'a [u8]> for FtpMessage<'a> {
    type Error = FtpParseError;

    fn try_from(payload: &'a [u8]) -> Result<Self, Self::Error> {
        parse_ftp_message(payload)
    }
}

impl FtpMessage<'_> {
    /// La decision de `try_from`, sans garder les lignes d'une reponse ni
    /// recopier le texte d'un refus (#405) : la sonde du dispatch.
    pub(crate) fn is_match(payload: &[u8]) -> bool {
        walk(payload, |_| {}).is_ok()
    }
}

/// Parses an FTP control-channel message from a given payload without
/// copying packet bytes.
pub fn parse_ftp_message(payload: &[u8]) -> Result<FtpMessage<'_>, FtpParseError> {
    let mut lines = Vec::new();
    match walk(payload, |line| lines.push(line))? {
        Walked::Command { verb, args } => Ok(FtpMessage::Command { verb, args }),
        Walked::Reply { code } => Ok(FtpMessage::Reply { code, lines }),
    }
}

/// Ce que le parcours rend ; les lignes d'une reponse vont a `keep`.
enum Walked<'a> {
    Command {
        verb: &'a str,
        args: Option<&'a str>,
    },
    Reply {
        code: u16,
    },
}

/// Le parcours que partagent le decodeur et sa sonde : `keep` recoit le
/// texte de chaque ligne d'une reponse, dans l'ordre.
fn walk<'a>(payload: &'a [u8], mut keep: impl FnMut(&'a str)) -> Result<Walked<'a>, FtpFault<'a>> {
    validate_ftp_payload_not_empty(payload)?;

    let payload_str = parse_payload_as_utf8(payload)?;
    validate_payload_characters(payload_str)?;
    let (first_line, rest) = split_first_line(payload_str)?;

    if looks_like_reply(first_line) {
        let (code, separator, text) = parse_reply_code(first_line)?;
        keep(text);
        if separator != b' ' {
            walk_continuation(code, rest, keep)?;
        }
        return Ok(Walked::Reply { code });
    }

    let mut parts = first_line.splitn(2, ' ');
    let verb = require_known_command(parts.next().unwrap_or(""))?;
    let args = parts.next().map(str::trim).filter(|s| !s.is_empty());
    validate_command_syntax(verb, args, first_line)?;

    Ok(Walked::Command { verb, args })
}

/// Les lignes d'une reponse multiligne apres la premiere, jusqu'a celle qui
/// la termine.
fn walk_continuation<'a>(
    code: u16,
    rest: &'a str,
    mut keep: impl FnMut(&'a str),
) -> Result<(), FtpParseError> {
    let mut remainder = rest;
    while !remainder.is_empty() {
        let (line, next) = split_first_line(remainder)?;
        remainder = next;
        match parse_reply_code(line) {
            // Terminator: same code, space separator.
            Ok((line_code, b' ', line_text)) if line_code == code => {
                keep(line_text);
                return Ok(());
            }
            // Continuation line repeating the code with a dash (common but
            // not mandatory per RFC 959): strip the prefix like the others.
            Ok((line_code, b'-', line_text)) if line_code == code => keep(line_text),
            // Free-form continuation line: kept as-is.
            _ => keep(line),
        }
    }

    Err(FtpParseError::MissingReplyTerminator)
}

/// Le decodeur tel qu'il coupait sa premiere ligne par `str::find` : la
/// reference des tests differentiels, ici et dans ceux du dispatch.
#[cfg(test)]
pub(crate) mod reference {
    use super::*;

    fn split_first_line(payload: &str) -> Result<(&str, &str), FtpParseError> {
        match payload.find("\r\n") {
            Some(index) => Ok((&payload[..index], &payload[index + 2..])),
            None => Err(FtpParseError::IncompleteLine),
        }
    }

    fn parse_reply_code(line: &str) -> Result<(u16, u8, &str), FtpParseError> {
        let bytes = line.as_bytes();
        if bytes.len() < 4 || !bytes[..3].iter().all(u8::is_ascii_digit) {
            return Err(FtpParseError::InvalidReplyCode(line.to_string()));
        }
        let separator = bytes[3];
        if separator != b' ' && separator != b'-' {
            return Err(FtpParseError::InvalidReplyCode(line.to_string()));
        }
        let code: u16 = line[..3].parse().expect("validated ASCII digits");
        if !(100..=599).contains(&code) {
            return Err(FtpParseError::InvalidReplyCode(line.to_string()));
        }
        Ok((code, separator, &line[4..]))
    }

    pub(crate) fn parse_ftp_message(payload: &[u8]) -> Result<FtpMessage<'_>, FtpParseError> {
        validate_ftp_payload_not_empty(payload)?;

        let payload_str = parse_payload_as_utf8(payload)?;
        validate_payload_characters(payload_str)?;
        let (first_line, rest) = split_first_line(payload_str)?;

        if looks_like_reply(first_line) {
            let (code, separator, text) = parse_reply_code(first_line)?;
            if separator == b' ' {
                return Ok(FtpMessage::Reply {
                    code,
                    lines: vec![text],
                });
            }

            let mut lines = vec![text];
            let mut remainder = rest;
            while !remainder.is_empty() {
                let (line, next) = split_first_line(remainder)?;
                remainder = next;
                match parse_reply_code(line) {
                    Ok((line_code, b' ', line_text)) if line_code == code => {
                        lines.push(line_text);
                        return Ok(FtpMessage::Reply { code, lines });
                    }
                    Ok((line_code, b'-', line_text)) if line_code == code => {
                        lines.push(line_text);
                    }
                    _ => lines.push(line),
                }
            }
            return Err(FtpParseError::MissingReplyTerminator);
        }

        let mut parts = first_line.splitn(2, ' ');
        let verb = require_known_command(parts.next().unwrap_or(""))?;
        let args = parts.next().map(str::trim).filter(|s| !s.is_empty());
        validate_command_syntax(verb, args, first_line)?;

        Ok(FtpMessage::Command { verb, args })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le decodeur rend le message ou l'erreur de sa reference : sur les
    /// trames du corpus et des commandes a arguments, leurs troncatures, des
    /// fins de ligne inserees a chaque position et chaque octet remplace par
    /// les octets qui comptent pour une ligne de commande ou de reponse.
    #[test]
    fn test_decoder_agrees_with_the_reference() {
        let seeds: [&[u8]; 10] = [
            WELCOME_REPLY,
            USER_COMMAND,
            PASSWORD_REQUIRED_REPLY,
            FEAT_REPLY,
            PWD_REPLY,
            b"211-Features:\r\n211-MDTM\r\n299 autre code\r\n211 End\r\n211 trop\r\n",
            b"PORT 192,168,0,1,19,137\r\n",
            b"EPRT |2|2001:db8::1|5282|\r\nNOOP\r\n",
            b"quit\r\n",
            b"RETR caf\xc3\xa9.txt\r\n",
        ];
        let (mut accepted, mut checked) = (0, 0);
        let mut check = |payload: &[u8]| {
            let decoded = parse_ftp_message(payload);
            assert_eq!(
                decoded,
                reference::parse_ftp_message(payload),
                "{payload:?}"
            );
            accepted += usize::from(decoded.is_ok());
            checked += 1;
        };
        check(b"");
        for seed in seeds {
            check(seed);
            let mut mutated = seed.to_vec();
            for position in 0..seed.len() {
                check(&seed[..position]);
                let original = seed[position];
                for value in [
                    b'\r',
                    b'\n',
                    b' ',
                    b'-',
                    b'\t',
                    b'2',
                    b'9',
                    b'P',
                    0x00,
                    0x80,
                    original ^ 0x20,
                    original.wrapping_add(1),
                ] {
                    mutated[position] = value;
                    check(&mutated);
                }
                mutated[position] = original;
                for inserted in [&b"\r\n"[..], b"\r", b"211 ", b"211-", b" "] {
                    let mut longer = seed[..position].to_vec();
                    longer.extend_from_slice(inserted);
                    longer.extend_from_slice(&seed[position..]);
                    check(&longer);
                }
            }
        }
        assert!(checked > 5_000, "{checked} payloads");
        assert!(accepted > 1_000, "{accepted} messages decodes");
    }

    // Trames reelles : pcaps_exemple/ftp.pcap (session FTP complete vers
    // 192.168.0.193:21).

    /// Trame 4 : bienvenue du serveur.
    const WELCOME_REPLY: &[u8] = b"220 Chris Sanders FTP Server\r\n";
    /// Trame 5 : commande USER.
    const USER_COMMAND: &[u8] = b"USER csanders\r\n";
    /// Trame 6 : mot de passe requis.
    const PASSWORD_REQUIRED_REPLY: &[u8] = b"331 Password required for csanders.\r\n";
    /// Trame 12 : reponse multi-lignes a FEAT.
    const FEAT_REPLY: &[u8] = b"211-Extensions supported:\r\n CLNT\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n211 End.\r\n";
    /// Trame 18 : reponse a PWD, chemin entre guillemets.
    const PWD_REPLY: &[u8] = b"257 \"/\" is current directory.\r\n";

    #[test]
    fn test_parse_welcome_reply() {
        let message = FtpMessage::try_from(WELCOME_REPLY).expect("valid reply");
        assert_eq!(
            message,
            FtpMessage::Reply {
                code: 220,
                lines: vec!["Chris Sanders FTP Server"],
            }
        );
    }

    #[test]
    fn test_parse_user_command() {
        let message = FtpMessage::try_from(USER_COMMAND).expect("valid command");
        assert_eq!(
            message,
            FtpMessage::Command {
                verb: "USER",
                args: Some("csanders"),
            }
        );
    }

    #[test]
    fn test_parse_password_required_reply() {
        let message = FtpMessage::try_from(PASSWORD_REQUIRED_REPLY).expect("valid reply");
        assert_eq!(
            message,
            FtpMessage::Reply {
                code: 331,
                lines: vec!["Password required for csanders."],
            }
        );
    }

    #[test]
    fn test_parse_multiline_feat_reply() {
        let message = FtpMessage::try_from(FEAT_REPLY).expect("valid multi-line reply");
        assert_eq!(
            message,
            FtpMessage::Reply {
                code: 211,
                lines: vec![
                    "Extensions supported:",
                    " CLNT",
                    " MDTM",
                    " PASV",
                    " REST STREAM",
                    " SIZE",
                    "End.",
                ],
            }
        );
    }

    #[test]
    fn test_parse_pwd_reply_with_quoted_path() {
        let message = FtpMessage::try_from(PWD_REPLY).expect("valid reply");
        assert_eq!(
            message,
            FtpMessage::Reply {
                code: 257,
                lines: vec!["\"/\" is current directory."],
            }
        );
    }

    #[test]
    fn test_parse_command_without_args() {
        let message = FtpMessage::try_from(&b"SYST\r\n"[..]).expect("valid command");
        assert_eq!(
            message,
            FtpMessage::Command {
                verb: "SYST",
                args: None,
            }
        );
    }

    #[test]
    fn test_commands_are_case_insensitive_and_zero_copy() {
        // Trame 1 (originale 329) de
        // pcaps_exemple/protocols/ftp/ftp_ipv6_lowercase.pcapng.
        let payload = b"opts utf8 on\r\n";
        let message = FtpMessage::try_from(&payload[..]).expect("valid lower-case command");
        assert_eq!(
            message,
            FtpMessage::Command {
                verb: "opts",
                args: Some("utf8 on"),
            }
        );
        let range = payload.as_ptr_range();
        match message {
            FtpMessage::Command { verb, args } => {
                assert!(range.contains(&verb.as_ptr()));
                assert!(range.contains(&args.expect("args").as_ptr()));
            }
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn test_modern_extension_commands_are_recognized() {
        for payload in [
            &b"MLST\r\n"[..],
            &b"MLSD pub\r\n"[..],
            &b"AUTH TLS\r\n"[..],
            &b"PBSZ 0\r\n"[..],
            &b"PROT P\r\n"[..],
            &b"LPRT 4,4,127,0,0,1,2,8,73\r\n"[..],
        ] {
            assert!(
                FtpMessage::try_from(payload).is_ok(),
                "payload: {payload:?}"
            );
        }
    }

    #[test]
    fn test_parse_is_zero_copy() {
        let message = FtpMessage::try_from(USER_COMMAND).expect("valid command");
        let range = USER_COMMAND.as_ptr_range();
        match message {
            FtpMessage::Command { verb, args } => {
                assert!(range.contains(&verb.as_ptr()));
                assert!(range.contains(&args.expect("args").as_ptr()));
            }
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn test_empty_payload_is_an_error() {
        assert_eq!(
            FtpMessage::try_from(&[][..]),
            Err(FtpParseError::EmptyPayload)
        );
    }

    #[test]
    fn test_unknown_command_is_rejected() {
        let payload = b"BONJOUR tout le monde\r\n";
        assert_eq!(
            FtpMessage::try_from(&payload[..]),
            Err(FtpParseError::UnknownCommand("BONJOUR".to_string()))
        );
    }

    #[test]
    fn test_multiline_reply_missing_terminator_is_an_error() {
        let payload = b"211-Extensions supported:\r\n CLNT\r\n";
        assert_eq!(
            FtpMessage::try_from(&payload[..]),
            Err(FtpParseError::MissingReplyTerminator)
        );
    }

    #[test]
    fn test_line_without_crlf_is_incomplete() {
        assert_eq!(
            FtpMessage::try_from(&b"USER alice"[..]),
            Err(FtpParseError::IncompleteLine)
        );
        assert_eq!(
            FtpMessage::try_from(&b"211-Features\r\n MLST"[..]),
            Err(FtpParseError::IncompleteLine)
        );
    }

    #[test]
    fn test_invalid_reply_range_and_command_arity_are_rejected() {
        assert_eq!(
            FtpMessage::try_from(&b"999 impossible\r\n"[..]),
            Err(FtpParseError::InvalidReplyCode(
                "999 impossible".to_string()
            ))
        );
        assert_eq!(
            FtpMessage::try_from(&b"NOOP unexpected\r\n"[..]),
            Err(FtpParseError::InvalidCommandSyntax(
                "NOOP unexpected".to_string()
            ))
        );
        assert_eq!(
            FtpMessage::try_from(&b"RETR\r\n"[..]),
            Err(FtpParseError::InvalidCommandSyntax("RETR".to_string()))
        );
    }

    #[test]
    fn test_non_utf8_payload_is_an_error() {
        let payload = [0xFFu8, 0xFE, 0xFD];
        assert_eq!(
            FtpMessage::try_from(&payload[..]),
            Err(FtpParseError::InvalidUtf8)
        );
    }

    /// Issue #109 : un CR ou un LF nu dans l'argument d'une commande est
    /// refuse (RFC 959 §5.3.2), avec une erreur nommee.
    #[test]
    fn test_bare_cr_or_lf_in_an_argument_is_rejected() {
        assert_eq!(
            FtpMessage::try_from(&b"STOR a\nb\r\n"[..]),
            Err(FtpParseError::BareLineBreak { offset: 6 })
        );
        assert_eq!(
            FtpMessage::try_from(&b"STOR a\rb\r\n"[..]),
            Err(FtpParseError::BareLineBreak { offset: 6 })
        );
        // Une reponse n'y a pas droit non plus.
        assert_eq!(
            FtpMessage::try_from(&b"220 Welcome\nto the server\r\n"[..]),
            Err(FtpParseError::BareLineBreak { offset: 11 })
        );
    }

    /// Issue #109 : les quatre entrees du fuzz nocturne qui ont fait echouer
    /// l'oracle FTP (#107, runs 33303582320, 35430998713, 35500009371 et
    /// 35705447950), payload TCP tel que la crate le decoupe. Octets
    /// synthetiques produits par libFuzzer, pas des trames reelles. Chacune
    /// etait un `Command { verb: "STOR", .. }` ; la quatrieme n'a pas d'octet
    /// de controle dans sa ligne de commande, seulement apres elle.
    #[test]
    fn test_nightly_fuzz_inputs_of_107_are_rejected() {
        for (payload, expected) in [
            (
                &b"STOR SPSH-*\x17\x14\x00\x0a\x0d\x0a\x17\x15\x00\x17\x00\x00"[..],
                FtpParseError::ControlCharacter {
                    offset: 11,
                    byte: 0x17,
                },
            ),
            (
                &b"STOR PSH-*\x17\x14  \x0d\x0a\x17\x15\x00\x17\x00\x00\x10"[..],
                FtpParseError::ControlCharacter {
                    offset: 10,
                    byte: 0x17,
                },
            ),
            (
                &b"STOR PSH-*\x17\x14\x00 \x0d\x0a\x17\x15\x00\x17"[..],
                FtpParseError::ControlCharacter {
                    offset: 10,
                    byte: 0x17,
                },
            ),
            (
                &b"STOR +2\x0d\x0a\x17\x15\x00\x17\x0a\x0d\x0a\x17\x15\x00\x17\x00\x00\x10"[..],
                FtpParseError::ControlCharacter {
                    offset: 9,
                    byte: 0x17,
                },
            ),
        ] {
            assert_eq!(
                FtpMessage::try_from(payload),
                Err(expected),
                "payload {payload:?}"
            );
        }
    }

    /// Une tabulation reste admise dans un argument (RFC 959 : tout ASCII
    /// sauf CR et LF) : synthetique, aucune capture du corpus n'en porte.
    #[test]
    fn test_tab_in_an_argument_is_still_accepted() {
        assert_eq!(
            FtpMessage::try_from(&b"STOR a\tb\r\n"[..]),
            Ok(FtpMessage::Command {
                verb: "STOR",
                args: Some("a\tb"),
            })
        );
    }
}
