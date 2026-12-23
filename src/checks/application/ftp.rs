// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use crate::{
    checks::application::{TextOctetFault, find_text_line_fault, http::find_crlf},
    errors::application::ftp::FtpParseError,
};

/// Standard FTP commands (RFC 959 and common extensions) accepted by the
/// parser. Restricting to known verbs keeps random text payloads from being
/// classified as FTP.
///
/// Issue #306 adds the experimental forms that RFC 1123 §4.1.3.1 asks every
/// implementation to recognize (`XPWD`, `XMKD`, `XRMD`, `XCUP`, `XCWD`,
/// which Windows `ftp.exe` sends), `LPSV` (RFC 1639), the security commands
/// of RFC 2228 (`ADAT`, `CCC`, `MIC`, `CONF`, `ENC`), `LANG` (RFC 2640) and
/// `HOST` (RFC 7151).
const FTP_COMMANDS: [&str; 59] = [
    "USER", "PASS", "ACCT", "CWD", "CDUP", "SMNT", "QUIT", "REIN", "PORT", "PASV", "TYPE", "STRU",
    "MODE", "RETR", "STOR", "STOU", "APPE", "ALLO", "REST", "RNFR", "RNTO", "ABOR", "DELE", "RMD",
    "MKD", "PWD", "LIST", "NLST", "SITE", "SYST", "STAT", "HELP", "NOOP", "FEAT", "CLNT", "OPTS",
    "EPSV", "EPRT", "SIZE", "MDTM", "MLST", "MLSD", "AUTH", "PBSZ", "PROT", "LPRT", "XPWD", "XMKD",
    "XRMD", "XCUP", "XCWD", "LPSV", "ADAT", "CCC", "MIC", "CONF", "ENC", "LANG", "HOST",
];

/// Checks that the FTP payload is not empty.
/// Un refus dont le texte n'est pas encore recopie : la sonde le jette tel
/// quel, le decodeur public le convertit en [`FtpParseError`] (#405).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FtpFault<'a> {
    /// Une erreur sans texte, deja dans sa forme publique.
    Ready(FtpParseError),
    UnknownCommand(&'a str),
    InvalidCommandSyntax(&'a str),
    InvalidReplyCode(&'a str),
}

impl From<FtpParseError> for FtpFault<'_> {
    fn from(error: FtpParseError) -> Self {
        Self::Ready(error)
    }
}

impl From<FtpFault<'_>> for FtpParseError {
    fn from(fault: FtpFault<'_>) -> Self {
        match fault {
            FtpFault::Ready(error) => error,
            FtpFault::UnknownCommand(verb) => Self::UnknownCommand(verb.to_string()),
            FtpFault::InvalidCommandSyntax(line) => Self::InvalidCommandSyntax(line.to_string()),
            FtpFault::InvalidReplyCode(line) => Self::InvalidReplyCode(line.to_string()),
        }
    }
}

pub fn validate_ftp_payload_not_empty(payload: &[u8]) -> Result<(), FtpParseError> {
    if payload.is_empty() {
        return Err(FtpParseError::EmptyPayload);
    }
    Ok(())
}

/// Validates that the payload is UTF-8 and returns it as a borrowed `&str`.
pub fn parse_payload_as_utf8(payload: &[u8]) -> Result<&str, FtpParseError> {
    std::str::from_utf8(payload).map_err(|_| FtpParseError::InvalidUtf8)
}

/// Rejects a bare CR or LF and any control character other than TAB, in the
/// first line as well as in whatever follows it: the control connection
/// carries text only (RFC 959 §5.3.2 excludes CR and LF from every argument).
///
/// Issue #109: without this check, `STOR a\nb\r\n` or `STOR +2\r\n\x17\x15\x00`
/// was a complete command, and the off-port rule of issue #66 labelled such
/// binary payloads FTP.
pub fn validate_payload_characters(payload: &str) -> Result<(), FtpParseError> {
    match find_text_line_fault(payload.as_bytes()) {
        None => Ok(()),
        Some(TextOctetFault::BareLineBreak { offset }) => {
            Err(FtpParseError::BareLineBreak { offset })
        }
        Some(TextOctetFault::ControlCharacter { offset, byte }) => {
            Err(FtpParseError::ControlCharacter { offset, byte })
        }
    }
}

/// Splits off the first CRLF-terminated line, returning the line (without the
/// CRLF) and the remainder of the payload.
pub fn split_first_line(payload: &str) -> Result<(&str, &str), FtpParseError> {
    find_crlf(payload.as_bytes())
        .and_then(|index| Some((payload.get(..index)?, payload.get(index + 2..)?)))
        .ok_or(FtpParseError::IncompleteLine)
}

/// Requires the command verb to be a known FTP command, returning it borrowed.
pub fn require_known_command(verb: &str) -> Result<&str, FtpFault<'_>> {
    if FTP_COMMANDS
        .iter()
        .any(|command| command.eq_ignore_ascii_case(verb))
    {
        Ok(verb)
    } else {
        Err(FtpFault::UnknownCommand(verb))
    }
}

/// Performs command-specific minimum arity and syntax checks.
///
/// This deliberately leaves path names and extension parameters opaque: they
/// remain zero-copy and their interpretation belongs to the FTP command that
/// consumes them.
pub fn validate_command_syntax<'a>(
    verb: &str,
    args: Option<&str>,
    line: &'a str,
) -> Result<(), FtpFault<'a>> {
    let has_args = args.is_some_and(|value| !value.is_empty());

    if [
        "CDUP", "QUIT", "REIN", "PASV", "ABOR", "PWD", "SYST", "NOOP", "FEAT", "XPWD", "XCUP",
        "LPSV", "CCC",
    ]
    .iter()
    .any(|command| command.eq_ignore_ascii_case(verb))
        && has_args
    {
        return Err(invalid_command(line));
    }

    if [
        "USER", "PASS", "ACCT", "CWD", "SMNT", "PORT", "TYPE", "STRU", "MODE", "RETR", "STOR",
        "APPE", "ALLO", "REST", "RNFR", "RNTO", "DELE", "RMD", "MKD", "SITE", "CLNT", "OPTS",
        "EPRT", "SIZE", "MDTM", "AUTH", "PBSZ", "PROT", "LPRT", "XMKD", "XRMD", "XCWD", "ADAT",
        "MIC", "CONF", "ENC", "HOST",
    ]
    .iter()
    .any(|command| command.eq_ignore_ascii_case(verb))
        && !has_args
    {
        return Err(invalid_command(line));
    }

    let Some(args) = args else {
        return Ok(());
    };

    if verb.eq_ignore_ascii_case("PORT") && !valid_port(args) {
        return Err(invalid_command(line));
    }
    if verb.eq_ignore_ascii_case("EPRT") && !valid_eprt(args) {
        return Err(invalid_command(line));
    }
    if verb.eq_ignore_ascii_case("LPRT") && !valid_lprt(args) {
        return Err(invalid_command(line));
    }
    if verb.eq_ignore_ascii_case("PBSZ") && args.parse::<u64>().is_err() {
        return Err(invalid_command(line));
    }
    if verb.eq_ignore_ascii_case("PROT")
        && !["C", "S", "E", "P"]
            .iter()
            .any(|level| level.eq_ignore_ascii_case(args))
    {
        return Err(invalid_command(line));
    }

    Ok(())
}

fn invalid_command(line: &str) -> FtpFault<'_> {
    FtpFault::InvalidCommandSyntax(line)
}

fn valid_port(args: &str) -> bool {
    let mut count = 0usize;
    for part in args.split(',') {
        if part.is_empty() || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 6
}

fn valid_eprt(args: &str) -> bool {
    let bytes = args.as_bytes();
    let Some(&delimiter) = bytes.first() else {
        return false;
    };
    if !(33..=126).contains(&delimiter) {
        return false;
    }

    // Quatre champs exactement, le dernier vide : `|famille|adresse|port|`.
    let mut fields = args[1..].split(char::from(delimiter));
    let (Some(family), Some(address), Some(port), Some(""), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return false;
    };
    family.parse::<u8>().is_ok_and(|family| family != 0)
        && !address.is_empty()
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

/// `famille,longueur d'adresse,adresse...,longueur de port,port...` (RFC
/// 1639), chaque valeur sur un octet : les deux longueurs pavent la liste.
fn valid_lprt(args: &str) -> bool {
    let mut count = 0usize;
    let mut family = 0u8;
    let mut address_len = 0usize;
    let mut port_len = None;
    for part in args.split(',') {
        let Ok(value) = part.parse::<u8>() else {
            return false;
        };
        match count {
            0 => family = value,
            1 => address_len = usize::from(value),
            index if index == 2 + address_len => port_len = Some(value),
            _ => {}
        }
        count += 1;
    }
    let Some(port_len) = port_len else {
        return false;
    };

    count >= 5
        && family != 0
        && address_len != 0
        && port_len != 0
        && count == 2 + address_len + 1 + usize::from(port_len)
}

/// Returns whether a line starts like an FTP reply. This lets callers retain a
/// precise `InvalidReplyCode` error for malformed numeric status lines.
pub fn looks_like_reply(line: &str) -> bool {
    line.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

/// Parses a 3-digit FTP reply code from the start of `line`, returning the
/// code, the separator that follows it (`' '` or `'-'`), and the rest of the
/// line after the separator.
pub fn parse_reply_code(line: &str) -> Result<(u16, u8, &str), FtpFault<'_>> {
    let bytes = line.as_bytes();
    if bytes.len() < 4 || !bytes[..3].iter().all(u8::is_ascii_digit) {
        return Err(FtpFault::InvalidReplyCode(line));
    }
    let separator = bytes[3];
    if separator != b' ' && separator != b'-' {
        return Err(FtpFault::InvalidReplyCode(line));
    }
    // Digits are ASCII, so byte slicing at these offsets is safe on the `&str`.
    #[expect(
        clippy::expect_used,
        reason = "les 3 octets viennent d'etre valides comme chiffres ASCII"
    )]
    let code: u16 = line[..3].parse().expect("validated ASCII digits");
    if !(100..=599).contains(&code) {
        return Err(FtpFault::InvalidReplyCode(line));
    }
    Ok((code, separator, &line[4..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `valid_eprt` et `valid_lprt` tels qu'ils etaient ecrits avant #405,
    /// sur un `Vec` de champs : la reference du test d'equivalence.
    fn valid_eprt_by_collecting(args: &str) -> bool {
        let bytes = args.as_bytes();
        let Some(&delimiter) = bytes.first() else {
            return false;
        };
        if !(33..=126).contains(&delimiter) {
            return false;
        }

        let delimiter = char::from(delimiter);
        let fields: Vec<_> = args[1..].split(delimiter).collect();
        fields.len() == 4
            && fields[3].is_empty()
            && fields[0].parse::<u8>().is_ok_and(|family| family != 0)
            && !fields[1].is_empty()
            && fields[2].parse::<u16>().is_ok_and(|port| port != 0)
    }

    fn valid_lprt_by_collecting(args: &str) -> bool {
        let Some(values) = args
            .split(',')
            .map(str::parse::<u8>)
            .collect::<Result<Vec<_>, _>>()
            .ok()
        else {
            return false;
        };
        if values.len() < 5 {
            return false;
        }

        let address_len = usize::from(values[1]);
        let port_len_index = 2 + address_len;
        let Some(&port_len) = values.get(port_len_index) else {
            return false;
        };

        values[0] != 0
            && address_len != 0
            && port_len != 0
            && values.len() == port_len_index + 1 + usize::from(port_len)
    }

    /// Les deux validations sans `Vec` rendent la decision de leur ecriture
    /// d'avant : sur toutes les listes de un a sept champs tires d'un petit
    /// alphabet (LPRT), et sur des arguments EPRT alteres octet par octet.
    #[test]
    fn test_port_arguments_agree_with_their_collecting_form() {
        let tokens = ["0", "1", "2", "3", "256", ""];
        let mut accepted = 0usize;
        let mut indices = vec![0usize];
        while indices.len() <= 7 {
            let args = indices
                .iter()
                .map(|index| tokens[*index])
                .collect::<Vec<_>>()
                .join(",");
            let expected = valid_lprt_by_collecting(&args);
            assert_eq!(valid_lprt(&args), expected, "{args:?}");
            accepted += usize::from(expected);

            // Compteur en base `tokens.len()`, un chiffre de plus au debordement.
            let mut position = 0;
            loop {
                if position == indices.len() {
                    indices.push(0);
                    break;
                }
                indices[position] += 1;
                if indices[position] < tokens.len() {
                    break;
                }
                indices[position] = 0;
                position += 1;
            }
        }
        assert!(accepted > 100, "{accepted} listes LPRT acceptees seulement");
        for args in [
            "4,4,127,0,0,1,2,8,73",
            "6,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,2,8,73",
        ] {
            assert!(valid_lprt(args), "{args:?}");
            assert!(valid_lprt_by_collecting(args), "{args:?}");
        }

        let mut accepted = 0usize;
        for seed in [
            "|1|132.235.1.2|6275|",
            "|2|1080::8:800:200C:417A|5282|",
            "!1!10.0.0.1!80!",
            "|1|a|1||",
            "||||",
            "|",
            "",
        ] {
            let mut bytes = seed.as_bytes().to_vec();
            for position in 0..=bytes.len() {
                for value in [b'|', b'!', b'0', b'9', b'x', b' ', 0x7F] {
                    let mut inserted = bytes.clone();
                    inserted.insert(position, value);
                    for candidate in [Some(inserted), {
                        (position < bytes.len()).then(|| {
                            let original = std::mem::replace(&mut bytes[position], value);
                            let replaced = bytes.clone();
                            bytes[position] = original;
                            replaced
                        })
                    }]
                    .into_iter()
                    .flatten()
                    {
                        let args = std::str::from_utf8(&candidate).expect("ASCII");
                        let expected = valid_eprt_by_collecting(args);
                        assert_eq!(valid_eprt(args), expected, "{args:?}");
                        accepted += usize::from(expected);
                    }
                }
                let args = &seed[..position];
                assert_eq!(valid_eprt(args), valid_eprt_by_collecting(args), "{args:?}");
            }
        }
        assert!(
            accepted > 20,
            "{accepted} arguments EPRT acceptes seulement"
        );
    }

    #[test]
    fn test_parse_payload_as_utf8_invalid() {
        assert_eq!(
            parse_payload_as_utf8(&[0xFF, 0xFE]),
            Err(FtpParseError::InvalidUtf8)
        );
    }

    #[test]
    fn test_validate_payload_characters() {
        assert_eq!(validate_payload_characters("STOR fichier.bin\r\n"), Ok(()));
        assert_eq!(
            validate_payload_characters("211-Extensions supported:\r\n CLNT\r\n211 End.\r\n"),
            Ok(())
        );
        assert_eq!(validate_payload_characters("STOR a\tb\r\n"), Ok(()));
        assert_eq!(
            validate_payload_characters("STOR a\nb\r\n"),
            Err(FtpParseError::BareLineBreak { offset: 6 })
        );
        assert_eq!(
            validate_payload_characters("STOR a\rb\r\n"),
            Err(FtpParseError::BareLineBreak { offset: 6 })
        );
        assert_eq!(
            validate_payload_characters("STOR a\x00b\r\n"),
            Err(FtpParseError::ControlCharacter {
                offset: 6,
                byte: 0x00
            })
        );
        // Ce qui suit la ligne de commande compte aussi.
        assert_eq!(
            validate_payload_characters("STOR +2\r\n\x17\x15"),
            Err(FtpParseError::ControlCharacter {
                offset: 9,
                byte: 0x17
            })
        );
    }

    #[test]
    fn test_split_first_line_with_separator() {
        assert_eq!(
            split_first_line("USER a\r\nPASS b"),
            Ok(("USER a", "PASS b"))
        );
    }

    #[test]
    fn test_split_first_line_without_separator() {
        assert_eq!(
            split_first_line("USER a"),
            Err(FtpParseError::IncompleteLine)
        );
    }

    #[test]
    fn test_require_known_command() {
        assert_eq!(require_known_command("USER"), Ok("USER"));
        assert_eq!(require_known_command("user"), Ok("user"));
        assert_eq!(require_known_command("MLSD"), Ok("MLSD"));
        assert_eq!(require_known_command("lprt"), Ok("lprt"));
        assert_eq!(
            require_known_command("BONJOUR"),
            Err(FtpFault::UnknownCommand("BONJOUR"))
        );
    }

    #[test]
    fn test_parse_reply_code_single_line() {
        assert_eq!(
            parse_reply_code("230 Logged in"),
            Ok((230, b' ', "Logged in"))
        );
    }

    #[test]
    fn test_parse_reply_code_continuation() {
        assert_eq!(
            parse_reply_code("211-Extensions supported:"),
            Ok((211, b'-', "Extensions supported:"))
        );
    }

    #[test]
    fn test_parse_reply_code_invalid() {
        assert!(parse_reply_code("abc Logged in").is_err());
        assert!(parse_reply_code("23").is_err());
        assert!(parse_reply_code("230Logged in").is_err());
        assert!(parse_reply_code("999 impossible").is_err());
    }

    #[test]
    fn test_validate_command_syntax() {
        assert_eq!(validate_command_syntax("NOOP", None, "NOOP"), Ok(()));
        assert!(validate_command_syntax("NOOP", Some("extra"), "NOOP extra").is_err());
        assert!(validate_command_syntax("USER", None, "USER").is_err());
        assert_eq!(
            validate_command_syntax("PORT", Some("127,0,0,1,8,1"), "PORT 127,0,0,1,8,1"),
            Ok(())
        );
        assert!(validate_command_syntax("PORT", Some("127,0,0,999,8,1"), "bad").is_err());
        assert_eq!(
            validate_command_syntax("EPRT", Some("|2|::1|2121|"), "EPRT |2|::1|2121|"),
            Ok(())
        );
        assert_eq!(
            validate_command_syntax(
                "LPRT",
                Some("6,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,2,8,73"),
                "LPRT valid"
            ),
            Ok(())
        );
        assert_eq!(validate_command_syntax("PBSZ", Some("0"), "PBSZ 0"), Ok(()));
        assert!(validate_command_syntax("PBSZ", Some("many"), "PBSZ many").is_err());
        assert_eq!(validate_command_syntax("PROT", Some("p"), "PROT p"), Ok(()));
        assert!(validate_command_syntax("PROT", Some("X"), "PROT X").is_err());
    }
}
