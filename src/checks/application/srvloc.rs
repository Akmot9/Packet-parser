// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use crate::errors::application::srvloc::SrvlocPacketParseError;

pub fn validate_packet_not_empty(payload: &[u8]) -> Result<(), SrvlocPacketParseError> {
    if payload.is_empty() {
        return Err(SrvlocPacketParseError::InvalidPacketLength);
    }

    Ok(())
}

pub fn ensure_len(buf: &[u8], needed: usize) -> Result<(), SrvlocPacketParseError> {
    if buf.len() < needed {
        Err(SrvlocPacketParseError::Truncated {
            expected_at_least: needed,
            actual: buf.len(),
        })
    } else {
        Ok(())
    }
}

/// Highest function code defined by SLPv1 (RFC 2165) : SrvTypeRply = 10.
pub const SRVLOC_V1_MAX_FUNCTION: u8 = 10;
/// Highest function code defined by SLPv2 (RFC 2608) : SAAdvert = 11.
pub const SRVLOC_V2_MAX_FUNCTION: u8 = 11;

/// Code fonction SrvRqst (Service Request), commun a RFC 2165 et RFC 2608.
pub const SRVLOC_FUNCTION_SRV_RQST: u8 = 1;
/// Code fonction SrvRply (Service Reply), commun a RFC 2165 et RFC 2608.
pub const SRVLOC_FUNCTION_SRV_RPLY: u8 = 2;
/// Code fonction DAAdvert (DA Advertisement), commun a RFC 2165 et RFC 2608.
pub const SRVLOC_FUNCTION_DA_ADVERT: u8 = 8;

/// Validates that the length declared in the SRVLOC header matches the actual
/// payload length. This is the strongest guard against foreign payloads
/// (e.g. DHCP/BOOTP, whose first bytes mimic an SLP header) being
/// misclassified as SRVLOC.
pub fn validate_declared_packet_length(
    declared: usize,
    actual: usize,
) -> Result<(), SrvlocPacketParseError> {
    if declared != actual {
        return Err(SrvlocPacketParseError::InconsistentPacketLength { declared, actual });
    }
    Ok(())
}

/// Validates that the function code exists for the given SLP version
/// (RFC 2165 for v1, RFC 2608 for v2). Function 0 is never valid.
pub fn validate_function(version: u8, function: u8) -> Result<(), SrvlocPacketParseError> {
    let max = match version {
        1 => SRVLOC_V1_MAX_FUNCTION,
        2 => SRVLOC_V2_MAX_FUNCTION,
        other => return Err(SrvlocPacketParseError::UnsupportedVersion(other)),
    };
    if function == 0 || function > max {
        return Err(SrvlocPacketParseError::UnsupportedFunction { version, function });
    }
    Ok(())
}

/// Validates that `slice` is valid UTF-8 and returns it borrowed as `&str`.
///
/// Zero-copy: no allocation, the returned `&str` points into the original packet.
pub fn validate_utf8<'a>(
    slice: &'a [u8],
    field: &'static str,
) -> Result<&'a str, SrvlocPacketParseError> {
    core::str::from_utf8(slice).map_err(|_| SrvlocPacketParseError::InvalidUtf8(field))
}

/// Length of the fixed SLPv1 header (version through XID, RFC 2165
/// section 7), in bytes.
const SRVLOC_V1_HEADER_LENGTH: usize = 12;
/// Length of the fixed SLPv2 header (version through lang tag length), in bytes.
const SRVLOC_V2_HEADER_LENGTH: usize = 14;

/// Validates that the packet holds at least the fixed SLPv1 header (12 bytes).
pub fn validate_v1_header_length(payload: &[u8]) -> Result<(), SrvlocPacketParseError> {
    ensure_len(payload, SRVLOC_V1_HEADER_LENGTH)
}

/// Validates that the packet holds at least the fixed SLPv2 header (14 bytes).
pub fn validate_v2_header_length(payload: &[u8]) -> Result<(), SrvlocPacketParseError> {
    ensure_len(payload, SRVLOC_V2_HEADER_LENGTH)
}

/// Lit un `u8` a `offset` et avance le curseur en cas de succes.
pub fn read_u8(buf: &[u8], offset: &mut usize) -> Result<u8, SrvlocPacketParseError> {
    ensure_len(buf, *offset + 1)?;
    let v = buf[*offset];
    *offset += 1;
    Ok(v)
}

/// Reads a big-endian `u16` at `offset` and advances the cursor on success.
pub fn read_u16(buf: &[u8], offset: &mut usize) -> Result<u16, SrvlocPacketParseError> {
    ensure_len(buf, *offset + 2)?;
    let v = u16::from_be_bytes([buf[*offset], buf[*offset + 1]]);
    *offset += 2;
    Ok(v)
}

/// Reads a big-endian 3-byte integer at `offset` into a `u32` and advances
/// the cursor on success.
pub fn read_u24(buf: &[u8], offset: &mut usize) -> Result<u32, SrvlocPacketParseError> {
    ensure_len(buf, *offset + 3)?;
    let v = ((buf[*offset] as u32) << 16)
        | ((buf[*offset + 1] as u32) << 8)
        | (buf[*offset + 2] as u32);
    *offset += 3;
    Ok(v)
}

/// Reads `len` bytes at `offset`, validates them as UTF-8 and advances the
/// cursor.
///
/// Zero-copy: the returned `&str` borrows from `buf`.
pub fn read_str<'a>(
    buf: &'a [u8],
    offset: &mut usize,
    len: usize,
    field: &'static str,
) -> Result<&'a str, SrvlocPacketParseError> {
    ensure_len(buf, *offset + len)?;
    let slice = &buf[*offset..*offset + len];
    *offset += len;
    validate_utf8(slice, field)
}

/// Extracts the SLP version byte (byte 0), checking the packet is not empty.
pub fn extract_version(payload: &[u8]) -> Result<u8, SrvlocPacketParseError> {
    validate_packet_not_empty(payload)?;
    Ok(payload[0])
}

/// Extracts the function code after validating it against the SLP version
/// (RFC 2165 for v1, RFC 2608 for v2).
pub fn extract_function(version: u8, function: u8) -> Result<u8, SrvlocPacketParseError> {
    validate_function(version, function)?;
    Ok(function)
}

/// Extracts the SLPv1 declared packet length (big-endian `u16`) from the two
/// bytes at wire offsets 2-3.
pub fn extract_packet_length_v1(bytes: &[u8]) -> Result<u16, SrvlocPacketParseError> {
    ensure_len(bytes, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Extracts the SLPv1 flags byte. No bit is constrained by the parser.
pub fn extract_flags_v1(flags: u8) -> Result<u8, SrvlocPacketParseError> {
    Ok(flags)
}

/// Extracts the SLPv1 dialect byte. No value is constrained by the parser.
pub fn extract_dialect(dialect: u8) -> Result<u8, SrvlocPacketParseError> {
    Ok(dialect)
}

/// Extracts the SLPv1 language field (2 bytes), which RFC 2165 section 7
/// defines as a two-letter ISO 639 code.
///
/// The letter check is what tells a real SLPv1 header from a PTPv2 Delay_Req
/// (issue #117): both share version 1, function 2 and a length equal to the
/// datagram, but the PTP flagField lands on `04 00` here.
pub fn extract_language(bytes: &[u8]) -> Result<&str, SrvlocPacketParseError> {
    let language = validate_utf8(bytes, "language")?;
    let [a, b] = *bytes else {
        return Err(SrvlocPacketParseError::Truncated {
            expected_at_least: 2,
            actual: bytes.len(),
        });
    };
    if !(a.is_ascii_alphabetic() && b.is_ascii_alphabetic()) {
        return Err(SrvlocPacketParseError::InvalidLanguageCode([a, b]));
    }
    Ok(language)
}

/// Extracts the SLPv1 character encoding (big-endian `u16`, RFC 2165
/// section 7) at `offset` and advances the cursor. The value is an IANA
/// MIBenum: 106 for UTF-8, 3 for US-ASCII.
pub fn extract_encoding(buf: &[u8], offset: &mut usize) -> Result<u16, SrvlocPacketParseError> {
    read_u16(buf, offset)
}

/// Extracts the SLPv1 transaction id (big-endian `u16`) at `offset` and
/// advances the cursor.
pub fn extract_transaction_id(
    buf: &[u8],
    offset: &mut usize,
) -> Result<u16, SrvlocPacketParseError> {
    read_u16(buf, offset)
}

/// Extracts the SLPv1 error code (big-endian `u16`) at `offset` and advances
/// the cursor.
pub fn extract_error_code(buf: &[u8], offset: &mut usize) -> Result<u16, SrvlocPacketParseError> {
    read_u16(buf, offset)
}

/// Extrait une chaine SLP prefixee par sa longueur (`u16` big-endian puis
/// autant d'octets d'UTF-8 valide). Retourne `(longueur, chaine)` ; la `&str`
/// emprunte a `buf` (zero-copy) et le curseur avance.
pub fn extract_length_prefixed_str<'a>(
    buf: &'a [u8],
    offset: &mut usize,
    field: &'static str,
) -> Result<(u16, &'a str), SrvlocPacketParseError> {
    let length = read_u16(buf, offset)?;
    let value = read_str(buf, offset, length as usize, field)?;
    Ok((length, value))
}

/// SLPv1 character encodings that are read (RFC 2165 §17.1), as IANA
/// MIBenum values (#302).
pub const SRVLOC_V1_US_ASCII: u16 = 3;
pub const SRVLOC_V1_ISO_8859_1: u16 = 4;
pub const SRVLOC_V1_UTF_8: u16 = 106;
pub const SRVLOC_V1_UCS_2: u16 = 1000;

/// A SLPv1 string as read from the wire, in the header's encoding.
pub struct V1String<'a> {
    pub length: u16,
    /// The bytes on the wire.
    pub bytes: &'a [u8],
    /// The same text borrowed as `&str`, when the bytes are already that
    /// text in UTF-8; empty otherwise.
    pub borrowed: &'a str,
}

/// Extracts a SLPv1 string: a `u16` length prefix, then that many bytes
/// read in `encoding` (RFC 2165 §17.1 : the encoding « will determine the
/// interpretation of all character data », #302).
///
/// - US-ASCII (3) and UTF-8 (106): validated UTF-8, borrowed as is;
/// - ISO-8859-1 (4): every byte is a character; borrowed when all ASCII;
/// - UCS-2 (1000): an even length of big-endian code units, none of them a
///   surrogate; never borrowed, unless empty;
/// - any other encoding is refused ([`SrvlocPacketParseError::UnsupportedCharEncoding`]).
pub fn extract_v1_string<'a>(
    buf: &'a [u8],
    offset: &mut usize,
    encoding: u16,
    field: &'static str,
) -> Result<V1String<'a>, SrvlocPacketParseError> {
    let length = read_u16(buf, offset)?;
    ensure_len(buf, *offset + usize::from(length))?;
    let bytes = &buf[*offset..*offset + usize::from(length)];
    *offset += usize::from(length);
    let borrowed = match encoding {
        SRVLOC_V1_US_ASCII | SRVLOC_V1_UTF_8 => validate_utf8(bytes, field)?,
        SRVLOC_V1_ISO_8859_1 => core::str::from_utf8(bytes)
            .ok()
            .filter(|text| text.is_ascii())
            .unwrap_or(""),
        SRVLOC_V1_UCS_2 => {
            let (units, rest) = bytes.as_chunks::<2>();
            let valid = rest.is_empty()
                && units
                    .iter()
                    .all(|unit| char::from_u32(u32::from(u16::from_be_bytes(*unit))).is_some());
            if !valid {
                return Err(SrvlocPacketParseError::InvalidUcs2(field));
            }
            ""
        }
        other => return Err(SrvlocPacketParseError::UnsupportedCharEncoding(other)),
    };
    Ok(V1String {
        length,
        bytes,
        borrowed,
    })
}

/// Taille minimale d'un authentication block SLPv2 (RFC 2608 section 9.2) :
/// BSD u16 + longueur u16 + timestamp u32 + longueur SPI u16, avec un SPI et
/// un bloc structure vides.
const SRVLOC_V2_AUTH_BLOCK_MIN_LENGTH: usize = 10;

/// Saute `count` authentication blocks SLPv2 (RFC 2608 section 9.2) et
/// retourne la tranche brute qui les couvre.
///
/// Chaque bloc annonce sa longueur totale a l'offset 2 ; elle est validee
/// contre le minimum du format et contre les octets restants avant d'avancer
/// le curseur : un compteur hostile ne peut ni paniquer ni boucler hors
/// bornes. Zero-copy : la tranche retournee emprunte a `buf`.
pub fn skip_auth_blocks<'a>(
    buf: &'a [u8],
    offset: &mut usize,
    count: u8,
) -> Result<&'a [u8], SrvlocPacketParseError> {
    let start = *offset;
    for _ in 0..count {
        ensure_len(buf, *offset + 4)?;
        let block_length = u16::from_be_bytes([buf[*offset + 2], buf[*offset + 3]]) as usize;
        // La longueur declaree couvre tout le bloc, champs BSD et longueur
        // inclus : en dessous du minimum du format le bloc est incoherent.
        // L'enum d'erreur est fige jusqu'a la 11.0.0 (epic #76), on reutilise
        // la variante de longueur incoherente existante.
        if block_length < SRVLOC_V2_AUTH_BLOCK_MIN_LENGTH {
            return Err(SrvlocPacketParseError::InconsistentPacketLength {
                declared: block_length,
                actual: SRVLOC_V2_AUTH_BLOCK_MIN_LENGTH,
            });
        }
        ensure_len(buf, *offset + block_length)?;
        *offset += block_length;
    }
    Ok(&buf[start..*offset])
}

/// Extracts the SLPv2 declared packet length (big-endian `u24`) at `offset`
/// and advances the cursor.
pub fn extract_packet_length_v2(
    buf: &[u8],
    offset: &mut usize,
) -> Result<u32, SrvlocPacketParseError> {
    read_u24(buf, offset)
}

/// Extracts the SLPv2 flags (big-endian `u16`) at `offset` and advances the
/// cursor. No bit is constrained by the parser.
pub fn extract_flags_v2(buf: &[u8], offset: &mut usize) -> Result<u16, SrvlocPacketParseError> {
    read_u16(buf, offset)
}

/// Extracts the SLPv2 next extension offset (big-endian `u24`) at `offset`
/// and advances the cursor.
pub fn extract_next_extension_offset(
    buf: &[u8],
    offset: &mut usize,
) -> Result<u32, SrvlocPacketParseError> {
    read_u24(buf, offset)
}

/// Extracts the SLPv2 XID (big-endian `u16`) at `offset` and advances the
/// cursor.
pub fn extract_xid(buf: &[u8], offset: &mut usize) -> Result<u16, SrvlocPacketParseError> {
    read_u16(buf, offset)
}

/// Extracts the SLPv2 language tag length (big-endian `u16`) at `offset` and
/// advances the cursor.
pub fn extract_lang_tag_len(buf: &[u8], offset: &mut usize) -> Result<u16, SrvlocPacketParseError> {
    read_u16(buf, offset)
}

/// Extracts the SLPv2 language tag: `len` bytes of validated UTF-8 at
/// `offset`, advancing the cursor.
pub fn extract_lang_tag<'a>(
    buf: &'a [u8],
    offset: &mut usize,
    len: usize,
) -> Result<&'a str, SrvlocPacketParseError> {
    read_str(buf, offset, len, "lang_tag")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_packet_not_empty_ok() {
        assert!(validate_packet_not_empty(&[1u8]).is_ok());
    }

    #[test]
    fn test_validate_packet_not_empty_err() {
        std::assert_matches!(
            validate_packet_not_empty(&[]),
            Err(SrvlocPacketParseError::InvalidPacketLength)
        );
    }

    #[test]
    fn test_ensure_len_ok() {
        assert!(ensure_len(&[0u8; 4], 4).is_ok());
    }

    #[test]
    fn test_ensure_len_truncated() {
        std::assert_matches!(
            ensure_len(&[0u8; 3], 5),
            Err(SrvlocPacketParseError::Truncated {
                expected_at_least: 5,
                actual: 3
            })
        );
    }

    #[test]
    fn test_validate_utf8_ok_is_borrowed() {
        let bytes = b"en";
        let s = validate_utf8(bytes, "lang_tag").expect("utf-8 valide");
        assert_eq!(s, "en");
        // zero-copy : la reference pointe dans le buffer d'origine
        assert_eq!(s.as_ptr(), bytes.as_ptr());
    }

    #[test]
    fn test_validate_utf8_invalid() {
        std::assert_matches!(
            validate_utf8(&[0xFF, 0xFE], "url"),
            Err(SrvlocPacketParseError::InvalidUtf8("url"))
        );
    }

    #[test]
    fn test_validate_v1_header_length() {
        assert!(validate_v1_header_length(&[0u8; 12]).is_ok());
        std::assert_matches!(
            validate_v1_header_length(&[0u8; 11]),
            Err(SrvlocPacketParseError::Truncated {
                expected_at_least: 12,
                actual: 11
            })
        );
    }

    #[test]
    fn test_validate_v2_header_length() {
        assert!(validate_v2_header_length(&[0u8; 14]).is_ok());
        std::assert_matches!(
            validate_v2_header_length(&[0u8; 13]),
            Err(SrvlocPacketParseError::Truncated {
                expected_at_least: 14,
                actual: 13
            })
        );
    }

    #[test]
    fn test_extract_version_ok_and_empty() {
        assert_eq!(extract_version(&[1u8, 8]), Ok(1));
        std::assert_matches!(
            extract_version(&[]),
            Err(SrvlocPacketParseError::InvalidPacketLength)
        );
    }

    #[test]
    fn test_extract_function_valid_and_invalid() {
        assert_eq!(extract_function(1, 8), Ok(8));
        std::assert_matches!(
            extract_function(1, 11),
            Err(SrvlocPacketParseError::UnsupportedFunction {
                version: 1,
                function: 11
            })
        );
        std::assert_matches!(
            extract_function(2, 0),
            Err(SrvlocPacketParseError::UnsupportedFunction {
                version: 2,
                function: 0
            })
        );
    }

    #[test]
    fn test_extract_packet_length_v1() {
        assert_eq!(extract_packet_length_v1(&[0x00, 0x16]), Ok(22));
        std::assert_matches!(
            extract_packet_length_v1(&[0x00]),
            Err(SrvlocPacketParseError::Truncated {
                expected_at_least: 2,
                actual: 1
            })
        );
    }

    #[test]
    fn test_extract_unconstrained_bytes() {
        assert_eq!(extract_flags_v1(0x20), Ok(0x20));
        assert_eq!(extract_dialect(0), Ok(0));
    }

    #[test]
    fn test_extract_language() {
        assert_eq!(extract_language(b"en"), Ok("en"));
        std::assert_matches!(
            extract_language(&[0xC0, 0x00]),
            Err(SrvlocPacketParseError::InvalidUtf8("language"))
        );
    }

    #[test]
    fn test_extract_language_requires_two_ascii_letters() {
        assert_eq!(extract_language(b"FR"), Ok("FR"));
        for bad in [*b"e1", *b"e ", [0x04, 0x00], [0x00, 0x00], *b"-n"] {
            assert_eq!(
                extract_language(&bad),
                Err(SrvlocPacketParseError::InvalidLanguageCode(bad))
            );
        }
    }

    #[test]
    fn test_extract_encoding_reads_two_bytes() {
        // UTF-8 (MIBenum 106) sur deux octets, comme sur le fil.
        let buf = [0x00, 0x6A, 0xAA];
        let mut offset = 0;
        assert_eq!(extract_encoding(&buf, &mut offset), Ok(106));
        assert_eq!(offset, 2);

        // Truncated quand il ne reste qu'un octet.
        let mut offset = 2;
        std::assert_matches!(
            extract_encoding(&buf, &mut offset),
            Err(SrvlocPacketParseError::Truncated {
                expected_at_least: 4,
                actual: 3
            })
        );
    }

    #[test]
    fn test_read_u16_and_u24_advance_offset() {
        let buf = [0x12, 0x34, 0x56, 0x78, 0x9A];
        let mut offset = 0;
        assert_eq!(read_u16(&buf, &mut offset), Ok(0x1234));
        assert_eq!(offset, 2);
        assert_eq!(read_u24(&buf, &mut offset), Ok(0x56789A));
        assert_eq!(offset, 5);
        std::assert_matches!(
            read_u16(&buf, &mut offset),
            Err(SrvlocPacketParseError::Truncated {
                expected_at_least: 7,
                actual: 5
            })
        );
    }

    fn v1(buf: &[u8], encoding: u16) -> Result<(u16, Vec<u8>, String), SrvlocPacketParseError> {
        let mut offset = 0;
        let string = extract_v1_string(buf, &mut offset, encoding, "url")?;
        assert_eq!(offset, 2 + string.bytes.len());
        Ok((
            string.length,
            string.bytes.to_vec(),
            string.borrowed.to_string(),
        ))
    }

    #[test]
    fn a_v1_string_is_read_in_the_header_encoding() {
        // US-ASCII et UTF-8 : empruntee telle quelle.
        let utf8 = [0x00, 0x05, b'c', b'a', b'f', 0xC3, 0xA9];
        for encoding in [SRVLOC_V1_US_ASCII, SRVLOC_V1_UTF_8] {
            assert_eq!(
                v1(&utf8, encoding),
                Ok((5, utf8[2..].to_vec(), "caf\u{e9}".to_string()))
            );
        }
        // ISO-8859-1 : tout octet est un caractere ; empruntee si ASCII.
        let latin1 = [0x00, 0x04, b'c', b'a', b'f', 0xE9];
        assert_eq!(
            v1(&latin1, SRVLOC_V1_ISO_8859_1),
            Ok((4, latin1[2..].to_vec(), String::new()))
        );
        assert_eq!(
            v1(&[0x00, 0x02, b's', b'c'], SRVLOC_V1_ISO_8859_1),
            Ok((2, b"sc".to_vec(), "sc".to_string()))
        );
        // UCS-2 : jamais empruntee, longueur paire, aucun code de substitution.
        let ucs2 = [0x00, 0x04, 0x00, b's', 0x00, b'c'];
        assert_eq!(
            v1(&ucs2, SRVLOC_V1_UCS_2),
            Ok((4, ucs2[2..].to_vec(), String::new()))
        );
        for invalid in [
            &[0x00, 0x03, 0x00, b's', 0x00][..],
            &[0x00, 0x02, 0xD8, 0x00],
        ] {
            assert_eq!(
                v1(invalid, SRVLOC_V1_UCS_2),
                Err(SrvlocPacketParseError::InvalidUcs2("url"))
            );
        }
    }

    #[test]
    fn a_v1_string_refuses_what_its_encoding_cannot_hold() {
        assert_eq!(
            v1(&[0x00, 0x09, b'a'], SRVLOC_V1_UTF_8),
            Err(SrvlocPacketParseError::Truncated {
                expected_at_least: 11,
                actual: 3
            })
        );
        assert_eq!(
            v1(&[0x00, 0x01, 0xFF], SRVLOC_V1_UTF_8),
            Err(SrvlocPacketParseError::InvalidUtf8("url"))
        );
        assert_eq!(
            v1(&[0x00, 0x01, b'a'], 17),
            Err(SrvlocPacketParseError::UnsupportedCharEncoding(17))
        );
    }

    #[test]
    fn test_extract_v2_header_fields() {
        // packet length u24, flags u16, next extension offset u24, xid u16,
        // lang tag len u16 : la sequence complete du header v2 apres function.
        let buf = [
            0x00, 0x00, 0x10, // packet length = 16
            0x20, 0x00, // flags
            0x00, 0x00, 0x00, // next extension offset
            0x42, 0x42, // xid
            0x00, 0x02, // lang tag len
        ];
        let mut offset = 0;
        assert_eq!(extract_packet_length_v2(&buf, &mut offset), Ok(16));
        assert_eq!(extract_flags_v2(&buf, &mut offset), Ok(0x2000));
        assert_eq!(extract_next_extension_offset(&buf, &mut offset), Ok(0));
        assert_eq!(extract_xid(&buf, &mut offset), Ok(0x4242));
        assert_eq!(extract_lang_tag_len(&buf, &mut offset), Ok(2));
        assert_eq!(offset, 12);
    }

    #[test]
    fn test_read_u8_advances_offset() {
        let buf = [0x07, 0x08];
        let mut offset = 0;
        assert_eq!(read_u8(&buf, &mut offset), Ok(0x07));
        assert_eq!(offset, 1);

        let mut offset = 2;
        std::assert_matches!(
            read_u8(&buf, &mut offset),
            Err(SrvlocPacketParseError::Truncated {
                expected_at_least: 3,
                actual: 2
            })
        );
    }

    #[test]
    fn test_extract_length_prefixed_str() {
        let buf = [0x00, 0x02, b'o', b'k', 0xAA];
        let mut offset = 0;
        assert_eq!(
            extract_length_prefixed_str(&buf, &mut offset, "pr_list"),
            Ok((2, "ok"))
        );
        assert_eq!(offset, 4);

        // Longueur declaree au-dela des bornes.
        let mut offset = 0;
        std::assert_matches!(
            extract_length_prefixed_str(&[0x00, 0x09, b'a'], &mut offset, "predicate"),
            Err(SrvlocPacketParseError::Truncated {
                expected_at_least: 11,
                actual: 3
            })
        );
    }

    #[test]
    fn test_skip_auth_blocks_returns_covering_slice() {
        // Bloc minimal de 10 octets : BSD, longueur, timestamp, SPI vide.
        let buf = [
            0x00, 0x02, // BSD
            0x00, 0x0A, // longueur du bloc
            0x00, 0x00, 0x00, 0x00, // timestamp
            0x00, 0x00, // longueur SPI
            0xEE, // octet suivant, hors bloc
        ];
        let mut offset = 0;
        let blocks = skip_auth_blocks(&buf, &mut offset, 1).expect("bloc valide");
        assert_eq!(blocks.len(), 10);
        assert_eq!(offset, 10);
        // zero-copy : la tranche pointe dans le buffer d'origine
        assert_eq!(blocks.as_ptr(), buf.as_ptr());

        // Aucun bloc : tranche vide, curseur inchange.
        let mut offset = 0;
        assert_eq!(skip_auth_blocks(&buf, &mut offset, 0), Ok(&buf[0..0]));
        assert_eq!(offset, 0);
    }

    #[test]
    fn test_skip_auth_blocks_rejects_out_of_bounds_and_undersized() {
        // Longueur declaree au-dela des octets restants.
        let buf = [0x00, 0x02, 0x00, 0x20, 0x00];
        let mut offset = 0;
        std::assert_matches!(
            skip_auth_blocks(&buf, &mut offset, 1),
            Err(SrvlocPacketParseError::Truncated { .. })
        );

        // Longueur declaree sous le minimum du format (10 octets).
        let buf = [0x00, 0x02, 0x00, 0x02];
        let mut offset = 0;
        std::assert_matches!(
            skip_auth_blocks(&buf, &mut offset, 1),
            Err(SrvlocPacketParseError::InconsistentPacketLength {
                declared: 2,
                actual: 10
            })
        );

        // Compteur superieur au nombre de blocs presents.
        let buf = [
            0x00, 0x02, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // un seul bloc
        ];
        let mut offset = 0;
        std::assert_matches!(
            skip_auth_blocks(&buf, &mut offset, 2),
            Err(SrvlocPacketParseError::Truncated { .. })
        );
    }

    #[test]
    fn test_extract_lang_tag() {
        let buf = *b"en";
        let mut offset = 0;
        assert_eq!(extract_lang_tag(&buf, &mut offset, 2), Ok("en"));
        assert_eq!(offset, 2);

        let mut offset = 0;
        std::assert_matches!(
            extract_lang_tag(&[0xFF, 0xFE], &mut offset, 2),
            Err(SrvlocPacketParseError::InvalidUtf8("lang_tag"))
        );
    }
}
