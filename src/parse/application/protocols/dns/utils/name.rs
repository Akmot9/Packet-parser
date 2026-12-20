// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! Parsing des noms DNS (RFC 1035 §3.1) avec support de la compression
//! (§4.1.4), et parsing générique d'un resource record.

use crate::{
    checks::application::dns::{
        check_dns_label_bounds, check_dns_name_length, check_dns_name_offset, check_dns_query_size,
    },
    errors::application::dns::DnsQueryParseError,
};

/// Les deux bits hauts d'un octet de longueur signalent un pointeur de
/// compression (`11`) ; `01` et `10` sont réservés.
const POINTER_MASK: u8 = 0xC0;

/// Nombre maximal de pointeurs suivis pour un même nom. Chaque pointeur
/// devant strictement pointer en arrière, cette borne n'est jamais atteinte
/// sur du trafic légitime ; elle protège contre les messages hostiles.
const MAX_POINTER_JUMPS: usize = 8;

/// Parse un nom DNS à `start` dans `message` (le message DNS complet,
/// en-tête inclus, car les pointeurs de compression sont des offsets depuis
/// le début du message).
///
/// Retourne le nom reconstruit et l'offset du premier octet suivant le nom
/// dans le flux d'origine (c.-à-d. après le premier pointeur rencontré).
///
/// Un nom de plus de 255 octets sur le fil, labels atteints par les
/// pointeurs compris (RFC 1035 §3.1), est refusé :
/// [`DnsQueryParseError::OutOfBoundParse`].
pub fn parse_dns_name(message: &[u8], start: usize) -> Result<(String, usize), DnsQueryParseError> {
    // Premier parcours : le nom est valide et son texte mesure, sans rien
    // allouer. Un label UTF-8 se rend tel quel, et un point separe deux
    // labels.
    let mut text_len = 0usize;
    let next = walk_dns_name(message, start, |label| text_len += label.len() + 1)?;

    // Allocation justifiée (METHODE_AJOUT_PROTOCOLE.md) : un nom DNS est
    // découpé en labels potentiellement non contigus (compression) — il doit
    // être reconstruit, pas emprunté. Une seule, a la taille du texte : seul
    // un label echappe, plus long que ses octets, la fait grandir.
    let mut name = String::with_capacity(text_len.saturating_sub(1));
    let mut first = true;
    // Second parcours, des memes octets : il ne peut plus echouer.
    let _ = walk_dns_name(message, start, |label| {
        if !first {
            name.push('.');
        }
        first = false;
        push_label_text(&mut name, label);
    });
    Ok((name, next))
}

/// Valide le nom à `start` sans le reconstruire, et retourne l'offset du
/// premier octet qui le suit : le premier parcours de [`parse_dns_name`],
/// seul. Les sondes du dispatch s'arrêtent là (#403).
pub(crate) fn skip_dns_name(message: &[u8], start: usize) -> Result<usize, DnsQueryParseError> {
    walk_dns_name(message, start, |_| {})
}

/// `true` quand chaque label du nom à `start` est de l'UTF-8, donc rendu tel
/// quel par [`parse_dns_name`] ; avec l'offset qui suit le nom. Le texte du
/// nom ne le dit pas : un `\` y vient d'un label échappé comme d'un label
/// UTF-8 qui porte ce caractère (#383).
pub(crate) fn is_dns_name_utf8(
    message: &[u8],
    start: usize,
) -> Result<(bool, usize), DnsQueryParseError> {
    let mut is_utf8 = true;
    let next = walk_dns_name(message, start, |label| {
        is_utf8 &= core::str::from_utf8(label).is_ok();
    })?;
    Ok((is_utf8, next))
}

/// Parcourt les labels du nom à `start`, pointeurs de compression suivis,
/// et retourne l'offset du premier octet suivant le nom dans le flux
/// d'origine.
fn walk_dns_name<'m>(
    message: &'m [u8],
    start: usize,
    mut on_label: impl FnMut(&'m [u8]),
) -> Result<usize, DnsQueryParseError> {
    let mut offset = start;
    // Offset de reprise dans le flux : figé au premier pointeur rencontré.
    let mut resume_offset: Option<usize> = None;
    let mut jumps = 0usize;
    // Longueur du nom sur le fil, label racine compris. Bornée à 255 octets,
    // elle borne aussi le travail par nom, si nombreux que soient les noms
    // qui pointent vers le même suffixe.
    let mut wire_length = 1usize;

    loop {
        check_dns_name_offset(message, offset)?;
        let len_byte = message[offset];

        if len_byte & POINTER_MASK == POINTER_MASK {
            check_dns_name_offset(message, offset + 1)?;
            let target = (((len_byte & 0x3F) as usize) << 8) | message[offset + 1] as usize;

            if resume_offset.is_none() {
                resume_offset = Some(offset + 2);
            }
            jumps += 1;
            // Un pointeur doit référencer une position strictement antérieure,
            // sinon un message hostile peut créer une boucle infinie.
            if jumps > MAX_POINTER_JUMPS || target >= offset {
                return Err(DnsQueryParseError::InvalidCompressionPointer(offset));
            }
            offset = target;
            continue;
        }

        if len_byte & POINTER_MASK != 0 {
            return Err(DnsQueryParseError::ReservedLabelType(offset));
        }

        let len = len_byte as usize;
        if len == 0 {
            offset += 1;
            break;
        }
        offset += 1;

        wire_length += 1 + len;
        check_dns_name_length(wire_length)?;
        check_dns_label_bounds(message, offset, len)?;
        on_label(&message[offset..offset + len]);
        offset += len;
    }

    Ok(resume_offset.unwrap_or(offset))
}

/// Le texte d'un label. RFC 2181 §11 : « any binary string whatever can be
/// used as the label of any resource record » (#297). Un label UTF-8 reste
/// tel quel ; un autre prend la forme de presentation de la RFC 1035 §5.1 :
/// l'ASCII graphique tel quel, `.` et `\` precedes de `\`, tout autre octet
/// en `\DDD` decimal. `Jägermeister` en Latin-1 devient `J\228germeister`.
/// Le texte s'ajoute a `text`, sans chaine intermediaire.
fn push_label_text(text: &mut String, bytes: &[u8]) {
    if let Ok(label) = core::str::from_utf8(bytes) {
        text.push_str(label);
        return;
    }
    text.reserve(bytes.len() * 2);
    for &byte in bytes {
        match byte {
            b'.' | b'\\' => {
                text.push('\\');
                text.push(char::from(byte));
            }
            0x21..=0x7E => text.push(char::from(byte)),
            // Trois chiffres decimaux, zeros de tete compris.
            _ => {
                text.push('\\');
                for divisor in [100, 10, 1] {
                    text.push(char::from(b'0' + byte / divisor % 10));
                }
            }
        }
    }
}

/// Resource record brut (RFC 1035 §4.1.3), partagé par les sections answer,
/// authority et additional.
#[derive(Debug)]
#[non_exhaustive]
pub struct RawRecord<'a> {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub data_length: u16,
    /// Rdata brute, empruntee au message (zero-copie) : elle y est
    /// contigue, contrairement au nom, que la compression oblige a
    /// reconstruire.
    pub data: &'a [u8],
}

/// Parse un resource record à `*offset` dans `message` et avance l'offset
/// après le record.
pub(crate) fn parse_resource_record<'a>(
    message: &'a [u8],
    offset: &mut usize,
) -> Result<RawRecord<'a>, DnsQueryParseError> {
    parse_resource_record_with_mode(message, offset, false)
}

pub(crate) fn parse_mdns_resource_record<'a>(
    message: &'a [u8],
    offset: &mut usize,
) -> Result<RawRecord<'a>, DnsQueryParseError> {
    parse_resource_record_with_mode(message, offset, true)
}

fn parse_resource_record_with_mode<'a>(
    message: &'a [u8],
    offset: &mut usize,
    mdns: bool,
) -> Result<RawRecord<'a>, DnsQueryParseError> {
    let (name, after_name) = parse_dns_name(message, *offset)?;
    let fields = read_record_fields(message, after_name)?;
    let rclass = if mdns {
        super::dns_class::DnsClass::from_mdns(fields.raw_rclass).0
    } else {
        fields.raw_rclass
    };
    *offset = fields.end;

    Ok(RawRecord {
        name,
        rtype: fields.rtype,
        rclass,
        ttl: fields.ttl,
        data_length: fields.data_length,
        data: fields.data,
    })
}

/// Valide le resource record à `*offset` sans rien construire et avance
/// l'offset après lui : les contrôles de [`parse_resource_record`], dans le
/// même ordre, par les mêmes fonctions (#403). Le mode mDNS ne change que la
/// lecture de la classe, jamais la validité.
pub(crate) fn skip_resource_record(
    message: &[u8],
    offset: &mut usize,
) -> Result<(), DnsQueryParseError> {
    let after_name = skip_dns_name(message, *offset)?;
    *offset = read_record_fields(message, after_name)?.end;
    Ok(())
}

/// La partie fixe d'un resource record et sa rdata, après le nom.
struct RecordFields<'a> {
    rtype: u16,
    raw_rclass: u16,
    ttl: u32,
    data_length: u16,
    data: &'a [u8],
    /// Offset du premier octet après le record.
    end: usize,
}

fn read_record_fields(
    message: &[u8],
    after_name: usize,
) -> Result<RecordFields<'_>, DnsQueryParseError> {
    // Type (2) + classe (2) + TTL (4) + longueur des données (2).
    check_dns_query_size(message, after_name, 10)?;
    let rtype = u16::from_be_bytes([message[after_name], message[after_name + 1]]);
    let raw_rclass = u16::from_be_bytes([message[after_name + 2], message[after_name + 3]]);
    let ttl = u32::from_be_bytes([
        message[after_name + 4],
        message[after_name + 5],
        message[after_name + 6],
        message[after_name + 7],
    ]);
    let data_length = u16::from_be_bytes([message[after_name + 8], message[after_name + 9]]);

    let data_start = after_name + 10;
    check_dns_query_size(message, data_start, data_length as usize)?;
    let end = data_start + data_length as usize;

    Ok(RecordFields {
        rtype,
        raw_rclass,
        ttl,
        data_length,
        data: &message[data_start..end],
        end,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_dns_name_without_compression() {
        let data = [
            3, b'w', b'w', b'w', 6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ];

        let (name, offset) = parse_dns_name(&data, 0).unwrap();

        assert_eq!(name, "www.google.com");
        assert_eq!(offset, 16);
    }

    #[test]
    fn test_parse_dns_name_with_compression_pointer() {
        // "example.com" à l'offset 0, puis à l'offset 13 : "www" + pointeur
        // vers l'offset 0.
        let mut data = vec![7u8];
        data.extend_from_slice(b"example");
        data.push(3);
        data.extend_from_slice(b"com");
        data.push(0); // offset 12 : fin du premier nom
        data.push(3);
        data.extend_from_slice(b"www");
        data.extend_from_slice(&[0xC0, 0x00]); // pointeur vers l'offset 0

        let (name, offset) = parse_dns_name(&data, 13).unwrap();

        assert_eq!(name, "www.example.com");
        assert_eq!(offset, 19); // juste après le pointeur de 2 octets
    }

    #[test]
    fn test_parse_dns_name_rejects_pointer_loop() {
        // Deux pointeurs qui se référencent mutuellement.
        let data = [0xC0u8, 0x02, 0xC0, 0x00];

        let result = parse_dns_name(&data, 2);

        assert!(matches!(
            result,
            Err(DnsQueryParseError::InvalidCompressionPointer(_))
        ));
    }

    #[test]
    fn test_parse_dns_name_rejects_self_pointer() {
        let data = [0xC0u8, 0x00];

        let result = parse_dns_name(&data, 0);

        assert!(matches!(
            result,
            Err(DnsQueryParseError::InvalidCompressionPointer(_))
        ));
    }

    #[test]
    fn test_parse_dns_name_rejects_reserved_label_type() {
        let data = [0x40u8, 0x00];

        let result = parse_dns_name(&data, 0);

        assert!(matches!(
            result,
            Err(DnsQueryParseError::ReservedLabelType(_))
        ));
    }

    #[test]
    fn test_parse_dns_name_truncated_pointer() {
        let data = [0xC0u8];

        let result = parse_dns_name(&data, 0);

        assert!(matches!(result, Err(DnsQueryParseError::OutOfBoundParse)));
    }

    /// RFC 1035 §3.1 : 255 octets sur le fil au plus, label racine compris
    /// — 127 labels d'un octet. Un octet de plus, et tshark affiche
    /// « <Name too long> ».
    #[test]
    fn test_parse_dns_name_is_bounded_to_255_octets() {
        let mut longest = [1u8, b'a'].repeat(127);
        longest.push(0);
        assert_eq!(longest.len(), 255);

        let (name, offset) = parse_dns_name(&longest, 0).unwrap();

        assert_eq!(name.len(), 253);
        assert_eq!(offset, 255);

        let mut too_long = [1u8, b'a'].repeat(126);
        too_long.extend_from_slice(&[2, b'b', b'b', 0]);
        assert_eq!(too_long.len(), 256);

        let result = parse_dns_name(&too_long, 0);

        assert!(matches!(result, Err(DnsQueryParseError::OutOfBoundParse)));
    }

    /// #184 : la borne porte sur le nom developpe, pointeurs suivis. Un
    /// label de 54 octets suivi d'un pointeur vers un nom de 200 octets en
    /// fait 255 ; un label de 60 octets, 261 (tshark : « <Name too long> »).
    #[test]
    fn test_parse_dns_name_bound_counts_octets_behind_pointers() {
        let mut suffix = Vec::new();
        for (byte, len) in [(b'a', 62), (b'b', 62), (b'c', 62), (b'd', 9)] {
            suffix.push(len);
            suffix.extend(std::iter::repeat_n(byte, usize::from(len)));
        }
        suffix.push(0);
        assert_eq!(suffix.len(), 200);
        let pointing = |label: u8| {
            let mut message = suffix.clone();
            message.push(label);
            message.extend(std::iter::repeat_n(b'e', usize::from(label)));
            message.extend_from_slice(&[0xC0, 0x00]);
            message
        };

        let (name, offset) = parse_dns_name(&pointing(54), 200).unwrap();

        assert_eq!(name.len(), 253);
        assert_eq!(offset, 200 + 1 + 54 + 2);

        let result = parse_dns_name(&pointing(60), 200);

        assert!(matches!(result, Err(DnsQueryParseError::OutOfBoundParse)));
    }

    /// La forme de presentation d'un label hors UTF-8 (RFC 1035 §5.1), pour
    /// chacun des 256 octets : celle que rendait `format!("\\{byte:03}")`.
    /// L'octet 0xFF qui suit garde le label hors UTF-8 quel que soit le
    /// premier.
    #[test]
    fn test_escaped_label_text_matches_the_formatted_form() {
        for byte in 0..=u8::MAX {
            let expected = match byte {
                b'.' | b'\\' => format!("\\{}", char::from(byte)),
                0x21..=0x7E => char::from(byte).to_string(),
                _ => format!("\\{byte:03}"),
            };

            let mut text = String::new();
            push_label_text(&mut text, &[byte, 0xFF]);

            assert_eq!(text, format!("{expected}\\255"), "octet {byte:#04x}");
        }
    }

    /// Le texte d'un nom : labels UTF-8 tels quels, un point entre deux
    /// labels, y compris derriere un pointeur et a cote d'un label echappe.
    #[test]
    fn test_parse_dns_name_joins_labels_with_dots() {
        // Racine seule : nom vide.
        assert_eq!(parse_dns_name(&[0], 0).unwrap(), (String::new(), 1));

        let mut data = vec![2, b'a', 0xE9, 3, b'o', b'r', b'g', 0];
        let suffix = data.len();
        data.extend_from_slice(&[1, b'x', 2, 0xC3, 0xA9, 0xC0, 0x00]);

        let (name, offset) = parse_dns_name(&data, suffix).unwrap();

        assert_eq!(name, "x.\u{e9}.a\\233.org");
        assert_eq!(offset, data.len());
    }

    #[test]
    fn test_parse_resource_record() {
        // Nom "a" + type A + classe IN + TTL 300 + 4 octets de données.
        let mut data = vec![1u8, b'a', 0];
        data.extend_from_slice(&[0x00, 0x01]); // type A
        data.extend_from_slice(&[0x00, 0x01]); // classe IN
        data.extend_from_slice(&300u32.to_be_bytes());
        data.extend_from_slice(&[0x00, 0x04]);
        data.extend_from_slice(&[93, 184, 216, 34]);

        let mut offset = 0;
        let record = parse_resource_record(&data, &mut offset).unwrap();

        assert_eq!(record.name, "a");
        assert_eq!(record.rtype, 1);
        assert_eq!(record.rclass, 1);
        assert_eq!(record.ttl, 300);
        assert_eq!(record.data_length, 4);
        assert_eq!(record.data, vec![93, 184, 216, 34]);
        assert_eq!(offset, data.len());
    }

    #[test]
    fn test_parse_resource_record_truncated_data() {
        let mut data = vec![0u8]; // nom racine
        data.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        data.extend_from_slice(&300u32.to_be_bytes());
        data.extend_from_slice(&[0x00, 0x10]); // annonce 16 octets, absents

        let mut offset = 0;
        let result = parse_resource_record(&data, &mut offset);

        assert!(matches!(
            result,
            Err(DnsQueryParseError::InsufficientData { .. })
        ));
    }

    #[test]
    fn test_mdns_resource_record_strips_cache_flush_bit_from_class() {
        let mut data = vec![0u8];
        data.extend_from_slice(&[0x00, 0x01, 0x80, 0x01]);
        data.extend_from_slice(&120u32.to_be_bytes());
        data.extend_from_slice(&[0x00, 0x04, 192, 0, 2, 1]);
        let mut offset = 0;

        let record = parse_mdns_resource_record(&data, &mut offset).unwrap();

        assert_eq!(record.rclass, 1);
    }

    #[test]
    fn test_class_high_bit_remains_part_of_class_in_classic_record() {
        let mut data = vec![0u8];
        data.extend_from_slice(&[0x00, 0x01, 0x80, 0x01]);
        data.extend_from_slice(&120u32.to_be_bytes());
        data.extend_from_slice(&[0x00, 0x04, 192, 0, 2, 1]);
        let mut offset = 0;

        let record = parse_resource_record(&data, &mut offset).unwrap();

        assert_eq!(record.rclass, 0x8001);
    }
}
