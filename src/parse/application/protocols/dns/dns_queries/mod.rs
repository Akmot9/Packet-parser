// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use std::fmt;

use crate::{
    checks::application::dns::check_dns_query_size,
    errors::application::dns::DnsQueryParseError,
    parse::application::protocols::bounded_capacity,
    parse::application::protocols::dns::utils::{
        dns_class::DnsClass,
        dns_types::DnsType,
        name::{parse_dns_name, skip_dns_name},
    },
};

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct DnsQueries {
    pub queries: Vec<DnsQuery>,
}

impl DnsQueries {
    /// Parse `count` questions au début de `bytes`. Pour un message avec
    /// compression, préférer [`DnsQueries::parse`] avec le message complet,
    /// les pointeurs étant relatifs au début du message.
    pub fn from_bytes(bytes: &[u8], count: u16) -> Result<Self, DnsQueryParseError> {
        let mut offset = 0;
        Self::parse(bytes, &mut offset, count)
    }

    /// Parse `count` questions à `*offset` dans `message` (message DNS
    /// complet, en-tête inclus) et avance l'offset après la section.
    pub fn parse(
        message: &[u8],
        offset: &mut usize,
        count: u16,
    ) -> Result<Self, DnsQueryParseError> {
        Self::parse_with_mode(message, offset, count, false)
    }

    pub(crate) fn parse_mdns(
        message: &[u8],
        offset: &mut usize,
        count: u16,
    ) -> Result<Self, DnsQueryParseError> {
        Self::parse_with_mode(message, offset, count, true)
    }

    fn parse_with_mode(
        message: &[u8],
        offset: &mut usize,
        count: u16,
        mdns: bool,
    ) -> Result<Self, DnsQueryParseError> {
        // Une question pèse au minimum 5 octets : nom racine 1 + type 2
        // + classe 2.
        const MIN_QUERY_LEN: usize = 5;
        let remaining = message.len().saturating_sub(*offset);
        let capacity = bounded_capacity(count as usize, remaining, MIN_QUERY_LEN);
        // La place n'est reservee qu'une fois la premiere question lue : la
        // sonde aveugle passe ici pour tout datagramme UDP que rien ne
        // reconnait, et un message refuse a sa premiere question ne doit
        // rien allouer pour la section (#405).
        let mut queries = Vec::new();
        for _ in 0..count {
            check_dns_query_size(message, *offset, 1)?;
            let query = if mdns {
                DnsQuery::from_bytes_mdns(message, offset)?
            } else {
                DnsQuery::from_bytes(message, offset)?
            };
            if queries.is_empty() {
                queries.reserve_exact(capacity);
            }
            queries.push(query);
        }
        Ok(DnsQueries { queries })
    }

    /// Valide `count` questions à `*offset` sans rien construire et avance
    /// l'offset après la section : les contrôles de [`Self::parse`], dans le
    /// même ordre, par les mêmes fonctions (#403). Le mode mDNS ne change
    /// que la lecture de la classe, jamais la validité.
    pub(crate) fn skip(
        message: &[u8],
        offset: &mut usize,
        count: u16,
    ) -> Result<(), DnsQueryParseError> {
        for _ in 0..count {
            check_dns_query_size(message, *offset, 1)?;
            let after_name = skip_dns_name(message, *offset)?;
            read_question_fields(message, after_name)?;
            *offset = after_name + 4;
        }
        Ok(())
    }
}

/// Le type et la classe d'une question, après son nom.
fn read_question_fields(bytes: &[u8], after_name: usize) -> Result<(u16, u16), DnsQueryParseError> {
    check_dns_query_size(bytes, after_name, 4)?;
    Ok((
        u16::from_be_bytes([bytes[after_name], bytes[after_name + 1]]),
        u16::from_be_bytes([bytes[after_name + 2], bytes[after_name + 3]]),
    ))
}

impl fmt::Display for DnsQueries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DnsQueries {{ queries: [")?;
        for query in &self.queries {
            write!(f, " {query},")?;
        }
        write!(f, "] }}")
    }
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct DnsQuery {
    pub name: String,
    pub qtype: DnsType,
    pub qclass: DnsClass,
}

impl DnsQuery {
    pub fn from_bytes(bytes: &[u8], offset: &mut usize) -> Result<Self, DnsQueryParseError> {
        Self::from_bytes_with_mode(bytes, offset, false)
    }

    pub(crate) fn from_bytes_mdns(
        bytes: &[u8],
        offset: &mut usize,
    ) -> Result<Self, DnsQueryParseError> {
        Self::from_bytes_with_mode(bytes, offset, true)
    }

    fn from_bytes_with_mode(
        bytes: &[u8],
        offset: &mut usize,
        mdns: bool,
    ) -> Result<Self, DnsQueryParseError> {
        let (name, new_offset) = parse_dns_name(bytes, *offset)?;
        *offset = new_offset;

        let (raw_qtype, raw_qclass) = read_question_fields(bytes, *offset)?;
        let qtype = DnsType::new(raw_qtype);
        let qclass = if mdns {
            DnsClass::from_mdns(raw_qclass)
        } else {
            DnsClass::new(raw_qclass)
        };
        *offset += 4;

        Ok(DnsQuery {
            name,
            qtype,
            qclass,
        })
    }
}

impl fmt::Display for DnsQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DnsQuery {{ name: {}, qtype: {}, qclass: {} }}",
            self.name, self.qtype, self.qclass
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::application::protocols::dns::utils::name::parse_dns_name as parse_name;

    #[test]
    fn test_parse_name() {
        let data = vec![
            0x03, 0x77, 0x77, 0x77, // "www"
            0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, // "google"
            0x03, 0x63, 0x6f, 0x6d, // "com"
            0x00, // Null terminator of the domain name
        ];
        let (name, offset) = parse_name(&data, 0).unwrap();
        assert_eq!(name, "www.google.com");
        assert_eq!(offset, 16);
    }

    /// RFC 2181 §11 : un label peut etre une chaine binaire quelconque
    /// (#297). Hors UTF-8, il prend la forme de presentation de la RFC 1035
    /// §5.1 ; un label UTF-8 voisin reste tel quel.
    #[test]
    fn test_parse_name_invalid_utf8() {
        let data = vec![
            0x02, 0xFF, 0xFF, // octets hors UTF-8
            0x05, b'a', b'.', b'\\', b' ', 0xE4, // ASCII a echapper, et Latin-1
            0x03, b'c', b'o', b'm', // UTF-8
            0x00,
        ];

        let (name, offset) = parse_name(&data, 0).expect("labels binaires");
        assert_eq!(name, "\\255\\255.a\\.\\\\\\032\\228.com");
        assert_eq!(offset, data.len());
    }

    #[test]
    fn test_dns_query_from_bytes() {
        let data = vec![
            3, b'w', b'w', b'w', 6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0, 0,
            1, 0, 1,
        ];
        let mut offset = 0;
        let query = DnsQuery::from_bytes(&data, &mut offset).unwrap();
        assert_eq!(query.name, "www.google.com");
        assert_eq!(query.qtype, DnsType(1));
        assert_eq!(query.qclass, DnsClass(1));
        assert_eq!(offset, 20);
    }

    #[test]
    fn test_dns_queries_from_bytes() {
        let data = vec![
            3, b'w', b'w', b'w', 6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0, 0,
            1, 0, 1, 3, b'f', b'o', b'o', 3, b'b', b'a', b'r', 3, b'c', b'o', b'm', 0, 0, 2, 0, 1,
        ];
        let queries = DnsQueries::from_bytes(&data, 2).unwrap();
        assert_eq!(queries.queries.len(), 2);
        assert_eq!(queries.queries[0].name, "www.google.com");
        assert_eq!(queries.queries[0].qtype, DnsType(1));
        assert_eq!(queries.queries[0].qclass, DnsClass(1));
        assert_eq!(queries.queries[1].name, "foo.bar.com");
        assert_eq!(queries.queries[1].qtype, DnsType(2));
        assert_eq!(queries.queries[1].qclass, DnsClass(1));
    }

    #[test]
    fn test_mdns_query_splits_qu_bit_from_class() {
        let data = [5, b'l', b'o', b'c', b'a', b'l', 0, 0x00, 0x01, 0x80, 0x01];
        let mut offset = 0;

        let query = DnsQuery::from_bytes_mdns(&data, &mut offset).unwrap();

        assert_eq!(query.qclass, DnsClass(1));
    }

    #[test]
    fn test_class_high_bit_remains_part_of_class_in_classic_dns() {
        let data = [5, b'l', b'o', b'c', b'a', b'l', 0, 0x00, 0x01, 0x80, 0x01];
        let mut offset = 0;

        let query = DnsQuery::from_bytes(&data, &mut offset).unwrap();

        assert_eq!(query.qclass, DnsClass(0x8001));
    }
}
