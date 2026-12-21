// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use thiserror::Error;

/// Erreurs de decodage d'un message DEC MOP (EtherTypes `0x6001` et
/// `0x6002`) et des champs d'information d'un System ID.
#[derive(Debug, Error, PartialEq, Eq, Clone, Hash)]
#[non_exhaustive]
pub enum MopParseError {
    /// La trame s'arrete avant la fin de la longueur des donnees (deux
    /// octets).
    #[error("MOP data length truncated: expected at least {expected} bytes, got {actual} bytes")]
    TruncatedLength { expected: usize, actual: usize },

    /// La longueur annoncee depasse ce qui reste de la trame.
    #[error("MOP data length {declared} exceeds the {available} bytes that follow it")]
    LengthOverflow { declared: usize, available: usize },

    /// La longueur annoncee est nulle : le message n'a pas d'octet de code.
    #[error("MOP data length is zero: the message has no code")]
    MissingCode,

    /// Un System ID s'arrete avant la fin de ses champs fixes : code, octet
    /// reserve et numero de recu.
    #[error("MOP System ID truncated: expected at least {expected} bytes, got {actual} bytes")]
    TruncatedSystemId { expected: usize, actual: usize },

    /// Il reste un ou deux octets apres le dernier champ d'information, et
    /// ils ne sont pas tous nuls : ni le bourrage que MOP 4.0.0 admet en fin
    /// de System ID, ni de quoi lire un type et une longueur.
    #[error(
        "MOP info field truncated at offset {offset}: {remaining} bytes left, expected at least 3"
    )]
    TruncatedInfoField { offset: usize, remaining: usize },

    /// La valeur annoncee d'un champ d'information deborde du message.
    #[error(
        "MOP info field {info_type} declares {declared} bytes, only {available} left in the message"
    )]
    InfoFieldOverflow {
        info_type: u16,
        declared: usize,
        available: usize,
    },
}
