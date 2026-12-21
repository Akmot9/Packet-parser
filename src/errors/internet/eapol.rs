// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use thiserror::Error;

/// Erreurs de decodage d'une trame EAPOL (IEEE 802.1X, EtherType `0x888E`)
/// et de l'en-tete EAP (RFC 3748) qu'un EAPOL-EAP transporte.
#[derive(Debug, Error, PartialEq, Eq, Clone, Hash)]
#[non_exhaustive]
pub enum EapolParseError {
    /// La trame s'arrete avant la fin de l'en-tete EAPOL (quatre octets).
    #[error("EAPOL header truncated: expected at least {expected} bytes, got {actual} bytes")]
    TruncatedHeader { expected: usize, actual: usize },

    /// Le corps annonce depasse ce qui reste de la trame.
    #[error("EAPOL body length {declared} exceeds the {available} bytes that follow the header")]
    BodyOverflow { declared: usize, available: usize },

    /// Le corps d'un EAPOL-EAP s'arrete avant la fin de l'en-tete EAP :
    /// quatre octets, cinq pour une requete ou une reponse, qui portent un
    /// type de methode.
    #[error("EAP header truncated: expected at least {expected} bytes, got {actual} bytes")]
    TruncatedEapHeader { expected: usize, actual: usize },

    /// La longueur du paquet EAP est plus courte que son en-tete, ou depasse
    /// le corps EAPOL qui le porte.
    #[error("EAP length {length} is outside {minimum}..={available}")]
    InvalidEapLength {
        length: u16,
        minimum: usize,
        available: usize,
    },
}
