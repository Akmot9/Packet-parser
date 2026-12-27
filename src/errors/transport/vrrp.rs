// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use thiserror::Error;

/// Erreurs de decodage d'une annonce VRRP (RFC 3768, RFC 9568).
#[derive(Debug, Error, PartialEq, Eq, Clone, Hash)]
#[non_exhaustive]
pub enum VrrpError {
    /// Moins que l'en-tete fixe de huit octets.
    #[error("VRRP packet too short: expected at least {expected} bytes, got {actual}")]
    PacketTooShort { expected: usize, actual: usize },

    /// Seules les versions 2 et 3 sont specifiees.
    #[error("Unsupported VRRP version {0} (expected 2 or 3)")]
    UnsupportedVersion(u8),

    /// Seul le type 1, ADVERTISEMENT, est defini ; un recepteur jette les
    /// autres (RFC 3768 §5.3.2, RFC 9568 §5.2.2).
    #[error("Unsupported VRRP packet type {0} (expected 1, ADVERTISEMENT)")]
    UnsupportedType(u8),

    /// Une annonce VRRPv3 porte au moins une adresse (RFC 9568 §5.2.5).
    #[error("VRRPv3 advertisement without any address")]
    NoAddress,

    /// Les adresses annoncees, et en version 2 les huit octets
    /// d'authentification, n'occupent pas exactement le reste du paquet.
    #[error(
        "VRRP version {version} packet of {actual} bytes does not match its {address_count} addresses"
    )]
    LengthMismatch {
        version: u8,
        address_count: u8,
        actual: usize,
    },
}
