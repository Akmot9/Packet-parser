// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use thiserror::Error;

/// Errors raised while decoding an HSRP message (RFC 2281 for version 1).
#[derive(Debug, Error, PartialEq, Eq, Clone, Hash)]
#[non_exhaustive]
pub enum HsrpError {
    /// The payload does not hold the fixed part of the message.
    #[error("HSRP message too short: expected at least {expected} bytes, got {actual}")]
    MessageTooShort { expected: usize, actual: usize },

    /// The first byte is neither the version of HSRPv1 (0) nor the TLV that
    /// opens an HSRPv2 message (Group State or Interface State).
    #[error("not an HSRP message: first byte {0:#04x}")]
    UnexpectedFirstByte(u8),

    /// The size of the payload fits no known form of this message.
    #[error("invalid HSRP message length: {0} bytes")]
    InvalidLength(usize),

    /// Operation code outside those of the version.
    #[error("unknown HSRP operation code {0}")]
    UnknownOpcode(u8),

    /// State outside those of the version.
    #[error("unknown HSRP state {0}")]
    UnknownState(u8),

    /// Type or length of an HSRPv1 interface advertisement.
    #[error("unsupported HSRP advertisement: type {advertisement_type}, length {length}")]
    UnsupportedAdvertisement {
        advertisement_type: u16,
        length: u16,
    },

    /// A TLV runs past the end of the message.
    #[error("HSRP TLV {tlv_type} is cut: {declared} bytes declared, {available} available")]
    TruncatedTlv {
        tlv_type: u8,
        declared: usize,
        available: usize,
    },

    /// A TLV of a known type with another length than its own.
    #[error("invalid length {length} for HSRP TLV {tlv_type}")]
    InvalidTlvLength { tlv_type: u8, length: u8 },

    /// The Group State TLV carries another version than 2.
    #[error("unsupported HSRP version {0} in a Group State TLV")]
    UnsupportedVersion(u8),

    /// The Group State TLV announces neither IPv4 nor IPv6.
    #[error("unknown IP version {0} in an HSRP Group State TLV")]
    UnknownIpVersion(u8),
}
