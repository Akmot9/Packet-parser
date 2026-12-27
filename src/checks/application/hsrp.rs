// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! Verifications structurelles HSRP : tailles, codes et etats de chaque
//! version, et decoupage des TLV de la version 2.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::errors::application::hsrp::HsrpError;
use crate::parse::application::protocols::hsrp::{
    HsrpGroupState, HsrpInterfaceState, HsrpMd5Authentication, HsrpOpcode, HsrpState, HsrpTlv,
    HsrpV1Advertisement, HsrpV1Message,
};

/// En-tete de la version 1 (RFC 2281 §5.1).
const V1_SIZE: usize = 20;
/// Annonce d'interface de la version 1.
const V1_ADVERTISEMENT_SIZE: usize = 16;
/// Type et longueur d'un TLV.
pub(crate) const TLV_HEADER_SIZE: usize = 2;
pub(crate) const TLV_GROUP_STATE: u8 = 1;
pub(crate) const TLV_INTERFACE_STATE: u8 = 2;
const TLV_TEXT_AUTHENTICATION: u8 = 3;
const TLV_MD5_AUTHENTICATION: u8 = 4;
const GROUP_STATE_SIZE: usize = 40;
const INTERFACE_STATE_SIZE: usize = 4;
const TEXT_AUTHENTICATION_SIZE: usize = 8;
const MD5_AUTHENTICATION_SIZE: usize = 28;

fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn validate_min_length(data: &[u8], expected: usize) -> Result<(), HsrpError> {
    if data.len() < expected {
        return Err(HsrpError::MessageTooShort {
            expected,
            actual: data.len(),
        });
    }
    Ok(())
}

fn extract_opcode(value: u8) -> Result<HsrpOpcode, HsrpError> {
    match value {
        0 => Ok(HsrpOpcode::Hello),
        1 => Ok(HsrpOpcode::Coup),
        2 => Ok(HsrpOpcode::Resign),
        other => Err(HsrpError::UnknownOpcode(other)),
    }
}

fn extract_v1_state(value: u8) -> Result<HsrpState, HsrpError> {
    match value {
        0 => Ok(HsrpState::Initial),
        1 => Ok(HsrpState::Learn),
        2 => Ok(HsrpState::Listen),
        4 => Ok(HsrpState::Speak),
        8 => Ok(HsrpState::Standby),
        16 => Ok(HsrpState::Active),
        other => Err(HsrpError::UnknownState(other)),
    }
}

fn extract_v2_state(value: u8) -> Result<HsrpState, HsrpError> {
    match value {
        0 => Ok(HsrpState::Disabled),
        1 => Ok(HsrpState::Initial),
        2 => Ok(HsrpState::Learn),
        3 => Ok(HsrpState::Listen),
        4 => Ok(HsrpState::Speak),
        5 => Ok(HsrpState::Standby),
        6 => Ok(HsrpState::Active),
        other => Err(HsrpError::UnknownState(other)),
    }
}

/// Le message fixe, seul ou suivi du bloc MD5 et de rien d'autre.
pub(crate) fn extract_v1_message(data: &[u8]) -> Result<HsrpV1Message<'_>, HsrpError> {
    let opcode = extract_opcode(data[1])?;
    validate_min_length(data, V1_SIZE)?;
    let (fixed, tail) = data.split_at(V1_SIZE);
    let md5 = if tail.is_empty() {
        None
    } else {
        match split_tlv(tail) {
            Ok((HsrpTlv::Md5Authentication(md5), [])) => Some(md5),
            _ => return Err(HsrpError::InvalidLength(data.len())),
        }
    };
    Ok(HsrpV1Message {
        opcode,
        state: extract_v1_state(fixed[2])?,
        hello_time: fixed[3],
        hold_time: fixed[4],
        priority: fixed[5],
        group: fixed[6],
        authentication: &fixed[8..16],
        virtual_ip: Ipv4Addr::from(u32_at(fixed, 16)),
        md5,
    })
}

/// Type 1 et longueur 14, que comptent le type et la longueur. Les
/// octets reserves ne sont pas verifies : de vrais routeurs y laissent
/// autre chose que zero.
pub(crate) fn extract_v1_advertisement(data: &[u8]) -> Result<HsrpV1Advertisement, HsrpError> {
    validate_min_length(data, V1_ADVERTISEMENT_SIZE)?;
    if data.len() > V1_ADVERTISEMENT_SIZE {
        return Err(HsrpError::InvalidLength(data.len()));
    }
    let (advertisement_type, length) = (u16_at(data, 2), u16_at(data, 4));
    if (advertisement_type, length) != (1, 14) {
        return Err(HsrpError::UnsupportedAdvertisement {
            advertisement_type,
            length,
        });
    }
    let state = data[6];
    if !(1..=3).contains(&state) {
        return Err(HsrpError::UnknownState(state));
    }
    Ok(HsrpV1Advertisement {
        state,
        groups: HsrpInterfaceState {
            active_groups: u16_at(data, 8),
            passive_groups: u16_at(data, 10),
        },
    })
}

/// Chaque TLV se lit, et ils pavent le message.
pub(crate) fn validate_tlvs(mut rest: &[u8]) -> Result<(), HsrpError> {
    while !rest.is_empty() {
        rest = split_tlv(rest)?.1;
    }
    Ok(())
}

/// Le TLV de tete et ce qui le suit.
pub(crate) fn split_tlv(data: &[u8]) -> Result<(HsrpTlv<'_>, &[u8]), HsrpError> {
    validate_min_length(data, TLV_HEADER_SIZE)?;
    let (tlv_type, length) = (data[0], data[1]);
    let body = &data[TLV_HEADER_SIZE..];
    let declared = usize::from(length);
    let Some((value, rest)) = body.split_at_checked(declared) else {
        return Err(HsrpError::TruncatedTlv {
            tlv_type,
            declared,
            available: body.len(),
        });
    };
    let tlv = match (tlv_type, declared) {
        (TLV_GROUP_STATE, GROUP_STATE_SIZE) => HsrpTlv::GroupState(extract_group_state(value)?),
        (TLV_INTERFACE_STATE, INTERFACE_STATE_SIZE) => {
            HsrpTlv::InterfaceState(HsrpInterfaceState {
                active_groups: u16_at(value, 0),
                passive_groups: u16_at(value, 2),
            })
        }
        (TLV_TEXT_AUTHENTICATION, TEXT_AUTHENTICATION_SIZE) => HsrpTlv::TextAuthentication(value),
        (TLV_MD5_AUTHENTICATION, MD5_AUTHENTICATION_SIZE) => {
            HsrpTlv::Md5Authentication(HsrpMd5Authentication {
                algorithm: value[0],
                flags: u16_at(value, 2),
                sender: [value[4], value[5], value[6], value[7]],
                key_id: u32_at(value, 8),
                digest: &value[12..],
            })
        }
        (TLV_GROUP_STATE..=TLV_MD5_AUTHENTICATION, _) => {
            return Err(HsrpError::InvalidTlvLength { tlv_type, length });
        }
        _ => HsrpTlv::Unknown { tlv_type, value },
    };
    Ok((tlv, rest))
}

/// `value` fait [`GROUP_STATE_SIZE`] octets.
fn extract_group_state(value: &[u8]) -> Result<HsrpGroupState, HsrpError> {
    if value[0] != 2 {
        return Err(HsrpError::UnsupportedVersion(value[0]));
    }
    let virtual_ip = match value[3] {
        4 => IpAddr::V4(Ipv4Addr::from(u32_at(value, 24))),
        6 => {
            let mut octets = [0; 16];
            octets.copy_from_slice(&value[24..]);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        other => return Err(HsrpError::UnknownIpVersion(other)),
    };
    let mut identifier = [0; 6];
    identifier.copy_from_slice(&value[6..12]);
    Ok(HsrpGroupState {
        opcode: extract_opcode(value[1])?,
        state: extract_v2_state(value[2])?,
        group: u16_at(value, 4),
        identifier,
        priority: u32_at(value, 12),
        hello_time_ms: u32_at(value, 16),
        hold_time_ms: u32_at(value, 20),
        virtual_ip,
    })
}
