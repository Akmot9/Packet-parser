// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

use thiserror::Error;

use crate::errors::transport::{tcp::TcpError, udp::UdpError};

pub mod esp;
pub mod icmp;
pub mod icmpv6;
pub mod tcp;
pub mod udp;
pub mod vrrp;

/// Errors that can occur when parsing transport layer packets
#[derive(Error, Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportError {
    #[error("Packet is too short to be a valid transport packet")]
    PacketTooShort,

    #[error("Invalid TCP packet: {0}")]
    InvalidTcpPacket(String),

    #[error("UDP error: {0}")]
    UdpError(#[from] UdpError),

    #[error("TCP error: {0}")]
    TcpError(#[from] TcpError),

    #[error("Unsupported transport protocol")]
    UnsupportedProtocol,
}
