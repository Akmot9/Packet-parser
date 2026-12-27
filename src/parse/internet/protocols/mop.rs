// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! DEC MOP, Maintenance Operations Protocol (DECnet Phase IV) : le
//! chargement, le vidage memoire et la console a distance d'un equipement,
//! directement sur Ethernet, sans IP ni transport. Deux EtherTypes :
//! `0x6001` (Dump/Load) et `0x6002` (Remote Console). Le message se decode
//! dans la couche internet, comme LLDP et EAPOL.
//!
//! # Sources
//!
//! Tout ce que ce module nomme vient de deux specifications de Digital
//! Equipment Corporation, relues sur leur copie numerisee (bitsavers.org,
//! couche texte lisible) :
//!
//! - *DECnet Digital Network Architecture Phase IV, Maintenance Operations
//!   Functional Specification*, AA-X436A-TK, decembre 1983, MOP 3.0.0 : §5
//!   (codes et formats des messages, §5.3.3 pour le System ID), annexe A
//!   (valeurs predefinies), annexe B.3 (types de protocole Ethernet `60-01`
//!   et `60-02`, bourrage requis) ;
//! - *DECnet Digital Network Architecture Phase IV, Ethernet Data Link
//!   Functional Specification*, AA-Y298A-TK, decembre 1983, version 1.0.0 :
//!   §4.1.1 et §7.2 (la convention de bourrage : deux octets de longueur,
//!   octet de poids faible d'abord, puis des zeros jusqu'au minimum
//!   Ethernet).
//!
//! Un point vient de la version suivante, *DNA Maintenance Operations
//! Functional Specification*, EK-DNA11-FS-001, juin 1992, MOP 4.0.0, §5.5.3 :
//! un System ID peut finir par un a trois octets nuls de bourrage (PAD), qu'un
//! emetteur conforme ne met pas mais qu'un recepteur doit accepter.
//!
//! Recoupees avec une source independante, `usr.sbin/mopd/common/mopdef.h`
//! de NetBSD (Mats O Jansson, 1993-95) : memes codes de message, memes types
//! d'information. Les deux sources ne se contredisent nulle part sur ce que
//! ce module lit.
//!
//! # Ce que la specification tranche
//!
//! - La longueur des donnees n'est pas un champ de MOP mais de la liaison
//!   Ethernet de DNA, quand le bourrage est demande, ce que MOP fait pour
//!   ses deux types de protocole (annexe B.3).
//! - Les codes de message sortent d'un seul espace (§5) : un code designe le
//!   meme message sous `0x6001` et sous `0x6002`, et le decodeur n'a pas a
//!   savoir sous quel EtherType il lit.
//! - Tous les champs numeriques sont transmis octet de poids faible d'abord
//!   (§5, notes).
//!
//! Seul le System ID (code 7) est decode : octet reserve, numero de recu et
//! champs d'information ([`MopMessage::system_id`]). Les autres codes sont
//! nommes, leur corps reste des octets empruntes. Dans un champ
//! d'information, une valeur dont la specification renvoie le sens a
//! l'equipement (SOFTWARE ID, les plages « RELATED ») ou dont la longueur
//! n'est pas celle du texte reste brute.

use std::convert::TryFrom;
use std::iter::FusedIterator;

use crate::errors::internet::mop::MopParseError;

/// Code d'un message MOP (specification MOP 3.0.0, §5).
///
/// Les codes sortent d'un seul espace, que le message voyage sous
/// l'EtherType `0x6001` ou `0x6002`. Les valeurs 16 et 18 sont reservees
/// (§5) ; elles et toute valeur que la specification ne nomme pas sont
/// gardees dans [`Unknown`](Self::Unknown), le message n'est pas refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MopCode {
    /// Memory Load with Transfer Address (0), §5.1.1.
    MemoryLoadWithTransferAddress,
    /// Dump Complete (1), §5.1.9.
    DumpComplete,
    /// Memory Load (2), §5.1.2.
    MemoryLoad,
    /// Assistance Volunteer (3), §5.1.10.
    AssistanceVolunteer,
    /// Request Memory Dump (4), §5.1.3.
    RequestMemoryDump,
    /// Request ID (5), §5.3.2.
    RequestId,
    /// Boot (6), §5.3.1.
    Boot,
    /// System ID (7), §5.3.3.
    SystemId,
    /// Request Program (8), §5.1.4.
    RequestProgram,
    /// Request Counters (9), §5.3.4.
    RequestCounters,
    /// Request Memory Load (10), §5.1.5.
    RequestMemoryLoad,
    /// Counters (11), §5.3.5.
    Counters,
    /// Request Dump Service (12), §5.1.6.
    RequestDumpService,
    /// Reserve Console (13), §5.3.6.
    ReserveConsole,
    /// Memory Dump Data (14), §5.1.7.
    MemoryDumpData,
    /// Release Console (15), §5.3.7.
    ReleaseConsole,
    /// Console Command and Poll (17), §5.3.8.
    ConsoleCommandAndPoll,
    /// Console Response and Acknowledge (19), §5.3.9.
    ConsoleResponseAndAcknowledge,
    /// Parameter Load with Transfer Address (20), §5.1.8.
    ParameterLoadWithTransferAddress,
    /// Loop Data (24), §5.2.1 : le test de boucle des liaisons point a
    /// point ; sur Ethernet, la boucle a son propre type de protocole.
    LoopData,
    /// Looped Data (26), §5.2.2.
    LoopedData,
    /// Valeur sans nom dans la specification.
    Unknown(u8),
}

impl MopCode {
    /// La valeur de l'octet de code.
    pub const fn value(self) -> u8 {
        match self {
            Self::MemoryLoadWithTransferAddress => 0,
            Self::DumpComplete => 1,
            Self::MemoryLoad => 2,
            Self::AssistanceVolunteer => 3,
            Self::RequestMemoryDump => 4,
            Self::RequestId => 5,
            Self::Boot => 6,
            Self::SystemId => 7,
            Self::RequestProgram => 8,
            Self::RequestCounters => 9,
            Self::RequestMemoryLoad => 10,
            Self::Counters => 11,
            Self::RequestDumpService => 12,
            Self::ReserveConsole => 13,
            Self::MemoryDumpData => 14,
            Self::ReleaseConsole => 15,
            Self::ConsoleCommandAndPoll => 17,
            Self::ConsoleResponseAndAcknowledge => 19,
            Self::ParameterLoadWithTransferAddress => 20,
            Self::LoopData => 24,
            Self::LoopedData => 26,
            Self::Unknown(value) => value,
        }
    }

    /// Le nom du message dans la specification, `None` pour une valeur
    /// qu'elle ne nomme pas.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::MemoryLoadWithTransferAddress => "Memory Load with Transfer Address",
            Self::DumpComplete => "Dump Complete",
            Self::MemoryLoad => "Memory Load",
            Self::AssistanceVolunteer => "Assistance Volunteer",
            Self::RequestMemoryDump => "Request Memory Dump",
            Self::RequestId => "Request ID",
            Self::Boot => "Boot",
            Self::SystemId => "System ID",
            Self::RequestProgram => "Request Program",
            Self::RequestCounters => "Request Counters",
            Self::RequestMemoryLoad => "Request Memory Load",
            Self::Counters => "Counters",
            Self::RequestDumpService => "Request Dump Service",
            Self::ReserveConsole => "Reserve Console",
            Self::MemoryDumpData => "Memory Dump Data",
            Self::ReleaseConsole => "Release Console",
            Self::ConsoleCommandAndPoll => "Console Command and Poll",
            Self::ConsoleResponseAndAcknowledge => "Console Response and Acknowledge",
            Self::ParameterLoadWithTransferAddress => "Parameter Load with Transfer Address",
            Self::LoopData => "Loop Data",
            Self::LoopedData => "Looped Data",
            Self::Unknown(_) => return None,
        })
    }
}

impl From<u8> for MopCode {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::MemoryLoadWithTransferAddress,
            1 => Self::DumpComplete,
            2 => Self::MemoryLoad,
            3 => Self::AssistanceVolunteer,
            4 => Self::RequestMemoryDump,
            5 => Self::RequestId,
            6 => Self::Boot,
            7 => Self::SystemId,
            8 => Self::RequestProgram,
            9 => Self::RequestCounters,
            10 => Self::RequestMemoryLoad,
            11 => Self::Counters,
            12 => Self::RequestDumpService,
            13 => Self::ReserveConsole,
            14 => Self::MemoryDumpData,
            15 => Self::ReleaseConsole,
            17 => Self::ConsoleCommandAndPoll,
            19 => Self::ConsoleResponseAndAcknowledge,
            20 => Self::ParameterLoadWithTransferAddress,
            24 => Self::LoopData,
            26 => Self::LoopedData,
            other => Self::Unknown(other),
        }
    }
}

/// Type d'un champ d'information d'un System ID (specification MOP 3.0.0,
/// §5.3.3, INFO TYPE).
///
/// Les quatre plages « RELATED » gardent la valeur lue : leur sens depend de
/// l'equipement, du logiciel, du processeur ou de la liaison. Une valeur
/// hors du tableau est gardee dans [`Unknown`](Self::Unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MopInfoType {
    /// MAINTENANCE VERSION (1), trois octets : version, ECO, ECO
    /// utilisateur.
    MaintenanceVersion,
    /// FUNCTIONS (2), deux octets : carte de bits des fonctions offertes.
    Functions,
    /// CONSOLE USER (3), six octets : adresse du systeme qui a reserve la
    /// console.
    ConsoleUser,
    /// RESERVATION TIMER (4), deux octets, en secondes.
    ReservationTimer,
    /// CONSOLE COMMAND SIZE (5), deux octets.
    ConsoleCommandSize,
    /// CONSOLE RESPONSE SIZE (6), deux octets.
    ConsoleResponseSize,
    /// HARDWARE ADDRESS (7), six octets.
    HardwareAddress,
    /// SYSTEM TIME (8), dix octets.
    SystemTime,
    /// COMMUNICATION DEVICE (100), un octet (annexe A.1).
    CommunicationDevice,
    /// COMMUNICATION DEVICE RELATED (101 a 199).
    CommunicationDeviceRelated(u16),
    /// SOFTWARE ID (200).
    SoftwareId,
    /// SOFTWARE ID RELATED (201 a 299).
    SoftwareIdRelated(u16),
    /// SYSTEM PROCESSOR (300), un octet (annexe A.3).
    SystemProcessor,
    /// SYSTEM PROCESSOR RELATED (301 a 399).
    SystemProcessorRelated(u16),
    /// DATA LINK (400), un octet (annexe A.2 : 1 Ethernet, 2 DDCMP,
    /// 3 LAPB).
    DataLink,
    /// DATA LINK BUFFER SIZE (401), deux octets.
    DataLinkBufferSize,
    /// DATA LINK RELATED (402 a 499).
    DataLinkRelated(u16),
    /// Valeur hors du tableau de la specification.
    Unknown(u16),
}

impl MopInfoType {
    /// La valeur du type, sur 16 bits.
    pub const fn value(self) -> u16 {
        match self {
            Self::MaintenanceVersion => 1,
            Self::Functions => 2,
            Self::ConsoleUser => 3,
            Self::ReservationTimer => 4,
            Self::ConsoleCommandSize => 5,
            Self::ConsoleResponseSize => 6,
            Self::HardwareAddress => 7,
            Self::SystemTime => 8,
            Self::CommunicationDevice => 100,
            Self::SoftwareId => 200,
            Self::SystemProcessor => 300,
            Self::DataLink => 400,
            Self::DataLinkBufferSize => 401,
            Self::CommunicationDeviceRelated(value)
            | Self::SoftwareIdRelated(value)
            | Self::SystemProcessorRelated(value)
            | Self::DataLinkRelated(value)
            | Self::Unknown(value) => value,
        }
    }

    /// Le nom du type dans la specification, `None` pour une valeur hors du
    /// tableau.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::MaintenanceVersion => "MAINTENANCE VERSION",
            Self::Functions => "FUNCTIONS",
            Self::ConsoleUser => "CONSOLE USER",
            Self::ReservationTimer => "RESERVATION TIMER",
            Self::ConsoleCommandSize => "CONSOLE COMMAND SIZE",
            Self::ConsoleResponseSize => "CONSOLE RESPONSE SIZE",
            Self::HardwareAddress => "HARDWARE ADDRESS",
            Self::SystemTime => "SYSTEM TIME",
            Self::CommunicationDevice => "COMMUNICATION DEVICE",
            Self::CommunicationDeviceRelated(_) => "COMMUNICATION DEVICE RELATED",
            Self::SoftwareId => "SOFTWARE ID",
            Self::SoftwareIdRelated(_) => "SOFTWARE ID RELATED",
            Self::SystemProcessor => "SYSTEM PROCESSOR",
            Self::SystemProcessorRelated(_) => "SYSTEM PROCESSOR RELATED",
            Self::DataLink => "DATA LINK",
            Self::DataLinkBufferSize => "DATA LINK BUFFER SIZE",
            Self::DataLinkRelated(_) => "DATA LINK RELATED",
            Self::Unknown(_) => return None,
        })
    }
}

impl From<u16> for MopInfoType {
    fn from(value: u16) -> Self {
        match value {
            1 => Self::MaintenanceVersion,
            2 => Self::Functions,
            3 => Self::ConsoleUser,
            4 => Self::ReservationTimer,
            5 => Self::ConsoleCommandSize,
            6 => Self::ConsoleResponseSize,
            7 => Self::HardwareAddress,
            8 => Self::SystemTime,
            100 => Self::CommunicationDevice,
            101..=199 => Self::CommunicationDeviceRelated(value),
            200 => Self::SoftwareId,
            201..=299 => Self::SoftwareIdRelated(value),
            300 => Self::SystemProcessor,
            301..=399 => Self::SystemProcessorRelated(value),
            400 => Self::DataLink,
            401 => Self::DataLinkBufferSize,
            402..=499 => Self::DataLinkRelated(value),
            other => Self::Unknown(other),
        }
    }
}

/// La version de maintenance d'un System ID (§5.3.3, MAINTENANCE VERSION) :
/// « version, ECO, and user ECO », dans cet ordre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MopVersion {
    pub version: u8,
    pub eco: u8,
    pub user_eco: u8,
}

/// Un champ d'information d'un System ID : son type et sa valeur, empruntee
/// au message.
///
/// Les accesseurs types ne rendent une valeur que si le type est le bon et
/// la longueur celle que la specification fixe ; sinon `None`, et
/// [`value`](Self::value) garde les octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MopInfoField<'a> {
    pub info_type: MopInfoType,
    /// INFO VALUE, de INFO LENGTH octets.
    pub value: &'a [u8],
}

impl MopInfoField<'_> {
    /// MAINTENANCE VERSION (1) : trois octets.
    pub fn maintenance_version(&self) -> Option<MopVersion> {
        match (self.info_type, self.value) {
            (MopInfoType::MaintenanceVersion, &[version, eco, user_eco]) => Some(MopVersion {
                version,
                eco,
                user_eco,
            }),
            _ => None,
        }
    }

    /// FUNCTIONS (2) : la carte de bits des fonctions de maintenance
    /// offertes. Bit 0 Loop, 1 Dump, 2 Primary loader, 3 Multi-block
    /// loader, 4 Boot, 5 Console carrier, 6 Data link counters, 7 Console
    /// carrier reservation.
    pub fn functions(&self) -> Option<u16> {
        match self.info_type {
            MopInfoType::Functions => self.little_endian_u16(),
            _ => None,
        }
    }

    /// HARDWARE ADDRESS (7) ou CONSOLE USER (3) : une adresse de six
    /// octets, dans l'ordre du fil.
    pub fn address(&self) -> Option<[u8; 6]> {
        match self.info_type {
            MopInfoType::HardwareAddress | MopInfoType::ConsoleUser => {
                <[u8; 6]>::try_from(self.value).ok()
            }
            _ => None,
        }
    }

    /// La valeur des champs de deux octets, octet de poids faible d'abord :
    /// RESERVATION TIMER (4), CONSOLE COMMAND SIZE (5), CONSOLE RESPONSE
    /// SIZE (6) et DATA LINK BUFFER SIZE (401).
    pub fn u16_value(&self) -> Option<u16> {
        match self.info_type {
            MopInfoType::ReservationTimer
            | MopInfoType::ConsoleCommandSize
            | MopInfoType::ConsoleResponseSize
            | MopInfoType::DataLinkBufferSize => self.little_endian_u16(),
            _ => None,
        }
    }

    /// La valeur des champs d'un octet : COMMUNICATION DEVICE (100), SYSTEM
    /// PROCESSOR (300) et DATA LINK (400), dont les valeurs sont a
    /// l'annexe A de la specification.
    pub fn u8_value(&self) -> Option<u8> {
        match (self.info_type, self.value) {
            (
                MopInfoType::CommunicationDevice
                | MopInfoType::SystemProcessor
                | MopInfoType::DataLink,
                &[value],
            ) => Some(value),
            _ => None,
        }
    }

    fn little_endian_u16(&self) -> Option<u16> {
        <[u8; 2]>::try_from(self.value).ok().map(u16::from_le_bytes)
    }
}

/// Itere sur les champs d'information d'un System ID (§5.3.3, OTHER INFO) :
/// type sur 16 bits, octet de poids faible d'abord, longueur sur 8 bits,
/// valeur.
///
/// Un champ coupe ou qui deborde rend une erreur, puis l'iteration s'arrete.
/// `MopMessage::try_from` a deja parcouru ces champs : sur un message qu'il
/// a rendu, aucun element n'est une erreur.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MopInfoFields<'a> {
    remaining: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for MopInfoFields<'a> {
    type Item = Result<MopInfoField<'a>, MopParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        match checks::split_info_field(self.remaining, self.offset) {
            Ok((field, consumed, rest)) => {
                self.remaining = rest;
                self.offset = self.offset.saturating_add(consumed);
                Some(Ok(field))
            }
            Err(error) => {
                self.remaining = &[];
                Some(Err(error))
            }
        }
    }
}

impl FusedIterator for MopInfoFields<'_> {}

/// Les champs d'un System ID (§5.3.3), lus dans le corps d'un message de
/// code 7 par [`MopMessage::system_id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MopSystemId<'a> {
    /// RESERVED : « reserved to DEC for future use », 0 d'apres la
    /// specification ; garde tel que lu, aucune valeur n'est refusee.
    pub reserved: u8,
    /// RECEIPT NUMBER : le numero de recu de la demande a laquelle le
    /// message repond.
    pub receipt_number: u16,
    /// OTHER INFO : la suite des champs d'information, brute, sans le
    /// bourrage.
    pub info: &'a [u8],
    /// PAD : un a trois octets nuls en fin de message, que la version 4.0.0
    /// de la specification (§5.5.3) demande d'accepter « for compatibility
    /// with certain existing implementations ». Vide le plus souvent.
    ///
    /// Trois octets nuls se liraient aussi comme un champ de type 0 et de
    /// longueur nulle : aucune des deux versions ne definit ce type, ils
    /// sont lus comme du bourrage.
    pub padding: &'a [u8],
}

impl<'a> MopSystemId<'a> {
    /// Les champs d'information, dans l'ordre du message.
    pub fn fields(&self) -> MopInfoFields<'a> {
        MopInfoFields {
            remaining: self.info,
            offset: 0,
        }
    }
}

/// Un message DEC MOP tel qu'il suit l'EtherType `0x6001` ou `0x6002` : la
/// longueur des donnees que la liaison Ethernet de DNA prefixe au message
/// (specification de la liaison Ethernet, §7.2.1), le code du message
/// (specification MOP, §5) et son corps, emprunte a la trame.
///
/// ```mermaid
/// ---
/// title: MopMessage
/// ---
/// packet-beta
/// 0-15: "Data Length u16 (low byte first)"
/// 16-23: "Code u8"
/// 24-55: "Message body (variable)"
/// 56-87: "Ethernet padding (variable)"
/// ```
///
/// Le corps d'un System ID (code 7), lu par [`MopMessage::system_id`] :
///
/// ```mermaid
/// ---
/// title: System ID body
/// ---
/// packet-beta
/// 0-7: "Reserved u8"
/// 8-23: "Receipt Number u16 (low byte first)"
/// 24-39: "Info Type u16 (low byte first)"
/// 40-47: "Info Length u8"
/// 48-79: "Info Value (variable), then the next entry"
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MopMessage<'a> {
    /// Longueur annoncee du message, code compris, en octets.
    pub data_length: u16,
    pub code: MopCode,
    /// Ce qui suit le code, jusqu'a la longueur annoncee :
    /// `data_length - 1` octets.
    pub body: &'a [u8],
    /// Ce qui suit la longueur annoncee. La liaison y met les zeros d'une
    /// trame Ethernet courte ; une capture peut aussi y laisser la sequence
    /// de controle de la trame. Rien n'y est verifie.
    pub padding: &'a [u8],
}

impl<'a> MopMessage<'a> {
    /// Les champs d'un System ID ; `None` pour tout autre code.
    ///
    /// `try_from` refuse un System ID dont les champs fixes sont coupes :
    /// sur un message qu'il a rendu, un code 7 donne toujours `Some`.
    pub fn system_id(&self) -> Option<MopSystemId<'a>> {
        match self.code {
            MopCode::SystemId => checks::split_system_id(self.body).ok(),
            _ => None,
        }
    }
}

impl<'a> TryFrom<&'a [u8]> for MopMessage<'a> {
    type Error = MopParseError;

    /// Decode ce qui suit l'EtherType. Refuse une longueur coupee, nulle ou
    /// au-dela de la trame et, pour un System ID, des champs fixes coupes
    /// ou un champ d'information qui deborde du message. Un a trois octets
    /// nuls en fin de System ID sont du bourrage, pas une erreur.
    fn try_from(packet: &'a [u8]) -> Result<Self, Self::Error> {
        let (data_length, after_length) = checks::split_length(packet)?;
        let (message, padding) = checks::split_message(after_length, data_length)?;
        let (code, body) = checks::split_code(message)?;
        let code = MopCode::from(code);
        if code == MopCode::SystemId {
            checks::split_system_id(body)?;
        }

        Ok(MopMessage {
            data_length,
            code,
            body,
            padding,
        })
    }
}

mod checks {
    use super::{MopInfoField, MopInfoType, MopSystemId};
    use crate::errors::internet::mop::MopParseError;

    /// La longueur des donnees, prefixee par la liaison Ethernet de DNA.
    pub(super) const LENGTH_FIELD: usize = 2;
    /// Champs fixes d'un System ID apres le code : octet reserve et numero
    /// de recu.
    pub(super) const SYSTEM_ID_FIXED: usize = 3;
    /// En-tete d'un champ d'information : type (2) et longueur (1).
    pub(super) const INFO_HEADER: usize = 3;

    /// La longueur annoncee, octet de poids faible d'abord, et ce qui la
    /// suit.
    pub(super) fn split_length(packet: &[u8]) -> Result<(u16, &[u8]), MopParseError> {
        packet
            .split_first_chunk::<LENGTH_FIELD>()
            .map(|(length, rest)| (u16::from_le_bytes(*length), rest))
            .ok_or(MopParseError::TruncatedLength {
                expected: LENGTH_FIELD,
                actual: packet.len(),
            })
    }

    /// Le message annonce et ce qui le suit dans la trame.
    pub(super) fn split_message(
        after_length: &[u8],
        data_length: u16,
    ) -> Result<(&[u8], &[u8]), MopParseError> {
        let declared = usize::from(data_length);
        after_length
            .split_at_checked(declared)
            .ok_or(MopParseError::LengthOverflow {
                declared,
                available: after_length.len(),
            })
    }

    /// L'octet de code et le corps du message.
    pub(super) fn split_code(message: &[u8]) -> Result<(u8, &[u8]), MopParseError> {
        message
            .split_first()
            .map(|(code, body)| (*code, body))
            .ok_or(MopParseError::MissingCode)
    }

    /// Bourrage admis en fin de System ID (MOP 4.0.0, §5.5.3).
    pub(super) const MAX_PADDING: usize = 3;

    /// Les champs fixes d'un System ID, la suite des champs d'information
    /// et le bourrage. Parcourt tous les champs : le premier qui est coupe
    /// ou qui deborde fait refuser le message. Les longueurs de l'erreur des
    /// champs fixes comptent l'octet de code.
    pub(super) fn split_system_id(body: &[u8]) -> Result<MopSystemId<'_>, MopParseError> {
        let (fixed, after_fixed) = body.split_first_chunk::<SYSTEM_ID_FIXED>().ok_or(
            MopParseError::TruncatedSystemId {
                expected: 1 + SYSTEM_ID_FIXED,
                actual: body.len().saturating_add(1),
            },
        )?;
        let mut remaining = after_fixed;
        while !is_padding(remaining) {
            let offset = after_fixed.len() - remaining.len();
            (_, _, remaining) = split_info_field(remaining, offset)?;
        }
        let (info, padding) = after_fixed.split_at(after_fixed.len() - remaining.len());
        Ok(MopSystemId {
            reserved: fixed[0],
            receipt_number: u16::from_le_bytes([fixed[1], fixed[2]]),
            info,
            padding,
        })
    }

    /// La fin d'un System ID : plus rien, ou un a trois octets nuls.
    fn is_padding(remaining: &[u8]) -> bool {
        remaining.len() <= MAX_PADDING && remaining.iter().all(|byte| *byte == 0)
    }

    /// Le premier champ d'information de `remaining`, le nombre d'octets
    /// qu'il occupe et ce qui le suit. `offset` situe `remaining` dans la
    /// suite des champs, pour le message d'erreur.
    pub(super) fn split_info_field(
        remaining: &[u8],
        offset: usize,
    ) -> Result<(MopInfoField<'_>, usize, &[u8]), MopParseError> {
        let (header, after_header) = remaining.split_first_chunk::<INFO_HEADER>().ok_or(
            MopParseError::TruncatedInfoField {
                offset,
                remaining: remaining.len(),
            },
        )?;
        let info_type = u16::from_le_bytes([header[0], header[1]]);
        let declared = usize::from(header[2]);
        let (value, rest) =
            after_header
                .split_at_checked(declared)
                .ok_or(MopParseError::InfoFieldOverflow {
                    info_type,
                    declared,
                    available: after_header.len(),
                })?;
        Ok((
            MopInfoField {
                info_type: MopInfoType::from(info_type),
                value,
            },
            INFO_HEADER + declared,
            rest,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(hex_bytes: &str) -> Vec<u8> {
        hex::decode(hex_bytes).expect("hex valide")
    }

    /// `pcaps_exemple/The-Ultimate-PCAP.pcapng`, trame 23603, apres
    /// l'EtherType `0x6002` : le System ID periodique d'un equipement Cisco,
    /// 61 octets annonces, puis quatre octets que la capture a gardes en
    /// fin de trame.
    const SYSTEM_ID: &str = concat!(
        "3d00070000000100030300000200022100030006000000000000",
        "0400023c00050002d8050600020001070006001e7a793f10",
        "6400017990010101910102ee05ef5e2714",
    );

    #[test]
    fn test_system_id_of_a_real_frame() {
        let payload = decode(SYSTEM_ID);
        let message = MopMessage::try_from(payload.as_slice()).expect("MOP");
        assert_eq!((message.data_length, message.code), (61, MopCode::SystemId));
        assert_eq!(message.code.name(), Some("System ID"));
        assert_eq!(message.body.as_ptr(), payload[3..].as_ptr());
        assert_eq!(message.body.len(), 60);
        assert_eq!(message.padding, &[0xef, 0x5e, 0x27, 0x14]);

        let system_id = message.system_id().expect("System ID");
        assert_eq!((system_id.reserved, system_id.receipt_number), (0, 0));
        let fields: Vec<MopInfoField<'_>> = system_id
            .fields()
            .collect::<Result<_, _>>()
            .expect("champs lisibles");
        // Lus a la main dans les octets, contre le tableau du §5.3.3.
        let expected: [(u16, &str); 10] = [
            (1, "030000"),
            (2, "2100"),
            (3, "000000000000"),
            (4, "3c00"),
            (5, "d805"),
            (6, "0001"),
            (7, "001e7a793f10"),
            (100, "79"),
            (400, "01"),
            (401, "ee05"),
        ];
        assert_eq!(fields.len(), expected.len());
        for (field, (info_type, value)) in fields.iter().zip(expected) {
            assert_eq!(field.info_type.value(), info_type);
            assert_eq!(hex::encode(field.value), value, "type {info_type}");
            assert!(field.info_type.name().is_some());
        }
        assert_eq!(
            fields[0].maintenance_version(),
            Some(MopVersion {
                version: 3,
                eco: 0,
                user_eco: 0
            })
        );
        // Bits 0 (Loop) et 5 (Console carrier).
        assert_eq!(fields[1].functions(), Some(0x0021));
        assert_eq!(fields[2].address(), Some([0; 6]));
        assert_eq!(fields[3].u16_value(), Some(60));
        assert_eq!(fields[4].u16_value(), Some(1496));
        assert_eq!(fields[5].u16_value(), Some(256));
        assert_eq!(
            fields[6].address(),
            Some([0x00, 0x1e, 0x7a, 0x79, 0x3f, 0x10])
        );
        assert_eq!(fields[7].u8_value(), Some(121));
        assert_eq!(fields[8].u8_value(), Some(1));
        assert_eq!(fields[9].u16_value(), Some(1518));
        // Un accesseur ne repond que pour son type.
        assert_eq!(fields[0].functions(), None);
        assert_eq!(fields[1].maintenance_version(), None);
        assert_eq!(fields[6].u16_value(), None);
        assert_eq!(fields[9].u8_value(), None);
    }

    /// Synthetique : un Request ID (code 5) de 4 octets, borde de zeros
    /// jusqu'au minimum Ethernet. Aucune capture du depot n'en porte.
    #[test]
    fn test_other_codes_are_named_and_keep_a_borrowed_body() {
        let mut payload = vec![0x04, 0x00, 0x05, 0x00, 0x2a, 0x00];
        payload.resize(46, 0);
        let message = MopMessage::try_from(payload.as_slice()).expect("MOP");
        assert_eq!((message.data_length, message.code), (4, MopCode::RequestId));
        assert_eq!(message.body, &[0x00, 0x2a, 0x00]);
        assert_eq!(message.padding.len(), 40);
        assert!(message.system_id().is_none());

        // Code 16, reserve : garde, pas refuse.
        let message = MopMessage::try_from(&[0x01, 0x00, 0x10][..]).expect("MOP");
        assert_eq!(message.code, MopCode::Unknown(16));
        assert!(message.body.is_empty() && message.padding.is_empty());
    }

    /// Synthetique : troncatures de la longueur et du message.
    #[test]
    fn test_truncated_length_and_length_overflow() {
        for length in 0..2 {
            assert_eq!(
                MopMessage::try_from(&[0x3d, 0x00][..length]),
                Err(MopParseError::TruncatedLength {
                    expected: 2,
                    actual: length
                })
            );
        }
        assert_eq!(
            MopMessage::try_from(&[0x00, 0x00, 0x07][..]),
            Err(MopParseError::MissingCode)
        );
        // La trame reelle sans ses quatre derniers octets passe ; coupee
        // d'un octet de plus, la longueur annoncee deborde.
        let payload = decode(SYSTEM_ID);
        assert!(MopMessage::try_from(&payload[..63]).is_ok());
        assert_eq!(
            MopMessage::try_from(&payload[..62]),
            Err(MopParseError::LengthOverflow {
                declared: 61,
                available: 60
            })
        );
        // La plus grande longueur annoncable : petit-boutiste, 0xfffe.
        assert_eq!(
            MopMessage::try_from(&[0xfe, 0xff, 0x07][..]),
            Err(MopParseError::LengthOverflow {
                declared: 65534,
                available: 1
            })
        );
    }

    /// Synthetique : System ID incoherents.
    #[test]
    fn test_invalid_system_id() {
        // Code 7 sans octet reserve ni numero de recu.
        assert_eq!(
            MopMessage::try_from(&[0x03, 0x00, 0x07, 0x00, 0x00][..]),
            Err(MopParseError::TruncatedSystemId {
                expected: 4,
                actual: 3
            })
        );
        // Sans champ d'information : la specification en admet zero.
        let message = MopMessage::try_from(&[0x04, 0x00, 0x07, 0x00, 0x34, 0x12][..]).expect("MOP");
        let system_id = message.system_id().expect("System ID");
        assert_eq!(system_id.receipt_number, 0x1234);
        assert_eq!(system_id.fields().count(), 0);
        // Un a trois octets nuls en fin de message : le bourrage que MOP
        // 4.0.0 (§5.5.3) demande d'accepter, apres des champs ou sans champ.
        for padding in 1..=3_usize {
            let mut bytes = vec![0, 0x00, 0x07, 0x00, 0x34, 0x12, 0x64, 0x00, 0x01, 0x79];
            bytes.extend(std::iter::repeat_n(0, padding));
            bytes[0] = u8::try_from(bytes.len() - 2).expect("longueur");
            let message = MopMessage::try_from(bytes.as_slice()).expect("MOP");
            let system_id = message.system_id().expect("System ID");
            assert_eq!(system_id.info, &[0x64, 0x00, 0x01, 0x79]);
            assert_eq!(system_id.padding.len(), padding);
            assert_eq!(system_id.fields().count(), 1);

            let mut bytes = vec![0, 0x00, 0x07, 0x00, 0x34, 0x12];
            bytes.extend(std::iter::repeat_n(0, padding));
            bytes[0] = u8::try_from(bytes.len() - 2).expect("longueur");
            let message = MopMessage::try_from(bytes.as_slice()).expect("MOP");
            let system_id = message.system_id().expect("System ID");
            assert!(system_id.info.is_empty());
            assert_eq!(system_id.padding.len(), padding);
        }
        // Quatre octets nuls : un champ de type 0 et de longueur nulle, puis
        // un octet de bourrage.
        let message = MopMessage::try_from(&[0x08, 0x00, 0x07, 0x00, 0x34, 0x12, 0, 0, 0, 0][..])
            .expect("MOP");
        let system_id = message.system_id().expect("System ID");
        assert_eq!((system_id.info.len(), system_id.padding.len()), (3, 1));
        // Deux octets apres les champs fixes, dont un non nul : ni bourrage,
        // ni type et longueur complets.
        assert_eq!(
            MopMessage::try_from(&[0x06, 0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00][..]),
            Err(MopParseError::TruncatedInfoField {
                offset: 0,
                remaining: 2
            })
        );
        // Un champ de type 7 annonce six octets, il en reste deux ; ce qui
        // suit la longueur annoncee ne compte pas.
        let overflow = [
            0x0d, 0x00, 0x07, 0x00, 0x00, 0x00, // longueur 13, code, fixes
            0x64, 0x00, 0x01, 0x79, // type 100, un octet
            0x07, 0x00, 0x06, 0x00, 0x1e, // type 7, six octets annonces
            0x7a, 0x79, 0x3f, 0x10, // au-dela de la longueur annoncee
        ];
        assert_eq!(
            MopMessage::try_from(&overflow[..]),
            Err(MopParseError::InfoFieldOverflow {
                info_type: 7,
                declared: 6,
                available: 2
            })
        );
        // L'iterateur rend le premier champ, l'erreur, puis s'arrete.
        let system_id = MopSystemId {
            reserved: 0,
            receipt_number: 0,
            info: &overflow[6..15],
            padding: &[],
        };
        let mut fields = system_id.fields();
        assert_eq!(
            fields.next().map(|field| field.map(|field| field.value)),
            Some(Ok(&[0x79][..]))
        );
        std::assert_matches!(
            fields.next(),
            Some(Err(MopParseError::InfoFieldOverflow { .. }))
        );
        assert!(fields.next().is_none() && fields.next().is_none());
    }

    /// Synthetique : une valeur dont la longueur n'est pas celle de la
    /// specification, ou dont le type est hors du tableau, reste brute.
    #[test]
    fn test_unexpected_lengths_and_unknown_types_stay_raw() {
        let payload = [
            0x10, 0x00, 0x07, 0x00, 0x00, 0x00, // longueur 16, code, fixes
            0x01, 0x00, 0x02, 0x03, 0x00, // type 1 sur deux octets
            0xe8, 0x03, 0x00, // type 1000, valeur vide
            0x66, 0x00, 0x01, 0xaa, // type 102, plage 101 a 199
        ];
        let message = MopMessage::try_from(&payload[..]).expect("MOP");
        let fields: Vec<MopInfoField<'_>> = message
            .system_id()
            .expect("System ID")
            .fields()
            .collect::<Result<_, _>>()
            .expect("champs lisibles");
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].info_type, MopInfoType::MaintenanceVersion);
        assert_eq!(fields[0].maintenance_version(), None);
        assert_eq!(fields[0].value, &[0x03, 0x00]);
        assert_eq!(fields[1].info_type, MopInfoType::Unknown(1000));
        assert!(fields[1].value.is_empty() && fields[1].info_type.name().is_none());
        assert_eq!(
            fields[2].info_type,
            MopInfoType::CommunicationDeviceRelated(102)
        );
        assert_eq!(fields[2].u8_value(), None);
    }

    /// Les 21 codes du §5 ont un nom, 16 et 18 n'en ont pas, et toute
    /// valeur fait l'aller-retour, pour les codes comme pour les types
    /// d'information.
    #[test]
    fn test_codes_and_info_types_round_trip() {
        let named = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 19, 20, 24, 26,
        ];
        for value in 0..=u8::MAX {
            let code = MopCode::from(value);
            assert_eq!(code.value(), value);
            assert_eq!(code.name().is_some(), named.contains(&value), "{value}");
        }
        for value in 0..=u16::MAX {
            let info_type = MopInfoType::from(value);
            assert_eq!(info_type.value(), value);
            let in_table = matches!(value, 1..=8 | 100..=499);
            assert_eq!(info_type.name().is_some(), in_table, "{value}");
        }
    }
}
