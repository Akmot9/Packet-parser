// Copyright (c) 2026 Cyprien Avico avicocyprien@yahoo.com
//
// Licensed under the MIT License <LICENSE-MIT or http://opensource.org/licenses/MIT>.
// This file may not be copied, modified, or distributed except according to those terms.

//! Sondes de contenu de la table de dispatch : leur identite ([`ProbeId`]),
//! leur execution ([`run_probe`]) et les verbes des protocoles texte.

use crate::checks::application::http::{may_start_request, may_start_response};
use crate::checks::application::quic::is_plausible_short_header;
use crate::checks::application::sip::may_start_sip;
use crate::checks::application::ssh::SSH_PREFIX;
use crate::parse::application::protocols::ams::AmsPacket;
use crate::parse::application::protocols::asterix::AsterixPacket;
use crate::parse::application::protocols::bacnet::BacnetPacket;
use crate::parse::application::protocols::bitcoin::BitcoinPacket;
use crate::parse::application::protocols::cotp::is_tpkt_match;
use crate::parse::application::protocols::dcerpc::DceRpcPdu;
use crate::parse::application::protocols::dhcp::DhcpPacket;
use crate::parse::application::protocols::dhcpv6::Dhcpv6Packet;
use crate::parse::application::protocols::dis::DisPacket;
use crate::parse::application::protocols::dnp3::Dnp3Packet;
use crate::parse::application::protocols::dns::DnsPacket;
use crate::parse::application::protocols::ethernet_ip::EtherNetIpPacket;
use crate::parse::application::protocols::ftp::FtpMessage;
use crate::parse::application::protocols::giop::GiopPacket;
use crate::parse::application::protocols::hsrp::HsrpPacket;
use crate::parse::application::protocols::http::{HttpRequest, HttpResponse};
use crate::parse::application::protocols::iec104::Iec104Packet;
use crate::parse::application::protocols::ike::{IkePacket, UdpEncapsulation};
use crate::parse::application::protocols::java_rmi::JavaRmiPacket;
use crate::parse::application::protocols::kerberos::{KerberosMessage, KerberosRecord};
use crate::parse::application::protocols::ldap::LdapPdu;
use crate::parse::application::protocols::modbus_tcp::ModbusTcpPacket;
use crate::parse::application::protocols::mqtt::MqttPacket;
use crate::parse::application::protocols::netbios::{NbdsPacket, NbnsPacket, NbssPacket};
use crate::parse::application::protocols::nmf::NmfSegment;
use crate::parse::application::protocols::nntp::NntpMessage;
use crate::parse::application::protocols::ntp::NtpPacket;
use crate::parse::application::protocols::oncrpc::{OncRpcMessage, OncRpcRecord};
use crate::parse::application::protocols::opcua::OpcuaPacket;
use crate::parse::application::protocols::openvpn::OpenVpnPacket;
use crate::parse::application::protocols::postgresql::{
    is_likely_postgresql_payload, is_plausible_postgresql_payload,
};
use crate::parse::application::protocols::ptp::PtpPacket;
use crate::parse::application::protocols::quic::QuicPacket;
use crate::parse::application::protocols::radius::RadiusPacket;
use crate::parse::application::protocols::rdp::RdpPacket;
use crate::parse::application::protocols::rtcp::RtcpCompound;
use crate::parse::application::protocols::rtp::RtpPacket;
use crate::parse::application::protocols::rtps::RtpsPacket;
use crate::parse::application::protocols::s7comm::S7CommPacket;
use crate::parse::application::protocols::sip::SipMessage;
use crate::parse::application::protocols::skinny::SkinnyMessage;
use crate::parse::application::protocols::smtp::SmtpMessage;
use crate::parse::application::protocols::snmp::SnmpPacket;
use crate::parse::application::protocols::srvloc::SrvlocPacket;
use crate::parse::application::protocols::ssdp::SsdpPacket;
use crate::parse::application::protocols::ssh::SshPacket;
use crate::parse::application::protocols::stanag5066::SisPdu;
use crate::parse::application::protocols::syslog::{SyslogFrame, SyslogMessage};
use crate::parse::application::protocols::tls::TlsPacket;
use crate::parse::application::protocols::umas::UmasPacket;
use crate::parse::application::protocols::valmet_dna::ValmetDnaPacket;
use crate::parse::application::protocols::wireguard::WireGuardPacket;
use crate::parse::transport::protocols::esp::EspPacket;
/// Nombre d'octets soumis aux sondes des protocoles texte (FTP, SMTP, NNTP,
/// HTTP), qui valident tout leur texte en UTF-8 : au-dela, seul le prefixe
/// est sonde. Jusqu'a la 11.6.0, toutes les sondes lisaient ce prefixe, pour
/// supprimer le cout pathologique des segments jumbo hostiles mesures par
/// l'audit (x2545, issue #20) ; mais un decodeur qui exige le pavage exact
/// du buffer, ou une longueur declaree qui y tient, ne juge alors plus le
/// payload qu'il lira : au-dela du plafond, la sonde etiquetait ce que le
/// decodeur refuse (SNMP, Modbus/TCP) ou ratait un message complet (NBSS,
/// DNS sur TCP, PostgreSQL, TLS) — #184 pour ASTERIX et DNS aveugle, #185
/// pour les vingt-quatre autres. Les autres sondes lisent le payload reel
/// depuis ; sur UDP il est borne par le datagramme, et sur TCP le cout
/// reste lineaire dans la taille du segment, chaque decodeur s'arretant a
/// la premiere erreur de structure.
///
/// La borne depasse un record TLS 1.3 (5 + 2^14 + 256, RFC 8446 §5.2) mais
/// pas le maximum de TLS 1.2 (5 + 2^14 + 2048 = 18 437, RFC 5246 §6.2.3) :
/// c'est pourquoi la sonde TLS lit le segment entier.
///
/// Recopie par l'oracle FTP du fuzz : voir [`FTP_ONLY_VERBS`].
pub(super) const PROBE_CAP: usize = 18 * 1024;

/// Les sondes qui ont echoue sur les ports declares (« Decode As ») de
/// [`classify`](super::classify) : un bit par [`ProbeId`]. La table, elle,
/// memoise ses echecs par regle (voir [`super::index`]).
pub(super) type ProbeMask = u128;

/// Declare [`ProbeId`] et la table [`PROBES`] depuis une seule liste, comme
/// `decode_as_protocols!` : une sonde ne peut pas manquer a la table, ni y
/// etre a un autre rang que son identifiant.
macro_rules! probe_ids {
    ($($(#[$doc:meta])* $variant:ident),+ $(,)?) => {
        /// Identite d'une sonde de contenu. Deux regles peuvent partager la
        /// meme sonde (port prioritaire puis repli aveugle) : la memoisation
        /// par identite garantit qu'elle ne s'execute qu'une fois par
        /// payload. Un bit du masque [`ProbeMask`] par identifiant, pour les
        /// echecs de Decode As.
        ///
        /// Limite : 128 identifiants (`ProbeMask::BITS`). Une variante
        /// s'ajoute en fin de liste et devient [`ProbeId::LAST`].
        /// L'assertion qui suit la liste refuse de compiler au-dela de la
        /// limite, et [`PROBES`], qui a `COUNT` cases, quand `LAST` n'est pas
        /// la derniere variante ; le test
        /// `probe_count_is_the_number_of_variants` le verifie aussi (#212).
        /// Au-dela, `1 << 128` paniquerait en debug et replierait le bit sur
        /// celui de `Snmp` en release.
        #[derive(Clone, Copy)]
        #[repr(u32)]
        pub(super) enum ProbeId {
            $(
                $(#[$doc])*
                $variant,
            )+
        }

        /// La fonction de chaque sonde, au rang de son identifiant : le bras
        /// de [`probe_body`] pour cette sonde, et lui seul. Une fonction par
        /// sonde plutot qu'un `match` integre dans la boucle de
        /// [`classify`](super::classify) : la boucle reste courte, et un
        /// payload ne paie que les sondes qu'il traverse. Integre, le
        /// `match` laissait le compilateur sortir de la boucle les calculs
        /// invariants de tous les decodeurs : une centaine d'instructions
        /// par payload, meme reconnu a la premiere sonde.
        static PROBES: [fn(&[u8]) -> bool; ProbeId::COUNT as usize] = [
            $({
                fn probe(payload: &[u8]) -> bool {
                    probe_body(ProbeId::$variant, payload)
                }
                probe
            }),+
        ];
    };
}

probe_ids![
    Snmp,
    Dhcpv6,
    S7Comm,
    CotpTpkt,
    Ftp,
    Smtp,
    Nntp,
    Mdns,
    Llmnr,
    Ssdp,
    Nbns,
    Nbss,
    OpenVpnUdp,
    OpenVpnTcp,
    Ams,
    FtpUnambiguous,
    SmtpUnambiguous,
    NntpUnambiguous,
    QuicShortHeader,
    Ntp,
    NtpBlind,
    Asterix,
    Bitcoin,
    Opcua,
    OpcuaBlind,
    EthernetIp,
    Postgresql,
    /// Port 5432 ou port declare : decodage et forme compatible suffisent,
    /// sans la preuve forte qu'exige la sonde aveugle (#98).
    PostgresqlPort,
    Dns,
    DnsTcp,
    Tls,
    Ssh,
    /// La banniere apres des lignes de preambule (#307), essayee apres HTTP.
    SshAfterLines,
    Http,
    Giop,
    Dhcp,
    Srvloc,
    ModbusTcp,
    ModbusTcpBlind,
    Umas,
    QuicLongHeader,
    Mqtt,
    DnsBlind,
    Ptp,
    Rtps,
    Stanag5066,
    Dis,
    DisLenient,
    Dnp3,
    Radius,
    Bacnet,
    Rdp,
    Iec104,
    Ike,
    EspNatT,
    NatKeepalive,
    WireGuard,
    WireGuardBlind,
    WireGuardPort,
    /// Sur ses ports : en-tete coherent, famille connue ou non, ou la
    /// balise de 42 octets. A l'aveugle : les deux familles connues a leur
    /// taille exacte seulement.
    ValmetDna,
    ValmetDnaBlind,
    /// AMS sur TCP : l'en-tete AMS/TCP de 6 octets precede l'en-tete AMS.
    AmsTcp,
    /// Java RMI sur 1099 et par Decode As : des messages JRMP qui pavent le
    /// segment.
    JavaRmi,
    /// Java RMI a l'aveugle : en-tete de flux, Call et Return seulement.
    JavaRmiBlind,
    /// QUIC sur UDP 443 : la v1 et le Version Negotiation lus en entier,
    /// les autres versions par leurs invariants (#299).
    QuicLongHeaderPort,
    /// EtherNet/IP sur TCP : des messages complets pavent le segment (#288).
    EthernetIpTcp,
    /// SIP sur TCP et UDP : une tete complete, Via, From, To, Call-ID et
    /// CSeq (#342).
    Sip,
    /// RTP sur un port declare par Decode As : tout paquet bien forme.
    Rtp,
    /// NMF sur un port declare par Decode As : tout segment qui se decoupe
    /// en enregistrements.
    Nmf,
    /// NMF a l'aveugle : un preambule, ou une enveloppe a taille qui
    /// s'ouvre comme [MC-NBFSE] (#352).
    NmfBlind,
    /// CAPWAP sur UDP 5246 et 5247 : un en-tete RFC 5415 ou un preambule
    /// DTLS bien forme (#355).
    Capwap,
    /// DCE/RPC oriente connexion sur TCP : un en-tete commun coherent, et
    /// un second PDU bien forme quand le segment continue (#356).
    DceRpc,
    /// RTCP sur un port declare par Decode As : tout datagramme dont les
    /// paquets se suivent exactement.
    Rtcp,
    /// RTCP a l'aveugle : le meme, ouvert par un SR ou un RR, ou un message
    /// de retour seul (#354).
    RtcpBlind,
    /// Skinny sur TCP 2000 : des messages d'identifiant plausible qui
    /// pavent le segment, le dernier pouvant etre coupe (#370).
    Skinny,
    /// LDAP sur ses ports : des messages en clair ou des tampons de la
    /// couche SASL Kerberos qui pavent le payload, le dernier pouvant etre
    /// coupe (#372).
    Ldap,
    /// Syslog en datagramme : un message ouvert par sa priorite (#374).
    Syslog,
    /// Syslog sur TCP : des trames de la RFC 6587 qui pavent le segment,
    /// la derniere pouvant etre coupee (#374).
    SyslogTcp,
    /// NetBIOS Datagram Service : un message dont la longueur annoncee est
    /// celle du datagramme, noms decodes (#377).
    Nbds,
    /// Kerberos en datagramme : un message entier, seul dans son
    /// datagramme, en-tete `pvno` et `msg-type` verifie (#379).
    Kerberos,
    /// Kerberos sur TCP : des enregistrements prefixes de leur longueur qui
    /// pavent le segment, le dernier pouvant etre coupe (#379).
    KerberosTcp,
    /// ONC RPC en datagramme : un appel de version 2 ou une reponse, aux
    /// champs d'authentification bornes (#381).
    OncRpc,
    /// ONC RPC sur TCP : des fragments d'enregistrement qui pavent le
    /// segment, le dernier pouvant etre coupe (#381).
    OncRpcTcp,
    /// HSRP : un message de version 1 a sa taille exacte, ou des TLV de
    /// version 2 qui pavent le datagramme (#429).
    Hsrp,
];

impl ProbeId {
    /// La derniere variante de l'enum : a deplacer quand une sonde s'ajoute.
    pub(super) const LAST: Self = Self::Hsrp;
    /// Nombre d'identifiants ; les discriminants vont de 0 a `COUNT - 1`.
    pub(super) const COUNT: u32 = Self::LAST as u32 + 1;

    /// Le bit de cette sonde dans le masque de memoisation.
    pub(super) const fn bit(self) -> ProbeMask {
        1 << self as u32
    }
}

const _: () = assert!(
    ProbeId::COUNT <= ProbeMask::BITS,
    "ProbeId depasse la largeur du masque de memoisation (ProbeMask)"
);

/// Sonde `probe` sur le payload reel : la fonction de la sonde, par
/// [`PROBES`].
pub(super) fn run_probe(probe: ProbeId, payload: &[u8]) -> bool {
    PROBES[probe as usize](payload)
}

/// Le corps de chaque sonde. Les sondes des protocoles texte ne lisent que
/// [`PROBE_CAP`] octets ; toutes les autres jugent les octets que leur
/// decodeur lira (#184, #185).
///
/// Toujours integre : chaque fonction de [`PROBES`] l'appelle avec sa sonde
/// en constante, et il n'en reste que le bras de cette sonde.
#[inline(always)]
pub(super) fn probe_body(probe: ProbeId, payload: &[u8]) -> bool {
    let text = &payload[..payload.len().min(PROBE_CAP)];
    match probe {
        // Le message doit paver exactement le datagramme ou le segment.
        ProbeId::Snmp => SnmpPacket::is_match(payload),
        ProbeId::Dhcpv6 => Dhcpv6Packet::try_from(payload).is_ok(),
        // TPKT : la longueur declaree doit tenir dans le segment.
        ProbeId::S7Comm => S7CommPacket::is_tcp_match(payload),
        ProbeId::CotpTpkt => is_tpkt_match(payload),
        // Protocoles texte : tout le prefixe est valide en UTF-8, et l'oracle
        // du fuzz recopie le plafond.
        ProbeId::Ftp => FtpMessage::is_match(text),
        ProbeId::Smtp => SmtpMessage::is_match(text),
        ProbeId::Nntp => NntpMessage::try_from(text).is_ok(),
        // Les sections doivent consommer exactement le datagramme.
        ProbeId::Mdns => DnsPacket::is_mdns_match(payload),
        ProbeId::Llmnr => DnsPacket::is_llmnr_match(payload),
        // Tout le payload est valide en UTF-8.
        ProbeId::Ssdp => SsdpPacket::try_from(payload).is_ok(),
        ProbeId::Nbns => NbnsPacket::is_match(payload),
        // La longueur declaree doit tenir dans le segment.
        ProbeId::Nbss => NbssPacket::try_from(payload).is_ok(),
        ProbeId::OpenVpnUdp => OpenVpnPacket::try_from(payload).is_ok(),
        // Le prefixe u16 du record TCP est verifie contre le payload reel.
        ProbeId::OpenVpnTcp => OpenVpnPacket::from_tcp_stream(payload).is_ok(),
        ProbeId::FtpUnambiguous => is_unambiguous_ftp_command(text),
        ProbeId::SmtpUnambiguous => is_unambiguous_smtp_command(text),
        ProbeId::NntpUnambiguous => is_unambiguous_nntp_command(text),
        // `cb_data` doit egaler ce qui suit l'en-tete.
        ProbeId::Ams => AmsPacket::try_from(payload).is_ok(),
        ProbeId::AmsTcp => AmsPacket::try_from_tcp(payload).is_ok(),
        ProbeId::JavaRmi => JavaRmiPacket::is_port_match(payload),
        ProbeId::JavaRmiBlind => {
            JavaRmiPacket::try_from(payload).is_ok_and(|packet| packet.is_self_identifying())
        }
        ProbeId::QuicLongHeaderPort => QuicPacket::is_port_match(payload),
        ProbeId::QuicShortHeader => is_plausible_short_header(payload),
        ProbeId::Ntp => NtpPacket::try_from(payload).is_ok(),
        // Les champs d'extension et le MAC doivent finir exactement avec le
        // datagramme.
        ProbeId::NtpBlind => NtpPacket::is_blind_udp_match(payload),
        // Tous les data blocks doivent paver le datagramme jusqu'a son
        // dernier octet.
        ProbeId::Asterix => AsterixPacket::is_blind_udp_match(payload),
        // Des messages complets doivent paver le segment, sur un seul reseau
        // (#288).
        ProbeId::Bitcoin => BitcoinPacket::is_tcp_match(payload),
        // Sur le port et par Decode As : lecture tolerante, dernier chunk
        // partiel ou coupe dans son en-tete.
        ProbeId::Opcua => OpcuaPacket::try_from(payload).is_ok(),
        // A l'aveugle : les chunks pavent le segment, un partiel de taille
        // plausible (#296).
        ProbeId::OpcuaBlind => OpcuaPacket::is_blind_tcp_match(payload),
        // UDP : la longueur declaree doit egaler ce qui suit l'en-tete.
        ProbeId::EthernetIp => EtherNetIpPacket::try_from(payload).is_ok(),
        // TCP : des messages complets doivent paver le segment (#288).
        ProbeId::EthernetIpTcp => EtherNetIpPacket::is_tcp_match(payload),
        // Protocole texte : la tete doit tenir dans PROBE_CAP. La garde a cout
        // constant rejette au premier octet presque tout ce qui n'est pas SIP.
        ProbeId::Sip => may_start_sip(text) && SipMessage::try_from(text).is_ok(),
        ProbeId::Rtp => RtpPacket::try_from(payload).is_ok(),
        ProbeId::Nmf => NmfSegment::try_from(payload).is_ok(),
        ProbeId::NmfBlind => NmfSegment::is_blind_match(payload),
        ProbeId::Capwap => crate::parse::tunnel::is_capwap_packet(payload),
        ProbeId::DceRpc => DceRpcPdu::is_blind_match(payload),
        ProbeId::Rtcp => RtcpCompound::try_from(payload).is_ok(),
        ProbeId::RtcpBlind => RtcpCompound::is_blind_match(payload),
        ProbeId::Skinny => SkinnyMessage::is_port_match(payload),
        ProbeId::Ldap => LdapPdu::is_port_match(payload),
        ProbeId::Syslog => SyslogMessage::try_from(payload).is_ok(),
        ProbeId::SyslogTcp => SyslogFrame::is_port_match(payload),
        ProbeId::Hsrp => HsrpPacket::try_from(payload).is_ok(),
        ProbeId::Nbds => NbdsPacket::try_from(payload).is_ok(),
        ProbeId::Kerberos => KerberosMessage::is_port_match(payload),
        ProbeId::KerberosTcp => KerberosRecord::is_port_match(payload),
        ProbeId::OncRpc => OncRpcMessage::try_from(payload).is_ok(),
        ProbeId::OncRpcTcp => OncRpcRecord::is_port_match(payload),
        // Les messages doivent paver le segment.
        ProbeId::Postgresql => is_likely_postgresql_payload(payload),
        ProbeId::PostgresqlPort => is_plausible_postgresql_payload(payload),
        // Les sections doivent consommer exactement le datagramme ; sur TCP,
        // la longueur prefixee doit tenir dans le segment.
        ProbeId::Dns => DnsPacket::is_udp_match(payload),
        ProbeId::DnsTcp => DnsPacket::is_tcp_match(payload),
        // Un record TLS 1.2 va jusqu'a 18 437 octets, au-dela de PROBE_CAP.
        ProbeId::Tls => TlsPacket::try_from(payload).is_ok(),
        // La banniere en tete du segment, avant HTTP ; apres des lignes de
        // preambule (#307), apres HTTP, pour qu'une reponse HTTP dont le
        // corps cite une banniere reste HTTP.
        ProbeId::Ssh => payload.starts_with(SSH_PREFIX) && SshPacket::try_from(payload).is_ok(),
        ProbeId::SshAfterLines => SshPacket::is_tcp_match(payload),
        // Requete ou reponse (#176) : la tete, jusqu'au premier CRLF CRLF,
        // est validee en UTF-8 et ligne par ligne ; sans separateur, tout le
        // prefixe est la tete. Chaque decodeur est precede de sa garde a cout
        // constant (#249) : sans elle, tout segment TCP non reconnu payait
        // deux parcours du prefixe avant d'etre refuse sur sa premiere ligne.
        ProbeId::Http => {
            (may_start_request(text) && HttpRequest::is_match(text))
                || (may_start_response(text) && HttpResponse::is_match(text))
        }
        // Garde a cout constant : la sonde est tentee sur chaque paquet TCP, et
        // le Result d'un GiopPacket (qui porte desormais tout le message
        // decode) coute a construire et a liberer meme quand le magic echoue.
        ProbeId::Giop => payload.starts_with(b"GIOP") && GiopPacket::try_from(payload).is_ok(),
        ProbeId::Dhcp => DhcpPacket::try_from(payload).is_ok(),
        // La longueur declaree doit egaler le payload.
        ProbeId::Srvloc => SrvlocPacket::try_from(payload).is_ok(),
        // Les MBAP doivent paver le segment, tous en UMAS (#295).
        ProbeId::Umas => UmasPacket::is_tcp_match(payload),
        ProbeId::ModbusTcp => ModbusTcpPacket::is_tcp_match(payload),
        // Garde a cout constant : le decodeur lit d'abord le MBAP de tete et
        // refuse un identifiant de protocole non nul (octets 2 et 3). Sans
        // elle, tout segment TCP non reconnu payait l'entree du decodeur, son
        // Vec et sa valeur d'erreur : 62 instructions sur le paquet de
        // reference.
        ProbeId::ModbusTcpBlind => {
            matches!(payload, [_, _, 0, 0, ..]) && ModbusTcpPacket::is_blind_tcp_match(payload)
        }
        // La longueur de l'en-tete long doit tenir dans le datagramme.
        ProbeId::QuicLongHeader => QuicPacket::is_blind_udp_match(payload),
        // Les paquets doivent paver le segment.
        ProbeId::Mqtt => MqttPacket::try_from(payload).is_ok(),
        // Les sections doivent consommer exactement le datagramme, au-dela de
        // PROBE_CAP compris. Les noms, bornes a 255 octets (RFC 1035 §3.1),
        // gardent le decodage lineaire jusqu'a la taille maximale d'un
        // datagramme.
        ProbeId::DnsBlind => DnsPacket::is_blind_udp_match(payload),
        // Rien ne doit suivre le message.
        ProbeId::Ptp => PtpPacket::try_from_udp(payload).is_ok(),
        // Le trailer est verifie a la fin du S_PDU declare.
        ProbeId::Stanag5066 => SisPdu::try_from(payload).is_ok(),
        // La sonde aveugle exige que les PDU pavent exactement le datagramme.
        // Sur le port 3000 ou un port declare, la longueur declaree peut etre
        // fausse (#123) : lecture tolerante.
        ProbeId::Dis => DisPacket::is_strict_match(payload),
        ProbeId::DisLenient => DisPacket::is_lenient_match(payload),
        // Les trames de liaison, chacune verifiee par ses CRC, doivent paver
        // tout le segment ou datagramme.
        ProbeId::Dnp3 => Dnp3Packet::is_match(payload),
        // La longueur declaree couvre tout le datagramme.
        ProbeId::Radius => RadiusPacket::is_match(payload),
        // La longueur BVLC couvre tout le datagramme.
        ProbeId::Bacnet => BacnetPacket::try_from(payload).is_ok(),
        // TPKT, COTP X.224 et une connexion ou un PDU MCS lisibles ; un TPKT
        // peut deborder du segment.
        ProbeId::Rdp => RdpPacket::is_match(payload),
        // Un APDU peut deborder du segment.
        ProbeId::Iec104 => Iec104Packet::is_match(payload),
        // La longueur de l'en-tete IKE couvre tout le message. Nu (UDP 500) ou
        // derriere le marqueur non-ESP (UDP 4500).
        ProbeId::Ike => IkePacket::is_udp_match(payload),
        ProbeId::EspNatT => matches!(
            UdpEncapsulation::classify(payload),
            Ok(UdpEncapsulation::Esp(esp)) if EspPacket::try_from(esp).is_ok()
        ),
        ProbeId::NatKeepalive => matches!(
            UdpEncapsulation::classify(payload),
            Ok(UdpEncapsulation::Keepalive)
        ),
        // Un message par datagramme, de taille fixe ou, pour les donnees,
        // jusqu'a la fin du datagramme.
        ProbeId::WireGuard => WireGuardPacket::try_from(payload).is_ok(),
        ProbeId::WireGuardPort => WireGuardPacket::is_port_udp_match(payload),
        ProbeId::WireGuardBlind => WireGuardPacket::is_blind_udp_match(payload),
        // La longueur declaree couvre tout le datagramme moins deux ; le
        // telegramme d'etat fait 126 octets, l'etiquette pave le message.
        ProbeId::ValmetDna => ValmetDnaPacket::is_port_udp_match(payload),
        ProbeId::ValmetDnaBlind => ValmetDnaPacket::is_blind_udp_match(payload),
        // Garde a cout constant sur le magic, comme GIOP ; puis les
        // sous-messages doivent paver tout le datagramme, et un DATA_FRAG de
        // 60 Ko depasse PROBE_CAP sans cesser d'etre du RTPS. Un datagramme
        // qui porte plusieurs messages est pave par eux tous (#383).
        ProbeId::Rtps => {
            (payload.starts_with(b"RTPS") || payload.starts_with(b"RTPX"))
                && RtpsPacket::is_datagram_match(payload)
        }
    }
}

/// Verbes que seul FTP definit (RFC 959/2428). RETR figure dans la liste de
/// l'issue #66 bien que POP3 le partage : la crate ne classe pas POP3, et le
/// verbe est valide avec la syntaxe FTP. POST est exclu du set NNTP (HTTP).
///
/// L'oracle de `fuzz/oracles/text_protocols.rs` (#108) recopie cette liste,
/// les ports de [`TEXT_PROTOCOL_PORTS`](super::ports::TEXT_PROTOCOL_PORTS) et [`FTP_TCP_PORTS`](super::ports::FTP_TCP_PORTS), et
/// [`PROBE_CAP`] : toute modification s'y reporte. Elargir la detection sans
/// lui fait echouer le fuzzing nocturne sur un comportement voulu ; la
/// restreindre le relache en silence.
pub(super) const FTP_ONLY_VERBS: [&str; 11] = [
    "RETR", "STOR", "PASV", "APPE", "RNFR", "RNTO", "MKD", "CDUP", "EPSV", "EPRT", "NLST",
];
pub(super) const SMTP_ONLY_VERBS: [&str; 4] = ["EHLO", "HELO", "MAIL", "RCPT"];
pub(super) const NNTP_ONLY_VERBS: [&str; 7] = [
    "ARTICLE",
    "XOVER",
    "XHDR",
    "IHAVE",
    "LISTGROUP",
    "NEWGROUPS",
    "NEWNEWS",
];

/// Garde a cout constant : le payload doit commencer par un des verbes
/// (casse ignoree) suivi d'un espace, d'une tabulation ou d'un CR. Sans
/// elle, chaque payload TCP paierait le parseur textuel complet — mesure a
/// 554 ns pour NNTP sur le paquet de reference de verbench, dont la
/// construction d'une String d'erreur.
///
/// La tabulation est un separateur NNTP (RFC 3977 §3.1) que le parseur
/// accepte ; sans elle ici, `ARTICLE\t12345` sortait `Unknown` hors port —
/// trouve par la cible de fuzz `policy_dispatch` (#108). FTP et SMTP ne
/// coupent que sur l'espace : leur parseur refuse ensuite le verbe.
pub(super) fn starts_with_one_of(payload: &[u8], verbs: &[&str]) -> bool {
    verbs.iter().any(|verb| {
        let verb = verb.as_bytes();
        payload.len() > verb.len()
            && payload[..verb.len()].eq_ignore_ascii_case(verb)
            && matches!(payload[verb.len()], b' ' | b'\t' | b'\r')
    })
}

/// Une commande complete (syntaxe et arite validees par le parseur du
/// protocole) dont le verbe n'existe que dans ce protocole.
pub(super) fn is_unambiguous_ftp_command(payload: &[u8]) -> bool {
    starts_with_one_of(payload, &FTP_ONLY_VERBS)
        && matches!(
            FtpMessage::try_from(payload),
            Ok(FtpMessage::Command { verb, .. })
                if FTP_ONLY_VERBS.iter().any(|only| only.eq_ignore_ascii_case(verb))
        )
}

pub(super) fn is_unambiguous_smtp_command(payload: &[u8]) -> bool {
    starts_with_one_of(payload, &SMTP_ONLY_VERBS)
        && matches!(
            SmtpMessage::try_from(payload),
            Ok(SmtpMessage::Command { verb, .. })
                if SMTP_ONLY_VERBS.iter().any(|only| only.eq_ignore_ascii_case(verb))
        )
}

pub(super) fn is_unambiguous_nntp_command(payload: &[u8]) -> bool {
    starts_with_one_of(payload, &NNTP_ONLY_VERBS)
        && matches!(
            NntpMessage::try_from(payload),
            Ok(NntpMessage::Command { verb, .. })
                if NNTP_ONLY_VERBS.iter().any(|only| only.eq_ignore_ascii_case(verb))
        )
}
