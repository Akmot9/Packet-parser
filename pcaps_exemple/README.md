# pcaps_exemple — captures de référence pour les golden tests

Ce dossier accueille les **captures réelles** (pcap/pcapng) qui servent de
source aux golden tests de la crate. Règle du projet : **aucun test de
référence sur des octets fabriqués à la main** — uniquement des trames
réellement capturées sur un réseau.

## Conventions

- Un sous-dossier par protocole ou tunnel ; y déposer un ou plusieurs
  `*.pcap` / `*.pcapng`.
- À côté de chaque capture, noter la **provenance** dans un `SOURCE.md` :
  d'où vient la capture (équipement, environnement, ou URL du sample public),
  la date, et si elle a été anonymisée/tronquée.
- Pas de capture contenant des données sensibles (credentials, IP publiques
  internes, payloads privés) : anonymiser avant dépôt si besoin.
- Pour écrire le golden test : décoder la trame en amont (Wireshark) pour
  figer les offsets et valeurs attendues, puis embarquer le **hex complet
  depuis l'en-tête Ethernet** dans le test, comme pour CAPWAP.

## Attendu par dossier

### `tunnels/` (issue #15 — un test de référence par tunnel = obligatoire)

| Dossier | Attendu | Points à couvrir |
|---|---|---|
| `vxlan/` | Trafic UDP 4789 | interne = Ethernet ; VNI visible |
| `gtp_u/` | Trafic UDP 2152 | message type 255 (G-PDU) ; interne = IP sans L2 ; flags E/S, chaîne d'extension, et deux négatifs (voir `SOURCE.md`) |
| `geneve/` | Trafic UDP 6081 | avec et sans options ; protocol type Ethernet (0x6558) et/ou IP |
| `gre/` | IP proto 47 | interne IP (0x0800/0x86DD) et si possible interne Ethernet (0x6558, NVGRE/gretap) ; variantes bits C/K/S |
| `ipip/` | IP proto 4 (et 41 si possible) | interne = IP directe |
| `capwap/` | UDP 5247 | déjà couvert par 2 golden tests (ToDS/FromDS) ; capture ici pour archivage/variantes |

### `protocols/` (issues ouvertes + protocoles déjà supportés)

| Dossier | Issue | Attendu |
|---|---|---|
| `dns/` | #2 | requêtes/réponses DNS classiques (port 53) |
| `mdns_llmnr_ssdp/` | #2 | ✅ mDNS (requete, QU, annonce et cache-flush) ; LLMNR/SSDP restent a ajouter — voir `SOURCE.md` |
| `netbios/` | #8, #377 | ✅ service de datagrammes NetBIOS réel sur UDP 138 : `smb-browser-elections.pcapng` du wiki Wireshark (GPL), deux postes Windows en 2005, 165 datagrammes du service Browser (élections, annonces, demandes de liste) et 42 trames NBNS, voir `SOURCE.md`. Avec 14 datagrammes épars dans quatre autres dossiers, 179 datagrammes comparés à tshark champ par champ dans `tests/nbds_golden.rs`. NBNS (137) et NBSS (139, 445) sont testés sur `The-Ultimate-PCAP.pcapng` (`tests/netbios_golden.rs`) |
| `openvpn/` | #5 | ✅ session `tls-auth` complète sur UDP 1194 **et** TCP 1194 (samples wiki Wireshark : hard resets v2, control, ack, data v1) — voir `SOURCE.md` |
| `stp/` | #4 | BPDU STP, RSTP, MSTP |
| `s7comm/` | #11 | trafic S7comm v2 **et** v3 pour les distinguer |
| `umas/` | #10 | trafic UMAS (Schneider, sur Modbus/502) |
| `opcua/` | #95 | ✅ OPC UA réel : 187 trames (`HEL`, `ACK`, `OPN`, 182 × `MSG`, `CLO`), parité exacte avec tshark, dont l'URL du point de terminaison en clair. Première capture OPC UA du dépôt, et la seule en **LINKTYPE_NULL** — corpus nDPI (LGPL-3.0), voir `SOURCE.md` |
| `ntp/` | #164 | ✅ deux vrais NTP et six captures dont l'ancienne sonde aveugle prenait des datagrammes pour du NTP (QUIC, CryNet, KCP, PFCP, LINE, OpenVPN obfusqué) — corpus nDPI (LGPL-3.0) — des NTP à MAC SHA-1, SHA-256 et SHA-512 (tracker Wireshark) et la capture de test NTP de tcpdump (requêtes de chrony aux horodatages aléatoires), voir `SOURCE.md`. Le golden NTP lit aussi, en place, `The-Ultimate-PCAP.pcapng` (NTS, MS-SNTP, mode symétrique, amonts IPv6) ; `integration_test/pcap/ntp/ntp.pcap` reste à migrer |
| `tls/` | — | ✅ `tls12-dsb.pcapng` (sample Wireshark, TLS 1.2 + secrets) et `dump.pcapng` (loopback 4430-4433) — voir `SOURCE.md` |
| `dns/` | #2 | ✅ 11 captures (requête/réponse, NXDOMAIN, récursif, PTR, TCP, AXFR, hijack) — source Chris Sanders, voir `SOURCE.md` |
| `arp/` | — | ✅ résolution, gratuitous, poisoning — source Chris Sanders |
| `dhcp/` | — | ✅ DORA, renouvellement, DHCPv6 — source Chris Sanders |
| `icmp/` | — | ✅ echo, traceroute, NDP ICMPv6 — source Chris Sanders |
| `tcp/` | — | ✅ handshake, teardown, RST, retransmissions, zero window — source Chris Sanders |
| `ip/` | — | ✅ fragmentation v4/v6, TTL — source Chris Sanders |
| `ieee80211/` | — | ✅ beacon, auth WEP/WPA (ok + échec) — source Chris Sanders |
| `mqtt/` | — | ✅ session Paho → m2m.eclipse.org:1883 (v3.1 « MQIsdp ») ; source des golden tests anti-faux positifs. MQTT 5 : quatre captures Mosquitto du tracker Wireshark (SUBSCRIBE, UNSUBSCRIBE à propriétés, variantes des PUB*), parité tshark dans `tests/mqtt_golden.rs` — voir `SOURCE.md` |
| `ftp/` | — | ✅ commandes de controle FTP sur IPv6, extraites des samples Wireshark sans authentification — voir `SOURCE.md` |
| `smtp/` | — | ✅ echange de controle SMTP, tronque avant authentification et corps du message — voir `SOURCE.md` |
| `nntp/` | — | ✅ commandes/statut NNTP, sans corps d'article — voir `SOURCE.md` |
| `ethernet_ip/` | #57 | ✅ ListIdentity, SendRRData et SendUnitData (CIP) réels — source ITI/ICS-Security-Tools (CC-BY-4.0), voir `SOURCE.md` |
| `giop/` | #58, #76 | ✅ GIOP 1.0, 1.1 et 1.2 réels, les deux endianness, 7 des 8 types de message (Request, Reply, LocateRequest, LocateReply, CloseConnection, MessageError, Fragment), fragments avec et sans request id, `LOCATION_FORWARD` avec profil IIOP, exceptions utilisateur et système — corpus nDPI (LGPL-3.0), pièces jointes du tracker Wireshark et labo omniORB rejouable (`tools/capture_giop.sh`), voir `SOURCE.md`. Seul CancelRequest n'a pas de trame réelle |
| `asterix/` | — | ✅ ASTERIX réel (surveillance aérienne EUROCONTROL) : `cat048_multicast.pcap`, 203 datagrammes CAT 048 sur UDP 8611/8612 (capture du mainteneur, anonymisée) ; `cat_034_048.pcap`, 100 datagrammes CAT 034 + 048 dont 20 à deux data blocks et des blocs à trois records ; `cat21_re.ast`, flux brut de deux blocs CAT 021 éd. 2 — échantillons CroatiaControlLtd (GPL-2.0), voir `SOURCE.md`. Parité exacte avec tshark, item par item, sur les 303 trames. Lot défense (#119) : `wireshark_8579_radardata.pcap`, 41 928 datagrammes ASTERIX réels mêlant CAT 001, 002, 008, 034, 048, 062, 063 et 065 (jusqu'à 18 blocs par datagramme), plus CAT 021 en vrais datagrammes, CAT 062 avec RE sur le port 8600, CAT 008 et un datagramme CAT 062 + 065 — pièces jointes du tracker Wireshark, à décoder |
| `rtps/` | #120 | ⏳ RTPS (DDS) réel, six implémentations (RTI Connext et Connext Micro, Cyclone DDS, OpenDDS, OpenSplice, CoreDX), dont une session ROS 2 en LINKTYPE_NULL et des DATA_FRAG — foxglove/rtps (MIT), wiki Wireshark, nDPI (LGPL-3.0), tracker Wireshark, voir `SOURCE.md`. Pas encore décodé |
| `ptp/` | #121 | ✅ PTP (IEEE 1588) réel, UDP 319/320 et couche 2 `0x88F7` : Hirschmann, Symmetricom (IPv6), NodeB Nokia / Alcatel-Lucent, White Rabbit, SEL C37.238, Meinberg ST 2059-2, 802.1AS, et un PTPv1 — voir `SOURCE.md`. Source des golden tests PTP : parité trame par trame avec tshark sur les 3 328 messages (`tests/ptp_golden.rs`) |
| `stanag5066/` | #122 | ⏳ STANAG 5066 SIS sur TCP 5066 : banc de l'agence C3 de l'OTAN (HF Chat) et SIS portant de l'ACP 142 — wiki et tracker Wireshark, voir `SOURCE.md`. Pas encore décodé |
| `dis/` | #123 | ⏳ DIS (IEEE 1278.1) réel, versions 4 à 7 : radio simulée (Signal, Transmitter), Underwater Acoustic, gestion de données — dépôt, wiki et tracker Wireshark, voir `SOURCE.md`. Pas encore décodé |
| `ipsec/` | #124 | ⏳ IKEv1, IKEv2, ESP natif et NAT-T (UDP 4500) — wiki Wireshark et nDPI (LGPL-3.0), voir `SOURCE.md`. Pas encore décodé |
| `profinet/` | #133 | ✅ PROFINET réel (EtherType `0x8892`) : DCP Identify et Set (wiki Wireshark, CloudShark, via ITI/ICS-Security-Tools, CC-BY-4.0), trafic cyclique RT_CLASS_1 et `0xC000`, alarmes, PTCP, fragments et PN-IO-CM sur UDP 34964 (CISA icsnpp, BSD-3 ; labo miguelob/ICS-Hacking, GPL-3.0) — voir `SOURCE.md`. 232 trames PN-RT : depuis la 11.6.0 (#133, #141), 231 sortent `Profinet`, et la seule que tshark déclare malformée (`miguelob_pn_dcp.pcapng`, trame 3) `DcpDataOverflow` (`tests/profinet_corpus.rs`) ; en 11.5.0, le validateur DCP en rejetait 129 comme corrompues, presque toutes saines |
| `umas/` | #10 | ✅ UMAS réel (Schneider Electric) : 180 trames Modbus/TCP en code fonction 0x5A, deux sessions, treize codes de requête et les réponses `0xFE`, dont le modèle de l'automate en clair — corpus nDPI (LGPL-3.0), voir `SOURCE.md`. tshark ne décode pas UMAS : l'oracle des golden est double |
| `wireguard/` | #103 | ✅ WireGuard réel, 128 messages : Linux (dépôt Wireshark, GPL-2.0), NordVPN, ProtonVPN sur UDP 443, Mullvad sur UDP 5060, TunnelBear (nDPI, LGPL-3.0), Tailscale/wireguard-go sur UDP 41641 (Corelight, BSD-3-Clause) ; et deux captures Zoom et LoL dont l'heuristique de tshark prend 25 datagrammes pour du WireGuard — voir `SOURCE.md`. Parité trame par trame avec tshark (`tests/wireguard_golden.rs`) |
| `valmet_dna/` | — | ✅ Valmet DNA réel (réseau de process des systèmes de contrôle Metso/Valmet, protocole propriétaire) : `valmet-dna-multicast-anon.pcap`, 720 datagrammes UDP multicast en douze secondes — 319 télégrammes d'état de 17 nœuds et 400 messages à étiquette sur UDP 2517, une balise sur UDP 4516 → 4517 — capture du mainteneur, anonymisée (MAC, IP, étiquettes et horloges réécrites, le reste octet pour octet), voir `SOURCE.md`. tshark n'a pas de dissecteur : le golden test vérifie la structure contre les en-têtes IP et la cohérence des horloges et des compteurs (`tests/valmet_dna_golden.rs`) |
| `java_rmi/` | #313 | ✅ Java RMI (JRMP) réel entre deux JVM OpenJDK 11 sur la boucle locale : `jdk11-loopback.pcap`, 394 trames, registre sur TCP 1099, objet exporté sur 50050, connecteur JMX sur 50051 — en-têtes Stream et SingleOp, ProtocolAck, 59 Call, 60 Return dont un exceptionnel, Ping/PingAck, DgcAck, un protocole refusé. Capture du mainteneur, reproductible par `tools/java_rmi_capture.sh`, voir `SOURCE.md`. Parité avec tshark (Decode As sur 50050 et 50051) segment par segment dans `tests/java_rmi_golden.rs` |
| `sip/` | #342 | ✅ SIP réel sur UDP 5060 : un téléphone logiciel chez Cybercity (2005, REGISTER, INVITE, CANCEL, 401, 407, 403, 408, 480), un appel fax entre passerelles d'opérateur (2008, OPTIONS, BYE, 488, avec MEGACO, RTP et T.38) — wiki Wireshark (GPL) —, un REGISTER face à un Huawei SoftX3000 (2022) et un négatif, du HTTP sur TCP 5060 — nDPI (LGPL-3.0), voir `SOURCE.md`. 181 trames SIP, plus 20 de l'Ultimate PCAP, comparées à tshark trame par trame dans `tests/sip_golden.rs` |
| `skinny/` | #370 | ✅ Skinny (SCCP Cisco) réel sur TCP 2000, six captures de 2010 à 2019 : enregistrements de postes et d'un pont de conférence, appels, KeepAlive, en versions d'en-tête 0x00 et 0x11 à 0x16 — corpus nDPI (LGPL-3.0) et pièces jointes du tracker Wireshark, voir `SOURCE.md`. 656 segments, 933 messages de 70 types, parité segment par segment avec tshark (`tests/skinny_golden.rs`) ; cinq messages coupés par leur segment et onze segments de suite, la limite sans état |
| `ldap/` | #372 | ✅ LDAP réel sur TCP 389, huit captures du wiki Wireshark (GPL) : cinq connexions d'un client OpenLDAP sur la boucle locale (2005 : liaison simple, filtres de recherche, longueurs BER sur un octet), un domaine Windows Server 2003 (2004 : tampons SASL sous jeton Kerberos de la RFC 1964, signés puis chiffrés) et un domaine en NTLM (2022 : tampons sous signature NTLMSSP), voir `SOURCE.md`. Avec `The-Ultimate-PCAP.pcapng` (440 segments et datagrammes, CLDAP et jetons Kerberos de la RFC 4121) : 519 payloads, 510 messages et 260 tampons SASL, parité avec tshark (`tests/ldap_golden.rs`) ; ici un message et cinq tampons coupés par leur segment et neuf segments de suite, la limite sans état |
| `syslog/` | #374 | ✅ Syslog réel, deux captures du corpus nDPI (LGPL-3.0) : 83 datagrammes sur UDP 514 d'une douzaine d'émetteurs (2013 à 2022, formats BSD et RFC 5424, sous VLAN, PPPoE et tunnel IPv6 sur IPv4) et un serveur OpenLDAP qui journalise sur TCP 514 (2016, plusieurs messages terminés par LF par segment, un segment de suite), voir `SOURCE.md`. Avec `The-Ultimate-PCAP.pcapng` (250 charges sur UDP 514, TCP 514 et 601, comptage d'octets et LF), 341 charges comparées à tshark dans `tests/syslog_golden.rs` ; TCP 514 est aussi le port de `rsh`, que tshark y lit |
| `kerberos/` | #379 | ✅ Kerberos V5 réel sur UDP 88 et TCP 88 : dix captures du corpus de nDPI (LGPL), de 2004 à 2023, 317 messages (AS-REQ, AS-REP, TGS-REQ, TGS-REP, KRB-ERROR ; PKINIT, S4U2Self, échange entre deux royaumes) et 99 segments de suite, voir `SOURCE.md`. Avec `The-Ultimate-PCAP.pcapng` (134 messages) et deux datagrammes de `ldap/`, 453 messages comparés à tshark champ par champ dans `tests/kerberos_golden.rs` |
| `oncrpc/` | #381 | ✅ ONC RPC réel sur les ports 111 et 2049 : deux captures du corpus de nDPI (LGPL) et deux du wiki Wireshark (GPL), de 1999 à 2019 — NFS versions 2 et 3 sur UDP, 3 et 4.1 sur TCP, portmapper, `mountd`, NFS_ACL — 406 messages et 8 segments de suite, voir `SOURCE.md`. Avec trois appels au portmapper de `goose/`, 409 messages comparés à tshark champ par champ dans `tests/oncrpc_golden.rs` |
| `eapol/` | #394 | ✅ EAPOL (IEEE 802.1X, EtherType `0x888E`) réel sur Ethernet, deux captures de 2014 et 2019 : une session EAPOL-MKA d'un commutateur Cisco (wiki Wireshark, GPL) et une authentification EAP-TTLS entre deux radios simulées, vue en Ethernet II, avec EAPOL-Key (pièce jointe du tracker Wireshark), voir `SOURCE.md`. 85 trames, plus 144 EAPOL-MKA sous VLAN de `The-Ultimate-PCAP.pcapng`, comparées à tshark trame par trame dans `tests/eapol_golden.rs`. Aucun EAPOL-Start ni EAPOL-Logoff réel (une capture écartée en attente de #396) ; les trames EAPOL de `ieee80211/`, sous radiotap, ne sont pas atteintes |
| `hsrp/` | #429 | ✅ HSRP réel, version 1 (UDP 1985), trois routeurs en 2008 dont l'un prend le rôle actif par un Coup — capture de test de tcpdump (BSD 3-clause), voir `SOURCE.md`. 51 messages, plus 945 en versions 1 et 2 (IPv4 et IPv6) de `The-Ultimate-PCAP.pcapng`, comparés à tshark dans `tests/hsrp_golden.rs` |
| `vrrp/` | #429 | ✅ VRRP réel (protocole IP 112), sept routeurs en élection en 2014 : version 2 avec et sans mot de passe, version 3 sur IPv4 et sur IPv6 — capture de test de tcpdump (BSD 3-clause), voir `SOURCE.md`. 165 annonces, plus 818 en version 2 de `The-Ultimate-PCAP.pcapng`, comparées à tshark dans `tests/vrrp_golden.rs` |

## Crédits

Les captures marquées « source Chris Sanders » proviennent de
<https://github.com/chrissanders/packets> ; leur README impose de **citer
l'auteur** (Chris Sanders, chris@chrissanders.org). Chaque dossier concerné
porte un `SOURCE.md` avec cette citation. Toute doc ou test qui réutilise ces
trames doit conserver la référence.

Trois captures de la racine ont leurs propres conditions de crédit, détaillées
dans le `SOURCE.md` de la racine : `4SICS-GeekLounge-151020.pcap` (Netresec ;
**créditer CS3Sthlm** et lier <https://www.netresec.com/?page=PCAP4SICS>),
`The-Ultimate-PCAP.pcapng` et ses extraits CAPWAP (**Johannes Weber**,
<https://weberblog.net/the-ultimate-pcap/>) et `ftp.pcap` (**Chris Sanders**,
fichiers d'accompagnement de *Practical Packet Analysis*, No Starch Press).

## Licences

Chaque capture redistribuée l'est sous la licence de son corpus d'origine,
et le texte de cette licence est dans [`LICENSES/`](LICENSES/README.md) :
LGPL-3.0 (nDPI), GPL-3.0 (miguelob), GPL-2.0 (Croatia Control, dépôt et wiki
Wireshark), CC-BY-4.0 (ITI), BSD 3-Clause (CISA, Zeek), MIT (foxglove). Son
`README.md` dit quel texte couvre quel dossier, ce que chaque licence impose
(notice, texte joint, mention des modifications, attribution), la position du
dépôt sur les pièces jointes du tracker Wireshark, et les captures dont la
provenance reste à documenter. Chaque `SOURCE.md` renvoie au texte qui couvre
ses fichiers. `pcaps_exemple/` n'entre pas dans le paquet crates.io : ces
obligations portent sur le dépôt git (#104).

## Utilisation dans les tests

Les golden tests n'embarquent pas le pcap : ils embarquent le hex de la
trame extraite du pcap, avec un commentaire pointant vers le fichier source
(`pcaps_exemple/<dossier>/<fichier>.pcap`, n° de trame). Le pcap reste ici
comme preuve et pour ré-extraire d'autres variantes.
