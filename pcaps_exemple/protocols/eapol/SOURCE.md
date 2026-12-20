# Provenance

Deux captures **EAPOL** (EAP over LAN, IEEE 802.1X, EtherType `0x888E`)
versées le 2026-12-20 pour l'issue #394. Elles viennent du wiki Wireshark
(page SampleCaptures) et d'une pièce jointe de son tracker. Aucune n'est
modifiée : ni anonymisée, ni tronquée.

Elles complètent `../../The-Ultimate-PCAP.pcapng`, déjà dans le dépôt, qui
porte 144 trames EAPOL-MKA en version 3, toutes sous étiquette VLAN. Ce
qu'elles apportent et qu'il n'a pas : EAPOL **sans étiquette VLAN**, les
versions **1 et 2**, et les types **EAPOL-EAP** (0) et **EAPOL-Key** (3),
avec des en-têtes EAP de la RFC 3748 (Request,
Response, Success ; Identity et EAP-TTLS).

Contenu vérifié avec tshark 4.6.10 (`-Y eapol`, profil vide ; oracle
`tools/eapol_oracle.sh`, `tests/data/eapol_tshark_oracle.tsv`).

| Fichier | Trames | EAPOL | Contenu | Origine | SHA-256 |
|---|---|---|---|---|---|
| `eapol-mka.pcap` | 68 | 68 | 2014-12-05, un commutateur Cisco (`a8:0c:0d:ee:ce:04`) seul sur un lien filaire : 68 EAPOL-MKA en version 3, en diffusion, corps de 84, 104, 148 et 180 octets | wiki Wireshark, SampleCaptures (« EAPoL-MKA (MKA, IEEE 802.1X) traffic ») | `19fdb72d4d0029147e9975afebc386fcca855b558f1e02d6942d5fb88cc3a060` |
| `wireshark_15982_eap-tls-frag.pcap` | 24 | 17 | 2019-08-11, `hostapd` et `wpa_supplicant` sur deux radios virtuelles `mac80211_hwsim` (`02:00:00:00:00:00`, `02:00:00:00:01:00`) : 13 EAPOL-EAP (identité, EAP-TTLS dont une poignée TLS en trois fragments, Success), 4 EAPOL-Key ; versions 1 et 2 ; puis 7 trames ICMPv6 | tracker Wireshark, issue [#15982](https://gitlab.com/wireshark/wireshark/-/issues/15982) (« EAP-TLS fragments are repeatedly displayed »), pièce jointe `eap-tls-frag.pcap`, jointe par Peter Wu | `fabaf2de06f3fea613ce2b1302bc0a9913e98ada5a22767cc54af60e8d4e9d20` |

URL de téléchargement :

- `https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures/eapol-mka.pcap`
- `https://gitlab.com/wireshark/wireshark/uploads/fd1d813e73ad0ee26e7409846fa396db/eap-tls-frag.pcap`

## Ce que ces captures sont, et ce qu'elles ne sont pas

- **Seule `eapol-mka.pcap` est filaire** au sens strict : l'accord de clés
  de MACsec sur un port Ethernet.
- La capture EAP est une **authentification WPA2-Enterprise** (les quatre
  EAPOL-Key sont la poignée de main à quatre messages, type de descripteur
  2), prise sur l'interface du poste, qui la remet en **Ethernet II** : pour la crate, c'est le même chemin qu'une
  authentification de port filaire, EtherType `0x888E` puis l'en-tête
  EAPOL. Aucune trame n'est bourrée à 60 octets : le bourrage après le
  corps n'est couvert que par des tests unitaires synthétiques.
- **Aucune trame EAPOL-Start** (type 1) **ni EAPOL-Logoff** (type 2) : ni
  ces captures ni l'Ultimate PCAP n'en portent. Ces deux types ne sont
  couverts que par des tests unitaires synthétiques, dits tels. Les
  captures publiques qui en ont sont décrites ci-dessous.

## Captures écartées

- **Pièce jointe de l'issue Wireshark
  [#12880](https://gitlab.com/wireshark/wireshark/-/issues/12880)**,
  `eapttls-diameter-avp.pcapng` (2016, 4 656 octets, SHA-256
  `0d61bb5f95ce01d3fbac9ab56cbf46c7bda644397ba9266a97844931b4a986ab`) :
  16 trames EAPOL entre un Mac et son point d'accès — 11 EAPOL-EAP,
  4 EAPOL-Key et **la seule trame EAPOL-Logoff** trouvée. Elle n'est pas
  versée : son pcapng garde des blocs de résolution de noms (les hôtes que
  le poste a résolus), la version de son système, et le certificat
  auto-signé du serveur porte le nom d'une machine privée. Savoir si de
  tels identifiants, publics en amont, peuvent entrer dans le corpus est
  une décision ouverte du dépôt (#396) ; la capture attend cette décision.
- **`tests/eapon1.pcap` du dépôt de tcpdump** (2004, 41 trames EAPOL dont
  quatre EAPOL-Start, la seule capture publique trouvée qui en ait) : ses
  réponses d'identité EAP-SIM portent en clair une identité d'abonné
  mobile (IMSI).

## Données sensibles

Relu avant versement (`tshark -V`, `strings`) :

- identité EAP : `testuser`, un nom de test ;
- certificat de serveur : `wifi.test`, signé par `Intermediate-CA` et
  `Test-CA` ;
- adresses MAC : celle d'un commutateur Cisco (`eapol-mka.pcap`) et deux
  adresses administrées localement de radios simulées ;
- aucune adresse e-mail, aucun nom de personne, aucun mot de passe en
  clair : les échanges internes d'EAP-TTLS sont chiffrés.

## Licences

- `eapol-mka.pcap` : wiki Wireshark, page SampleCaptures, sous GPL (texte
  dans `../../LICENSES/GPL-2.0.txt`, voir `../../LICENSES/README.md`).
- `wireshark_15982_eap-tls-frag.pcap` : pièce jointe à un rapport de bug
  public, sans licence explicite. Position du dépôt dans
  `../../LICENSES/README.md` : redistribuer ces pièces jointes telles
  quelles comme données de test publiques, avec l'issue d'origine, le nom
  du fichier joint et son SHA-256, et retirer toute capture dont l'auteur
  le demanderait.

Les fichiers sont redistribués tels quels, sans modification.
