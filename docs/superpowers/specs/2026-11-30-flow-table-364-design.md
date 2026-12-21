# `FlowTable` : nommer RTP et les segments TCP de suite par conversation (#364, #357, #105)

Date : 2026-11-30. Statut : architecture et règle RTP choisies par le
mainteneur le 2026-11-30 (consignées sur #364). Les points marqués
**mon choix** n'ont pas été discutés : ils se corrigent à la relecture.

## 1. But

Nommer des trames qu'un parseur sans état ne peut pas nommer, sans faux
positif et sans changer `parse` :

- **RTP** (#364) : la règle aveugle est retirée depuis la PR #358, et RTP ne
  se nomme que sur un port déclaré. Sur le corpus de terrain de 163 captures,
  4,13 M de trames ont un en-tête RTP dans un flux à numéros de séquence
  continus et sortent `Unknown`.
- **Segments TCP de suite** (#357) : la fin d'un message commence dans un
  segment précédent, et le segment n'a ni en-tête ni signature. 9,27 M de
  trames du corpus de terrain, dont 8,88 M pour NMF.

Critères de succès :
- `parse` et `parse_with` rendent exactement ce qu'ils rendent aujourd'hui
  (tests existants, `cargo semver-checks`, CodSpeed) ;
- zéro faux positif RTP sur le corpus du dépôt, contre l'oracle tshark
  (`tools/rtp_oracle.sh`) ;
- le gain est mesuré sur le corpus de terrain.

## 2. Contraintes trouvées dans le dépôt

- Sonar dépend de `parse` sans état : sa signature et son comportement ne
  changent pas.
- `ParseConfig` est partagé, cloné et immuable (`&ParseConfig`,
  `DEFAULT_CONFIG` statique) : il ne peut pas porter un état mutable.
- `PacketFlow` fait 472 octets et `parse` tourne à environ 1 061 instructions
  par trame (13.4.1) : le chemin chaud ne doit rien payer pour une fonction
  que l'appelant n'utilise pas.
- `ApplicationProtocol` est `#[non_exhaustive]`, `Rtp` existe déjà.
- `RtpPacket::try_from` valide la version, le type de charge, la liste CSRC,
  l'extension et le padding.
- Une version ne sort que pour une correction de bug ou un ajout de
  protocole (ROADMAP §1). Cet ajout est mineur et sans rupture : 13.6.0
  (la 13.5.0 est publiée depuis).

## 3. Mesures (spike `examples/flow_spike.rs`, PR #408)

Corpus du dépôt (main en 13.5.0) : 256 fichiers, 399 187 trames, 15 011 trames RTP selon tshark.
Chaque niveau d'un tunnel compte comme une conversation à part. Trois
fichiers ne sont lus qu'en partie par `pcap-file` (deux captures MQTT et
`wireshark_8805_packets.cap`) : le spike les signale, les totaux les excluent.

| Règle RTP à N = 5 | Trames nommées | Flux réels perdus |
|---|---|---|
| Séquence seule | 14 925 | 0 |
| + type de charge constant | 14 901 | 0 |
| + horodatage non décroissant | 14 678 | 1 (WebRTC) |
| Collante, séquence + type de charge | 14 949 (99,6 %) | 0 |

- À N = 2, 3 et 4, un flux RDP-UDP (port 3389, série maximale de 4) est
  confirmé à tort. À N = 5, aucune trame n'est nommée sur les ports suspects
  (3389, 7001, 443). Ce n'est pas un oracle.
- Segments TCP : sur ce corpus, l'épinglage récupère 3 920 des 29 094
  `Unknown` TCP (13,5 %). 22 897 des restants viennent de conversations du port
  102 qui n'ont jamais d'étiquette : un manque de couverture, pas d'état.
- Conflits d'étiquette dans une même conversation TCP : 11 500, tous des
  raffinements (COTP→S7Comm 10 310, RDP→TLS 1 155, STARTTLS 180).
- Au plus 9 817 conversations simultanées par fichier sans éviction, 2 655
  avec éviction quand chaque sens a envoyé son FIN, ou sur RST. Le suivi coûte environ 0,1 µs par trame.

## 4. Approches

1. **État dans l'application** : écartée par le mainteneur. Chaque appelant
   réécrit le suivi, et RTP sans faux positif n'est pas livré.
2. **État dans `ParseConfig`** : impossible, voir §2.
3. **Une table passée en `&mut` à un point d'entrée séparé** (retenue).
   `parse` et `parse_with` restent purs ; un nouveau point d'entrée parse la
   trame par le même moteur, puis consulte et met à jour la table.

Dans l'approche 3, la table est appliquée **après** le moteur, sur le
`PacketFlow` déjà rempli, à chaque niveau de `inner` (**mon choix**). Le
chemin chaud de `parse` n'est pas modifié, ce qui prouve le premier critère
par construction. L'autre option (un crochet dans `fill_l7_and_inner`)
éviterait de relire le flux, mais ajouterait un paramètre à toute la chaîne
du moteur.

## 5. API

```rust
/// Etat de conversation entre les trames d'une capture.
pub struct FlowTable { /* prive */ }

impl FlowTable {
    /// Table vide, plafond par defaut, sans delai d'inactivite.
    pub fn new() -> Self;
    /// Plafond de conversations suivies.
    pub fn with_capacity(max_flows: usize) -> Self;
    /// Delai d'inactivite, applique seulement aux trames horodatees.
    pub fn idle_timeout(self, timeout: Duration) -> Self;
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn clear(&mut self);
}

/// Comme `parse_with`, puis nomme par la table ce que la trame seule
/// laisse `Unknown`.
pub fn parse_tracked<'a>(
    link_type: LinkType,
    bytes: &'a [u8],
    config: &ParseConfig,
    flows: &mut FlowTable,
    timestamp: Option<Duration>,
) -> Result<PacketFlow<'a>, ParseError>;
```

- `timestamp` est l'horodatage de capture de la trame (depuis une origine au
  choix de l'appelant, croissant). `None` désactive le délai pour cette trame.
- Les trames doivent arriver dans l'ordre de capture. Pour paralléliser,
  l'appelant répartit les trames par conversation sur plusieurs tables.
  L'aide à ce découpage est hors périmètre.
- `FlowTable` est `Send`. Elle n'a pas besoin d'être `Sync`.
- Pas de feature Cargo : le code n'ajoute aucune dépendance et ne coûte rien
  à qui ne l'appelle pas (**mon choix**).

## 6. Clé de conversation

(adresse IP, port) des deux extrémités, rangées dans un ordre fixe pour que
les deux sens partagent l'entrée, plus le protocole de transport (TCP ou
UDP). Seules les trames qui ont ces cinq éléments sont suivies. Une trame
dont une couche est corrompue n'est ni consultée ni apprise.

Les flux internes d'un tunnel sont suivis avec leurs propres adresses. Deux
tunnels qui portent la même conversation interne partagent donc l'entrée
(**mon choix** : rare, et l'ajout de l'identifiant du tunnel à la clé peut
venir plus tard).

## 7. Règle RTP (choisie par le mainteneur)

Une trame est **candidate** si elle est UDP, que la table de dispatch l'a
laissée `Unknown`, que son port source et son port destination diffèrent
de 3389, et que `RtpPacket::try_from` l'accepte.

Pour chaque couple (conversation, SSRC), la table garde le dernier numéro de
séquence, le dernier type de charge et la longueur de la série en cours. La
série s'allonge quand le numéro de séquence est le précédent plus un (modulo
65 536) et que le type de charge est le même ; sinon elle repart à 1.

- **N = 5** : à la cinquième trame de la série, le couple est confirmé.
- **Collante** : un couple confirmé le reste jusqu'à son éviction. Ses
  trames candidates sont nommées `Rtp` même après une perte de paquet.
- **Horodatage RTP** : pas contrôlé (il recule dans les flux WebRTC).
- **Les 4 premières trames** d'un couple restent `Unknown`. Pas de tampon ni
  de sortie différée.
- **Étiquette** : `ApplicationProtocol::Rtp`, la même que sur un port
  déclaré. Pas de champ de provenance.
- RTCP (#354) garde sa règle aveugle. Une trame déjà nommée par la table de
  dispatch n'est jamais renommée.

Écart avec le spike : le spike ne demandait que la version et 12 octets.
`RtpPacket::try_from` est plus strict (CSRC, extension, padding). C'est à
re-mesurer, et le zéro faux positif ne peut que s'améliorer.

## 8. Segments TCP de suite (**mon choix**, mesuré, à valider)

- Une trame TCP nommée autrement que `Unknown` **épingle** son étiquette sur
  la conversation. La plus récente remplace la précédente, puisque les
  conflits mesurés sont des raffinements (COTP→S7Comm, RDP→TLS, STARTTLS).
- Une trame TCP à charge non vide laissée `Unknown` prend l'étiquette
  épinglée. Le payload n'est pas décodé, seule l'étiquette change.
- Un SYN sans ACK efface l'épinglage (réutilisation de port).
- La conversation est retirée sur RST, ou quand chaque sens a envoyé son
  FIN (un FIN retransmis ne compte pas deux fois).

## 9. Éviction (choisie par le mainteneur)

- **Plafond** : 65 536 conversations par défaut (**mon choix** : environ 6 fois
  le maximum mesuré par fichier, de l'ordre de 5 Mo). Quand la table est
  pleine, elle retire le huitième des entrées vues le moins récemment, en
  une passe (**mon choix** : coût amorti, et pas de liste chaînée).
- **Délai d'inactivité** : seulement si l'appelant fournit `timestamp`.
  Valeur par défaut : aucune. L'appelant choisit la valeur avec
  `idle_timeout` (**mon choix** : RFC 3550 n'en fixe pas, et une valeur
  silencieuse surprendrait). Une entrée dont la dernière trame est plus
  vieille que le délai est oubliée à sa prochaine consultation.
- TCP : RST, ou un FIN de chaque sens, voir §8.

## 10. Tests et mesures

- `parse` et `parse_with` inchangés : suite existante, `cargo semver-checks`
  (ajout mineur), CodSpeed sans régression.
- Golden RTP : captures RTP du dépôt, trames attendues selon
  `tools/rtp_oracle.sh`, sauf les 4 premières de chaque couple. Zéro trame
  nommée `Rtp` que tshark ne nomme pas.
- Négatifs : flux RDP-UDP de `The-Ultimate-PCAP.pcapng` (port 3389), texte sur
  UDP 7001 (`wireshark_8579_radardata.pcap`), Version Negotiation QUIC.
- Unitaires : collante après une perte, rupture sur changement de type de
  charge, SYN qui efface l'épinglage, plafond, délai, trame corrompue
  ignorée, deux sens d'une conversation sur la même entrée.
- Fuzz : une cible `parse_tracked` sur une suite de trames, qui vérifie que
  la table reste sous son plafond.
- Mesure : `examples/flow_spike.rs` (ou son successeur) sur le corpus de
  terrain ; résultat consigné dans le ROADMAP.

## 11. Hors périmètre

- Réassemblage TCP ou IP, et décodage du payload d'un segment de suite.
- Aide à la répartition des trames sur plusieurs tables.
- Les autres limitations sans état de #105 (SSH, GTP-U fragmenté, TLS 1.3 à
  cheval, retransmissions S7Comm, IEEE 802.3br, QUIC Short Header,
  PostgreSQL) : elles pourront réutiliser la table plus tard.

## 12. Questions ouvertes pour la relecture

1. Épinglage TCP (§8) : la dernière étiquette qui gagne, le SYN qui efface.
2. Plafond par défaut (65 536) et éviction par huitième.
3. Pas de délai par défaut, ou une valeur par défaut (60 s, 120 s) ?
4. Approche « après le moteur » plutôt qu'un crochet dans le moteur.
5. Pas de feature Cargo.
