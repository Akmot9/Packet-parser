# Provenance

Une capture **HSRP** version 1 (UDP 1985), versée le 2026-12-27 pour l'issue
#429. Elle vient du corpus de test de tcpdump et n'est pas modifiée : ni
anonymisée, ni tronquée, seulement renommée.

Elle complète `../../The-Ultimate-PCAP.pcapng`, lu en place, qui porte 945
messages : 177 en version 1, 161 en version 2 sur IPv4 et 607 en version 2 sur
IPv6, avec mot de passe ou empreinte MD5. Tous ses messages de groupe sont des
Hello. Ce que cette capture apporte : un **Coup**, l'état Listen, et des
annonces d'interface à l'état actif.

| Fichier | Trames | HSRP | Contenu | Origine | Blob git | SHA-256 |
|---|---|---|---|---|---|---|
| `tcpdump_HSRP_coup.pcap` | 51 | 51 | 2008-06-19, trois routeurs (`192.168.0.10`, `.20`, `.30`), groupe 1, adresse virtuelle `192.168.0.1` : un routeur de priorité 200 prend la place de l'actif | dépôt tcpdump, `tests/HSRP_coup.pcap`, commit `6832edd2` (« add PacketLife captures for HSRP and IS-IS », Denis Ovsienko, 2014-04-17) | `41f8ef0e` | `744a557ca331b34bd5ed90512f97e68aa4c5f2e3e428b7febbe3c558e71cf062` |

## Ces trames sont-elles réelles ?

Oui, de **laboratoire** : l'adresse MAC virtuelle `00:00:0c:07:ac:01` est
celle de HSRP pour le groupe 1, les horodatages sont irréguliers à la
microseconde, et l'échange suit une prise de rôle (Coup, puis Hello de
l'ancien actif à l'état Speak). Les adresses physiques en `c2:01` à `c2:03`
sont de la forme que donne l'émulateur Dynamips : de vraies images IOS, sans
doute sur des routeurs émulés. Le mot de passe est `cisco`, la valeur par
défaut.

## Captures écartées

- `tests/HSRP_election.pcap` et `tests/HSRP_failover.pcap`, du même dépôt :
  réelles, mais sans forme de message nouvelle.
- nDPI, `tests/cfgs/default/pcap/hsrp0.pcap`, `hsrp2.pcap` et
  `hsrp2_ipv6.pcapng` : idem, formes déjà dans `The-Ultimate-PCAP.pcapng`.

Aucune capture trouvée ne porte de Resign, ni de version 1 avec le bloc MD5.

## Oracle tshark

`tests/data/hsrp_tshark_oracle.tsv` est produit par `tools/hsrp_oracle.sh`
(tshark 4.2.2) sur cette capture et sur `The-Ultimate-PCAP.pcapng`.

## Licence

BSD (trois clauses), licence du dépôt tcpdump, texte dans
`pcaps_exemple/LICENSES/BSD-3-Clause-tcpdump.txt`. Le commit nomme
PacketLife comme source des captures, sans autre mention de licence. N'entre
pas dans le paquet publié sur crates.io (#104).
