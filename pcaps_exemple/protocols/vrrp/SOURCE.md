# Provenance

Une capture **VRRP** (protocole IP 112), versée le 2026-12-27 pour l'issue
#429. Elle vient du corpus de test de tcpdump et n'est pas modifiée : ni
anonymisée, ni tronquée, seulement renommée.

Elle complète `../../The-Ultimate-PCAP.pcapng`, lu en place, qui porte 818
annonces de deux routeurs, toutes en version 2, à une adresse et au type
d'authentification 254, le MD5 de Cisco, hors RFC. Ce qu'elle apporte : la version 2 avec mot
de passe et sans authentification, à trois et une adresses, et la **version
3** sur IPv4 et sur IPv6, à deux et cinq adresses.

| Fichier | Trames | VRRP | Contenu | Origine | Blob git | SHA-256 |
|---|---|---|---|---|---|---|
| `tcpdump_vrrp.pcap` | 165 | 165 | 2014-03-05, sept routeurs (`10.0.0.91` à `.97`, OUI MikroTik `d4:ca:6d` et `00:0c:42`) élisent tour à tour le porteur de cinq routeurs virtuels, VRID 42 à 46 | dépôt tcpdump, `tests/vrrp.pcap`, commit `32d5e449` (« VRRP: add a sample capture and two test cases », Denis Ovsienko, 2014-03-06) | `8db1e20d` | `a4c340299bde4023c4a56d39f8ab65120112821e149795064581ee7d66fb1900` |

## Ces trames sont-elles réelles ?

Oui, de **laboratoire** : adresses MAC virtuelles `00:00:5e:00:01:xx` et
`00:00:5e:00:02:xx` conformes à la RFC, sommes de contrôle VRRP justes pour
tshark, horodatages irréguliers à la microseconde, priorités 191 à 197 qui
prennent la main tour à tour. L'identifiant IP vaut toujours `0x1234`, et le
mot de passe en clair est `abcdefgh` : un secret d'essai, pas celui d'un
réseau.

## Captures écartées

- `tests/vrrp-vrrp_print-oobr.pcap` et `-2.pcap`, du même dépôt : produits
  par un fuzzer pour des bogues de tcpdump, pas du trafic.
- nDPI, `tests/cfgs/default/pcap/vrrp3.pcapng` (10 annonces en version 3 sur
  IPv6, à une adresse, sous étiquette VLAN) : réelle, mais n'ajoute aucune
  forme de paquet.

## Oracle tshark

`tests/data/vrrp_tshark_oracle.tsv` est produit par `tools/vrrp_oracle.sh`
(tshark 4.2.2) sur cette capture et sur `The-Ultimate-PCAP.pcapng`.

## Licence

BSD (trois clauses), licence du dépôt tcpdump, texte dans
`pcaps_exemple/LICENSES/BSD-3-Clause-tcpdump.txt`. N'entre pas dans le paquet
publié sur crates.io (#104).
